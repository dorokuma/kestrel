import json
import os
import re
import sys
import pathlib
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _sub in ("scripts", "examples", "bin"):
    _p = os.path.join(_REPO_ROOT, _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)
import tg_bot


def _build_two_account_fixture() -> dict:
    ex = json.loads(pathlib.Path(_REPO_ROOT, "profiles.example.json").read_text(encoding="utf-8"))
    return {
        "default": "hooked-l4",
        "default_account": "primary_pro",
        "default_spec": "l4",
        "max_slots_per_account": 4,
        "port_pool": [18090, 18091, 18092, 18093, 18094, 18095, 18096, 18097, 18098, 18099],
        "accounts": {
            "primary_pro": {
                "tier": "Pro",
                "slot_prefix": "pro-slot",
                "slot": "pro-slot-01",
                "quota_project": "proj-pro-111",
                "max_slots": 4,
            },
            "secondary_ultra": {
                "tier": "Ultra",
                "slot_prefix": "ultra-slot",
                "slot": "ultra-slot-01",
                "quota_project": "proj-ultra-222",
                "max_slots": 4,
            },
        },
        "hardware_catalog": ex["hardware_catalog"],
        "profiles": {
            "hooked-l4": {
                "name": "Hooked-Workload (L4 · Pro)",
                "gpu": "L4",
                "shape": "SHAPE_STANDARD",
                "local_port": 18090,
                "deploy_script": "examples/post_boot_hook.py",
                "compatible_specs": ["l4", "g4", "a100", "a100-hm", "h100"],
                "desc": "Sample GPU post-boot workload",
            },
            "keepalive-only": {
                "name": "Kestrel · Colab 算力控制台",
                "gpu": "L4",
                "shape": "SHAPE_STANDARD",
                "deploy_script": "",
                "desc": "Pure runtime sniping + MCP kernel heartbeat",
            },
        },
    }


def _write_two_account_fixture(dst_path: str) -> str:
    pathlib.Path(dst_path).write_text(
        json.dumps(_build_two_account_fixture(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return dst_path


def _proc_tree_snapshot() -> dict[int, tuple[str, int, int]]:
    """Return {pid: (state, ppid, pgid)} from /proc for test process-tree cleanup."""
    table: dict[int, tuple[str, int, int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            raw = pathlib.Path(f"/proc/{entry}/stat").read_text(encoding="utf-8")
            fields = raw[raw.rfind(")") + 2 :].split()
            table[int(entry)] = (fields[0], int(fields[1]), int(fields[2]))
        except (OSError, IndexError, ValueError):
            continue
    return table


def _proc_cmdline(pid: int) -> str:
    try:
        return pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace")
    except OSError:
        return ""


def _collect_cleanup_targets(roots: set[int], markers: tuple[str, ...]) -> tuple[set[int], set[int]]:
    """Expand roots with descendants, owned process groups and marker-matching orphans."""
    table = _proc_tree_snapshot()
    found = set(roots)
    if markers:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid in found or pid in (1, os.getpid(), os.getppid()):
                continue
            if any(m in _proc_cmdline(pid) for m in markers if m):
                found.add(pid)
    pgids = {p for p in found if table.get(p, ("", 0, 0))[2] == p and p != os.getpgrp()}
    changed = True
    while changed:
        changed = False
        for pid, (_state, ppid, pgid) in table.items():
            if pid in found or pid in (1, os.getpid()):
                continue
            if ppid in found or pgid in pgids:
                found.add(pid)
                if pgid == pid and pid != os.getpgrp():
                    pgids.add(pid)
                changed = True
    found.discard(os.getpid())
    found.discard(1)
    found.discard(os.getppid())
    pgids.discard(os.getpgrp())
    pgids.discard(os.getppid())
    return found, pgids


def _pid_running(pid: int) -> bool:
    """True only for live non-zombie processes."""
    try:
        raw = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        return raw[raw.rfind(")") + 2 :].split()[0] != "Z"
    except (OSError, IndexError):
        return False


def _terminate_test_procs(targets: object = (), markers: object = (), grace: float = 2.0) -> None:
    """LIFO test cleanup: TERM process trees + owned groups, bounded wait, KILL, reap."""
    import signal
    import time

    pops = []
    roots: set[int] = set()
    for t in targets:
        if hasattr(t, "wait"):
            pops.append(t)
            pid = int(t.pid)
        else:
            pid = int(t)
        if pid > 1:
            roots.add(pid)
    marker_tuple = tuple(str(m) for m in markers if m)
    found, pgids = _collect_cleanup_targets(roots, marker_tuple)
    for pgid in pgids:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            pass
    for pid in found:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline and any(_pid_running(p) for p in found):
        time.sleep(0.05)
    found, extra_pgids = _collect_cleanup_targets(roots | found, marker_tuple)
    pgids |= extra_pgids
    for pgid in pgids:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
    for pid in found:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    for proc in pops:
        try:
            proc.wait(timeout=2.0)
        except Exception:
            pass
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline and any(_pid_running(p) for p in found):
        time.sleep(0.05)


class TimelineAndNoiseTest(unittest.TestCase):
    def _make_profile(self, log_file: str) -> dict:
        return {
            "id": "hooked-l4",
            "name": "Hooked-Workload (L4 · Pro)",
            "account": "primary_pro",
            "tier": "Pro",
            "quota_project": "proj-pro-111",
            "slot": "pro-slot-01",
            "gpu": "L4",
            "local_port": 18090,
            "sniper_service": "kestrel-sniper@pro-slot-01.service",
            "log_file": log_file,
        }

    def test_noise_lines_filtered_completely(self) -> None:
        noisy_lines = [
            "[2026-12-07 21:38:45 CST] [deploy][hw] === free -h ===",
            "[2026-12-07 21:38:45 CST] [deploy][hw]                total        used        free      shared  buff/cache   available",
            "[2026-12-07 21:38:45 CST] [deploy][hw] Mem:            52Gi       4.1Gi       1.6Gi       491Mi        48Gi        48Gi",
            "[2026-12-07 21:38:45 CST] [deploy][hw] Swap:             0B          0B          0B",
            "[2026-12-07 21:38:45 CST] [deploy][hw] === df -h /content ===",
            "[2026-12-07 21:38:45 CST] [deploy][hw] Filesystem      Size  Used Avail Use% Mounted on",
            "[2026-12-07 21:38:45 CST] [deploy][hw] overlay         236G   54G  183G  23% /",
            "+-----------------------------------------------------------------------------------------+",
            "|--- nvidia-smi ---|",
            "[2026-12-07 21:29:07 CST] [deploy][colab]   % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current",
            "[2026-12-07 21:29:07 CST] [deploy][colab]  28  315M   28 90.0M    0     0   137M      0  0:00:02 --:--:--  0:00:02  137M",
            "[2026-12-07 21:29:56 CST] [deploy][colab] Fetching 2 files: 100%|██████████| 2/2 [00:00<00:00, 456.18it/s]",
            "[2026-12-07 21:38:50 CST] [deploy][colab] WARNING: huggingface-hub 1.33.0 does not provide the extra 'cli'",
            "[2026-12-07 21:38:50 CST] [deploy][colab] Found llama-server at /content/llama-bin/llama-server",
            "[2026-12-07 21:38:46 CST] [deploy] relay key written (0600), bytes: 411",
            "[2026-12-07 21:38:48 CST] [deploy] launched /tmp/deploy_hook.sh",
            "[2026-12-07 21:38:50 CST] [deploy][colab] Reusing existing /content/llama-bin/llama-server",
        ]
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write("\n".join(noisy_lines) + "\n")
            tf.write("[2026-12-07 21:38:51 CST] [deploy] colab STAGE=download_model\n")
            path = tf.name
        try:
            text = tg_bot.build_timeline_text(self._make_profile(path))
        finally:
            os.unlink(path)

        for forbidden in (
            "free -h",
            "df -h",
            "Mem:",
            "Swap:",
            "Filesystem",
            "overlay",
            "total        used",
            "|---",
            "+---",
            "% Total",
            "Fetching",
            "WARNING:",
            "Found llama-server",
            "relay key",
            "launched /tmp",
            "Reusing existing",
            "<pre>",
            "</pre>",
        ):
            self.assertNotIn(forbidden, text)
        self.assertIn("⬇️ 校验 / 下载模型权重", text)
        self.assertIn("<b>调试详情</b>", text)
        self.assertIn("<blockquote expandable>", text)
        self.assertIn("</blockquote>", text)

    def test_consecutive_snipe_merge_and_timeline_mapping(self) -> None:
        lines = [
            "[2026-12-07 21:08:00 CST] kestrel-sniper started (account=primary_pro, target=L4 SHAPE_STANDARD, interval=15s)",
            "[2026-12-07 21:09:08 CST] attempt=1 create_runtime L4 failed (rc=1): ToolError: Precondition check failed.",
            "[2026-12-07 21:14:12 CST] attempt=2 create_runtime L4 failed (rc=1): ToolError: Precondition check failed.",
            "[2026-12-07 21:20:13 CST] attempt=3 create_runtime L4 failed (rc=1): ToolError: Precondition check failed.",
            "[2026-12-07 21:20:33 CST] attempt=4 ACQUIRED L4 runtime: runtimes/r-1234",
            "[2026-12-07 21:20:33 CST] keepalive armed: bound/pro-slot-01=runtimes/r-1234, want/pro-slot-01 created",
            "[2026-12-07 21:21:00 CST] [deploy] colab STAGE=download_llama",
            "[2026-12-07 21:22:00 CST] [deploy] colab STAGE=download_model",
            "[2026-12-07 21:23:00 CST] [deploy] colab STAGE=wait_health",
            "[2026-12-07 21:24:00 CST] [deploy] colab STAGE=error_llama_exited",
            "[2026-12-07 21:24:00 CST] [deploy] FATAL: RuntimeError: Colab deploy failed at STAGE=error_llama_exited",
            "[2026-12-07 21:24:01 CST] ERROR: deployment script failed (rc=1)",
            "[2026-12-07 21:25:00 CST] [deploy] colab STAGE=ready",
            "[2026-12-07 21:25:02 CST] [deploy] /v1/chat/completions probe OK in 1.20s",
            "[2026-12-07 21:26:10 CST] [bot] ACTION=down profile=hooked-l4 gpu=L4 released=r-1234",
            "[2026-12-07 21:27:05 CST] [bot] ACTION=up profile=hooked-l4 gpu=L4",
        ]
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write("\n".join(lines) + "\n")
            path = tf.name
        try:
            text = tg_bot.build_timeline_text(self._make_profile(path))
        finally:
            os.unlink(path)

        self.assertIn("<code>21:08</code>  🔍 开始等待可用实例（每 15s 重试一次）", text)
        self.assertIn("<code>21:09–21:20</code>  ⏳ 正在等待可用实例（已重试 3 次）", text)
        self.assertIn("<code>21:20</code>  ✅ 已分配实例，接入保活", text)
        self.assertIn("<code>21:21</code>  📦 准备推理引擎", text)
        self.assertIn("<code>21:22</code>  ⬇️ 校验 / 下载模型权重", text)
        self.assertIn("<code>21:23</code>  ⚙️ 启动模型加载显存", text)
        self.assertIn("<code>21:24</code>  ❌ 部署异常（推理进程意外退出）", text)
        self.assertIn("<code>21:25</code>  🚀 服务已就绪", text)
        self.assertIn("<code>21:26</code>  🛑 已手动停止全部实例", text)
        self.assertIn("<code>21:27</code>  🚀 手动启动实例", text)

        self.assertEqual(text.count("✅ 已分配实例，接入保活"), 1)
        self.assertEqual(text.count("🚀 服务已就绪"), 1)
        self.assertEqual(text.count("❌ 部署异常"), 1)
        for line in text.splitlines():
            if "❌ 部署异常" in line:
                plain = re.sub(r"<[^>]+>", "", line)
                desc = plain.split("  ", 1)[1]
                self.assertLessEqual(len(desc), 35)

    def test_timeline_caps_to_recent_10_and_8_debug_lines(self) -> None:
        lines = []
        for idx in range(15):
            mm = f"{idx:02d}"
            lines.append(f"[2026-12-07 20:{mm}:00 CST] kestrel-sniper started (interval=15s)")
            lines.append(f"[2026-12-07 20:{mm}:10 CST] [deploy] colab STAGE=ready")
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write("\n".join(lines) + "\n")
            path = tf.name
        try:
            text = tg_bot.build_timeline_text(self._make_profile(path))
        finally:
            os.unlink(path)

        timeline_lines = [l for l in text.splitlines() if l.startswith("<code>")]
        self.assertEqual(len(timeline_lines), 10)
        m = re.search(r"<blockquote expandable>(.*?)</blockquote>", text, re.S)
        self.assertIsNotNone(m)
        detail_lines = [l for l in m.group(1).splitlines() if l.strip()]
        self.assertLessEqual(len(detail_lines), 8)
        self.assertNotIn("<pre>", text)

    def test_up_and_down_append_structured_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = os.path.join(tmpdir, "snipe.log")
            profile = self._make_profile(log_file)
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "100.0"}),
            ):
                tg_bot.start_sniper_for_profile(profile, "", "")
                tg_bot.execute_down(profile, "", "")

            timeline = tg_bot.build_timeline_text(profile)
            self.assertIn("🚀 手动启动实例", timeline)
            self.assertIn("🛑 已手动停止全部实例", timeline)

    def test_hw_button_added_to_panel_row3(self) -> None:
        online_slot = {"slot": "pro-slot-01", "tier": "Pro", "spec_short": "L4", "local_port": 18090, "state": "online"}
        panel_markup = tg_bot.build_panel_markup({}, slot_states=[online_slot])
        rows = panel_markup["inline_keyboard"]
        self.assertEqual(len(rows), 3)
        self.assertEqual([b["callback_data"] for b in rows[0]], ["sw_menu", "down_menu"])
        self.assertEqual([b["callback_data"] for b in rows[1]], ["refresh", "launch_menu"])
        self.assertEqual([b["callback_data"] for b in rows[2]], ["hwlogs", "prefs"])
        self.assertEqual(rows[0][0]["text"], "🔄 切换模型")

        idle_markup = tg_bot.build_panel_markup({}, slot_states=[])
        idle_rows = idle_markup["inline_keyboard"]
        self.assertEqual(len(idle_rows), 2)
        self.assertEqual([b["callback_data"] for b in idle_rows[0]], ["up", "prefs"])
        self.assertEqual([b["callback_data"] for b in idle_rows[1]], ["refresh", "hwlogs"])

        hw_markup = tg_bot.build_hw_markup()
        hw_texts = [btn["text"] for row in hw_markup["inline_keyboard"] for btn in row]
        self.assertEqual(hw_texts, ["🔄 刷新硬件", "↩️ 返回控制台"])

        cmd_names = [c["command"] for c in tg_bot.BOT_COMMANDS]
        for expected_cmd in ("hw", "account", "race", "spec", "switch", "down"):
            self.assertIn(expected_cmd, cmd_names)

    def test_build_hw_text_renders_html_card(self) -> None:
        profile = self._make_profile("")
        stats = {
            "ok": True,
            "gpu": [{
                "name": "NVIDIA L4",
                "temp": "34",
                "pstate": "P0",
                "util": "12",
                "mem_used": "8123",
                "mem_total": "23028",
                "mem_free": "14905",
                "power": "25.32",
                "power_limit": "72.00",
            }],
            "mem": {"total": "52Gi", "used": "12Gi", "free": "593Mi", "cache": "41Gi", "avail": "40Gi"},
            "disk": {"size": "236G", "used": "54G", "avail": "182G", "pct": "23%"},
            "sampled_at": "12:34:56",
        }
        text = tg_bot.build_hw_text(profile, stats)
        self.assertIn("📊 <b>Hooked-Workload · 硬件占用</b>", text)
        self.assertIn("🎮 <b>GPU</b>", text)
        self.assertIn("NVIDIA L4", text)
        self.assertIn("8123 / 23028 MiB（余 14905 MiB）", text)
        self.assertIn("34°C", text)
        self.assertIn("P0", text)
        self.assertIn("12%", text)
        self.assertIn("25.32 W / 上限 72.00 W", text)
        self.assertIn("🧠 <b>主机资源</b>", text)
        self.assertIn("12Gi / 52Gi（缓存 41Gi · 可用 40Gi）", text)
        self.assertIn("54G / 236G（余 182G · 23%）", text)
        self.assertIn("🕒 采样于 12:34:56", text)
        self.assertNotIn("<pre>", text)
        self.assertNotIn("</pre>", text)

    def test_build_hw_text_offline_fallback(self) -> None:
        profile = self._make_profile("")
        text = tg_bot.build_hw_text(profile, {"ok": False, "offline": True, "error": "no active instance"})
        self.assertIn("⚪ 当前无运行中的实例，暂无硬件占用数据", text)
        self.assertNotIn("❌", text)

        err_text = tg_bot.build_hw_text(profile, {"ok": False, "error": "execute_code failed: boom"})
        self.assertIn("❌ 硬件占用查询失败", err_text)
        self.assertIn("boom", err_text)

    def test_fetch_hw_stats_offline_without_session_touch(self) -> None:
        profile = self._make_profile("")
        with (
            mock.patch.object(tg_bot, "load_bound_runtime", return_value=""),
            mock.patch.object(tg_bot, "_load_colab_mcp", side_effect=AssertionError("must not init MCP")),
        ):
            stats = tg_bot.fetch_hw_stats(profile)
        self.assertFalse(stats["ok"])
        self.assertTrue(stats["offline"])

    def test_fetch_hw_stats_parses_marker_line(self) -> None:
        profile = self._make_profile("")
        payload = json.dumps({"gpu": [{"name": "NVIDIA L4", "temp": "33", "pstate": "P0",
                                 "util": "5", "mem_used": "100", "mem_total": "23028",
                                 "mem_free": "22928", "power": "10.0", "power_limit": "72.0"}],
                               "mem": {"total": "52Gi", "used": "4Gi", "free": "1Gi",
                                       "cache": "45Gi", "avail": "46Gi"},
                               "disk": {"size": "236G", "used": "54G", "avail": "182G", "pct": "23%"},
                               "gpu_rc": 0})
        fake_mcp = mock.Mock()
        fake_mcp.call.side_effect = [
            {"sessions": [{"name": "runtimes/r-1/sessions/pro-slot-01"}]},
            {"stdout": f"some noise\n{tg_bot.HW_STAT_MARKER}{payload}\n", "executionError": None},
        ]
        env_snapshot: dict[str, str] = {}
        with (
            mock.patch.object(tg_bot, "load_bound_runtime", return_value="runtimes/r-1"),
            mock.patch.object(tg_bot, "check_health", return_value=(True, "ok")),
            mock.patch.object(tg_bot, "_load_colab_mcp", return_value=fake_mcp) as m_mcp,
            mock.patch.object(tg_bot.os, "environ", new=env_snapshot),
        ):
            stats = tg_bot.fetch_hw_stats(profile)
        self.assertTrue(stats["ok"])
        self.assertEqual(env_snapshot, {})
        self.assertEqual(m_mcp.call_args.kwargs["quota_project"], "proj-pro-111")
        self.assertEqual(stats["gpu"][0]["name"], "NVIDIA L4")
        calls = [c.args[0] for c in fake_mcp.call.call_args_list]
        self.assertEqual(calls, ["list_sessions", "execute_code"])

    def test_button_labels_updated(self) -> None:
        panel_markup = tg_bot.build_panel_markup({}, slot_states=[])
        panel_texts = [btn["text"] for row in panel_markup["inline_keyboard"] for btn in row]
        self.assertNotIn("📜 运行记录", panel_texts)
        self.assertNotIn("📜 最近日志", panel_texts)
        self.assertIn("📊 硬件与日志", panel_texts)

        logs_markup = tg_bot.build_logs_markup()
        logs_texts = [btn["text"] for row in logs_markup["inline_keyboard"] for btn in row]
        self.assertEqual(logs_texts, ["🔄 刷新记录", "↩️ 返回控制台"])


class MultiAccountAndTokenTest(unittest.TestCase):
    def test_colab_token_switches_across_env_changes(self) -> None:
        import importlib
        import types

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        bin_dir = os.path.join(repo_root, "bin")
        if bin_dir not in sys.path:
            sys.path.insert(0, bin_dir)

        google_mod, auth_mod = types.ModuleType("google"), types.ModuleType("google.auth")
        trans_mod, req_mod = types.ModuleType("google.auth.transport"), types.ModuleType("google.auth.transport.requests")
        req_mod.Request = lambda: object()
        exc_mod = types.ModuleType("google.auth.exceptions")
        exc_mod.RefreshError = type("RefreshError", (Exception,), {})
        oauth2_mod, creds_mod = types.ModuleType("google.oauth2"), types.ModuleType("google.oauth2.credentials")

        class FakeCreds:
            def __init__(self, path: str) -> None:
                self.scopes = ["https://www.googleapis.com/auth/colaboratory"]
                self.token = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))["mock_token"]
            def refresh(self, _req: object) -> None:
                return None

        creds_mod.Credentials = types.SimpleNamespace(from_authorized_user_file=FakeCreds)
        google_mod.auth, google_mod.oauth2 = auth_mod, oauth2_mod
        auth_mod.transport, auth_mod.exceptions = trans_mod, exc_mod
        trans_mod.requests, oauth2_mod.credentials = req_mod, creds_mod
        fake_mods = {
            "google": google_mod, "google.auth": auth_mod, "google.auth.transport": trans_mod,
            "google.auth.transport.requests": req_mod, "google.auth.exceptions": exc_mod,
            "google.oauth2": oauth2_mod, "google.oauth2.credentials": creds_mod,
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            tok_a, tok_b = os.path.join(tmpdir, "a.json"), os.path.join(tmpdir, "b.json")
            pathlib.Path(tok_a).write_text(json.dumps({"mock_token": "tok-pro-a"}), encoding="utf-8")
            pathlib.Path(tok_b).write_text(json.dumps({"mock_token": "tok-ultra-b"}), encoding="utf-8")
            sys.modules.pop("colab_token", None)
            with mock.patch.dict(sys.modules, fake_mods), mock.patch.dict(os.environ, {"COLAB_CLI_TOKEN": tok_a}, clear=False):
                colab_token = importlib.import_module("colab_token")
                self.assertEqual(colab_token.access_token(), "tok-pro-a")
                os.environ["COLAB_CLI_TOKEN"] = tok_b
                if hasattr(colab_token, "token_file"):
                    self.assertEqual(str(colab_token.token_file()), tok_b)
                    try:
                        hdrs = colab_token.headers(token_path=tok_a, project_override="proj-explicit")
                        self.assertEqual(hdrs["Authorization"], "Bearer tok-pro-a")
                        self.assertEqual(hdrs["x-goog-user-project"], "proj-explicit")
                    except TypeError:
                        pass
                self.assertEqual(colab_token.access_token(), "tok-ultra-b")
    def test_idle_account_switch_and_relay_port_cleanup(self) -> None:
        import shutil
        import signal as sig_mod

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        ss_out = "\n".join([
            "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process",
            'LISTEN 0 128 127.0.0.1:18090 0.0.0.0:* users:(("sshd-session",pid=4101,fd=9))',
            'LISTEN 0 128 [::1]:18090 [::]:* users:(("sshd",pid=4102,fd=10))',
            'LISTEN 0 128 127.0.0.1:1809 0.0.0.0:* users:(("sshd-session",pid=4103,fd=9))',
            'LISTEN 0 128 0.0.0.0:18090 0.0.0.0:* users:(("sshd-session",pid=4104,fd=9))',
            'LISTEN 0 128 127.0.0.1:18090 0.0.0.0:* users:(("sshd-session",pid=4105,fd=9))',
            'LISTEN 0 128 *:18090 *:* users:(("python3",pid=4106,fd=9))',
        ])
        ps_map = {
            "4101": (0, "relay    sshd-session"),
            "4102": (0, "relay    /usr/sbin/sshd"),
            "4103": (0, "relay    sshd-session"),
            "4104": (0, "relay    sshd-session"),
            "4105": (0, "root     sshd-session"),
            "4106": (0, "relay    python3"),
        }
        killed: list[tuple[int, int]] = []

        def fake_run_cmd(cmd: list[str], env=None, timeout: int = 30) -> tuple[int, str]:
            if cmd[:2] == ["ss", "-ltnp"]:
                return 0, ss_out
            if cmd[:1] == ["ps"]:
                return ps_map.get(cmd[-1], (1, ""))
            return 0, ""

        def fake_kill(pid: int, sig: int) -> None:
            if sig == 0:
                if pid in (4101, 4104):
                    raise ProcessLookupError
                return
            killed.append((pid, sig))

        with mock.patch.object(tg_bot, "run_cmd", side_effect=fake_run_cmd), mock.patch.object(
            tg_bot.os, "kill", side_effect=fake_kill
        ), mock.patch.object(tg_bot.time, "sleep"):
            self.assertEqual(tg_bot.cleanup_relay_port(22), [])
            self.assertEqual(tg_bot.cleanup_relay_port(1022), [])
            cleaned = tg_bot.cleanup_relay_port(18090)
        self.assertEqual(cleaned, [4101, 4102, 4104])
        self.assertIn((4101, sig_mod.SIGTERM), killed)
        self.assertIn((4104, sig_mod.SIGTERM), killed)
        self.assertIn((4102, sig_mod.SIGTERM), killed)
        self.assertIn((4102, sig_mod.SIGKILL), killed)
        self.assertTrue(all(pid in (4101, 4102, 4104) for pid, _ in killed))

        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
                if sub in ("want", "bound", "dead"):
                    pathlib.Path(tmpdir, sub, "pro-slot-01").write_text("stale", encoding="utf-8")
            for sl in ("pro-slot-01", "ultra-slot-01"):
                os.makedirs(os.path.join(tmpdir, "state", sl), exist_ok=True)
                pathlib.Path(tmpdir, "state", sl, "stop-pending").write_text("1", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "ultra-slot-01").write_text("runtimes/old-ultra-01", encoding="utf-8")
            pathlib.Path(tmpdir, "dead", "ultra-slot-01").write_text("1", encoding="utf-8")
            log_file = os.path.join(tmpdir, "logs", "snipe.log")
            p_data = json.loads(pathlib.Path(tmpdir, "profiles.json").read_text(encoding="utf-8"))
            p_data["profiles"]["hooked-l4"]["log_file"] = log_file
            pathlib.Path(tmpdir, "profiles.json").write_text(json.dumps(p_data), encoding="utf-8")

            cb = {"id": "cb1", "data": "acct:secondary_ultra", "message": {"message_id": 77, "chat": {"id": "1"}}}
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "cleanup_relay_port", return_value=[]) as m_clean,
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "90.0"}),
                mock.patch.object(tg_bot, "edit_message_text") as m_edit,
                mock.patch.object(tg_bot, "answer_callback_query"),
            ):
                tg_bot.handle_callback_action(cb, "tok", "1")
                _, active_prof, _ = tg_bot.get_active_profile()
                timeline = tg_bot.build_timeline_text(active_prof)

            m_clean.assert_called_once_with(18090)
            for sub in ("want", "bound", "dead"):
                self.assertFalse(os.path.exists(os.path.join(tmpdir, sub, "pro-slot-01")))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "bound", "ultra-slot-01")))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "dead", "ultra-slot-01")))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "state", "pro-slot-01", "stop-pending")))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "state", "ultra-slot-01", "stop-pending")))
            self.assertEqual(active_prof["account"], "secondary_ultra")
            self.assertEqual(active_prof["slot"], "ultra-slot-01")
            self.assertEqual(active_prof["tier"], "Ultra")
            self.assertEqual(active_prof["quota_project"], "proj-ultra-222")
            self.assertIn("👤 已切换账号", timeline)
            self.assertIn("Ultra", m_edit.call_args.args[4])

    def test_busy_account_handover_and_anti_leak_gate(self) -> None:
        import shutil

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            os.makedirs(os.path.join(tmpdir, "logs"), exist_ok=True)
            log_file = os.path.join(tmpdir, "logs", "snipe.log")
            p_data = json.loads(pathlib.Path(tmpdir, "profiles.json").read_text(encoding="utf-8"))
            p_data["profiles"]["hooked-l4"]["log_file"] = log_file
            pathlib.Path(tmpdir, "profiles.json").write_text(json.dumps(p_data), encoding="utf-8")

            cb_select = {"id": "cb2", "data": "acct:secondary_ultra", "message": {"message_id": 88, "chat": {"id": "1"}}}
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(True, "ok")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [{"name": "runtimes/r-pro"}], "")),
                mock.patch.object(tg_bot, "edit_message_text") as m_edit,
                mock.patch.object(tg_bot, "answer_callback_query"),
            ):
                tg_bot.handle_callback_action(cb_select, "tok", "1")
                self.assertEqual(tg_bot.get_active_account()[0], "primary_pro")
                mk = m_edit.call_args.kwargs["reply_markup"]["inline_keyboard"]
                self.assertEqual([r[0]["callback_data"] for r in mk], ["acct_up:secondary_ultra", "acct_down:secondary_ultra", "refresh"])

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "execute_down", return_value=("err", "部分释放失败", ["delete failed"])),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "start_sniper_for_profile") as m_up,
            ):
                ok, prof_after, note, _ = tg_bot.execute_account_handover("secondary_ultra", auto_up=True)
                self.assertFalse(ok)
                self.assertEqual(prof_after["account"], "primary_pro")
                self.assertEqual(tg_bot.get_active_account()[0], "primary_pro")
                self.assertIn("阻断", note)
                m_up.assert_not_called()

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "execute_down", return_value=("down ok", "r-pro", [])),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "start_sniper_for_profile", return_value=("up msg", "🚀 已启动抢 L4 部署")) as m_up,
            ):
                ok, prof_after, _, _ = tg_bot.execute_account_handover("ultra", auto_up=True)
                self.assertTrue(ok)
                self.assertEqual(prof_after["account"], "secondary_ultra")
                self.assertEqual(prof_after["slot"], "ultra-slot-01")
                self.assertEqual(tg_bot.get_active_account()[0], "secondary_ultra")
                m_up.assert_called_once()
                self.assertEqual(m_up.call_args.args[0]["slot"], "ultra-slot-01")

    def test_deploy_cli_and_sniper_print_config_across_accounts(self) -> None:
        import shutil
        import subprocess as sp
        import post_boot_hook

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        _fx_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(_fx_tmp.cleanup)
        p_json = _write_two_account_fixture(os.path.join(_fx_tmp.name, "profiles.json"))
        snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")

        with mock.patch.object(post_boot_hook, "PROFILES_PATH", p_json):
            rt, force, acct, port = post_boot_hook.parse_cli_args(["runtimes/abc"])
        self.assertEqual((rt, force, acct, port), ("runtimes/abc", False, "primary_pro", 18090))
        rt2, force2, acct2, port2 = post_boot_hook.parse_cli_args(
            ["runtimes/xyz", "--force", "--account", "secondary_ultra", "--local-port", "18095"]
        )
        self.assertEqual((rt2, force2, acct2, port2), ("runtimes/xyz", True, "secondary_ultra", 18095))
        with self.assertRaises(SystemExit):
            post_boot_hook.parse_cli_args(["runtimes/xyz", "--local-port", "1022"])
        with self.assertRaises(SystemExit):
            post_boot_hook.parse_cli_args(["runtimes/xyz", "--account", ".."])

        tf_pro, qp_pro, tier_pro = post_boot_hook.resolve_account_credentials("primary_pro", p_json)
        self.assertEqual((qp_pro, tier_pro), ("proj-pro-111", "Pro"))
        self.assertTrue(tf_pro.endswith("/primary_pro/.config/colab-cli/token.json"))
        tf_ult, qp_ult, tier_ult = post_boot_hook.resolve_account_credentials("secondary_ultra", p_json)
        self.assertEqual((qp_ult, tier_ult), ("proj-ultra-222", "Ultra"))
        self.assertTrue(tf_ult.endswith("/secondary_ultra/.config/colab-cli/token.json"))
        with self.assertRaises(RuntimeError):
            post_boot_hook.resolve_account_credentials("../bad", p_json)
        with self.assertRaises(RuntimeError):
            post_boot_hook.resolve_account_credentials("..", p_json)
        with self.assertRaises(RuntimeError):
            post_boot_hook.resolve_account_credentials("nobody", p_json)

        with tempfile.TemporaryDirectory() as tmpdir:
            shutil.copyfile(p_json, os.path.join(tmpdir, "profiles.json"))
            env = {k: v for k, v in os.environ.items() if k not in ("COLAB_ACCOUNT", "COLAB_PROFILE")}
            env["KA_DIR"] = tmpdir
            out_pro = sp.check_output(["bash", snipe_sh, "--print-config"], env=env, text=True)
            self.assertIn("ACCT=primary_pro\n", out_pro)
            self.assertIn("SLOT=pro-slot-01\n", out_pro)

            tg_bot.set_active_account(
                "ultra",
                profiles_path=os.path.join(tmpdir, "profiles.json"),
                account_state_path=os.path.join(tmpdir, "state", "tg_bot_account"),
            )
            out_ult = sp.check_output(["bash", snipe_sh, "--print-config"], env=env, text=True)
            self.assertIn("ACCT=secondary_ultra\n", out_ult)
            self.assertIn("TIER=Ultra\n", out_ult)
            self.assertIn("SLOT=ultra-slot-01\n", out_ult)
            self.assertIn("LOCAL_PORT=18090\n", out_ult)


    def test_gate_c_partial_release_and_inflight_resweep(self) -> None:
        import shutil
        import time as time_mod

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            os.makedirs(os.path.join(tmpdir, "state", "pro-slot-01"), exist_ok=True)
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/r-keep", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "pro-slot-01", "stop-pending").write_text("1", encoding="utf-8")
            prof = {
                "id": "hooked-l4", "name": "Hooked-Workload", "account": "primary_pro", "tier": "Pro",
                "slot": "pro-slot-01", "gpu": "L4", "local_port": 18090,
                "sniper_service": "kestrel-sniper@pro-slot-01.service",
                "log_file": os.path.join(tmpdir, "logs", "snipe.log"),
            }

            def partial_del_cmd(cmd: list[str], env=None, timeout: int = 30) -> tuple[int, str]:
                if "delete_runtime" in cmd:
                    return (0, "{}") if "r-1" in cmd[-1] else (1, "HTTP 503 backend error")
                return 0, ""

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "run_cmd", side_effect=partial_del_cmd),
                mock.patch.object(
                    tg_bot, "list_account_runtimes",
                    return_value=(True, [{"name": "runtimes/r-1"}, {"name": "runtimes/r-2"}], ""),
                ),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "80.0"}),
            ):
                _, rt_desc, warnings = tg_bot.execute_down(prof, "", "")
                self.assertEqual(rt_desc, "部分释放失败")
                self.assertTrue(bool(warnings))
                self.assertTrue(os.path.isfile(os.path.join(tmpdir, "bound", "pro-slot-01")))
                self.assertTrue(os.path.isfile(os.path.join(tmpdir, "state", "pro-slot-01", "stop-pending")))

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="deactivating"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "execute_down", return_value=("msg", "无活跃实例", [])),
            ):
                self.assertTrue(tg_bot.check_account_busy(prof)["busy"])
                ok, _, note, _ = tg_bot.execute_account_handover("secondary_ultra", auto_up=False)
                self.assertFalse(ok)
                self.assertIn("实例启动服务仍在运行（停止中）", note)
                self.assertEqual(tg_bot.get_active_account()[0], "primary_pro")

            inflight_p = pathlib.Path(tmpdir, "state", "pro-slot-01", "create-inflight")
            inflight_p.write_text(f"{int(time_mod.time())} primary_pro req-1\n", encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "INFLIGHT_RESWEEP_DELAYS", (0.0, 0.0)),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(
                    tg_bot, "list_account_runtimes",
                    side_effect=[(True, [], ""), (True, [], ""), (True, [{"name": "runtimes/r-late"}], "")],
                ),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "{}")),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "79.0"}),
            ):
                busy_res = tg_bot.check_account_busy(prof)
                self.assertTrue(busy_res["busy"])
                self.assertTrue(busy_res["inflight"])
                _, rt_desc2, warns2 = tg_bot.execute_down(prof, "", "")
                self.assertEqual(rt_desc2, "r-late")
                self.assertEqual(warns2, [])
                self.assertFalse(inflight_p.exists())
                self.assertFalse(os.path.exists(os.path.join(tmpdir, "state", "pro-slot-01", "stop-pending")))

            # Late async create_runtime (>5s): 3 empty sweeps preserve create-inflight and trigger reaper;
            # 4th poll via _run_inflight_reaper_once deletes late runtime & removes create-inflight.
            tg_bot.set_active_account(
                "primary_pro",
                profiles_path=os.path.join(tmpdir, "profiles.json"),
                account_state_path=os.path.join(tmpdir, "state", "tg_bot_account"),
            )
            inflight_p.write_text(f"{int(time_mod.time())} primary_pro req-2\n", encoding="utf-8")
            del_calls: list[list[str]] = []

            def track_del_cmd(cmd: list[str], env=None, timeout: int = 30) -> tuple[int, str]:
                if "delete_runtime" in cmd:
                    del_calls.append(cmd)
                return 0, "{}"

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "INFLIGHT_RESWEEP_DELAYS", (0.0, 0.0)),
                mock.patch.object(tg_bot, "INFLIGHT_REAPER_POLL_SEC", 0.0),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(
                    tg_bot, "list_account_runtimes",
                    side_effect=[
                        (True, [], ""),
                        (True, [], ""),
                        (True, [], ""),
                        (True, [{"name": "runtimes/r-delayed"}], ""),
                    ],
                ),
                mock.patch.object(tg_bot, "run_cmd", side_effect=track_del_cmd),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "78.0"}),
                mock.patch.object(tg_bot, "_spawn_inflight_reaper", wraps=tg_bot._spawn_inflight_reaper) as m_spawn,
            ):
                ok_ho, new_prof, _, _ = tg_bot.execute_account_handover("secondary_ultra", auto_up=False)
                self.assertTrue(ok_ho)
                self.assertEqual(new_prof["account"], "secondary_ultra")
                self.assertTrue(inflight_p.exists())
                m_spawn.assert_called_once()
                self.assertEqual(del_calls, [])

                outcome = tg_bot._run_inflight_reaper_once("primary_pro", "pro-slot-01", prof, "", "")
                self.assertEqual(outcome, "done")
                self.assertEqual(len(del_calls), 1)
                self.assertIn("r-delayed", del_calls[0][-1])
                self.assertFalse(inflight_p.exists())
                self.assertIn("🧹 已自动清理冗余实例", tg_bot.build_timeline_text(prof))

            # Race guards: (1) superseded create-inflight (new REQ_ID) -> aborted_superseded without deleting new file or runtime;
            #              (2) active account switched back to primary_pro with sniper active -> aborted_active without deleting runtime.
            now_ts = int(time_mod.time())
            old_snap = f"{now_ts} primary_pro req-old"
            new_snap = f"{now_ts} primary_pro req-new"
            inflight_p.write_text(new_snap + "\n", encoding="utf-8")
            del_calls.clear()
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [{"name": "runtimes/r-new"}], "")),
                mock.patch.object(tg_bot, "run_cmd", side_effect=track_del_cmd),
            ):
                res_sup = tg_bot._run_inflight_reaper_once(
                    "primary_pro", "pro-slot-01", prof, "", "", expected_inflight=old_snap
                )
                self.assertEqual(res_sup, "aborted_superseded")
                self.assertEqual(del_calls, [])
                self.assertEqual(inflight_p.read_text(encoding="utf-8").strip(), new_snap)

            tg_bot.set_active_account(
                "primary_pro",
                profiles_path=os.path.join(tmpdir, "profiles.json"),
                account_state_path=os.path.join(tmpdir, "state", "tg_bot_account"),
            )
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="active"),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [{"name": "runtimes/r-new"}], "")),
                mock.patch.object(tg_bot, "run_cmd", side_effect=track_del_cmd),
            ):
                res_act = tg_bot._run_inflight_reaper_once(
                    "primary_pro", "pro-slot-01", prof, "", "", expected_inflight=new_snap
                )
                self.assertEqual(res_act, "aborted_active")
                self.assertEqual(del_calls, [])
                self.assertTrue(inflight_p.exists())

            # Missing quota_project on custom account must fail load_accounts_config symmetrically with mcp_acct.sh
            bad_cfg = os.path.join(tmpdir, "bad_profiles.json")
            pathlib.Path(bad_cfg).write_text(
                json.dumps({"accounts": {"custom1": {"tier": "Pro", "slot": "s3"}}, "profiles": {"p": {}}}),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError):
                tg_bot.load_accounts_config(bad_cfg)

    def test_gate_c_stale_bound_env_isolation_fatal_and_mcp_acct(self) -> None:
        import subprocess as sp

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        mcp_acct_sh = os.path.join(repo_root, "bin", "mcp_acct.sh")

        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            prof = {
                "id": "hooked-l4", "name": "Hooked-Workload", "account": "primary_pro", "tier": "Pro",
                "slot": "pro-slot-01", "gpu": "L4", "local_port": 18090,
            }
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/r-stale", encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_load_colab_mcp", side_effect=AssertionError("must not call MCP")),
            ):
                self.assertTrue(tg_bot.fetch_hw_stats(prof)["offline"])

            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "dead", "pro-slot-01").write_text("1", encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "check_health", return_value=(True, "ok")),
                mock.patch.object(tg_bot, "_load_colab_mcp", side_effect=AssertionError("must not call MCP when dead")),
            ):
                self.assertTrue(tg_bot.fetch_hw_stats(prof)["offline"])

            os.unlink(os.path.join(tmpdir, "dead", "pro-slot-01"))
            clean_env: dict[str, str] = {}
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot.os, "environ", new=clean_env),
                mock.patch.object(tg_bot, "_load_colab_mcp", side_effect=SystemExit("no Colab CLI login")),
            ):
                st_exit = tg_bot.fetch_hw_stats(prof)
                self.assertFalse(st_exit["ok"])
                self.assertIn("MCP init failed", st_exit["error"])
                self.assertEqual(clean_env, {})

        ev = tg_bot.extract_timeline_events([
            "[2026-12-10 20:10:00 CST] [deploy] FATAL (primary_pro/Pro): RuntimeError: quota exceeded"
        ])
        self.assertEqual(len(ev), 1)
        self.assertIn("❌ 部署异常（quota exceeded）", ev[0][1])

        bad_proc = sp.run(["bash", mcp_acct_sh, "..", "list_runtimes"], capture_output=True, text=True)
        self.assertEqual(bad_proc.returncode, 2)
        unk_proc = sp.run(["bash", mcp_acct_sh, "nobody999", "list_runtimes"], capture_output=True, text=True)
        self.assertEqual(unk_proc.returncode, 2)

class MultiSlotAndRaceEngineTest(unittest.TestCase):
    def test_zero_legacy_slot_codenames_and_callback_data_byte_budget(self) -> None:
        import subprocess as sp

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        _fx_tmp2 = tempfile.TemporaryDirectory()
        self.addCleanup(_fx_tmp2.cleanup)
        fx_p2 = _write_two_account_fixture(os.path.join(_fx_tmp2.name, "profiles.json"))
        _, cat = tg_bot.load_hardware_catalog(fx_p2)
        _, accts = tg_bot.load_accounts_config(fx_p2)
        prof = {"id": "hooked-l4", "name": "Hooked-Workload", "account": "primary_pro", "tier": "Pro", "spec_id": "l4", "spec_short": "L4"}
        sample_slots = [
            {"slot": "pro-slot-01", "tier": "Pro", "spec_short": "L4", "local_port": 18090, "state": "online"},
            {"slot": "ultra-slot-04", "tier": "Ultra", "spec_short": "A100-80G", "local_port": 0, "state": "sniping"},
        ]
        max_slot = "s" * 29 + "-01"
        max_prof = "p" * 32
        with mock.patch.object(tg_bot, "KA_DIR", _fx_tmp2.name):
            markups = [
                tg_bot.build_panel_markup(prof),
                tg_bot.build_launch_menu_markup(prof),
                tg_bot.build_launch_race_menu_markup(list(cat.keys()), cat),
                tg_bot.build_launch_acct_specs_markup("primary_pro", list(cat.keys()), cat),
                tg_bot.build_launch_acct_specs_markup("secondary_ultra", list(cat.keys()), cat),
                tg_bot.build_launch_deploy_choice_markup("primary_pro", "a100-hm"),
                tg_bot.build_specs_markup(list(cat.keys()), cat, "l4"),
                tg_bot.build_down_menu_markup(sample_slots),
                tg_bot.build_slot_down_confirm_markup("ultra-slot-04"),
                tg_bot.build_accounts_markup(accts, "primary_pro"),
                tg_bot.build_swap_slots_markup([*sample_slots, {"slot": max_slot, "tier": "Pro", "spec_short": "L4", "local_port": 18090, "state": "online"}]),
                tg_bot.build_swap_profiles_markup(max_slot, {max_prof: {"name": "Max-Len-Profile"}}, current_profile_id=max_prof, multi_slot=True),
            ]
        for mk in markups:
            for row in mk["inline_keyboard"]:
                for btn in row:
                    cb = btn["callback_data"]
                    self.assertLessEqual(len(cb.encode("utf-8")), 64, f"callback too long: {cb}")
                    self.assertLessEqual(len(("cb:" + cb).encode("utf-8")), 64, f"cb-prefixed too long: {cb}")

        # Verify keepalive.sh dynamic slot discovery & acct_of/project_of
        import shutil
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "state/ultra-slot-03"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            pathlib.Path(tmpdir, "want", "pro-slot-02").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "ultra-slot-03", "stop-pending").write_text("1", encoding="utf-8")
            ka_sh = os.path.join(repo_root, "keepalive.sh")
            # Extract registry + discover_machines lines safely without entering infinite loop
            probe_cmd = (
                f"export KESTREL_BIN_DIR='{repo_root}/bin'; KA='{tmpdir}'; BASE_MACHINES='pro-slot-01 ultra-slot-01'; "
                "eval \"$(sed -n '/^acct_of()/,/^discover_machines$/p' '" + ka_sh + "' | sed '$d')\"; "
                "discover_machines; "
                "echo M=$MACHINES; echo A=$(acct_of pro-slot-02)/$(acct_of ultra-slot-03); "
                "echo P=$(project_of primary_pro)/$(project_of secondary_ultra)"
            )
            out = sp.check_output(["bash", "-c", probe_cmd], text=True)
            self.assertIn("M=pro-slot-01 ultra-slot-01 pro-slot-02 ultra-slot-03", out)
            self.assertIn("A=primary_pro/secondary_ultra", out)
            self.assertIn("P=proj-pro-111/proj-ultra-222", out)

    def test_11_specs_tier_filtering_intersection_proto3_and_vram_gate(self) -> None:
        import shutil
        import post_boot_hook

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            with mock.patch.object(tg_bot, "KA_DIR", tmpdir):
                _, cat = tg_bot.load_hardware_catalog()
                _, accts = tg_bot.load_accounts_config()
                self.assertEqual(len(cat), 11)
                pro_specs = tg_bot.get_account_eligible_specs("primary_pro", accts["primary_pro"], cat)
                ult_specs = tg_bot.get_account_eligible_specs("secondary_ultra", accts["secondary_ultra"], cat)
                common_specs = tg_bot.compute_visible_specs(["primary_pro", "secondary_ultra"], accts, cat)
                self.assertEqual(len(pro_specs), 10)
                self.assertNotIn("h100", pro_specs)
                self.assertEqual(len(ult_specs), 11)
                self.assertIn("h100", ult_specs)
                self.assertEqual(common_specs, pro_specs)

                # Live Google Colab MCP list_runtime_specs ('key' dict + Proto3 omitted 'eligible')
                base_10 = [
                    {"key": {"variant": v, "accelerator": a, "shape": s}, "eligible": True}
                    for v, a, s in (
                        ("VARIANT_GPU", "L4", "SHAPE_STANDARD"), ("VARIANT_GPU", "G4", "SHAPE_STANDARD"),
                        ("VARIANT_GPU", "A100", "SHAPE_STANDARD"), ("VARIANT_GPU", "A100", "SHAPE_HIGHMEM"),
                        ("VARIANT_GPU", "T4", "SHAPE_STANDARD"), ("VARIANT_GPU", "T4", "SHAPE_HIGHMEM"),
                        ("VARIANT_TPU", "V6E1", "SHAPE_STANDARD"), ("VARIANT_TPU", "V5E1", "SHAPE_STANDARD"),
                        ("VARIANT_CPU", "NONE", "SHAPE_HIGHMEM"), ("VARIANT_CPU", "NONE", "SHAPE_STANDARD"),
                    )
                ]
                h100_key = {"variant": "VARIANT_GPU", "accelerator": "H100", "shape": "SHAPE_STANDARD"}
                live_pro = {"runtimeSpecs": base_10 + [{"key": h100_key}]}
                live_ult = {"runtimeSpecs": base_10 + [{"key": h100_key, "eligible": True}]}
                self.assertEqual(len(tg_bot.parse_runtime_specs_payload(live_pro, cat)), 10)
                self.assertNotIn("h100", tg_bot.parse_runtime_specs_payload(live_pro, cat))
                self.assertEqual(len(tg_bot.parse_runtime_specs_payload(live_ult, cat)), 11)
                self.assertEqual(
                    tg_bot.parse_runtime_specs_payload({"runtimeSpecs": [{"runtimeSpec": {"variant": "VARIANT_CPU", "shape": "SHAPE_STANDARD"}, "eligible": True}]}, cat),
                    ["cpu"],
                )
                with mock.patch.object(tg_bot, "MCP_ACCT", os.path.join(repo_root, "bin", "mcp_acct.sh")), mock.patch.object(tg_bot, "run_cmd", side_effect=lambda c, timeout=20: (0, json.dumps(live_pro if c[1] == "primary_pro" else live_ult))):
                    self.assertEqual(len(tg_bot.refresh_account_runtime_specs("primary_pro", cat)), 10)
                    self.assertEqual(len(tg_bot.refresh_account_runtime_specs("secondary_ultra", cat)), 11)
                with mock.patch.object(tg_bot, "is_tier_static_eligible", side_effect=AssertionError("static fallback triggered")):
                    self.assertEqual(len(tg_bot.get_account_eligible_specs("primary_pro", accts["primary_pro"], cat)), 10)
                    self.assertEqual(len(tg_bot.get_account_eligible_specs("secondary_ultra", accts["secondary_ultra"], cat)), 11)

                import subprocess as sp
                snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")
                cap_f, mock_mcp = os.path.join(tmpdir, "cap.jsonl"), os.path.join(tmpdir, "mock_spec.sh")
                for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/races"):
                    os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
                pathlib.Path(mock_mcp).write_text("\n".join([
                    "#!/bin/bash",
                    'if [ "$2" = "list_runtimes" ]; then',
                    '  [ "${MOCK_CPU_OMIT:-0}" = "1" ] && echo \'{"runtimes":[{"name":"runtimes/rt-cpu-omit","runtimeSpec":{"variant":"VARIANT_CPU","shape":"SHAPE_STANDARD"}}]}\' || echo \'{"runtimes":[]}\'; exit 0; fi',
                    f'if [ "$2" = "create_runtime" ]; then printf "%s\\n" "$3" >> {cap_f!r}; echo \'{{"name":"runtimes/rt-ok"}}\'; exit 0; fi',
                ]) + "\n", encoding="utf-8")
                os.chmod(mock_mcp, 0o755)
                s_env = dict(os.environ, KA_DIR=tmpdir, MCP_ACCT_BIN=mock_mcp, SNIPE_INTERVAL="1", DISABLE_SYSTEMD_STOP="1", DISABLE_SYSTEMD_RUN="1")
                for sid in ("cpu", "v6e1"):
                    for fn in ("want/pro-slot-03", "bound/pro-slot-03"):
                        os.path.exists(os.path.join(tmpdir, fn)) and os.unlink(os.path.join(tmpdir, fn))
                    self.assertEqual(sp.run(["bash", snipe_sh, "--slot", "pro-slot-03"], env=dict(s_env, COLAB_SPEC=sid), capture_output=True, text=True, timeout=10).returncode, 0)
                caps = pathlib.Path(cap_f).read_text(encoding="utf-8").splitlines()
                self.assertIn('"accelerator":"NONE"', caps[0])
                self.assertEqual(json.loads(caps[0])["runtime"]["runtimeSpec"], {"variant": "VARIANT_CPU", "accelerator": "NONE", "shape": "SHAPE_STANDARD"})
                self.assertIn('"shape":"SHAPE_STANDARD"', caps[1])
                self.assertEqual(json.loads(caps[1])["runtime"]["runtimeSpec"], {"variant": "VARIANT_TPU", "accelerator": "V6E1", "shape": "SHAPE_STANDARD"})
                for fn in ("want/pro-slot-03", "bound/pro-slot-03"):
                    os.path.exists(os.path.join(tmpdir, fn)) and os.unlink(os.path.join(tmpdir, fn))
                self.assertEqual(sp.run(["bash", snipe_sh, "--slot", "pro-slot-03"], env=dict(s_env, COLAB_SPEC="cpu", MOCK_CPU_OMIT="1"), capture_output=True, text=True, timeout=10).returncode, 0)
                self.assertEqual(pathlib.Path(tmpdir, "bound", "pro-slot-03").read_text(encoding="utf-8").strip(), "runtimes/rt-cpu-omit")

                # Bidirectional COLAB_SPEC override over stale tasks/<slot>.json: l4(deploy,18090,old-race) -> v6e1 -> g4
                for fn in ("want/pro-slot-03", "bound/pro-slot-03"):
                    os.path.exists(os.path.join(tmpdir, fn)) and os.unlink(os.path.join(tmpdir, fn))
                t_p3 = pathlib.Path(tmpdir, "state", "tasks", "pro-slot-03.json")
                t_p3.write_text(json.dumps({
                    "slot": "pro-slot-03", "account": "primary_pro", "spec_id": "l4", "spec_label": "L4",
                    "variant": "VARIANT_GPU", "accelerator": "L4", "shape": "SHAPE_STANDARD",
                    "supports_deploy": True, "deploy_mode": "deploy", "local_port": 18090,
                    "race_id": "old-race", "race_peers": ["ultra-slot-01"],
                }), encoding="utf-8")
                cfg_v6 = dict(
                    ln.split("=", 1) for ln in sp.check_output(
                        ["bash", snipe_sh, "--slot", "pro-slot-03", "--print-config"],
                        env=dict(s_env, COLAB_SPEC="v6e1"), text=True,
                    ).strip().splitlines() if "=" in ln
                )
                self.assertEqual((cfg_v6["SUPPORTS_DEPLOY"], cfg_v6["DEPLOY_MODE"], cfg_v6["LOCAL_PORT"], cfg_v6["RACE_ID"]), ("0", "keepalive_only", "0", ""))
                self.assertEqual(sp.run(["bash", snipe_sh, "--slot", "pro-slot-03"], env=dict(s_env, COLAB_SPEC="v6e1"), capture_output=True, text=True, timeout=10).returncode, 0)
                t_v6 = json.loads(t_p3.read_text(encoding="utf-8"))
                self.assertEqual((t_v6["spec_id"], t_v6["spec_label"], t_v6["deploy_mode"], t_v6["local_port"], t_v6["race_id"]), ("v6e1", "TPU-v6e1", "keepalive_only", 0, ""))
                cfg_g4 = dict(
                    ln.split("=", 1) for ln in sp.check_output(
                        ["bash", snipe_sh, "--slot", "pro-slot-03", "--print-config"],
                        env=dict(s_env, COLAB_SPEC="g4"), text=True,
                    ).strip().splitlines() if "=" in ln
                )
                self.assertEqual((cfg_g4["SUPPORTS_DEPLOY"], cfg_g4["DEPLOY_MODE"], cfg_g4["LOCAL_PORT"]), ("1", "deploy", "18090"))

                # Race conflict card when active spec is Ultra-only H100
                tg_bot.set_active_spec("h100")
                res_race = tg_bot.start_race_task(profile={"id": "hooked-l4", "account": "secondary_ultra"})
                self.assertEqual(res_race["status"], "conflict_spec")
                cbs = [r[0]["callback_data"] for r in res_race["markup"]["inline_keyboard"]]
                self.assertIn("ln_race:l4:d", cbs)

        parsed_cli = post_boot_hook.parse_cli_args(
            ["runtimes/r1", "--account", "secondary_ultra", "--slot", "ultra-slot-02", "--spec-label", "G4", "--local-port", "18091"]
        )
        rt, force, acct, port = parsed_cli
        self.assertEqual((rt, force, acct, port, parsed_cli.slot, parsed_cli.spec_label), ("runtimes/r1", False, "secondary_ultra", 18091, "ultra-slot-02", "G4"))

        fake_mcp = mock.Mock()
        fake_mcp.call_reattaching.return_value = {"stdout": "VRAM_PROBE_OK:Tesla T4, 15360\n", "executionError": None}
        with self.assertRaises(RuntimeError):
            post_boot_hook.verify_deploy_vram(fake_mcp, "runtimes/r1/sessions/kestrel-hook")
        fake_mcp.call.assert_called_once_with("delete_session", {"name": "runtimes/r1/sessions/kestrel-hook"})

        fake_mcp_ok = mock.Mock()
        fake_mcp_ok.call_reattaching.return_value = {"stdout": "VRAM_PROBE_OK:NVIDIA L4, 23034\n", "executionError": None}
        self.assertEqual(post_boot_hook.verify_deploy_vram(fake_mcp_ok, "runtimes/r1/sessions/s"), ("NVIDIA L4", 23034))


    def test_slot_pool_and_port_pool_allocation_across_same_and_cross_account(self) -> None:
        import shutil

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/r-pro-1", encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "")),
            ):
                tg_bot.write_slot_task("pro-slot-01", {
                    "slot": "pro-slot-01", "account": "primary_pro", "tier": "Pro",
                    "spec_id": "l4", "spec_label": "L4", "deploy_mode": "deploy",
                    "local_port": 18090, "status": "online", "runtime_name": "runtimes/r-pro-1",
                })
                prof = tg_bot.get_active_profile()[1]
                r_pro2 = tg_bot.launch_slot_task("primary_pro", "g4", "deploy", profile=prof)
                self.assertTrue(r_pro2["ok"])
                self.assertEqual((r_pro2["slot"], r_pro2["port"]), ("pro-slot-02", 18091))
                pathlib.Path(tmpdir, "want", "pro-slot-02").write_text("", encoding="utf-8")

                r_ult1 = tg_bot.launch_slot_task("secondary_ultra", "h100", "deploy", profile=prof)
                self.assertTrue(r_ult1["ok"])
                self.assertEqual((r_ult1["slot"], r_ult1["port"]), ("ultra-slot-01", 18092))
                pathlib.Path(tmpdir, "want", "ultra-slot-01").write_text("", encoding="utf-8")

                r_ult_ka = tg_bot.launch_slot_task("secondary_ultra", "v6e1", "keepalive_only", profile=prof)
                self.assertTrue(r_ult_ka["ok"])
                self.assertEqual((r_ult_ka["slot"], r_ult_ka["port"]), ("ultra-slot-02", 0))


    def test_sniper_race_winner_tiebreak_self_destruct_sibling_skip_and_quota_exit_75(self) -> None:
        import shutil
        import subprocess as sp

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/races"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            mock_mcp = os.path.join(tmpdir, "mock_mcp.sh")
            del_log = os.path.join(tmpdir, "deletes.log")
            pathlib.Path(mock_mcp).write_text(
                "\n".join([
                    "#!/bin/bash",
                    "ACCT=$1; TOOL=$2; ARGS=${3:-}; MODE=${MOCK_MODE:-race_win}",
                    'if [ "$TOOL" = "list_runtimes" ]; then',
                    '  if [ "$MODE" = "sibling_quota" ]; then',
                    '    echo \'{"runtimes":[{"name":"runtimes/rt-sib-g4","runtimeSpec":{"variant":"VARIANT_GPU","accelerator":"G4","shape":"SHAPE_STANDARD"}}]}\'',
                    '  else echo \'{"runtimes":[]}\'; fi; exit 0; fi',
                    'if [ "$TOOL" = "create_runtime" ]; then',
                    '  if [ "$MODE" = "race_win" ]; then',
                    '    if [ "$ACCT" = "secondary_ultra" ]; then echo \'{"name":"runtimes/rt-v6e-win"}\'; exit 0; fi',
                    '    sleep 1.2; echo "Precondition check failed" >&2; exit 1',
                    '  elif [ "$MODE" = "tie_break" ]; then',
                    '    sleep 0.2; echo "{\\"name\\":\\"runtimes/rt-tie-${ACCT}\\"}"; exit 0',
                    '  elif [ "$MODE" = "sibling_quota" ]; then',
                    '    echo "ToolError: FAILED_PRECONDITION: You already have too many active runtimes" >&2; exit 1',
                    '  fi; fi',
                    f'if [ "$TOOL" = "delete_runtime" ]; then echo "$ACCT $ARGS" >> {del_log!r}; exit 0; fi',
                    "exit 0",
                ]) + "\n",
                encoding="utf-8",
            )
            os.chmod(mock_mcp, 0o755)
            b_env = dict(os.environ, KA_DIR=tmpdir, MCP_ACCT_BIN=mock_mcp, SNIPE_INTERVAL="1", DISABLE_SYSTEMD_STOP="1", DISABLE_SYSTEMD_RUN="1", RACE_REAPER_DELAYS="0")

            for sl, ac, tr, pr in (("pro-slot-01", "primary_pro", "Pro", "ultra-slot-01"), ("ultra-slot-01", "secondary_ultra", "Ultra", "pro-slot-01")):
                pathlib.Path(tmpdir, "state", "tasks", f"{sl}.json").write_text(json.dumps({
                    "slot": sl, "profile_id": "hooked-l4", "account": ac, "tier": tr, "spec_id": "v6e1",
                    "spec_label": "TPU-v6e1", "variant": "VARIANT_TPU", "accelerator": "V6E1", "shape": "SHAPE_STANDARD",
                    "supports_deploy": False, "deploy_mode": "keepalive_only", "local_port": 0, "race_id": "race-a", "race_peers": [pr],
                }), encoding="utf-8")
            p1 = sp.Popen(["bash", snipe_sh, "--slot", "pro-slot-01"], env=dict(b_env, MOCK_MODE="race_win"))
            p2 = sp.Popen(["bash", snipe_sh, "--slot", "ultra-slot-01"], env=dict(b_env, MOCK_MODE="race_win"))
            self.assertEqual(p2.wait(timeout=10), 0)
            self.assertEqual(p1.wait(timeout=10), 0)
            self.assertEqual(pathlib.Path(tmpdir, "bound", "ultra-slot-01").read_text(encoding="utf-8").strip(), "runtimes/rt-v6e-win")
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "bound", "pro-slot-01")))
            self.assertEqual(pathlib.Path(tmpdir, "state", "tg_bot_account").read_text(encoding="utf-8").strip(), "secondary_ultra")

            for fn in ("want/ultra-slot-01", "bound/ultra-slot-01"):
                os.unlink(os.path.join(tmpdir, fn))
            for sl, ac, tr, pr in (("pro-slot-01", "primary_pro", "Pro", "ultra-slot-01"), ("ultra-slot-01", "secondary_ultra", "Ultra", "pro-slot-01")):
                pathlib.Path(tmpdir, "state", "tasks", f"{sl}.json").write_text(json.dumps({
                    "slot": sl, "profile_id": "hooked-l4", "account": ac, "tier": tr, "spec_id": "t4",
                    "spec_label": "T4", "variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD",
                    "supports_deploy": False, "deploy_mode": "keepalive_only", "local_port": 0, "race_id": "race-tie", "race_peers": [pr],
                }), encoding="utf-8")
            t1 = sp.Popen(["bash", snipe_sh, "--slot", "pro-slot-01"], env=dict(b_env, MOCK_MODE="tie_break"))
            t2 = sp.Popen(["bash", snipe_sh, "--slot", "ultra-slot-01"], env=dict(b_env, MOCK_MODE="tie_break"))
            self.assertEqual(t1.wait(timeout=10), 0)
            self.assertEqual(t2.wait(timeout=10), 0)
            self.assertEqual(len(os.listdir(os.path.join(tmpdir, "bound"))), 1)
            dels = pathlib.Path(del_log).read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(dels), 1)

            pathlib.Path(tmpdir, "bound", "ultra-slot-01").write_text("runtimes/rt-sib-g4\n", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "ultra-slot-02.json").write_text(json.dumps({
                "slot": "ultra-slot-02", "profile_id": "hooked-l4", "account": "secondary_ultra", "tier": "Ultra",
                "spec_id": "g4", "spec_label": "G4", "variant": "VARIANT_GPU", "accelerator": "G4",
                "shape": "SHAPE_STANDARD", "supports_deploy": True, "deploy_mode": "deploy", "local_port": 18091,
            }), encoding="utf-8")
            q_proc = sp.run(["bash", snipe_sh, "--slot", "ultra-slot-02"], env=dict(b_env, MOCK_MODE="sibling_quota"))
            self.assertEqual(q_proc.returncode, 75)
            self.assertEqual(json.loads(pathlib.Path(tmpdir, "state", "tasks", "ultra-slot-02.json").read_text(encoding="utf-8"))["status"], "quota_capped")


    def test_multi_slot_concurrent_hw_cards_and_tagged_logs_merge(self) -> None:
        import shutil

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "state/ultra-slot-02"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/r-l4", encoding="utf-8")
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "pro-slot-01", "mcp_session").write_text("runtimes/r-l4/sessions/pro-slot-01", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "ultra-slot-02").write_text("runtimes/r-tpu", encoding="utf-8")
            pathlib.Path(tmpdir, "want", "ultra-slot-02").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "ultra-slot-02", "mcp_session").write_text("runtimes/r-tpu/sessions/ultra-slot-02", encoding="utf-8")

            gpu_payload = json.dumps({
                "gpu": [{"name": "NVIDIA L4", "temp": "36", "pstate": "P0", "util": "22", "mem_used": "9000", "mem_total": "23028", "mem_free": "14028", "power": "30.1", "power_limit": "72.0"}],
                "mem": {"total": "52Gi", "used": "10Gi", "free": "2Gi", "cache": "40Gi", "avail": "41Gi"},
                "disk": {"size": "236G", "used": "50G", "avail": "186G", "pct": "21%"},
                "cpu": {"cores": 12, "load1": "0.85"}, "has_tpu": False, "gpu_rc": 0,
            })
            tpu_payload = json.dumps({
                "gpu": [], "mem": {"total": "172Gi", "used": "6Gi", "free": "160Gi", "cache": "6Gi", "avail": "165Gi"},
                "disk": {"size": "225G", "used": "25G", "avail": "200G", "pct": "11%"},
                "cpu": {"cores": 44, "load1": "0.42"}, "has_tpu": True, "gpu_rc": 127,
            })

            def fake_mcp_factory(timeout=25.0, token_file=None, quota_project=None):
                m = mock.Mock()
                out_str = tpu_payload if quota_project == "proj-ultra-222" else gpu_payload
                m.call.return_value = {"stdout": tg_bot.HW_STAT_MARKER + out_str + "\n", "executionError": None}
                return m

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(True, "ok")),
                mock.patch.object(tg_bot, "_load_colab_mcp", side_effect=fake_mcp_factory),
            ):
                tg_bot.write_slot_task("pro-slot-01", {"slot": "pro-slot-01", "account": "primary_pro", "tier": "Pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "deploy", "local_port": 18090, "status": "online", "runtime_name": "runtimes/r-l4"})
                tg_bot.write_slot_task("ultra-slot-02", {"slot": "ultra-slot-02", "account": "secondary_ultra", "tier": "Ultra", "spec_id": "v6e1", "spec_label": "TPU-v6e1", "deploy_mode": "keepalive_only", "local_port": 0, "status": "online", "runtime_name": "runtimes/r-tpu"})
                prof = tg_bot.get_active_profile()[1]
                all_hw = tg_bot.fetch_all_hw_stats(prof)
                hw_html = tg_bot.build_hw_text(prof, all_hw)
                self.assertIn("多实例硬件占用（在线 2 个）", hw_html)
                self.assertIn("Pro · L4", hw_html)
                self.assertIn("NVIDIA L4", hw_html)
                self.assertIn("Ultra · TPU-v6e1", hw_html)
                self.assertIn("TPU 运行时", hw_html)
                self.assertIn("44 核 · 1m 负载 0.42", hw_html)
                self.assertNotIn(":18090", hw_html)
                self.assertNotIn("pro-slot-01", hw_html)
                self.assertNotIn("ultra-slot-02", hw_html)

                pathlib.Path(tmpdir, "logs", "sniper_pro-slot-01.log").write_text("\n".join([
                    "[2026-12-10 21:00:01 CST] [pro-slot-01] attempt=1 create_runtime L4 failed (rc=1): Precondition",
                    "[2026-12-10 21:00:16 CST] [pro-slot-01] attempt=2 create_runtime L4 failed (rc=1): Precondition",
                    "[2026-12-10 21:00:31 CST] [pro-slot-01] attempt=3 ACQUIRED L4 runtime: runtimes/r-l4",
                ]) + "\n", encoding="utf-8")
                pathlib.Path(tmpdir, "logs", "sniper_ultra-slot-02.log").write_text("\n".join([
                    "[2026-12-10 21:00:10 CST] [ultra-slot-02] RACE_WINNER=secondary_ultra/Ultra acquired TPU-v6e1: runtimes/r-tpu",
                    "[2026-12-10 21:00:11 CST] [ultra-slot-02] keepalive-only runtime ready (TPU-v6e1); skipping model deploy",
                ]) + "\n", encoding="utf-8")
                tl_html = tg_bot.build_timeline_text(prof)
                self.assertIn("[Pro · L4] ⏳ 正在等待可用实例（已重试 2 次）", tl_html)
                self.assertIn("[Pro · L4] ✅ 已分配实例，接入保活", tl_html)
                self.assertIn("[Ultra · TPU-v6e1] 🏆 并发启动胜出（secondary_ultra/Ultra）", tl_html)
                self.assertIn("[Ultra · TPU-v6e1] 🟢 仅保活实例就绪（TPU-v6e1）", tl_html)
                self.assertNotIn("pro-slot-01", tl_html.split("<b>调试详情</b>")[0])
                self.assertNotIn("ultra-slot-02", tl_html.split("<b>调试详情</b>")[0])


    def test_same_account_single_slot_down_protects_siblings_vs_execute_all_down(self) -> None:
        import shutil
        import time as time_mod

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/ultra-slot-02"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            pathlib.Path(tmpdir, "bound", "ultra-slot-01").write_text("runtimes/rt-ult-keep", encoding="utf-8")
            pathlib.Path(tmpdir, "want", "ultra-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/rt-pro-keep", encoding="utf-8")
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
            inf_u2 = pathlib.Path(tmpdir, "state", "ultra-slot-02", "create-inflight")
            snap_u2 = f"{int(time_mod.time())} secondary_ultra req-u2 VARIANT_GPU L4"
            inf_u2.write_text(snap_u2 + "\n", encoding="utf-8")

            del_calls: list[tuple[str, str]] = []
            cleaned_ports: list[int] = []

            def track_cmd(cmd: list[str], env=None, timeout: int = 30) -> tuple[int, str]:
                if "delete_runtime" in cmd:
                    del_calls.append((cmd[1], cmd[3]))
                return 0, "{}"

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "INFLIGHT_RESWEEP_DELAYS", (0.0,)),
                mock.patch.object(tg_bot, "INFLIGHT_REAPER_POLL_SEC", 0.0),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(True, "ok")),
                mock.patch.object(tg_bot, "cleanup_relay_port", side_effect=lambda pt: cleaned_ports.append(pt) or []),
                mock.patch.object(tg_bot, "run_cmd", side_effect=track_cmd),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "95.0"}),
                mock.patch.object(
                    tg_bot, "list_account_runtimes",
                    side_effect=[
                        (True, [{"name": "runtimes/rt-ult-keep"}], ""),
                        (True, [{"name": "runtimes/rt-ult-keep"}], ""),
                        (True, [{"name": "runtimes/rt-ult-keep"}, {"name": "runtimes/rt-ult-late"}], ""),
                    ],
                ),
            ):
                tg_bot.write_slot_task("ultra-slot-01", {"slot": "ultra-slot-01", "account": "secondary_ultra", "tier": "Ultra", "spec_label": "G4", "local_port": 18090, "status": "online", "runtime_name": "runtimes/rt-ult-keep"})
                tg_bot.write_slot_task("ultra-slot-02", {"slot": "ultra-slot-02", "account": "secondary_ultra", "tier": "Ultra", "spec_label": "L4", "local_port": 18091, "status": "sniping"})
                tg_bot.write_slot_task("pro-slot-01", {"slot": "pro-slot-01", "account": "primary_pro", "tier": "Pro", "spec_label": "L4", "local_port": 18092, "status": "online", "runtime_name": "runtimes/rt-pro-keep"})
                prof = tg_bot.get_active_profile()[1]

                tg_bot.execute_slot_down("ultra-slot-02", profile=prof)
                self.assertEqual(cleaned_ports, [18091])
                self.assertEqual(del_calls, [])
                self.assertTrue(os.path.isfile(os.path.join(tmpdir, "bound", "ultra-slot-01")))
                self.assertTrue(inf_u2.exists())

                out = tg_bot._run_inflight_reaper_once("secondary_ultra", "ultra-slot-02", prof, expected_inflight=snap_u2)
                self.assertEqual(out, "done")
                self.assertEqual(len(del_calls), 1)
                self.assertIn("rt-ult-late", del_calls[0][1])
                self.assertNotIn("rt-ult-keep", del_calls[0][1])
                self.assertTrue(os.path.isfile(os.path.join(tmpdir, "bound", "ultra-slot-01")))

            del_calls.clear()
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "cleanup_relay_port", return_value=[]),
                mock.patch.object(tg_bot, "run_cmd", side_effect=track_cmd),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "94.0"}),
                mock.patch.object(
                    tg_bot, "list_account_runtimes",
                    side_effect=lambda a, *_: (True, [{"name": "runtimes/rt-pro-keep"}] if a == "primary_pro" else [{"name": "runtimes/rt-ult-keep"}], ""),
                ),
            ):
                _, desc_all, warns_all = tg_bot.execute_all_down(profile=prof)
                self.assertEqual(warns_all, [])
                self.assertIn("rt-pro-kee", desc_all)
                self.assertIn("rt-ult-kee", desc_all)
                self.assertEqual(len(del_calls), 2)
                self.assertFalse(os.path.exists(os.path.join(tmpdir, "bound", "ultra-slot-01")))
                self.assertFalse(os.path.exists(os.path.join(tmpdir, "bound", "pro-slot-01")))


    def test_gate_c_cross_account_port_isolation_and_secondary_slot_busy_guard(self) -> None:
        import shutil
        import subprocess as sp

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            pathlib.Path(tmpdir, "want", "ultra-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "ultra-slot-01").write_text("runtimes/r-ult-18090", encoding="utf-8")
            cleaned_ports: list[int] = []
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", side_effect=lambda pt, timeout=3.0, path="/health": (pt == 18090, "ok")),
                mock.patch.object(tg_bot, "list_account_runtimes", side_effect=lambda a, *_: (True, [] if a == "primary_pro" else [{"name": "runtimes/r-ult-18090"}], "")),
                mock.patch.object(tg_bot, "cleanup_relay_port", side_effect=lambda pt: cleaned_ports.append(pt) or []),
            ):
                tg_bot.write_slot_task("ultra-slot-01", {
                    "slot": "ultra-slot-01", "account": "secondary_ultra", "tier": "Ultra",
                    "spec_label": "L4", "deploy_mode": "deploy", "local_port": 18090,
                    "status": "online", "runtime_name": "runtimes/r-ult-18090",
                })
                pro_prof = tg_bot.get_active_profile()[1]
                busy_pro = tg_bot.check_account_busy(pro_prof)
                self.assertFalse(busy_pro["busy"])
                self.assertFalse(busy_pro["health_ok"])
                new_prof, _, _ = tg_bot._perform_idle_account_switch(pro_prof, "secondary_ultra")
                self.assertEqual(new_prof["account"], "secondary_ultra")
                self.assertNotIn(18090, cleaned_ports)

            cleaned_ports.clear()
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", side_effect=lambda u: "active" if "pro-slot-02" in u else "inactive"),
                mock.patch.object(tg_bot, "check_health", side_effect=lambda pt, timeout=3.0, path="/health": (pt == 18090, "ok")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
            ):
                tg_bot.set_active_account("primary_pro")
                tg_bot.write_slot_task("pro-slot-02", {
                    "slot": "pro-slot-02", "account": "primary_pro", "tier": "Pro",
                    "spec_label": "L4", "deploy_mode": "deploy", "local_port": 18091, "status": "sniping",
                })
                pro_prof2 = tg_bot.get_active_profile()[1]
                self.assertTrue(tg_bot.check_account_busy(pro_prof2)["busy"])

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", side_effect=lambda pt, timeout=3.0, path="/health": (pt == 18090, "ok")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "")),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "88.0"}),
                mock.patch.object(tg_bot, "cleanup_relay_port", side_effect=lambda pt: cleaned_ports.append(pt) or []),
            ):
                ok_ho, ho_prof, _, _ = tg_bot.execute_account_handover("secondary_ultra", auto_up=False)
                self.assertTrue(ok_ho)
                self.assertEqual(ho_prof["account"], "secondary_ultra")
                self.assertEqual(cleaned_ports, [18091])

            pathlib.Path(tmpdir, "want", "team.alpha_1-02").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "want", "bad..slot-01").write_text("", encoding="utf-8")
            ka_sh = os.path.join(repo_root, "keepalive.sh")
            probe_cmd = (
                f"KA='{tmpdir}'; BASE_MACHINES='pro-slot-01 ultra-slot-01'; "
                "eval \"$(sed -n '/^declare -A FAILS/,/^discover_machines$/p' '" + ka_sh + "' | sed '$d')\"; "
                "discover_machines; echo M=$MACHINES"
            )
            m_out = sp.check_output(["bash", "-c", probe_cmd], text=True)
            self.assertIn("team.alpha_1-02", m_out)
            self.assertNotIn("bad..slot-01", m_out)


    def test_gate_c_protective_stop_zombie_freedom_deploy_failed_port_guard_and_hw_html_budget(self) -> None:
        import shutil
        import subprocess as sp

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        ka_sh = os.path.join(repo_root, "keepalive.sh")
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/r-low-cu", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "online", "local_port": 18090, "runtime_name": "runtimes/r-low-cu"
            }), encoding="utf-8")

            pstop_cmd = (
                f"KA='{tmpdir}'; D='{tmpdir}'; KA_STOP_CMD='true'; LOG='{tmpdir}/ka.log'; TG_NOTIFY=/bin/true; "
                "log(){ echo \"$*\" >> \"$LOG\"; }; notify_tg(){ :; }; gate_stop_identity(){ return 0; }; do_stop_machine(){ return 0; }; "
                "M='pro-slot-01'; M_ACCT='primary_pro'; M_WANT=\"$KA/want/$M\"; M_BOUND=\"$KA/bound/$M\"; "
                "M_STATE=\"$KA/state/$M\"; M_STOP_PENDING=\"$M_STATE/stop-pending\"; M_IDENTITY_ALERT=\"$M_STATE/identity-alert\"; "
                "eval \"$(sed -n '/^protective_stop_machine()/,/^echo \\$\\$ > /p' '" + ka_sh + "' | sed '$d')\"; "
                "protective_stop_machine 'CU 3.0 < 5'"
            )
            sp.check_call(["bash", "-c", pstop_cmd])
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "want", "pro-slot-01")))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "bound", "pro-slot-01")))
            t_after = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(t_after["status"], "stopped")
            self.assertEqual(t_after["last_error"], "protective_stop_low_cu")

            for idx in range(1, 5):
                sl = f"pro-slot-0{idx}"
                pathlib.Path(tmpdir, "bound", sl).write_text(f"runtimes/r-stale-{idx}", encoding="utf-8")
                pathlib.Path(tmpdir, "state", "tasks", f"{sl}.json").write_text(
                    json.dumps({"slot": sl, "account": "primary_pro", "status": "online", "local_port": 18089 + idx}),
                    encoding="utf-8",
                )
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
            ):
                self.assertEqual(tg_bot.allocate_slot_for_account("primary_pro"), "pro-slot-01")
                self.assertEqual(tg_bot.allocate_local_port("deploy"), 18090)

                tg_bot.write_slot_task("pro-slot-01", {"slot": "pro-slot-01", "account": "primary_pro", "status": "deploy_failed", "local_port": 18090})
                with mock.patch.object(tg_bot, "systemctl_is_active", side_effect=lambda u: "activating" if "pro-slot-01" in u else "inactive"):
                    self.assertIn(18090, tg_bot._collect_claimed_ports())
                    self.assertEqual(tg_bot.allocate_local_port("deploy"), 18091)

        one_st = {
            "ok": True,
            "gpu": [{"name": "NVIDIA RTX Pro 6000 <Blackwell>", "temp": "41", "pstate": "P0", "util": "88", "mem_used": "64120", "mem_total": "97887", "mem_free": "33767", "power": "265.4", "power_limit": "300.0"}],
            "mem": {"total": "172Gi", "used": "48Gi", "free": "10Gi", "cache": "114Gi", "avail": "120Gi"},
            "disk": {"size": "236G", "used": "98G", "avail": "138G", "pct": "42%"},
            "cpu": {"cores": 24, "load1": "3.14"},
        }
        many_slots = [
            {"slot": f"ultra-slot-{i:02d}", "tier": "Ultra", "spec_short": "G4", "local_port": 18090 + (i % 8), "stats": one_st}
            for i in range(1, 13)
        ]
        hw_12 = tg_bot.build_hw_text({"name": "Hooked-Workload"}, {"ok": True, "slots": many_slots, "sampled_at": "23:55:00"})
        self.assertLessEqual(len(hw_12), tg_bot.MAX_MSG_LEN)
        self.assertIn("个在线实例已折叠</i>", hw_12)
        for tag in ("b", "code", "i"):
            self.assertEqual(hw_12.count(f"<{tag}>"), hw_12.count(f"</{tag}>"), f"unbalanced <{tag}>")


    def test_gate_c_same_account_bound_claim_lock_and_reaper_post_list_toctou(self) -> None:
        import shutil
        import subprocess as sp
        import time as time_mod

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/races", "state/ultra-slot-01"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            mock_mcp = os.path.join(tmpdir, "mock_mcp_gc.sh")
            del_log = os.path.join(tmpdir, "deletes_gc.log")
            order_log = os.path.join(tmpdir, "order_gc.log")
            pathlib.Path(mock_mcp).write_text(
                "\n".join([
                    "#!/bin/bash",
                    "ACCT=$1; TOOL=$2; ARGS=${3:-}; MODE=${MOCK_MODE:-dual_claim}",
                    'if [ "$TOOL" = "list_runtimes" ]; then',
                    '  if [ "$MODE" = "dual_claim" ]; then',
                    '    echo \'{"runtimes":[{"name":"runtimes/rt-shared-t4","runtimeSpec":{"variant":"VARIANT_GPU","accelerator":"T4","shape":"SHAPE_STANDARD"}}]}\'',
                    '  elif [ "$MODE" = "reaper_toctou" ]; then',
                    '    if [ "$ACCT" = "secondary_ultra" ]; then',
                    f'      echo "list_runtimes_entered" >> {order_log!r}',
                    # Simulate sibling ultra-slot-02 binding rt-sib-new DURING the slow list_runtimes RPC!
                    f'      printf "runtimes/rt-sib-new\\n" > {os.path.join(tmpdir, "bound", "ultra-slot-02")!r}',
                    '      echo \'{"runtimes":[{"name":"runtimes/rt-sib-new"},{"name":"runtimes/rt-loser-orphan"}]}\'',
                    '    else echo \'{"runtimes":[]}\'; fi',
                    '  fi; exit 0; fi',
                    'if [ "$TOOL" = "create_runtime" ]; then',
                    '  if [ "$MODE" = "dual_claim" ]; then echo \'{"name":"runtimes/rt-created-2nd"}\'; exit 0; fi',
                    '  echo \'{"name":"runtimes/rt-pro-win"}\'; exit 0; fi',
                    f'if [ "$TOOL" = "delete_runtime" ]; then echo "$ACCT $ARGS" >> {del_log!r}; exit 0; fi',
                    "exit 0",
                ]) + "\n",
                encoding="utf-8",
            )
            os.chmod(mock_mcp, 0o755)
            b_env = dict(os.environ, KA_DIR=tmpdir, MCP_ACCT_BIN=mock_mcp, SNIPE_INTERVAL="1", DISABLE_SYSTEMD_STOP="1", DISABLE_SYSTEMD_RUN="1")

            # (a) Same-account dual slots simultaneously see uncommitted rt-shared-t4 -> bound_claim.lock ensures 0 double-bind
            for sl in ("ultra-slot-01", "ultra-slot-02"):
                pathlib.Path(tmpdir, "state", "tasks", f"{sl}.json").write_text(json.dumps({
                    "slot": sl, "profile_id": "hooked-l4", "account": "secondary_ultra", "tier": "Ultra",
                    "spec_id": "t4", "spec_label": "T4", "variant": "VARIANT_GPU", "accelerator": "T4",
                    "shape": "SHAPE_STANDARD", "supports_deploy": False, "deploy_mode": "keepalive_only", "local_port": 0,
                }), encoding="utf-8")
            c1 = sp.Popen(["bash", snipe_sh, "--slot", "ultra-slot-01"], env=dict(b_env, MOCK_MODE="dual_claim", SNIPE_PRE_CLAIM_SLEEP="0.25"))
            c2 = sp.Popen(["bash", snipe_sh, "--slot", "ultra-slot-02"], env=dict(b_env, MOCK_MODE="dual_claim", SNIPE_PRE_CLAIM_SLEEP="0.25"))
            self.assertEqual(c1.wait(timeout=12), 0)
            self.assertEqual(c2.wait(timeout=12), 0)
            b_u1 = pathlib.Path(tmpdir, "bound", "ultra-slot-01").read_text(encoding="utf-8").strip()
            b_u2 = pathlib.Path(tmpdir, "bound", "ultra-slot-02").read_text(encoding="utf-8").strip()
            self.assertNotEqual(b_u1, b_u2)
            self.assertEqual({b_u1, b_u2}, {"runtimes/rt-shared-t4", "runtimes/rt-created-2nd"})

            # (b) Winner stops peer FIRST, then reads create-inflight & runs reaper; post-list_runtimes TOCTOU spares sibling bound mid-RPC
            for fn in ("want/ultra-slot-01", "want/ultra-slot-02", "bound/ultra-slot-01", "bound/ultra-slot-02"):
                if os.path.exists(os.path.join(tmpdir, fn)):
                    os.unlink(os.path.join(tmpdir, fn))
            pathlib.Path(tmpdir, "state", "ultra-slot-01", "create-inflight").write_text(
                f"{int(time_mod.time())} secondary_ultra req-peer-1 VARIANT_GPU T4\n", encoding="utf-8"
            )
            pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "profile_id": "hooked-l4", "account": "primary_pro", "tier": "Pro",
                "spec_id": "t4", "spec_label": "T4", "variant": "VARIANT_GPU", "accelerator": "T4",
                "shape": "SHAPE_STANDARD", "supports_deploy": False, "deploy_mode": "keepalive_only",
                "local_port": 0, "race_id": "race-toctou", "race_peers": ["ultra-slot-01"],
            }), encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "ultra-slot-01.json").write_text(json.dumps({
                "slot": "ultra-slot-01", "profile_id": "hooked-l4", "account": "secondary_ultra", "tier": "Ultra",
                "spec_id": "t4", "spec_label": "T4", "status": "sniping", "race_id": "race-toctou",
            }), encoding="utf-8")
            stop_hook = f'echo "peer_stopped:$1" >> {order_log!r}'
            w_proc = sp.run(
                ["bash", snipe_sh, "--slot", "pro-slot-01"],
                env=dict(b_env, MOCK_MODE="reaper_toctou", RACE_REAPER_DELAYS="0", SNIPE_RUN_REAPER_SYNC="1", SNIPE_PEER_STOP_CMD=stop_hook),
            )
            self.assertEqual(w_proc.returncode, 0)
            ord_lines = pathlib.Path(order_log).read_text(encoding="utf-8").splitlines()
            self.assertEqual(ord_lines[0], "peer_stopped:ultra-slot-01")
            self.assertEqual(ord_lines[1], "list_runtimes_entered")
            dels = pathlib.Path(del_log).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(dels), 1)
            self.assertIn("rt-loser-orphan", dels[0])
            self.assertNotIn("rt-sib-new", dels[0])
            self.assertEqual(pathlib.Path(tmpdir, "bound", "ultra-slot-02").read_text(encoding="utf-8").strip(), "runtimes/rt-sib-new")


    def test_gate_c_r2_python_reaper_post_list_lock_and_race_existing_rt_no_fratricide(self) -> None:
        import shutil
        import subprocess as sp
        import time as time_mod

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/races", "state/ultra-slot-01", "state/ultra-slot-02"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)

            inf_u2 = f"{int(time_mod.time())} secondary_ultra req-u2 VARIANT_GPU L4"
            pathlib.Path(tmpdir, "state", "ultra-slot-02", "create-inflight").write_text(inf_u2 + "\n", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "ultra-slot-02.json").write_text(
                json.dumps({"slot": "ultra-slot-02", "account": "secondary_ultra", "status": "sniping", "spec_label": "L4", "local_port": 0}),
                encoding="utf-8",
            )
            del_calls_1a: list[str] = []

            def fake_list_1a(acct: str, token: str = "", chat_id: str = ""):
                pathlib.Path(tmpdir, "bound", "ultra-slot-01").write_text("runtimes/rt-sib-just-landed\n", encoding="utf-8")
                return True, [{"name": "runtimes/rt-sib-just-landed"}], ""

            def fake_cmd_1a(cmd, env=None, timeout=60):
                _ = (env, timeout)
                if len(cmd) >= 4 and cmd[2] == "delete_runtime":
                    del_calls_1a.append(cmd[3])
                return 0, ""

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "INFLIGHT_RESWEEP_DELAYS", ()),
                mock.patch.object(tg_bot, "INFLIGHT_REAPER_POLL_SEC", 0),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "list_account_runtimes", side_effect=fake_list_1a),
                mock.patch.object(tg_bot, "run_cmd", side_effect=fake_cmd_1a),
            ):
                prof = tg_bot.load_profiles_config()[1]["hooked-l4"]
                msg, _, warns = tg_bot.execute_slot_down("ultra-slot-02", profile=prof)
                self.assertEqual(warns, [])
                self.assertIn("已停止实例", msg)
                self.assertEqual(del_calls_1a, [])
                self.assertTrue(os.path.isfile(os.path.join(tmpdir, "state", "ultra-slot-02", "create-inflight")))

            os.unlink(os.path.join(tmpdir, "bound", "ultra-slot-01"))
            del_calls_1b: list[str] = []
            orig_collect = tg_bot.collect_protected_runtimes
            collect_n = {"n": 0}

            def hooked_collect(exclude_slot: str = ""):
                collect_n["n"] += 1
                if collect_n["n"] == 3:
                    pathlib.Path(tmpdir, "bound", "ultra-slot-01").write_text("runtimes/rt-late-sibling\n", encoding="utf-8")
                return orig_collect(exclude_slot=exclude_slot)

            def fake_cmd_1b(cmd, env=None, timeout=60):
                _ = (env, timeout)
                if len(cmd) >= 4 and cmd[2] == "delete_runtime":
                    del_calls_1b.append(json.loads(cmd[3])["name"])
                return 0, ""

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(
                    tg_bot, "list_account_runtimes",
                    return_value=(True, [{"name": "runtimes/rt-late-sibling"}, {"name": "runtimes/rt-u2-orphan"}], ""),
                ),
                mock.patch.object(tg_bot, "collect_protected_runtimes", side_effect=hooked_collect),
                mock.patch.object(tg_bot, "run_cmd", side_effect=fake_cmd_1b),
            ):
                out_1b = tg_bot._run_inflight_reaper_once("secondary_ultra", "ultra-slot-02", prof, expected_inflight=inf_u2)
                self.assertEqual(out_1b, "done")
                self.assertEqual(del_calls_1b, ["runtimes/rt-u2-orphan"])

            os.unlink(os.path.join(tmpdir, "bound", "ultra-slot-01"))
            mock_mcp = os.path.join(tmpdir, "mock_mcp_r2.sh")
            del_log = os.path.join(tmpdir, "del_r2.log")
            create_cnt = os.path.join(tmpdir, "create_cnt.txt")
            pathlib.Path(mock_mcp).write_text(
                "\n".join([
                    "#!/bin/bash",
                    "ACCT=$1; TOOL=$2; ARGS=${3:-}; MODE=${MOCK_MODE:-2a}",
                    'if [ "$TOOL" = "list_runtimes" ]; then',
                    '  if [ "$MODE" = "2a" ]; then',
                    '    echo \'{"runtimes":[{"name":"runtimes/rt-u1-inflight","runtimeSpec":{"variant":"VARIANT_GPU","accelerator":"T4","shape":"SHAPE_STANDARD"}}]}\'',
                    '  elif [ "$MODE" = "2b" ]; then',
                    f'    printf "pro-slot-01\\n" > {os.path.join(tmpdir, "state", "races", "race-frat-b.winner")!r}',
                    '    echo \'{"runtimes":[{"name":"runtimes/rt-preexisting-t4","runtimeSpec":{"variant":"VARIANT_GPU","accelerator":"T4","shape":"SHAPE_STANDARD"}}]}\'',
                    '  else echo \'{"runtimes":[]}\'; fi; exit 0; fi',
                    'if [ "$TOOL" = "create_runtime" ]; then',
                    '  if [ "$MODE" = "2a" ]; then',
                    f'    printf "pro-slot-01\\n" > {os.path.join(tmpdir, "state", "races", "race-frat-a.winner")!r}',
                    '    echo \'{"name":"runtimes/rt-u2-self"}\'; exit 0; fi',
                    '  if [ "$MODE" = "2c" ]; then',
                    f'    N=$(cat {create_cnt!r} 2>/dev/null || echo 0); N=$((N + 1)); echo "$N" > {create_cnt!r}',
                    '    if [ "$N" -eq 1 ]; then',
                    f'      printf "runtimes/rt-stolen\\n" > {os.path.join(tmpdir, "bound", "ultra-slot-01")!r}',
                    '      echo \'{"name":"runtimes/rt-stolen"}\'; exit 0; fi',
                    '    echo \'{"name":"runtimes/rt-u2-retry-ok"}\'; exit 0; fi; fi',
                    f'if [ "$TOOL" = "delete_runtime" ]; then echo "$ACCT $ARGS" >> {del_log!r}; exit 0; fi',
                    "exit 0",
                ]) + "\n",
                encoding="utf-8",
            )
            os.chmod(mock_mcp, 0o755)
            b_env = dict(os.environ, KA_DIR=tmpdir, MCP_ACCT_BIN=mock_mcp, SNIPE_INTERVAL="1", DISABLE_SYSTEMD_STOP="1", DISABLE_SYSTEMD_RUN="1")

            pathlib.Path(tmpdir, "state", "ultra-slot-01", "create-inflight").write_text(
                f"{int(time_mod.time())} secondary_ultra req-u1 VARIANT_GPU T4\n", encoding="utf-8"
            )
            base_u2 = {
                "slot": "ultra-slot-02", "profile_id": "hooked-l4", "account": "secondary_ultra", "tier": "Ultra",
                "spec_id": "t4", "spec_label": "T4", "variant": "VARIANT_GPU", "accelerator": "T4",
                "shape": "SHAPE_STANDARD", "supports_deploy": False, "deploy_mode": "keepalive_only", "local_port": 0,
            }
            pathlib.Path(tmpdir, "state", "tasks", "ultra-slot-02.json").write_text(
                json.dumps(dict(base_u2, race_id="race-frat-a", race_peers=["pro-slot-01"])), encoding="utf-8"
            )
            r_2a = sp.run(["bash", snipe_sh, "--slot", "ultra-slot-02"], env=dict(b_env, MOCK_MODE="2a"), capture_output=True, text=True, timeout=12)
            self.assertEqual(r_2a.returncode, 0)
            dels_2a = pathlib.Path(del_log).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(dels_2a), 1)
            self.assertIn("runtimes/rt-u2-self", dels_2a[0])
            self.assertNotIn("rt-u1-inflight", dels_2a[0])

            os.unlink(os.path.join(tmpdir, "state", "ultra-slot-01", "create-inflight"))
            pathlib.Path(del_log).write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "ultra-slot-02.json").write_text(
                json.dumps(dict(base_u2, race_id="race-frat-b", race_peers=["pro-slot-01"])), encoding="utf-8"
            )
            r_2b = sp.run(["bash", snipe_sh, "--slot", "ultra-slot-02"], env=dict(b_env, MOCK_MODE="2b"), capture_output=True, text=True, timeout=12)
            self.assertEqual(r_2b.returncode, 0)
            self.assertIn("skipping delete_runtime for non-self-created runtime", r_2b.stdout)
            self.assertEqual(pathlib.Path(del_log).read_text(encoding="utf-8").strip(), "")

            pathlib.Path(tmpdir, "state", "tasks", "ultra-slot-02.json").write_text(json.dumps(base_u2), encoding="utf-8")
            r_2c = sp.run(["bash", snipe_sh, "--slot", "ultra-slot-02"], env=dict(b_env, MOCK_MODE="2c"), capture_output=True, text=True, timeout=12)
            self.assertEqual(r_2c.returncode, 0)
            self.assertEqual(pathlib.Path(tmpdir, "bound", "ultra-slot-02").read_text(encoding="utf-8").strip(), "runtimes/rt-u2-retry-ok")


    def test_zero_cu_estimates_clean_labels_and_single_or_same_tier_account_adaptation(self) -> None:
        import subprocess as sp
        import post_boot_hook

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        ka_sh = os.path.join(repo_root, "keepalive.sh")
        snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")

        self.assertIsNotNone(tg_bot.SAFE_ID_RE.match("a" * 64))
        self.assertIsNone(tg_bot.SAFE_ID_RE.match("a" * 65))
        self.assertIsNone(tg_bot.SAFE_ID_RE.match("a..b"))

        self.assertEqual(tg_bot.DEFAULT_ACCOUNTS, {})
        allowed_spec_keys = {"label", "short_label", "variant", "accelerator", "shape", "min_tier"}
        ex_prof = json.loads(pathlib.Path(repo_root, "profiles.example.json").read_text(encoding="utf-8"))
        for raw_sc in ex_prof["hardware_catalog"].values():
            self.assertEqual(set(raw_sc.keys()), allowed_spec_keys)
            self.assertNotIn("supports_deploy", raw_sc)
        _fx_tmp3 = tempfile.TemporaryDirectory()
        self.addCleanup(_fx_tmp3.cleanup)
        fx_p3 = _write_two_account_fixture(os.path.join(_fx_tmp3.name, "profiles.json"))
        raw_prof = json.loads(pathlib.Path(fx_p3).read_text(encoding="utf-8"))
        _, cat = tg_bot.load_hardware_catalog(fx_p3)
        self.assertEqual(
            (cat["g4"]["label"], cat["h100"]["label"], cat["v6e1"]["label"], cat["v5e1"]["label"]),
            ("NVIDIA G4 / RTX PRO 6000 (96GB)", "NVIDIA H100 (80GB)", "TPU v6e-1 (Trillium)", "TPU v5e-1"),
        )
        for sid, scfg in cat.items():
            self.assertEqual(set(scfg.keys()), allowed_spec_keys | {"id"})
            self.assertNotIn("supports_deploy", scfg)
            if sid in ("h100", "v6e1", "v5e1"):
                self.assertNotIn("High-RAM", scfg["label"])
        sp_txt = tg_bot.build_specs_text(list(cat.keys()), cat, "l4", "Ultra")
        sp_btns = " ".join(b["text"] for r in tg_bot.build_specs_markup(list(cat.keys()), cat, "l4")["inline_keyboard"] for b in r)
        for banned in ("支持部署", "仅保活", "(部署)", "(保活)"):
            self.assertNotIn(banned, sp_txt)
            self.assertNotIn(banned, sp_btns)
        self.assertIn("✅ <b>NVIDIA L4 (24GB)</b>\n", sp_txt)
        self.assertIn("▫️ <b>TPU v6e-1 (Trillium)</b>\n", sp_txt)
        self.assertIn("13.1/hr", tg_bot.format_cu_line("Pro", {"ok": True, "balance": "150", "rate": "13.1/hr"}))

        pure_prof = {"id": "pure-ka", "name": "Pure Keepalive", "deploy_script": ""}
        gen_prof = {"id": "gen-hook", "name": "Custom Task", "deploy_script": "/opt/hook.py", "compatible_specs": []}
        hooked_prof = tg_bot.load_profiles_config(fx_p3)[1]["hooked-l4"]
        for s_chk in ("l4", "t4", "v6e1", "cpu"):
            self.assertFalse(tg_bot.profile_supports_spec_deploy(pure_prof, s_chk))
            self.assertTrue(tg_bot.profile_supports_spec_deploy(gen_prof, s_chk))
        self.assertTrue(tg_bot.profile_supports_spec_deploy(hooked_prof, "l4"))
        self.assertFalse(tg_bot.profile_supports_spec_deploy(hooked_prof, "t4"))
        self.assertFalse(tg_bot.profile_supports_spec_deploy(hooked_prof, "v6e1"))

        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "bin"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            # keepalive.sh now fails loudly (not silently empty) when the shared
            # module is missing, so the fixture must ship it like a real install.
            pathlib.Path(tmpdir, "bin", "kestrel_common.py").write_bytes(
                pathlib.Path(repo_root, "bin", "kestrel_common.py").read_bytes()
            )
            custom_tok = os.path.join(tmpdir, "custom_creds", "alice_tok.json")
            os.makedirs(os.path.dirname(custom_tok), exist_ok=True)
            pathlib.Path(tmpdir, "state", "pro-slot-01", "account").write_text("old_pro\n", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "bob_ultra-slot-01.json").write_text(json.dumps({"slot": "bob_ultra-slot-01", "account": "bob_ultra", "status": "stopped"}), encoding="utf-8")
            pathlib.Path(tmpdir, "want", "gone_acct-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "dead", "gone_acct-slot-01").write_text("1", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "gone_acct-slot-01.json").write_text(json.dumps({"slot": "gone_acct-slot-01", "account": "gone_acct", "status": "dead"}), encoding="utf-8")

            cfg_1p = {"default": "pure-ka", "hardware_catalog": raw_prof["hardware_catalog"], "accounts": {
                "alice_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "alice-main", "quota_project": "proj-alice", "token_file": custom_tok}
            }, "profiles": {"pure-ka": {"name": "Pure Keepalive", "gpu": "L4"}, "gen-hook": {"name": "Custom Hook", "gpu": "T4", "deploy_script": "/opt/hook.py"}}}
            p_path = os.path.join(tmpdir, "profiles.json")
            pathlib.Path(p_path).write_text(json.dumps(cfg_1p, ensure_ascii=False), encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir), mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "get_cu_usage", side_effect=lambda a, *_: {"ok": True, "balance": "88.5", "rate": "0/hr"}) as m_cu,
            ):
                def_a, accts = tg_bot.load_accounts_config()
                self.assertEqual((def_a, list(accts.keys())), ("alice_pro", ["alice_pro"]))
                self.assertEqual(tg_bot.account_of_slot("pro-slot-01", accts), "alice_pro")
                self.assertEqual(tg_bot.account_slot_candidates("alice_pro", accts["alice_pro"])[0], "alice-main")
                st_list = tg_bot.discover_slot_states()
                self.assertEqual([(s["slot"], s["tier"]) for s in st_list], [("gone_acct-slot-01", "Custom")])
                _, prof, all_p = tg_bot.get_active_profile()
                panel = tg_bot.build_panel_text(prof)
                self.assertEqual([c.args[0] for c in m_cu.call_args_list], ["alice_pro"])
                self.assertIn("• Pro：<b>88.5 CU</b>", panel)
                self.assertNotIn("Ultra", panel)
                self.assertEqual([b["callback_data"] for r in tg_bot.build_launch_menu_markup(prof)["inline_keyboard"] for b in r], ["up", "ln_acct:alice_pro", "refresh"])
                self.assertEqual(tg_bot.start_race_task(profile=prof)["status"], "single_account")
                r1 = tg_bot.launch_slot_task("alice_pro", "l4", "deploy", profile=prof)
                self.assertEqual((r1["slot"], r1["deploy_mode"], r1["port"]), ("alice-main", "keepalive_only", 0))
                pathlib.Path(tmpdir, "want", "alice-main").write_text("", encoding="utf-8")
                r_hook = tg_bot.launch_slot_task("alice_pro", "v6e1", "deploy", profile=all_p["gen-hook"])
                self.assertEqual((r_hook["slot"], r_hook["deploy_mode"], r_hook["port"]), ("pro-slot-01", "deploy", 18090))

            with mock.patch.object(post_boot_hook, "PROFILES_PATH", p_path), mock.patch.dict(os.environ, {"COLAB_ACCOUNT": ""}, clear=False):
                self.assertEqual(post_boot_hook.parse_cli_args(["runtimes/r1"]).account, "alice_pro")
            ka_out = sp.check_output(["bash", "-c", f"KA={tmpdir!r}; eval \"$(sed -n '/^load_base_machines()/,/^discover_machines$/p' {ka_sh!r} | sed '$d')\"; eval \"$(sed -n '/^cu_balance()/,/^}}/p' {ka_sh!r})\"; discover_machines; echo M=$MACHINES A=$(acct_of pro-slot-01) TF=$(token_file_of alice_pro) CU=$(cu_balance alice_pro)"], text=True)
            self.assertIn("M=alice-main", ka_out)
            self.assertIn(f"A=alice_pro TF={custom_tok} CU=", ka_out)
            sn_pure = sp.check_output(["bash", snipe_sh, "--print-config"], env=dict(os.environ, KA_DIR=tmpdir), text=True)
            self.assertIn("ACCT=alice_pro\nTIER=Pro\nSLOT=alice-main\nSPEC_ID=l4\nSPEC_LABEL=L4\nVARIANT=VARIANT_GPU\nGPU=L4\nSHAPE=SHAPE_STANDARD\nSUPPORTS_DEPLOY=0\nDEPLOY_MODE=keepalive_only\nLOCAL_PORT=0", sn_pure)
            # M2: out-of-root absolute deploy_script (/opt/hook.py) must be rejected by snipe.sh config resolution.
            sn_hook_rc = sp.run(["bash", snipe_sh, "--print-config"], env=dict(os.environ, KA_DIR=tmpdir, COLAB_PROFILE="gen-hook", COLAB_SPEC="t4"), capture_output=True, text=True)
            self.assertNotEqual(sn_hook_rc.returncode, 0)
            self.assertIn("outside allowed roots", sn_hook_rc.stderr + sn_hook_rc.stdout)

        # (2) Single Ultra, (3) Pro + Ultra, (4) Dual Pro sharing slot_prefix + dynamic each-1 spec, (5) Empty intersection anti-dead-loop
        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            p_path = os.path.join(tmpdir, "profiles.json")
            cfg_1u = dict(raw_prof)
            cfg_1u.pop("default_account", None)
            cfg_1u["accounts"] = {"bob_ultra": {"tier": "Ultra", "quota_project": "proj-bob"}}
            pathlib.Path(p_path).write_text(json.dumps(cfg_1u, ensure_ascii=False), encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir), mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "420.0", "rate": "0/hr"}),
            ):
                def_u, accts_u = tg_bot.load_accounts_config()
                self.assertEqual((def_u, list(accts_u.keys())), ("bob_ultra", ["bob_ultra"]))
                self.assertEqual(len(tg_bot.get_account_eligible_specs("bob_ultra", accts_u["bob_ultra"], cat)), 11)
                p_txt_u = tg_bot.build_panel_text(tg_bot.get_active_profile()[1])
                self.assertIn("• Ultra：<b>420.0 CU</b>", p_txt_u)
                self.assertNotIn("• Pro：", p_txt_u)
            sn_cfg = sp.check_output(["bash", snipe_sh, "--print-config"], env=dict(os.environ, KA_DIR=tmpdir), text=True)
            self.assertIn("ACCT=bob_ultra\nTIER=Ultra\nSLOT=bob-ultra-slot-01", sn_cfg)

            cfg_pu = dict(raw_prof, default_account="pro_u", accounts={
                "pro_u": {"tier": "Pro", "quota_project": "p-pu1"},
                "ult_u": {"tier": "Ultra", "quota_project": "p-pu2"},
            })
            pathlib.Path(p_path).write_text(json.dumps(cfg_pu, ensure_ascii=False), encoding="utf-8")
            with mock.patch.object(tg_bot, "KA_DIR", tmpdir), mock.patch.object(tg_bot, "PROFILES_FILE", p_path):
                _, ac_pu = tg_bot.load_accounts_config()
                self.assertEqual(len(tg_bot.compute_visible_specs(list(ac_pu.keys()), ac_pu, cat)), 10)

            cfg_2p = dict(raw_prof, accounts={
                "pro_a": {"tier": "Pro", "slot_prefix": "pro-slot", "quota_project": "p-a"},
                "pro_b": {"tier": "Pro", "slot_prefix": "pro-slot", "quota_project": "p-b"},
            })
            pathlib.Path(p_path).write_text(json.dumps(cfg_2p, ensure_ascii=False), encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir), mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "")),
            ):
                _, ac_2p = tg_bot.load_accounts_config()
                self.assertEqual((ac_2p["pro_a"]["slot"], ac_2p["pro_b"]["slot"]), ("pro-slot-01", "pro-slot-02"))
                tg_bot.set_active_spec("v6e1")
                _, prof_2p, _ = tg_bot.get_active_profile()
                mk_2p = tg_bot.build_launch_menu_markup(prof_2p)["inline_keyboard"]
                texts_2p = [b["text"] for r in mk_2p for b in r]
                self.assertTrue(any("各启动 1 个 TPU-v6e1" in t for t in texts_2p))
                self.assertTrue(any("Pro (pro_a)" in t for t in texts_2p) and any("Pro (pro_b)" in t for t in texts_2p))
                race_2p = tg_bot.start_race_task("l4", profile=prof_2p)
                self.assertEqual((race_2p["status"], race_2p["slots"]), ("ok", ["pro-slot-01", "pro-slot-02"]))
                self.assertTrue(tg_bot.is_slot_occupied("pro-slot-01"))
                tg_bot.mark_slot_task_stopped("pro-slot-01")
                tg_bot.mark_slot_task_stopped("pro-slot-02")
                combo_2p = tg_bot.start_dual_l4_combo(profile=prof_2p, spec_id="l4")
                self.assertEqual([x[1] for x in combo_2p["plan"]], ["pro-slot-01", "pro-slot-02"])

                # Disjoint specs -> common == [] -> conflict card has ZERO ln_race buttons
                pathlib.Path(tmpdir, "state", "runtime_specs_pro_a.json").write_text(json.dumps({"fetched_at": 9999999999, "eligible_specs": ["t4"]}), encoding="utf-8")
                pathlib.Path(tmpdir, "state", "runtime_specs_pro_b.json").write_text(json.dumps({"fetched_at": 9999999999, "eligible_specs": ["v6e1"]}), encoding="utf-8")
                no_common = tg_bot.start_race_task("t4", profile=prof_2p)
                self.assertEqual(no_common["status"], "conflict_spec")
                nc_cbs = [b["callback_data"] for r in no_common["markup"]["inline_keyboard"] for b in r]
                self.assertFalse(any(cb.startswith("ln_race") for cb in nc_cbs))
                self.assertIn("ln_acct:pro_a", nc_cbs)

                # Probe 1: shared slot_prefix isolation when pro_b is online on pro-slot-02 while pro_a is idle
                for fn in os.listdir(os.path.join(tmpdir, "want")):
                    os.unlink(os.path.join(tmpdir, "want", fn))
                for fn in os.listdir(os.path.join(tmpdir, "state", "tasks")):
                    os.unlink(os.path.join(tmpdir, "state", "tasks", fn))
                tg_bot.set_active_account("pro_a")
                pathlib.Path(tmpdir, "want", "pro-slot-02").write_text("", encoding="utf-8")
                pathlib.Path(tmpdir, "bound", "pro-slot-02").write_text("runtimes/rt-prob", encoding="utf-8")
                pathlib.Path(tmpdir, "state", "tasks", "pro-slot-02.json").write_text(
                    json.dumps({"slot": "pro-slot-02", "account": "pro_b", "status": "online", "deploy_mode": "keepalive_only", "local_port": 0}),
                    encoding="utf-8",
                )
                with mock.patch.object(tg_bot, "list_account_runtimes", side_effect=lambda a, *_: (True, [{"name": "runtimes/rt-prob"}] if a == "pro_b" else [], "")), mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "90.0", "rate": "0/hr"}):
                    _, prof_a_idle, _ = tg_bot.get_active_profile()
                    self.assertFalse(tg_bot.check_account_busy(prof_a_idle)["busy"])
                    ok_ho, _, _, _ = tg_bot.execute_account_handover("pro_b")
                    self.assertTrue(ok_ho)
                    self.assertTrue(os.path.isfile(os.path.join(tmpdir, "want", "pro-slot-02")))
                    self.assertEqual(pathlib.Path(tmpdir, "bound", "pro-slot-02").read_text(encoding="utf-8").strip(), "runtimes/rt-prob")

            # Probe 3: COLAB_PROFILE=pure-ka overrides historical hooked-l4 task without inheriting deploy_script
            cfg_p3 = dict(cfg_2p)
            cfg_p3["profiles"] = dict(raw_prof["profiles"], **{"pure-ka": {"name": "Pure Keepalive", "gpu": "L4"}})
            pathlib.Path(p_path).write_text(json.dumps(cfg_p3, ensure_ascii=False), encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "profile_id": "hooked-l4", "account": "pro_a", "spec_id": "l4", "supports_deploy": True, "deploy_mode": "deploy", "deploy_script": "/opt/kestrel/examples/post_boot_hook.py", "local_port": 18090, "status": "stopped"}),
                encoding="utf-8",
            )
            sn_override = sp.check_output(["bash", snipe_sh, "--slot", "pro-slot-01", "--print-config"], env=dict(os.environ, KA_DIR=tmpdir, COLAB_PROFILE="pure-ka"), text=True)
            self.assertIn("PROFILE_ID=pure-ka", sn_override)
            self.assertIn("SUPPORTS_DEPLOY=0\nDEPLOY_MODE=keepalive_only\nLOCAL_PORT=0", sn_override)
            self.assertIn("\nDEPLOY_PY=\n", sn_override)

            # Probe 2: empty accounts ({}) graceful degradation across get_active_profile / panel / launch / help / down
            for sub_clean in ("want", "bound", "state/tasks"):
                for fn in os.listdir(os.path.join(tmpdir, sub_clean)):
                    os.unlink(os.path.join(tmpdir, sub_clean, fn))
            cfg_empty = dict(raw_prof, accounts={})
            cfg_empty.pop("default_account", None)
            pathlib.Path(p_path).write_text(json.dumps(cfg_empty, ensure_ascii=False), encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir), mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "")),
            ):
                self.assertEqual(tg_bot.load_accounts_config(), ("", {}))
                _, prof_empty, _ = tg_bot.get_active_profile()
                p_empty_txt = tg_bot.build_panel_text(prof_empty)
                self.assertIn("尚未在 <code>profiles.json</code> 配置 Colab 账号", p_empty_txt)
                self.assertIn("尚未在 <code>profiles.json</code> 配置 Colab 账号", tg_bot.build_launch_menu_text(prof_empty))
                self.assertIn("Colab 多实例控制台", tg_bot.handle_help(prof_empty))
                d_msg, d_rt, _ = tg_bot.execute_all_down(profile=prof_empty)
                self.assertEqual(d_rt, "无活跃实例")
                self.assertIn("尚未在 <code>profiles.json</code> 配置 Colab 账号", d_msg)


class KestrelOpenSourceReleaseContractTest(unittest.TestCase):
    def test_release_credential_scan_isolated_and_redacted(self) -> None:
        import subprocess as sp

        script = pathlib.Path(_REPO_ROOT, "scripts", "release-check.sh").read_text(encoding="utf-8")
        scan = script.split("# Verify no real credential tokens", 1)[1].split("\n", 1)[1].split('if [ "$CI_MODE" -eq 0 ]; then', 1)[0]
        bearer = "Bearer " + "fake_test_token_1234567890"
        oauth = "ya29." + "A" * 60
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            excluded_dirs = (
                "accounts", "state", "logs", "keys", "backups", "cache", ".venv", "venv",
                "bound", "want", "dead", "__pycache__", ".git", "node_modules", "dist", "build",
                "scripts/accounts", "tests/cache",
            )
            for directory in excluded_dirs:
                target = root / directory / "private.py"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(oauth + "\n" + bearer + "\n", encoding="utf-8")
            for name in (".env", ".env.local", ".env.example", "profiles.json", "profiles.json.old",
                         "token.json", "scripts/token.json", "scripts/tool.py.bak-123-secscan"):
                (root / name).write_text(oauth + "\n", encoding="utf-8")
            (root / "scripts" / "linked.py").symlink_to(root / "accounts" / "private.py")
            clean = sp.run(["bash", "-c", scan], cwd=tmpdir, capture_output=True, text=True, timeout=10)
            self.assertEqual(clean.returncode, 0, "excluded runtime files must not be scanned")
            self.assertFalse(clean.stderr, "excluded runtime files must produce no diagnostics")
            self.assertFalse(clean.stdout, "the scan must produce no stdout")
            for relative, secret in (("scripts/leak.sh", oauth), ("tests/leak.py", bearer),
                                     ("docs/leak.md", bearer), ("profiles.example.json", oauth)):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("# fixture\n" + secret + "\n", encoding="utf-8")
                leak = sp.run(["bash", "-c", scan], cwd=tmpdir, capture_output=True, text=True, timeout=10)
                self.assertEqual(leak.returncode, 1, "release source credential must fail the scan")
                self.assertFalse(leak.stdout, "the scan must produce no stdout")
                self.assertTrue(leak.stderr.splitlines() == ["FAIL: credential token pattern detected:", f"{relative}:2"],
                                "diagnostics must contain only the header and source location")
                self.assertFalse(secret in leak.stdout + leak.stderr, "credential must never be echoed")
                target.unlink()

    def test_cli_help_flags_and_token_print_refusal(self) -> None:
        import subprocess as sp

        help_cmds = [
            ["bash", os.path.join(_REPO_ROOT, "bin", "kestrel-login"), "--help"],
            ["bash", os.path.join(_REPO_ROOT, "bin", "mcp_acct.sh"), "--help"],
            ["bash", os.path.join(_REPO_ROOT, "install.sh"), "--help"],
            ["bash", os.path.join(_REPO_ROOT, "keepalive.sh"), "--help"],
            ["bash", os.path.join(_REPO_ROOT, "scripts", "snipe.sh"), "--help"],
            ["bash", os.path.join(_REPO_ROOT, "scripts", "release-check.sh"), "--help"],
            [sys.executable, os.path.join(_REPO_ROOT, "scripts", "tg_bot.py"), "--help"],
            [sys.executable, os.path.join(_REPO_ROOT, "scripts", "hot_swap.py"), "--help"],
            [sys.executable, os.path.join(_REPO_ROOT, "examples", "post_boot_hook.py"), "--help"],
            [sys.executable, os.path.join(_REPO_ROOT, "examples", "llama_server_hook.py"), "--help"],
            [sys.executable, os.path.join(_REPO_ROOT, "examples", "llama_swap_hook.py"), "--help"],
            [sys.executable, os.path.join(_REPO_ROOT, "bin", "colab_mcp.py"), "--help"],
            [sys.executable, os.path.join(_REPO_ROOT, "bin", "colab_token.py"), "--help"],
        ]
        for cmd in help_cmds:
            proc = sp.run(cmd, capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, f"--help failed for {cmd}: {proc.stderr or proc.stdout}")

        refuse = sp.run(
            [sys.executable, os.path.join(_REPO_ROOT, "bin", "colab_token.py")],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(refuse.returncode, 0)
        self.assertIn("refusing to print credentials", refuse.stderr)

    def test_kestrel_login_isolation_and_validation(self) -> None:
        import stat
        import subprocess as sp

        login_bin = os.path.join(_REPO_ROOT, "bin", "kestrel-login")
        for bad_id in ("", "..", "../escape", "bad/slash"):
            args = ["bash", login_bin] if not bad_id else ["bash", login_bin, bad_id]
            proc = sp.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 2)

        with tempfile.TemporaryDirectory() as tmpdir:
            env = dict(os.environ, KESTREL_HOME=tmpdir, KESTREL_LOGIN_DRY_RUN="1")
            proc = sp.run(["bash", login_bin, "primary_pro"], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            cfg_dir = os.path.join(tmpdir, "accounts", "primary_pro", ".config", "colab-cli")
            self.assertFalse(os.path.exists(cfg_dir))
            self.assertIn(f"TOKEN_FILE={cfg_dir}/token.json", proc.stdout)
            custom_tf = os.path.join(tmpdir, "vault", "custom_pro_tok.json")
            pathlib.Path(tmpdir, "profiles.json").write_text(
                json.dumps({"accounts": {"primary_pro": {"token_file": "vault/custom_pro_tok.json", "quota_project": "p1"}}}),
                encoding="utf-8",
            )
            proc_custom = sp.run(["bash", login_bin, "primary_pro"], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(proc_custom.returncode, 0, proc_custom.stderr)
            self.assertIn(f"TOKEN_FILE={custom_tf}", proc_custom.stdout)
            self.assertFalse(os.path.exists(os.path.dirname(custom_tf)))

    def test_install_sh_systemd_rendering_with_spaces_and_keepalive_once(self) -> None:
        import shutil
        import stat
        import subprocess as sp

        with tempfile.TemporaryDirectory() as base_tmp:
            spaced_ka = os.path.join(base_tmp, "kestrel space home")
            units_dir = os.path.join(base_tmp, "systemd units")
            os.makedirs(spaced_ka, exist_ok=True)
            for item in ("install.sh", "keepalive.sh", ".env.example", "profiles.example.json", "requirements.txt"):
                shutil.copy2(os.path.join(_REPO_ROOT, item), os.path.join(spaced_ka, item))
            for sub in ("bin", "scripts", "deploy"):
                shutil.copytree(os.path.join(_REPO_ROOT, sub), os.path.join(spaced_ka, sub))

            proc = sp.run(
                ["bash", os.path.join(spaced_ka, "install.sh"), "--no-venv", "--skip-pip", "--systemd", "--systemd-dir", units_dir],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(spaced_ka, ".env")).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(spaced_ka, "profiles.json")).st_mode), 0o600)
            for unit_name in ("kestrel-keepalive.service", "kestrel-bot.service", "kestrel-sniper@.service"):
                u_txt = pathlib.Path(units_dir, unit_name).read_text(encoding="utf-8")
                self.assertIn(f"WorkingDirectory={spaced_ka}\n", u_txt)
                self.assertIn(f"EnvironmentFile=-{spaced_ka}/.env\n", u_txt)
                self.assertIn(f'Environment="KESTREL_HOME={spaced_ka}"', u_txt)
                self.assertIn(f'"{spaced_ka}/', u_txt)
                self.assertNotIn("@KESTREL_", u_txt)

            once_proc = sp.run(
                ["bash", os.path.join(spaced_ka, "keepalive.sh"), "--once"],
                env=dict(os.environ, KESTREL_HOME=spaced_ka),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(once_proc.returncode, 0, once_proc.stderr or once_proc.stdout)

    @staticmethod
    def _stage_minimal_install_tree(dst_ka: str) -> None:
        import shutil

        os.makedirs(dst_ka, exist_ok=True)
        for item in ("install.sh", "keepalive.sh", ".env.example", "profiles.example.json", "requirements.txt"):
            shutil.copy2(os.path.join(_REPO_ROOT, item), os.path.join(dst_ka, item))
        for sub in ("bin", "scripts", "deploy"):
            shutil.copytree(os.path.join(_REPO_ROOT, sub), os.path.join(dst_ka, sub))

    def _verify_rendered_units_with_systemd_analyze(self, sd_bin: str, units_dir: str) -> None:
        import subprocess as sp

        unit_names = ("kestrel-keepalive.service", "kestrel-bot.service", "kestrel-sniper@.service")
        paths = [os.path.join(units_dir, u) for u in unit_names]
        help_txt = sp.run([sd_bin, "--help"], capture_output=True, text=True, timeout=10).stdout
        cmd = [sd_bin]
        for opt, flag in (("--man", "--man=no"), ("--generators", "--generators=no"), ("--recursive-errors", "--recursive-errors=no")):
            if opt in help_txt:
                cmd.append(flag)
        if "--instance" in help_txt:
            cmd.extend(["--instance=pro-slot-01", "verify", *paths])
        else:
            cmd.extend(["verify", paths[0], paths[1], f"{paths[2]}:kestrel-sniper@pro-slot-01.service"])
        res = sp.run(cmd, capture_output=True, text=True, timeout=20)
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
        markers = (units_dir, "kestrel-keepalive", "kestrel-bot", "kestrel-sniper")
        own_diags = [ln for ln in f"{res.stdout}\n{res.stderr}".splitlines() if any(m in ln for m in markers)]
        self.assertEqual(own_diags, [])

    @staticmethod
    def _libc_glob_paths(pattern: str) -> list[str] | None:
        import ctypes

        try:
            libc = ctypes.CDLL("libc.so.6")
        except OSError:
            return None
        if not hasattr(libc, "glob") or not hasattr(libc, "globfree"):
            return None

        class _GlobT(ctypes.Structure):
            _fields_ = [
                ("gl_pathc", ctypes.c_size_t),
                ("gl_pathv", ctypes.POINTER(ctypes.c_char_p)),
                ("gl_offs", ctypes.c_size_t),
                ("_pad", ctypes.c_void_p * 16),
            ]

        g = _GlobT()
        libc.glob.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(_GlobT)]
        libc.glob.restype = ctypes.c_int
        libc.globfree.argtypes = [ctypes.POINTER(_GlobT)]
        libc.globfree.restype = None
        rc = libc.glob(pattern.encode("utf-8"), 0, None, ctypes.byref(g))
        try:
            return [g.gl_pathv[i].decode("utf-8") for i in range(g.gl_pathc)] if rc == 0 else []
        finally:
            libc.globfree(ctypes.byref(g))

    def _assert_rendered_torture_units(self, u_dir: str, torture_ka: str, scope: str, cur_user: str) -> None:
        import re
        import stat

        unit_names = ("kestrel-keepalive.service", "kestrel-bot.service", "kestrel-sniper@.service")
        exp_path = torture_ka.replace("%", "%%")
        exp_envf = re.sub(r"([\\*?\[])", r"\\\1", torture_ka).replace("%", "%%")
        exp_env = torture_ka.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
        exp_arg = exp_env.replace("$", "$$")
        for uname in unit_names:
            up = os.path.join(u_dir, uname)
            self.assertEqual(stat.S_IMODE(os.stat(up).st_mode), 0o644)
            txt = pathlib.Path(up).read_text(encoding="utf-8")
            self.assertIn(f"WorkingDirectory={exp_path}\n", txt)
            self.assertIn(f"EnvironmentFile=-{exp_envf}/.env\n", txt)
            self.assertIn(f'Environment="KESTREL_HOME={exp_env}"\n', txt)
            self.assertNotIn("@KESTREL_", txt)
            self.assertEqual(f"User={cur_user}\n" in txt, scope == "system")
        bot_txt = pathlib.Path(u_dir, unit_names[1]).read_text(encoding="utf-8")
        envf_pat = next(ln[len("EnvironmentFile=-") :] for ln in bot_txt.splitlines() if ln.startswith("EnvironmentFile=-")).replace("%%", "%")
        glob_hits = self._libc_glob_paths(envf_pat)
        if glob_hits is not None:
            self.assertEqual(glob_hits, [os.path.join(torture_ka, ".env")])
        if scope == "user":
            self.assertIn(f'"{exp_arg}/.venv/bin/python"', bot_txt)
        self.assertIn(f'"{exp_arg}/keepalive.sh"', pathlib.Path(u_dir, unit_names[0]).read_text(encoding="utf-8"))
        self.assertIn(f'"{exp_arg}/scripts/tg_bot.py"', bot_txt)
        self.assertIn(f'"{exp_arg}/scripts/snipe.sh" --slot %i', pathlib.Path(u_dir, unit_names[2]).read_text(encoding="utf-8"))

    def _assert_install_sh_rejects_inputs(self, torture_ka: str, base_tmp: str, user_units: str) -> None:
        import subprocess as sp

        for idx, bad_ka in enumerate((os.path.join(base_tmp, "bad\ninject", "ka"), os.path.join(base_tmp, "bad_trail\\"))):
            self._stage_minimal_install_tree(bad_ka)
            bad_units = os.path.join(base_tmp, f"bad_units_{idx}")
            bad_proc = sp.run(
                ["bash", os.path.join(bad_ka, "install.sh"), "--no-venv", "--skip-pip", "--systemd-user", "--systemd-dir", bad_units],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(bad_proc.returncode, 2, bad_proc.stderr or bad_proc.stdout)
            self.assertIn("ERROR:", bad_proc.stderr)
            self.assertFalse(os.path.exists(os.path.join(bad_units, "kestrel-bot.service")))
        for bad_user in ("alíce", ""):
            u_proc = sp.run(
                ["bash", os.path.join(torture_ka, "install.sh"), "--no-venv", "--skip-pip", "--systemd-user", "--systemd-dir", user_units, "--service-user", bad_user],
                env=dict(os.environ, LC_ALL="en_US.UTF-8"),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(u_proc.returncode, 2, u_proc.stderr or u_proc.stdout)
            self.assertIn("ERROR:", u_proc.stderr)

    def test_systemd_unit_special_char_escaping_umask_0077_analyze_verify_and_guard(self) -> None:
        import pwd
        import shutil
        import subprocess as sp

        try:
            raw_user = pwd.getpwuid(os.geteuid()).pw_name
        except KeyError:
            raw_user = "root"
        cur_user = "root" if raw_user in ("nobody", "nfsnobody") else raw_user
        sd_bin = shutil.which("systemd-analyze")

        with tempfile.TemporaryDirectory() as base_tmp:
            torture_ka = os.path.join(base_tmp, 'ka space "dq" \\bs [1] %i %z $dollar')
            for decoy_leaf in ('ka space "dq" \\bs 1 %i %z $dollar', 'ka space "dq" bs 1 %i %z $dollar'):
                decoy_ka = os.path.join(base_tmp, decoy_leaf)
                os.makedirs(decoy_ka, exist_ok=True)
                pathlib.Path(decoy_ka, ".env").write_text("DECOY=1\n", encoding="utf-8")
            self._stage_minimal_install_tree(torture_ka)
            os.makedirs(os.path.join(torture_ka, ".venv", "bin"), exist_ok=True)
            os.symlink(sys.executable, os.path.join(torture_ka, ".venv", "bin", "python"))
            sys_units = os.path.join(base_tmp, "sys_units")
            user_units = os.path.join(base_tmp, "user_units")
            pk_dir = os.path.join(base_tmp, "polkit_d")

            for scope, u_dir, extra_args in (
                ("system", sys_units, ["--no-venv", "--systemd", "--service-user", cur_user, "--polkit-dir", pk_dir]),
                ("user", user_units, ["--systemd-user"]),
            ):
                proc = sp.run(
                    [
                        "bash",
                        "-c",
                        'umask 0077; exec bash "$1" "${@:2}"',
                        "_",
                        os.path.join(torture_ka, "install.sh"),
                        "--skip-pip",
                        "--systemd-dir",
                        u_dir,
                        *extra_args,
                    ],
                    env=dict(os.environ, KESTREL_ASSUME_UID="0", KESTREL_ASSUME_USER=cur_user),
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                self.assertEqual([n for n in os.listdir(u_dir) if n.startswith(".kestrel-unit-")], [])
                if sd_bin:
                    self._verify_rendered_units_with_systemd_analyze(sd_bin, u_dir)
                self._assert_rendered_torture_units(u_dir, torture_ka, scope, cur_user)

            self._assert_install_sh_rejects_inputs(torture_ka, base_tmp, user_units)

    def test_non_systemd_local_pid_fallback_and_specs_command_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p_path = _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "scripts"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            fake_snipe = os.path.join(tmpdir, "scripts", "snipe.sh")
            pathlib.Path(fake_snipe).write_text("#!/bin/bash\nsleep 30\n", encoding="utf-8")
            os.chmod(fake_snipe, 0o755)

            def fake_run_cmd(cmd: list[str], env=None, timeout: int = 30) -> tuple[int, str]:
                _ = (env, timeout)
                norm = [cmd[0], *[c for c in cmd[1:] if c not in ("--user", "--no-ask-password")]] if cmd else []
                if norm[:2] == ["systemctl", "start"]:
                    return 5, f"Failed to start {norm[2]}: Unit {norm[2]} not found."
                if norm[:2] == ["systemctl", "stop"]:
                    return 5, f"Unit {norm[2]} not loaded."
                if norm[:2] == ["systemctl", "is-active"]:
                    return 1, "System has not been booted with systemd as init system (PID 1)."
                if norm[:2] == ["systemctl", "is-enabled"]:
                    return 1, "not-found"
                return 0, ""

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "SNIPE_SCRIPT", fake_snipe),
                mock.patch.object(tg_bot, "run_cmd", side_effect=fake_run_cmd),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
                mock.patch.object(tg_bot, "send_message") as m_send,
            ):
                _, prof, _ = tg_bot.get_active_profile()
                res = tg_bot.launch_slot_task("primary_pro", "l4", "keepalive_only", profile=prof)
                self.assertTrue(res["ok"], res)
                slot = str(res["slot"])
                pid_file = os.path.join(tmpdir, "state", slot, "sniper.pid")
                self.assertTrue(os.path.isfile(pid_file))
                self.assertEqual(tg_bot.systemctl_is_active(tg_bot.sniper_unit_for_slot(slot)), "active")
                stop_err = tg_bot._stop_systemd_unit(tg_bot.sniper_unit_for_slot(slot))
                self.assertEqual(stop_err, "")
                self.assertFalse(os.path.exists(pid_file))

                # Tight 30-round pre-execve race stress test: Popen CLOEXEC barrier guarantees immediate active cmdline, zero zombies, zero ResourceWarnings
                import gc
                import threading
                import time

                unit_name = tg_bot.sniper_unit_for_slot(slot)
                stop_contend = threading.Event()
                contend_errs: list[Exception] = []

                def _contend_reader() -> None:
                    while not stop_contend.is_set():
                        try:
                            st = tg_bot.systemctl_is_active(unit_name)
                            if st not in ("active", "not-found"):
                                contend_errs.append(AssertionError(f"unexpected state: {st}"))
                        except Exception as exc:  # pragma: no cover
                            contend_errs.append(exc)
                        time.sleep(0.001)

                readers = [threading.Thread(target=_contend_reader, daemon=True) for _ in range(2)]
                for rth in readers:
                    rth.start()
                try:
                    for _ in range(30):
                        ok_s, err_s = tg_bot._start_local_sniper_fallback(slot)
                        self.assertTrue(ok_s, err_s)
                        self.assertEqual(tg_bot.systemctl_is_active(unit_name), "active")
                        self.assertTrue(os.path.isfile(pid_file))
                        cur_pid = int(pathlib.Path(pid_file).read_text(encoding="utf-8").strip())
                        self.assertEqual(os.getpgid(cur_pid), cur_pid)
                        self.assertTrue(tg_bot._is_verified_sniper_pid(cur_pid, slot))
                        self.assertFalse(tg_bot._is_verified_sniper_pid(cur_pid, "pro-slot-99"))
                        self.assertTrue(tg_bot._stop_local_sniper_fallback(slot))
                        self.assertFalse(os.path.exists(pid_file))
                        self.assertEqual(tg_bot.systemctl_is_active(unit_name), "not-found")
                        with self.assertRaises(ProcessLookupError):
                            os.kill(cur_pid, 0)
                    gc.collect()
                finally:
                    stop_contend.set()
                    for rth in readers:
                        rth.join(timeout=3)
                self.assertEqual(contend_errs, [])

                # Stubborn trap '' TERM grandchild must trigger PGID SIGKILL escalation with zero surviving PGID members
                stubborn_ready = os.path.join(tmpdir, "stubborn.ready")
                stubborn_tmp = os.path.join(tmpdir, "stubborn.ready.tmp")
                pathlib.Path(fake_snipe).write_text(
                    f"#!/bin/bash\ntrap '' TERM\nsleep 30 &\nprintf '%s\\n' \"$!\" > {stubborn_tmp!r} && mv -f {stubborn_tmp!r} {stubborn_ready!r}\nwait\n",
                    encoding="utf-8",
                )
                ok_st, err_st = tg_bot._start_local_sniper_fallback(slot)
                self.assertTrue(ok_st, err_st)
                try:
                    st_pid = int(pathlib.Path(pid_file).read_text(encoding="utf-8").strip())
                    st_pgid = os.getpgid(st_pid)
                    self.assertEqual(st_pgid, st_pid)
                    for _ in range(100):
                        if os.path.isfile(stubborn_ready) and pathlib.Path(stubborn_ready).read_text(encoding="utf-8").strip():
                            break
                        time.sleep(0.02)
                    self.assertTrue(os.path.isfile(stubborn_ready))
                    gchild_pid = int(pathlib.Path(stubborn_ready).read_text(encoding="utf-8").strip())
                    self.assertTrue(tg_bot._stop_local_sniper_fallback(slot))
                finally:
                    tg_bot._stop_local_sniper_fallback(slot)
                self.assertFalse(os.path.exists(pid_file))
                with self.assertRaises(ProcessLookupError):
                    os.killpg(st_pgid, 0)
                with self.assertRaises(ProcessLookupError):
                    os.kill(gchild_pid, 0)
                gc.collect()

                self.assertIs(tg_bot._get_sniper_slot_lock(slot), tg_bot._get_sniper_slot_lock(slot))
                self.assertIsNot(tg_bot._get_sniper_slot_lock(slot), tg_bot._get_sniper_slot_lock("pro-slot-02"))

                tg_bot.handle_text_action("/specs", "tok", "123")
                self.assertTrue(m_send.called)

    def test_colab_mcp_sse_stream_reattach_and_post_boot_hook_main(self) -> None:
        import colab_mcp
        import post_boot_hook
        import requests

        with mock.patch("colab_token.headers", return_value={"Authorization": "Bearer fake", "x-goog-user-project": "proj-1"}):
            client = colab_mcp.ColabMCP(timeout=5.0, retry_base_delay=0.01)

        sse_lines = [
            b": heartbeat",
            b"event: message",
            b'data: {"jsonrpc":"2.0","method":"notifications/progress"}',
            b"",
            b'data: {"jsonrpc":"2.0","id":999,"result":{"structuredContent":{"stdout":"wrong-id\\n"}}}',
            b"",
            b'data: {"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"stdout":"hello \xe4\xb8\x96\xe7\x95\x8c\\n"}}}',
            b"",
        ]
        sse_resp = mock.MagicMock()
        sse_resp.__enter__.return_value = sse_resp
        sse_resp.status_code = 200
        sse_resp.headers = {"content-type": "text/event-stream"}
        sse_resp.iter_lines.return_value = sse_lines
        attempts = {"n": 0}

        def fake_post(*_a, **_kw):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise requests.exceptions.ReadTimeout("stream dropped")
            return sse_resp

        client.session.post = fake_post  # type: ignore[method-assign]
        out = client.call_reattaching("execute_code", {"session": "s", "code": "print('hello')", "executionId": "e1"}, attempts=3)
        client.close()
        self.assertEqual(out, {"stdout": "hello 世界\n"})
        self.assertEqual(attempts["n"], 2)

        with tempfile.TemporaryDirectory() as tmpdir:
            p_path = _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            log_p = os.path.join(tmpdir, "hook.log")
            fake_mcp_inst = mock.Mock()
            fake_mcp_inst.call.side_effect = [
                {"sessions": []},
                {"name": "runtimes/rt-hook/sessions/kestrel-hook"},
            ]
            fake_mcp_inst.call_reattaching.return_value = {"stdout": "KESTREL_HOOK_OK gpu=L4\n", "executionError": None}
            with (
                mock.patch.object(post_boot_hook, "PROFILES_PATH", p_path),
                mock.patch("colab_mcp.ColabMCP", return_value=fake_mcp_inst),
            ):
                rc = post_boot_hook.main(["runtimes/rt-hook", "--account", "primary_pro", "--slot", "pro-slot-01", "--local-port", "18090", "--log-file", log_p])
            self.assertEqual(rc, 0)
            call_args = fake_mcp_inst.call_reattaching.call_args.args
            self.assertEqual(call_args[0], "execute_code")
            self.assertEqual(call_args[1]["session"], "runtimes/rt-hook/sessions/kestrel-hook")
            self.assertTrue(call_args[1]["executionId"])
            self.assertIn("STAGE=ready", pathlib.Path(log_p).read_text(encoding="utf-8"))

    def test_account_file_keyring_persists_0600_token_and_login_oauth_bridge(self) -> None:
        import importlib
        import stat
        import subprocess as sp
        import types

        try:
            import keyring as real_kr  # type: ignore[import-not-found]
            has_real_kr = True
            _ = real_kr
        except ModuleNotFoundError:
            has_real_kr = False

        with tempfile.TemporaryDirectory() as tmpdir:
            tok_target = os.path.join(tmpdir, "accounts", "primary_pro", ".config", "colab-cli", "token.json")
            sample_payload = json.dumps({"refresh_token": "rt-demo", "scopes": ["https://www.googleapis.com/auth/colaboratory"]})

            if has_real_kr:
                import keyring  # type: ignore[import-not-found]
                import colab_keyring

                prev_kr = keyring.get_keyring()
                try:
                    with mock.patch.dict(os.environ, {"COLAB_CLI_TOKEN": tok_target}, clear=False):
                        keyring.set_keyring(colab_keyring.AccountFileKeyring())
                        keyring.set_password("google-colab-cli", "oauth_token", sample_payload)
                        self.assertEqual(keyring.get_password("google-colab-cli", "oauth_token"), sample_payload)
                        self.assertTrue(os.path.isfile(tok_target))
                        self.assertEqual(stat.S_IMODE(os.stat(tok_target).st_mode), 0o600)
                        keyring.delete_password("google-colab-cli", "oauth_token")
                        self.assertIsNone(keyring.get_password("google-colab-cli", "oauth_token"))
                finally:
                    keyring.set_keyring(prev_kr)
            else:
                kr_mod = types.ModuleType("keyring")
                kr_be_mod = types.ModuleType("keyring.backend")

                class _BaseBackend:
                    priority = 1

                kr_be_mod.KeyringBackend = _BaseBackend  # type: ignore[attr-defined]
                kr_mod.backend = kr_be_mod  # type: ignore[attr-defined]

                def _load_active_backend():
                    spec = os.environ["PYTHON_KEYRING_BACKEND"]
                    mod_name, cls_name = spec.rsplit(".", 1)
                    mod = importlib.import_module(mod_name)
                    return getattr(mod, cls_name)()

                def _set_pw(svc: str, usr: str, val: str) -> None:
                    _load_active_backend().set_password(svc, usr, val)

                def _get_pw(svc: str, usr: str) -> str | None:
                    return _load_active_backend().get_password(svc, usr)

                def _del_pw(svc: str, usr: str) -> None:
                    _load_active_backend().delete_password(svc, usr)

                setattr(kr_mod, "set_password", _set_pw)
                setattr(kr_mod, "get_password", _get_pw)
                setattr(kr_mod, "delete_password", _del_pw)

                sys.modules.pop("colab_keyring", None)
                with (
                    mock.patch.dict(sys.modules, {"keyring": kr_mod, "keyring.backend": kr_be_mod}),
                    mock.patch.dict(
                        os.environ,
                        {
                            "PYTHON_KEYRING_BACKEND": "colab_keyring.AccountFileKeyring",
                            "COLAB_CLI_TOKEN": "",
                            "COLAB_TOKEN_FILE": "",
                            "XDG_CONFIG_HOME": os.path.join(tmpdir, "accounts", "primary_pro", ".config"),
                        },
                        clear=False,
                    ),
                ):
                    import keyring  # type: ignore[import-not-found]

                    keyring.set_password("google-colab-cli", "oauth_token", sample_payload)
                    self.assertTrue(os.path.isfile(tok_target))
                    self.assertEqual(stat.S_IMODE(os.stat(tok_target).st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(tok_target)).st_mode), 0o700)
                    self.assertEqual(keyring.get_password("google-colab-cli", "oauth_token"), sample_payload)
                    keyring.delete_password("google-colab-cli", "oauth_token")
                    self.assertIsNone(keyring.get_password("google-colab-cli", "oauth_token"))

            # Verify kestrel-login bridges $HOME/.colab-cli-oauth-config.json & forwards extra args & sets keyring env
            caller_home = os.path.join(tmpdir, "caller_home")
            os.makedirs(caller_home, exist_ok=True)
            oauth_cfg = os.path.join(caller_home, ".colab-cli-oauth-config.json")
            pathlib.Path(oauth_cfg).write_text('{"installed":{"client_id":"demo"}}', encoding="utf-8")
            fake_colab = os.path.join(tmpdir, "fake_colab.sh")
            cap_env = os.path.join(tmpdir, "login_cap.json")
            pathlib.Path(fake_colab).write_text(
                "#!/bin/bash\n"
                "python3 - \"$@\" <<'PY'\n"
                "import json, os, pathlib, stat, sys\n"
                "sc_oauth = os.path.join(os.environ.get('HOME', ''), '.colab-cli-oauth-config.json')\n"
                f"pathlib.Path({cap_env!r}).write_text(json.dumps({{\n"
                "  'argv': sys.argv[1:],\n"
                "  'backend': os.environ.get('PYTHON_KEYRING_BACKEND', ''),\n"
                "  'pythonpath': os.environ.get('PYTHONPATH', ''),\n"
                "  'tok': os.environ.get('COLAB_CLI_TOKEN', ''),\n"
                "  'home': os.environ.get('HOME', ''),\n"
                "  'xdg_data': os.environ.get('XDG_DATA_HOME', ''),\n"
                "  'oauth_exists': os.path.isfile(sc_oauth),\n"
                "  'oauth_mode': stat.S_IMODE(os.stat(sc_oauth).st_mode) if os.path.isfile(sc_oauth) else 0,\n"
                "}), encoding='utf-8')\n"
                "PY\n",
                encoding="utf-8",
            )
            os.chmod(fake_colab, 0o755)
            login_proc = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "bin", "kestrel-login"), "primary_pro", "--no-browser"],
                env=dict(os.environ, HOME=caller_home, KESTREL_HOME=tmpdir, KESTREL_COLAB_BIN=fake_colab),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(login_proc.returncode, 0, login_proc.stderr)
            bridged = os.path.join(tmpdir, "accounts", "primary_pro", ".colab-cli-oauth-config.json")
            self.assertTrue(os.path.isfile(bridged))
            self.assertEqual(stat.S_IMODE(os.stat(bridged).st_mode), 0o600)
            captured = json.loads(pathlib.Path(cap_env).read_text(encoding="utf-8"))
            self.assertEqual(captured["argv"], ["--auth", "oauth2", "sessions", "--no-browser"])
            self.assertEqual(captured["backend"], "colab_keyring.AccountFileKeyring")
            self.assertIn(os.path.join(_REPO_ROOT, "bin"), captured["pythonpath"])
            self.assertEqual(captured["tok"], tok_target)
            self.assertIn(".cli-home-", os.path.basename(captured["home"]))
            self.assertNotEqual(os.path.realpath(captured["home"]), os.path.realpath(os.path.join(tmpdir, "accounts", "primary_pro")))
            self.assertTrue(captured["oauth_exists"])
            self.assertEqual(captured["oauth_mode"], 0o600)
            self.assertTrue(captured["xdg_data"].startswith(captured["home"]))
            self.assertFalse(os.path.exists(captured["home"]))

            # Verify tg_bot.get_cu_usage injects AccountFileKeyring + scratch HOME + canonical COLAB_CLI_TOKEN
            seen_env: dict[str, str] = {}

            def _capture_cu_cmd(cmd, env=None, timeout=25):
                if env:
                    seen_env.update(env)
                return 0, "Current balance: 99.5\nUsage rate: 0.00/hr\nActive assignments: 0\n"

            p_path = _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "run_cmd", side_effect=_capture_cu_cmd),
            ):
                cu_res = tg_bot.get_cu_usage("primary_pro")
            self.assertTrue(cu_res["ok"])
            self.assertEqual(seen_env.get("PYTHON_KEYRING_BACKEND"), "colab_keyring.AccountFileKeyring")
            self.assertEqual(seen_env.get("COLAB_CLI_TOKEN"), os.path.realpath(tok_target))
            self.assertIn(".cli-home-", os.path.basename(seen_env.get("HOME", "")))
            self.assertIn(os.path.join(_REPO_ROOT, "bin"), seen_env.get("PYTHONPATH", ""))

    def test_colab_cli_08x_legacy_self_delete_07x_sync_and_uid_isolation(self) -> None:
        import importlib.util
        import stat
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmpdir:
            base_env = dict(os.environ, KESTREL_HOME=tmpdir, KA_DIR=tmpdir)
            if importlib.util.find_spec("keyring") is None:
                shim_site = os.path.join(tmpdir, "shim_site")
                kr_pkg = os.path.join(shim_site, "keyring")
                os.makedirs(kr_pkg, exist_ok=True)
                pathlib.Path(kr_pkg, "backend.py").write_text(
                    "class KeyringBackend:\n    priority = 1\n",
                    encoding="utf-8",
                )
                pathlib.Path(kr_pkg, "__init__.py").write_text(
                    "import importlib, os\n"
                    "def _be():\n"
                    "    m, c = os.environ['PYTHON_KEYRING_BACKEND'].rsplit('.', 1)\n"
                    "    return getattr(importlib.import_module(m), c)()\n"
                    "def set_password(s, u, v):\n"
                    "    _be().set_password(s, u, v)\n"
                    "def get_password(s, u):\n"
                    "    return _be().get_password(s, u)\n"
                    "def delete_password(s, u):\n"
                    "    _be().delete_password(s, u)\n",
                    encoding="utf-8",
                )
                cur_pp = base_env.get("PYTHONPATH", "").strip()
                base_env["PYTHONPATH"] = f"{shim_site}:{cur_pp}" if cur_pp else shim_site

            caller_home = os.path.join(tmpdir, "caller_home")
            os.makedirs(caller_home, exist_ok=True)
            pathlib.Path(caller_home, ".colab-cli-oauth-config.json").write_text(
                '{"installed":{"client_id":"oauth-08x"}}',
                encoding="utf-8",
            )
            base_env["HOME"] = caller_home

            # Simulate google-colab-cli 0.8.x: writes/reads keyring and immediately unlinks ~/.config/colab-cli/token.json
            fake_08x = os.path.join(tmpdir, "fake_colab_08x.py")
            pathlib.Path(fake_08x).write_text(
                f"#!{sys.executable}\n"
                "import json, os, pathlib, sys\n"
                "import keyring\n"
                "legacy = os.path.expanduser('~/.config/colab-cli/token.json')\n"
                "cfg_dir = os.path.dirname(legacy)\n"
                "os.makedirs(cfg_dir, exist_ok=True)\n"
                "pathlib.Path(cfg_dir, 'settings.json').write_text('{\"uid_home\":' + json.dumps(os.path.expanduser('~')) + '}', encoding='utf-8')\n"
                "if 'sessions' in sys.argv:\n"
                "    assert os.path.isfile(os.path.expanduser('~/.colab-cli-oauth-config.json')), 'missing oauth cfg in scratch HOME'\n"
                "    keyring.set_password('colab-cli', 'oauth_token', json.dumps({'refresh_token': 'rt-08x-live'}))\n"
                "    if os.path.exists(legacy):\n"
                "        os.remove(legacy)\n"
                "    sys.exit(0)\n"
                "if 'usage' in sys.argv:\n"
                "    raw = keyring.get_password('colab-cli', 'oauth_token')\n"
                "    if os.path.exists(legacy):\n"
                "        os.remove(legacy)\n"
                "    if not raw or 'rt-08x-live' not in raw:\n"
                "        sys.stderr.write('missing keyring token\\n')\n"
                "        sys.exit(1)\n"
                "    print('Subscription tier: Colab Pro\\nCurrent balance: 88.40 compute units\\nUsage rate: 0.00/hr\\nActive assignments: 0')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            os.chmod(fake_08x, 0o755)
            base_env["KESTREL_COLAB_BIN"] = fake_08x

            # 1) kestrel-login with 0.8.x self-delete MUST preserve canonical token.json (0600)
            login_res = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "bin", "kestrel-login"), "primary_pro", "--no-browser"],
                env=base_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(login_res.returncode, 0, login_res.stderr or login_res.stdout)
            canon_tok = os.path.join(tmpdir, "accounts", "primary_pro", ".config", "colab-cli", "token.json")
            self.assertTrue(os.path.isfile(canon_tok))
            self.assertEqual(stat.S_IMODE(os.stat(canon_tok).st_mode), 0o600)
            self.assertIn("rt-08x-live", pathlib.Path(canon_tok).read_text(encoding="utf-8"))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "accounts", "primary_pro", ".config", "colab-cli", "settings.json")))

            # 2) Multi-UID isolation (.cli-home-0 vs .cli-home-1000) + repeated 0.8.x _remove_legacy_token() on read
            kr_cli = os.path.join(_REPO_ROOT, "bin", "colab_keyring.py")
            for sim_uid in ("0", "1000"):
                u_res = sp.run(
                    [sys.executable, kr_cli, "exec", "--uid", sim_uid, tmpdir, "primary_pro", fake_08x, "usage"],
                    env=base_env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(u_res.returncode, 0, u_res.stderr or u_res.stdout)
                self.assertIn("88.40", u_res.stdout)
                leftover_scratches = [
                    fn for fn in os.listdir(os.path.join(tmpdir, "accounts", "primary_pro")) if fn.startswith(".cli-home-")
                ]
                self.assertEqual(leftover_scratches, [])
                self.assertTrue(os.path.isfile(canon_tok))
                self.assertEqual(stat.S_IMODE(os.stat(canon_tok).st_mode), 0o600)

            # 3) tg_bot.get_cu_usage end-to-end against 0.8.x subprocess
            p_path = _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            with (
                mock.patch.dict(os.environ, base_env, clear=False),
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "COLAB_BIN", fake_08x),
            ):
                cu_live = tg_bot.get_cu_usage("primary_pro")
            self.assertTrue(cu_live["ok"], str(cu_live))
            self.assertEqual(cu_live["balance"], "88.40")
            self.assertTrue(os.path.isfile(canon_tok))

            # 4) Backward compatibility with 0.7.x (writes only to ~/.config/colab-cli/token.json without keyring)
            fake_07x = os.path.join(tmpdir, "fake_colab_07x.py")
            pathlib.Path(fake_07x).write_text(
                f"#!{sys.executable}\n"
                "import os, pathlib\n"
                "legacy = pathlib.Path(os.path.expanduser('~/.config/colab-cli/token.json'))\n"
                "legacy.parent.mkdir(parents=True, exist_ok=True)\n"
                "legacy.write_text('{\"refresh_token\":\"rt-07x-file\"}', encoding='utf-8')\n",
                encoding="utf-8",
            )
            os.chmod(fake_07x, 0o755)
            env_07x = dict(base_env, KESTREL_COLAB_BIN=fake_07x)
            res_07x = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "bin", "kestrel-login"), "legacy_pro"],
                env=env_07x,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res_07x.returncode, 0, res_07x.stderr or res_07x.stdout)
            canon_07x = os.path.join(tmpdir, "accounts", "legacy_pro", ".config", "colab-cli", "token.json")
            self.assertTrue(os.path.isfile(canon_07x))
            self.assertEqual(stat.S_IMODE(os.stat(canon_07x).st_mode), 0o600)
            self.assertIn("rt-07x-file", pathlib.Path(canon_07x).read_text(encoding="utf-8"))

    def test_minimal_readme_profiles_json_without_profiles_dict_and_11_spec_snipe_fallback(self) -> None:
        import subprocess as sp

        minimal_cfg = {
            "default_account": "primary_pro",
            "default_spec": "l4",
            "accounts": {
                "primary_pro": {
                    "tier": "Pro",
                    "slot_prefix": "pro-slot",
                    "slot": "pro-slot-01",
                    "quota_project": "your-gcp-project-id",
                    "max_slots": 4,
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            p_path = os.path.join(tmpdir, "profiles.json")
            pathlib.Path(p_path).write_text(json.dumps(minimal_cfg, ensure_ascii=False), encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "100.0", "rate": "0.00/hr"}),
            ):
                def_id, profs = tg_bot.load_profiles_config()
                self.assertEqual(def_id, "keepalive-only")
                self.assertEqual(profs["keepalive-only"]["deploy_script"], "")
                _, active_prof, _ = tg_bot.get_active_profile()
                panel_txt = tg_bot.build_panel_text(active_prof)
                self.assertIn("Kestrel · Colab 算力控制台", panel_txt)

            snipe_sh = os.path.join(_REPO_ROOT, "scripts", "snipe.sh")
            for spec_id, exp_var, exp_gpu, exp_shp in (
                ("v6e1", "VARIANT_TPU", "V6E1", "SHAPE_STANDARD"),
                ("t4-hm", "VARIANT_GPU", "T4", "SHAPE_HIGHMEM"),
                ("cpu", "VARIANT_CPU", "NONE", "SHAPE_STANDARD"),
                ("h100", "VARIANT_GPU", "H100", "SHAPE_STANDARD"),
            ):
                out = sp.check_output(
                    ["bash", snipe_sh, "--print-config"],
                    env=dict(os.environ, KESTREL_HOME=tmpdir, KA_DIR=tmpdir, COLAB_SPEC=spec_id),
                    text=True,
                )
                kv = dict(ln.split("=", 1) for ln in out.strip().splitlines() if "=" in ln)
                self.assertEqual(kv["PROFILE_ID"], "keepalive-only")
                self.assertEqual((kv["SPEC_ID"], kv["VARIANT"], kv["GPU"], kv["SHAPE"]), (spec_id, exp_var, exp_gpu, exp_shp))
                self.assertEqual((kv["DEPLOY_MODE"], kv["LOCAL_PORT"]), ("keepalive_only", "0"))

    def test_free_tier_and_zero_burn_rate_exempt_from_low_cu_stop_and_dotenv_foreground(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            # Configure .env with KESTREL_CU_MIN=15 (not exported in os.environ)
            pathlib.Path(tmpdir, ".env").write_text("KESTREL_CU_MIN=15\nKESTREL_INTERVAL=120\n", encoding="utf-8")

            accts_cfg = {
                "default_account": "free_acct",
                "accounts": {
                    "free_acct": {"tier": "Free", "slot": "free-slot-01", "quota_project": "p-free"},
                    "pro_zero": {"tier": "Pro", "slot": "proz-slot-01", "quota_project": "p-proz"},
                    "pro_idle_zero": {"tier": "Pro", "slot": "proi-slot-01", "quota_project": "p-proi"},
                    "pro_paid": {"tier": "Pro", "slot": "prop-slot-01", "quota_project": "p-prop"},
                },
            }
            pathlib.Path(tmpdir, "profiles.json").write_text(json.dumps(accts_cfg), encoding="utf-8")

            for acct, sl, rt in (
                ("free_acct", "free-slot-01", "runtimes/rt-free-t4"),
                ("pro_zero", "proz-slot-01", "runtimes/rt-pro-free-quota"),
                ("pro_idle_zero", "proi-slot-01", "runtimes/rt-pro-stale"),
                ("pro_paid", "prop-slot-01", "runtimes/rt-pro-paid-l4"),
            ):
                tok_p = os.path.join(tmpdir, "accounts", acct, ".config", "colab-cli", "token.json")
                os.makedirs(os.path.dirname(tok_p), exist_ok=True)
                pathlib.Path(tok_p).write_text("{}", encoding="utf-8")
                os.makedirs(os.path.join(tmpdir, "state", sl), exist_ok=True)
                pathlib.Path(tmpdir, "state", sl, "account").write_text(acct + "\n", encoding="utf-8")
                pathlib.Path(tmpdir, "state", sl, "mcp_session").write_text(f"{rt}/sessions/{sl}\n", encoding="utf-8")
                pathlib.Path(tmpdir, "want", sl).write_text("", encoding="utf-8")
                pathlib.Path(tmpdir, "bound", sl).write_text(rt + "\n", encoding="utf-8")

            fake_colab = os.path.join(tmpdir, "fake_colab_usage.sh")
            pathlib.Path(fake_colab).write_text(
                "#!/bin/bash\n"
                'if [[ "$COLAB_CLI_TOKEN" == *"/free_acct/"* ]]; then\n'
                '  printf "Subscription tier: Free\\nCurrent balance: 0.00 compute units\\nUsage rate: 0.00/hr\\nActive assignments: 0\\n"\n'
                'elif [[ "$COLAB_CLI_TOKEN" == *"/pro_zero/"* ]]; then\n'
                '  printf "Subscription tier: Colab Pro\\nCurrent balance: 0.00 compute units\\nUsage rate: 0.00/hr\\nActive assignments: 1\\n"\n'
                'elif [[ "$COLAB_CLI_TOKEN" == *"/pro_idle_zero/"* ]]; then\n'
                '  printf "Subscription tier: Colab Pro\\nCurrent balance: 3.20 compute units\\nUsage rate: 0.00/hr\\nActive assignments: 0\\n"\n'
                'else\n'
                '  printf "Subscription tier: Colab Pro\\nCurrent balance: 10.00 compute units\\nUsage rate: 12.50/hr\\nActive assignments: 1\\n"\n'
                "fi\n",
                encoding="utf-8",
            )
            os.chmod(fake_colab, 0o755)

            fake_mcp_py = os.path.join(tmpdir, "fake_colab_mcp.py")
            pathlib.Path(fake_mcp_py).write_text(
                "import json, sys\n"
                "tool = sys.argv[2]\n"
                "if tool == 'list_runtimes':\n"
                "    print(json.dumps({'runtimes': [\n"
                "        {'name': 'runtimes/rt-free-t4'},\n"
                "        {'name': 'runtimes/rt-pro-free-quota'},\n"
                "        {'name': 'runtimes/rt-pro-stale'},\n"
                "        {'name': 'runtimes/rt-pro-paid-l4'},\n"
                "    ]}))\n"
                "elif tool == 'execute_code':\n"
                "    print(json.dumps({'stdout': 'ka 12345.6\\n'}))\n"
                "else:\n"
                "    print('{}')\n",
                encoding="utf-8",
            )
            stopped_log = os.path.join(tmpdir, "stopped.log")
            clean_env = {k: v for k, v in os.environ.items() if k not in ("KESTREL_CU_MIN", "KA_CU_MIN", "KESTREL_INTERVAL")}
            clean_env.update({
                "KESTREL_HOME": tmpdir,
                "KESTREL_COLAB_BIN": fake_colab,
                "MCP_PY": sys.executable,
                "MCP_BIN": fake_mcp_py,
                "KA_STOP_CMD": f'echo "$M" >> {stopped_log!r}',
            })
            ka_proc = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "keepalive.sh"), "--once"],
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(ka_proc.returncode, 0, ka_proc.stderr or ka_proc.stdout)
            # free_acct (tier=Free) and pro_zero (rate=0.00/hr AND Active assignments: 1) MUST remain alive!
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "want", "free-slot-01")))
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "want", "proz-slot-01")))
            # pro_idle_zero (3.20 < 15, rate=0.00/hr BUT Active assignments: 0) and pro_paid (10.00 < 15, rate=12.50/hr) MUST stop!
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "want", "proi-slot-01")))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "want", "prop-slot-01")))
            stopped_slots = set(pathlib.Path(stopped_log).read_text(encoding="utf-8").split())
            self.assertEqual(stopped_slots, {"proi-slot-01", "prop-slot-01"})

            # Verify snipe.sh pre-create LOW_CU_GUARD with realistic idle colab usage (Usage rate: 0.00/hr, Active assignments: 0)
            create_calls = os.path.join(tmpdir, "create_calls.log")
            mock_mcp = os.path.join(tmpdir, "mock_snipe_mcp.sh")
            pathlib.Path(mock_mcp).write_text(
                "#!/bin/bash\n"
                'if [ "$2" = "list_runtimes" ]; then echo \'{"runtimes":[]}\'; exit 0; fi\n'
                'if [ "$2" = "create_runtime" ]; then\n'
                f'  echo "$1" >> {create_calls!r}\n'
                '  echo "{\\"name\\":\\"runtimes/rt-new-$1-$$\\"}"; exit 0\n'
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(mock_mcp, 0o755)
            snipe_env = dict(
                clean_env,
                MCP_ACCT_BIN=mock_mcp,
                SNIPE_INTERVAL="1",
                DISABLE_SYSTEMD_STOP="1",
                DISABLE_SYSTEMD_RUN="1",
            )
            snipe_sh = os.path.join(_REPO_ROOT, "scripts", "snipe.sh")

            # 1) Idle Pro with 3.20 CU (< 15, rate=0.00/hr, Active assignments: 0) sniping l4 AND t4 -> BOTH blocked (rc=75, 0 creates)!
            p_idle_l4 = sp.run(["bash", snipe_sh, "--slot", "proi-slot-02"], env=dict(snipe_env, COLAB_ACCOUNT="pro_idle_zero", COLAB_SPEC="l4"), capture_output=True, text=True, timeout=15)
            self.assertEqual(p_idle_l4.returncode, 75)
            p_idle_t4 = sp.run(["bash", snipe_sh, "--slot", "proi-slot-03"], env=dict(snipe_env, COLAB_ACCOUNT="pro_idle_zero", COLAB_SPEC="t4"), capture_output=True, text=True, timeout=15)
            self.assertEqual(p_idle_t4.returncode, 75)
            self.assertFalse(os.path.exists(create_calls))

            # 2) Depleted Pro with 0.00 CU (rate=0.00/hr) sniping paid l4 -> blocked (rc=75, 0 creates); free-fallback t4 & cpu -> allowed (rc=0)!
            p_dep_l4 = sp.run(["bash", snipe_sh, "--slot", "proz-slot-02"], env=dict(snipe_env, COLAB_ACCOUNT="pro_zero", COLAB_SPEC="l4"), capture_output=True, text=True, timeout=15)
            self.assertEqual(p_dep_l4.returncode, 75)
            self.assertFalse(os.path.exists(create_calls))

            p_dep_t4 = sp.run(["bash", snipe_sh, "--slot", "proz-slot-03"], env=dict(snipe_env, COLAB_ACCOUNT="pro_zero", COLAB_SPEC="t4"), capture_output=True, text=True, timeout=15)
            self.assertEqual(p_dep_t4.returncode, 0, p_dep_t4.stderr or p_dep_t4.stdout)
            p_dep_cpu = sp.run(["bash", snipe_sh, "--slot", "proz-slot-04"], env=dict(snipe_env, COLAB_ACCOUNT="pro_zero", COLAB_SPEC="cpu"), capture_output=True, text=True, timeout=15)
            self.assertEqual(p_dep_cpu.returncode, 0, p_dep_cpu.stderr or p_dep_cpu.stdout)

            # 3) Free tier (0.00 CU) sniping t4 -> exempted and succeeds (rc=0)
            p_free = sp.run(["bash", snipe_sh, "--slot", "free-slot-02"], env=dict(snipe_env, COLAB_ACCOUNT="free_acct", COLAB_SPEC="t4"), capture_output=True, text=True, timeout=15)
            self.assertEqual(p_free.returncode, 0, p_free.stderr or p_free.stdout)
            created_accts = pathlib.Path(create_calls).read_text(encoding="utf-8").splitlines()
            self.assertEqual(created_accts, ["pro_zero", "pro_zero", "free_acct"])

    def test_snipe_create_rc_124_preserves_pending_request_id_and_release_bundle(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            req_log = os.path.join(tmpdir, "reqs.jsonl")
            cnt_file = os.path.join(tmpdir, "cnt")
            mock_mcp = os.path.join(tmpdir, "mock_124.sh")
            pathlib.Path(mock_mcp).write_text(
                "#!/bin/bash\n"
                'if [ "$2" = "list_runtimes" ]; then echo \'{"runtimes":[]}\'; exit 0; fi\n'
                'if [ "$2" = "create_runtime" ]; then\n'
                f'  printf "%s\\n" "$3" >> {req_log!r}\n'
                f'  n=$(cat {cnt_file!r} 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > {cnt_file!r}\n'
                '  if [ "$n" -eq 1 ]; then exit 124; fi\n'
                '  echo \'{"name":"runtimes/rt-after-124"}\'; exit 0\n'
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(mock_mcp, 0o755)
            sn_proc = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "scripts", "snipe.sh"), "--slot", "pro-slot-01"],
                env=dict(
                    os.environ,
                    KESTREL_HOME=tmpdir,
                    KA_DIR=tmpdir,
                    COLAB_SPEC="v6e1",
                    MCP_ACCT_BIN=mock_mcp,
                    SNIPE_INTERVAL="1",
                    DISABLE_SYSTEMD_STOP="1",
                    DISABLE_SYSTEMD_RUN="1",
                ),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(sn_proc.returncode, 0, sn_proc.stderr or sn_proc.stdout)
            reqs = [json.loads(line)["requestId"] for line in pathlib.Path(req_log).read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(reqs), 2)
            self.assertEqual(reqs[0], reqs[1])
            self.assertEqual(pathlib.Path(tmpdir, "bound", "pro-slot-01").read_text(encoding="utf-8").strip(), "runtimes/rt-after-124")

            # Verify systemd templates remove hardcoded User=root and keep KillMode=process
            sniper_unit_tpl = pathlib.Path(_REPO_ROOT, "deploy", "systemd", "kestrel-sniper@.service").read_text(encoding="utf-8")
            bot_unit_tpl = pathlib.Path(_REPO_ROOT, "deploy", "systemd", "kestrel-bot.service").read_text(encoding="utf-8")
            for tpl_txt in (sniper_unit_tpl, bot_unit_tpl):
                self.assertNotIn("User=root", tpl_txt)
                self.assertIn("@KESTREL_USER_DIRECTIVE@", tpl_txt)
                self.assertIn('Environment="KESTREL_SYSTEMD_SCOPE=@KESTREL_SYSTEMD_SCOPE@"', tpl_txt)
                self.assertIn("KillMode=process", tpl_txt)

            # Verify release-check.sh --ci --out <dir> generates deterministic tarball + sha256 + install.sh
            dist_dir = os.path.join(tmpdir, "dist-out")
            rel_proc = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "scripts", "release-check.sh"), "--ci", "--out", dist_dir],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(rel_proc.returncode, 0, "release-check failed; diagnostic contents withheld")
            ver = pathlib.Path(_REPO_ROOT, "VERSION").read_text(encoding="utf-8").strip()
            self.assertTrue(os.path.isfile(os.path.join(dist_dir, f"kestrel-{ver}.tar.gz")))
            self.assertTrue(os.path.isfile(os.path.join(dist_dir, f"kestrel-{ver}.tar.gz.sha256")))
            self.assertTrue(os.access(os.path.join(dist_dir, "install.sh"), os.X_OK))

    def test_rootless_systemd_user_sudo_polkit_dual_scope_and_access_denied_fallback(self) -> None:
        import shutil
        import stat
        import subprocess as sp

        with tempfile.TemporaryDirectory() as base_tmp:
            ka_user = os.path.join(base_tmp, "ka_user")
            os.makedirs(ka_user, exist_ok=True)
            for item in ("install.sh", "keepalive.sh", ".env.example", "profiles.example.json", "requirements.txt"):
                shutil.copy2(os.path.join(_REPO_ROOT, item), os.path.join(ka_user, item))
            for sub in ("bin", "scripts", "deploy"):
                shutil.copytree(os.path.join(_REPO_ROOT, sub), os.path.join(ka_user, sub))

            xdg_cfg = os.path.join(base_tmp, "xdg_cfg")
            linger_dir = os.path.join(base_tmp, "linger_empty")
            os.makedirs(linger_dir, exist_ok=True)

            # 1) --systemd-user (and non-root --systemd auto-fallback) renders user units without User=
            u_env = dict(
                os.environ,
                XDG_CONFIG_HOME=xdg_cfg,
                KESTREL_ASSUME_UID="1000",
                KESTREL_ASSUME_USER="alice",
                KESTREL_LINGER_DIR=linger_dir,
            )
            p_user = sp.run(
                ["bash", os.path.join(ka_user, "install.sh"), "--no-venv", "--skip-pip", "--systemd-user"],
                env=u_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(p_user.returncode, 0, p_user.stderr or p_user.stdout)
            self.assertIn("loginctl enable-linger alice", p_user.stdout)
            env_txt = pathlib.Path(ka_user, ".env").read_text(encoding="utf-8")
            self.assertIn("KESTREL_SYSTEMD_SCOPE=user", env_txt)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(ka_user, ".env")).st_mode), 0o600)
            user_units_dir = os.path.join(xdg_cfg, "systemd", "user")
            for uname in ("kestrel-keepalive.service", "kestrel-bot.service", "kestrel-sniper@.service"):
                utxt = pathlib.Path(user_units_dir, uname).read_text(encoding="utf-8")
                self.assertNotIn("User=", utxt)
                self.assertNotIn("network-online.target", utxt)
                self.assertIn('Environment="KESTREL_SYSTEMD_SCOPE=user"', utxt)
                self.assertGreater(utxt.index('Environment="KESTREL_SYSTEMD_SCOPE=user"'), utxt.index("EnvironmentFile="))
                self.assertIn("WantedBy=default.target", utxt)
                self.assertNotIn("@KESTREL_", utxt)

            xdg_auto = os.path.join(base_tmp, "xdg_auto")
            p_auto = sp.run(
                ["bash", os.path.join(ka_user, "install.sh"), "--no-venv", "--skip-pip", "--systemd"],
                env=dict(u_env, XDG_CONFIG_HOME=xdg_auto),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(p_auto.returncode, 0, p_auto.stderr or p_auto.stdout)
            self.assertTrue(os.path.isfile(os.path.join(xdg_auto, "systemd", "user", "kestrel-sniper@.service")))
            self.assertNotIn("User=", pathlib.Path(xdg_auto, "systemd", "user", "kestrel-bot.service").read_text(encoding="utf-8"))

            # 2) System-scope --systemd under SUDO_USER renders User=alice, syncs .env -> system, and excludes kestrel-race-reap from Polkit
            sys_units = os.path.join(base_tmp, "etc_systemd")
            pk_dir = os.path.join(base_tmp, "polkit_rules")
            p_sys = sp.run(
                [
                    "bash",
                    os.path.join(ka_user, "install.sh"),
                    "--no-venv",
                    "--skip-pip",
                    "--systemd",
                    "--systemd-dir",
                    sys_units,
                    "--polkit-dir",
                    pk_dir,
                ],
                env=dict(os.environ, KESTREL_ASSUME_UID="0", SUDO_USER="alice"),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(p_sys.returncode, 0, p_sys.stderr or p_sys.stdout)
            env_sys_txt = pathlib.Path(ka_user, ".env").read_text(encoding="utf-8")
            self.assertIn("KESTREL_SYSTEMD_SCOPE=system", env_sys_txt)
            self.assertNotIn("KESTREL_SYSTEMD_SCOPE=user", env_sys_txt)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(ka_user, ".env")).st_mode), 0o600)
            for uname in ("kestrel-keepalive.service", "kestrel-bot.service", "kestrel-sniper@.service"):
                stxt = pathlib.Path(sys_units, uname).read_text(encoding="utf-8")
                self.assertIn("User=alice", stxt)
                self.assertIn("After=network-online.target", stxt)
                self.assertIn("Wants=network-online.target", stxt)
                self.assertIn('Environment="KESTREL_SYSTEMD_SCOPE=system"', stxt)
                self.assertGreater(stxt.index('Environment="KESTREL_SYSTEMD_SCOPE=system"'), stxt.index("EnvironmentFile="))
                self.assertIn("WantedBy=multi-user.target", stxt)
            pk_rule_p = os.path.join(pk_dir, "49-kestrel.rules")
            self.assertTrue(os.path.isfile(pk_rule_p))
            self.assertEqual(stat.S_IMODE(os.stat(pk_rule_p).st_mode), 0o644)
            pk_txt = pathlib.Path(pk_rule_p).read_text(encoding="utf-8")
            for frag in ("org.freedesktop.systemd1.manage-units", 'subject.user === "alice"', "kestrel-sniper@"):
                self.assertIn(frag, pk_txt)
            self.assertNotIn("kestrel-race-reap", pk_txt)

            # 3) Dual-scope systemctl --user / systemd-run --user + XDG_RUNTIME_DIR / DBUS_SESSION_BUS_ADDRESS enrichment
            p_path = _write_two_account_fixture(os.path.join(ka_user, "profiles.json"))
            run_user_dir = os.path.join(base_tmp, "run_user_1000")
            os.makedirs(run_user_dir, exist_ok=True)
            pathlib.Path(run_user_dir, "bus").write_text("", encoding="utf-8")
            seen_cmds: list[list[str]] = []
            seen_envs: list[dict[str, str]] = []

            def track_user_sys(cmd: list[str], env=None, timeout: int = 30) -> tuple[int, str]:
                _ = timeout
                seen_cmds.append(list(cmd))
                if env:
                    seen_envs.append(dict(env))
                if "is-active" in cmd:
                    return 3, "inactive"
                return 0, ""

            clean_scope_env = {
                "KESTREL_SYSTEMD_SCOPE": "auto",
                "KESTREL_ASSUME_UID": "1000",
                "XDG_CONFIG_HOME": xdg_cfg,
                "KESTREL_RUN_USER_DIR": run_user_dir,
                "XDG_RUNTIME_DIR": "",
                "DBUS_SESSION_BUS_ADDRESS": "",
            }
            with (
                mock.patch.dict(os.environ, clean_scope_env, clear=False),
                mock.patch.object(tg_bot, "KA_DIR", ka_user),
                mock.patch.object(tg_bot, "ENV_FILE", os.path.join(ka_user, ".env.nonexistent")),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "run_cmd", side_effect=track_user_sys),
            ):
                self.assertEqual(tg_bot.resolve_systemd_scope(), "user")
                _, prof, _ = tg_bot.get_active_profile()
                l_res = tg_bot.launch_slot_task("primary_pro", "l4", "keepalive_only", profile=prof)
                self.assertTrue(l_res["ok"], l_res)
                w_stop = tg_bot._stop_systemd_unit("kestrel-sniper@pro-slot-01.service")
                self.assertEqual(w_stop, "")
            self.assertTrue(any(c[:4] == ["systemctl", "--user", "--no-ask-password", "start"] for c in seen_cmds), seen_cmds)
            self.assertTrue(any(c[:4] == ["systemctl", "--user", "--no-ask-password", "stop"] for c in seen_cmds), seen_cmds)
            self.assertEqual(seen_envs[-1].get("XDG_RUNTIME_DIR"), run_user_dir)
            self.assertEqual(seen_envs[-1].get("DBUS_SESSION_BUS_ADDRESS"), f"unix:path={run_user_dir}/bus")

            # Verify snipe.sh re-arm cleans stale exec-alert/exec-fails/auth-state, and systemd-run --user stripping parent env still protects active user-scope sibling
            fake_bin = os.path.join(base_tmp, "fake_sys_bin")
            os.makedirs(fake_bin, exist_ok=True)
            sys_calls_log = os.path.join(base_tmp, "snipe_sys_calls.log")
            reap_del_log = os.path.join(base_tmp, "reap_del.log")
            pathlib.Path(fake_bin, "systemctl").write_text(
                "#!/bin/bash\n"
                f'printf "systemctl %s XDG=%s DBUS=%s\\n" "$*" "$XDG_RUNTIME_DIR" "$DBUS_SESSION_BUS_ADDRESS" >> {sys_calls_log!r}\n'
                'if [[ " $* " == *" --user "* ]] && [[ " $* " == *" is-active "* ]] && [[ " $* " == *"ultra-slot-02"* ]]; then\n'
                '  echo "active"; exit 0\n'
                "fi\n"
                'if [[ " $* " == *" is-active "* ]]; then echo "inactive"; exit 3; fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(os.path.join(fake_bin, "systemctl"), 0o755)
            pathlib.Path(fake_bin, "systemd-run").write_text(
                "#!/bin/bash\n"
                f'printf "systemd-run %s XDG=%s DBUS=%s\\n" "$*" "$XDG_RUNTIME_DIR" "$DBUS_SESSION_BUS_ADDRESS" >> {sys_calls_log!r}\n'
                'while [ $# -gt 0 ]; do\n'
                '  case "$1" in --*) shift ;; *) break ;; esac\n'
                "done\n"
                f'env -i PATH="{fake_bin}:/usr/bin:/bin" HOME={base_tmp!r} "$@"\n',
                encoding="utf-8",
            )
            os.chmod(os.path.join(fake_bin, "systemd-run"), 0o755)
            mock_mcp = os.path.join(base_tmp, "mock_race_mcp.sh")
            pathlib.Path(mock_mcp).write_text(
                "#!/bin/bash\n"
                'if [ "$2" = "list_runtimes" ]; then\n'
                '  if [ "$1" = "secondary_ultra" ]; then echo \'{"runtimes":[{"name":"runtimes/rt-sib-protected"}]}\'; else echo \'{"runtimes":[]}\'; fi\n'
                "  exit 0\n"
                "fi\n"
                'if [ "$2" = "create_runtime" ]; then echo \'{"name":"runtimes/rt-user-win"}\'; exit 0; fi\n'
                f'if [ "$2" = "delete_runtime" ]; then echo "$1 $3" >> {reap_del_log!r}; exit 0; fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(mock_mcp, 0o755)
            os.makedirs(os.path.join(ka_user, "state", "pro-slot-01"), exist_ok=True)
            for stale_f in ("exec-alert", "exec-fails", "auth-state"):
                pathlib.Path(ka_user, "state", "pro-slot-01", stale_f).write_text("stale", encoding="utf-8")
            os.makedirs(os.path.join(ka_user, "state", "ultra-slot-01"), exist_ok=True)
            pathlib.Path(ka_user, "state", "ultra-slot-01", "create-inflight").write_text("1700000000 secondary_ultra req-u\n", encoding="utf-8")
            pathlib.Path(ka_user, "state", "tasks", "ultra-slot-02.json").write_text(
                json.dumps({"slot": "ultra-slot-02", "account": "secondary_ultra", "status": "sniping", "updated_at": 1.0}),
                encoding="utf-8",
            )
            pathlib.Path(ka_user, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({
                    "slot": "pro-slot-01",
                    "profile_id": "hooked-l4",
                    "account": "primary_pro",
                    "tier": "Pro",
                    "spec_id": "t4",
                    "spec_label": "T4",
                    "variant": "VARIANT_GPU",
                    "accelerator": "T4",
                    "shape": "SHAPE_STANDARD",
                    "deploy_mode": "keepalive_only",
                    "local_port": 0,
                    "race_id": "race-user-scope",
                    "race_peers": ["ultra-slot-01"],
                    "status": "sniping",
                }),
                encoding="utf-8",
            )
            sn_env = dict(
                os.environ,
                PATH=f"{fake_bin}:{os.environ.get('PATH', '')}",
                KESTREL_HOME=ka_user,
                KA_DIR=ka_user,
                KESTREL_SYSTEMD_SCOPE="user",
                KESTREL_RUN_USER_DIR=run_user_dir,
                MCP_ACCT_BIN=mock_mcp,
                RACE_REAPER_DELAYS="0",
                SNIPE_INTERVAL="1",
            )
            sn_env.pop("XDG_RUNTIME_DIR", None)
            sn_env.pop("DBUS_SESSION_BUS_ADDRESS", None)
            pc_out = sp.check_output(["bash", os.path.join(_REPO_ROOT, "scripts", "snipe.sh"), "--print-config"], env=sn_env, text=True)
            self.assertIn("SYSTEMD_SCOPE=user", pc_out)
            sn_res = sp.run(["bash", os.path.join(_REPO_ROOT, "scripts", "snipe.sh"), "--slot", "pro-slot-01"], env=sn_env, capture_output=True, text=True, timeout=15)
            self.assertEqual(sn_res.returncode, 0, sn_res.stderr or sn_res.stdout)
            for stale_f in ("exec-alert", "exec-fails", "auth-state"):
                self.assertFalse(os.path.exists(os.path.join(ka_user, "state", "pro-slot-01", stale_f)))
            logged_sys = pathlib.Path(sys_calls_log).read_text(encoding="utf-8")
            self.assertIn("systemctl --user --no-ask-password stop kestrel-sniper@ultra-slot-01.service", logged_sys)
            self.assertIn("systemd-run --user --no-ask-password --setenv=KESTREL_RESOLVED_SYSTEMD_SCOPE=user --unit=kestrel-race-reap-ultra-slot-01-", logged_sys)
            self.assertIn("systemctl --user --no-ask-password is-active kestrel-sniper@ultra-slot-02.service", logged_sys)
            self.assertFalse(os.path.exists(reap_del_log))
            self.assertIn(f"DBUS=unix:path={run_user_dir}/bus", logged_sys)

            # 4) Polkit-less "Access denied" automatically falls back to local setsid + sniper.pid
            fake_sleep_snipe = os.path.join(base_tmp, "fake_sleep_snipe.sh")
            pathlib.Path(fake_sleep_snipe).write_text("#!/bin/bash\nsleep 30\n", encoding="utf-8")
            os.chmod(fake_sleep_snipe, 0o755)
            for fn in ("pro-slot-01",):
                tg_bot.remove_file_if_exists(os.path.join(ka_user, "want", fn))
                tg_bot.remove_file_if_exists(os.path.join(ka_user, "bound", fn))
                tg_bot.remove_file_if_exists(os.path.join(ka_user, "state", "tasks", f"{fn}.json"))

            def denied_sys_cmd(cmd: list[str], env=None, timeout: int = 30) -> tuple[int, str]:
                _ = (env, timeout)
                if "start" in cmd:
                    return 1, "Failed to start kestrel-sniper@pro-slot-01.service: Access denied"
                if "stop" in cmd:
                    return 1, "Failed to stop kestrel-sniper@pro-slot-01.service: Access denied"
                if "is-active" in cmd:
                    return 3, "inactive"
                return 1, "Access denied"

            with (
                mock.patch.dict(os.environ, {"KESTREL_SYSTEMD_SCOPE": "system"}, clear=False),
                mock.patch.object(tg_bot, "KA_DIR", ka_user),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "SNIPE_SCRIPT", fake_sleep_snipe),
                mock.patch.object(tg_bot, "run_cmd", side_effect=denied_sys_cmd),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
            ):
                _, prof_fb, _ = tg_bot.get_active_profile()
                fb_res = tg_bot.launch_slot_task("primary_pro", "l4", "keepalive_only", profile=prof_fb)
                self.assertTrue(fb_res["ok"], fb_res)
                fb_slot = str(fb_res["slot"])
                pid_f = os.path.join(ka_user, "state", fb_slot, "sniper.pid")
                self.assertGreater(tg_bot._read_live_local_pid(pid_f), 1)
                self.assertEqual(tg_bot.systemctl_is_active(f"kestrel-sniper@{fb_slot}.service"), "active")
                _, _, warns_fb = tg_bot.execute_slot_down(fb_slot, profile=prof_fb)
                self.assertEqual(warns_fb, [])
                self.assertFalse(os.path.exists(pid_f))

    def test_aip122_session_id_legacy_slot_hot_upgrade_and_exec_alert_panel(self) -> None:
        import re
        import subprocess as sp
        import post_boot_hook

        m_log = tg_bot.SLOT_LOG_LINE_RE.match("[2026-12-11 14:00:00 CST] [s-20x-slot-01] kestrel-sniper started")
        self.assertIsNotNone(m_log)
        self.assertEqual(m_log.group(3), "s-20x-slot-01")  # type: ignore[union-attr]

        aip122_re = re.compile(r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")
        cases = (
            ("20x-slot-01", "k-20x-slot-01"),
            ("Pro_Slot.01", "pro-slot-01"),
            ("___", "k-session"),
            ("9", "k-9"),
            ("A" * 80, None),
        )
        for raw_in, exp_out in cases:
            py_sid = tg_bot.sanitize_colab_session_id(raw_in)
            hk_sid = post_boot_hook.sanitize_colab_session_id(raw_in)
            sh_sid = sp.check_output(
                ["bash", "-c", f'D={_REPO_ROOT!r}; . "$D/bin/mcp_lib.sh"; mcp_sanitize_session_id "$1"', "_", raw_in],
                text=True,
            )
            self.assertEqual(py_sid, hk_sid)
            self.assertEqual(py_sid, sh_sid)
            self.assertRegex(py_sid, aip122_re)
            if exp_out is not None:
                self.assertEqual(py_sid, exp_out)

        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            cfg = {
                "default_account": "20x",
                "default_spec": "l4",
                "accounts": {
                    "20x": {
                        "tier": "Pro",
                        "slot_prefix": "20x-slot",
                        "slot": "20x-slot-01",
                        "quota_project": "proj-20x",
                        "max_slots": 2,
                    },
                    "Pro_Team": {
                        "tier": "Ultra",
                        "slot_prefix": "Pro_Slot",
                        "slot": "Pro_Slot.01",
                        "quota_project": "proj-pt",
                        "max_slots": 2,
                    },
                },
            }
            p_path = os.path.join(tmpdir, "profiles.json")
            pathlib.Path(p_path).write_text(json.dumps(cfg), encoding="utf-8")
            for acct in ("20x", "Pro_Team"):
                tf = os.path.join(tmpdir, "accounts", acct, ".config", "colab-cli", "token.json")
                os.makedirs(os.path.dirname(tf), exist_ok=True)
                pathlib.Path(tf).write_text("{}", encoding="utf-8")

            # Seed an active pre-upgrade legacy slot want/20x-slot-01 + bound/20x-slot-01 (no state/20x-slot-01/account)
            pathlib.Path(tmpdir, "want", "20x-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "20x-slot-01").write_text("runtimes/rt-legacy-20x\n", encoding="utf-8")

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
            ):
                _, accts = tg_bot.load_accounts_config()
                self.assertEqual((accts["20x"]["slot_prefix"], accts["20x"]["slot"]), ("s-20x-slot", "s-20x-slot-01"))
                self.assertEqual((accts["Pro_Team"]["slot_prefix"], accts["Pro_Team"]["slot"]), ("pro-slot", "pro-slot-01"))
                self.assertEqual(tg_bot.account_of_slot("20x-slot-01", accts), "20x")
                # Because legacy 20x-slot-01 is live, next allocated slot skips s-20x-slot-01 and yields s-20x-slot-02
                self.assertEqual(tg_bot.allocate_slot_for_account("20x", accts["20x"]), "s-20x-slot-02")

                # Verify fetch_hw_stats & post_boot_hook sanitize sessionId on legacy/uppercase/underscore slots
                pathlib.Path(tmpdir, "want", "Pro_Slot.01").write_text("", encoding="utf-8")
                pathlib.Path(tmpdir, "bound", "Pro_Slot.01").write_text("runtimes/rt-hw-pt\n", encoding="utf-8")
                fake_mcp = mock.Mock()

                def _strict_mcp_call(tool_name: str, args: dict):
                    if tool_name == "list_sessions":
                        return {"sessions": []}
                    if tool_name == "create_session":
                        sid = args["sessionId"]
                        assert aip122_re.match(sid), f"invalid AIP-122 sessionId: {sid!r}"
                        return {"name": f"{args['parent']}/sessions/{sid}"}
                    if tool_name == "execute_code":
                        return {"stdout": tg_bot.HW_STAT_MARKER + json.dumps({"gpu": [], "mem": {"used_gib": 1.0, "total_gib": 12.0}}) + "\n"}
                    return {}

                fake_mcp.call.side_effect = _strict_mcp_call
                with mock.patch.object(tg_bot, "_load_colab_mcp", return_value=fake_mcp):
                    hw_res = tg_bot.fetch_hw_stats({"slot": "Pro_Slot.01", "account": "Pro_Team", "local_port": 0})
                self.assertTrue(hw_res["ok"], hw_res)
                os.unlink(os.path.join(tmpdir, "want", "Pro_Slot.01"))
                os.unlink(os.path.join(tmpdir, "bound", "Pro_Slot.01"))

                hk_sess = post_boot_hook.ensure_hook_session(fake_mcp, "runtimes/rt-hk", session_id="20x_Hook.01")
                self.assertEqual(hk_sess, "runtimes/rt-hk/sessions/k-20x-hook-01")

            pc = sp.check_output(
                ["bash", os.path.join(_REPO_ROOT, "scripts", "snipe.sh"), "--print-config"],
                env=dict(os.environ, KESTREL_HOME=tmpdir, KA_DIR=tmpdir),
                text=True,
            )
            self.assertIn("SLOT=s-20x-slot-01", pc)

            # End-to-end keepalive.sh verification:
            # - 20x-slot-01 (legacy live slot) succeeds via k-20x-slot-01
            # - s-20x-slot-02 fails create_session 3x -> writes exec-alert + pushes Telegram alert + panel renders degraded -> recovers on round 4
            # - pro-slot-01 fails create_session with 401 -> enters auth-state via handle_auth
            pathlib.Path(tmpdir, "want", "s-20x-slot-02").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "s-20x-slot-02").write_text("runtimes/rt-wedged-20x\n", encoding="utf-8")
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/rt-401check-pt\n", encoding="utf-8")
            mode_flag = os.path.join(tmpdir, "wedged_mode")
            pathlib.Path(mode_flag).write_text("fail", encoding="utf-8")
            notify_log = os.path.join(tmpdir, "tg_alerts.log")
            fake_notify = os.path.join(tmpdir, "fake_notify.sh")
            pathlib.Path(fake_notify).write_text(
                f'#!/bin/bash\nprintf "%s\\n" "$1" >> {notify_log!r}\n',
                encoding="utf-8",
            )
            os.chmod(fake_notify, 0o755)
            fake_colab = os.path.join(tmpdir, "fake_colab_ok.sh")
            pathlib.Path(fake_colab).write_text(
                '#!/bin/bash\nprintf "Subscription tier: Colab Pro\\nCurrent balance: 90.00 compute units\\nUsage rate: 2.00/hr\\nActive assignments: 1\\n"\n',
                encoding="utf-8",
            )
            os.chmod(fake_colab, 0o755)
            fake_mcp_py = os.path.join(tmpdir, "fake_mcp_strict.py")
            pathlib.Path(fake_mcp_py).write_text(
                "import json, pathlib, re, sys\n"
                "aip = re.compile(r'^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$')\n"
                "tool = sys.argv[2]\n"
                "if '--args-file' in sys.argv[3:]:\n"
                "    _af = sys.argv[sys.argv.index('--args-file') + 1]\n"
                "    args = json.loads(pathlib.Path(_af).read_text(encoding='utf-8'))\n"
                "elif len(sys.argv) > 3:\n"
                "    args = json.loads(sys.argv[3])\n"
                "else:\n"
                "    args = {}\n"
                f"cur_mode = pathlib.Path({mode_flag!r}).read_text().strip()\n"
                "if tool == 'list_runtimes':\n"
                "    if cur_mode in ('false_empty_2', 'false_empty_3'):\n"
                f"        pathlib.Path({mode_flag!r}).write_text('false_empty_3' if cur_mode == 'false_empty_2' else 'ok')\n"
                "        print(json.dumps({'runtimes': [{'name': 'runtimes/rt-legacy-20x'}]}))\n"
                "    else:\n"
                "        print(json.dumps({'runtimes': [\n"
                "            {'name': 'runtimes/rt-legacy-20x'},\n"
                "            {'name': 'runtimes/rt-wedged-20x'},\n"
                "            {'name': 'runtimes/rt-401check-pt'},\n"
                "        ]}))\n"
                "elif tool == 'list_sessions':\n"
                "    print(json.dumps({'sessions': []}))\n"
                "elif tool == 'create_session':\n"
                "    parent, sid = args.get('parent', ''), args.get('sessionId', '')\n"
                "    if not aip.match(sid):\n"
                "        sys.stderr.write('ToolError: INVALID_ARGUMENT: Request contains an invalid argument.\\n')\n"
                "        sys.exit(1)\n"
                "    if parent == 'runtimes/rt-401check-pt':\n"
                "        sys.stderr.write('HTTPError: 401 Unauthorized: invalid credentials\\n')\n"
                "        sys.exit(1)\n"
                "    if parent == 'runtimes/rt-wedged-20x' and cur_mode == 'fail':\n"
                "        sys.stderr.write('ToolError: FAILED_PRECONDITION: kernel runtime unresponsive\\n')\n"
                "        sys.exit(1)\n"
                "    if parent == 'runtimes/rt-wedged-20x' and cur_mode == 'false_empty_1':\n"
                f"        pathlib.Path({mode_flag!r}).write_text('false_empty_2')\n"
                "        sys.stderr.write('ToolError: FAILED_PRECONDITION: kernel runtime hiccup\\n')\n"
                "        sys.exit(1)\n"
                "    print(json.dumps({'name': f'{parent}/sessions/{sid}'}))\n"
                "elif tool == 'execute_code':\n"
                "    print(json.dumps({'stdout': 'ka 999.1\\n'}))\n"
                "else:\n"
                "    print('{}')\n",
                encoding="utf-8",
            )
            ka_env = dict(
                os.environ,
                KESTREL_HOME=tmpdir,
                KESTREL_COLAB_BIN=fake_colab,
                MCP_PY=sys.executable,
                MCP_BIN=fake_mcp_py,
                TG_NOTIFY=fake_notify,
                KA_AUTH_BACKOFF="0",
                KESTREL_EXEC_ALERT_THRESHOLD="3",
            )
            ka_sh = os.path.join(_REPO_ROOT, "keepalive.sh")
            for idx in range(1, 4):
                r_ka = sp.run(["bash", ka_sh, "--once"], env=ka_env, capture_output=True, text=True, timeout=20)
                self.assertEqual(r_ka.returncode, 0, r_ka.stderr or r_ka.stdout)
                if idx < 3:
                    self.assertFalse(os.path.exists(os.path.join(tmpdir, "state", "s-20x-slot-02", "exec-alert")))

            # Legacy 20x-slot-01 created valid k-20x-slot-01 session and succeeded!
            self.assertEqual(
                pathlib.Path(tmpdir, "state", "20x-slot-01", "mcp_session").read_text(encoding="utf-8").strip(),
                "runtimes/rt-legacy-20x/sessions/k-20x-slot-01",
            )
            # 401 on create_session entered auth-state!
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "state", "pro-slot-01", "auth-state")))
            ka_log = pathlib.Path(tmpdir, "logs", "keepalive.log").read_text(encoding="utf-8")
            self.assertIn("no session: ToolError: FAILED_PRECONDITION: kernel runtime unresponsive", ka_log)
            self.assertIn("[pro-slot-01] ALERT AUTH failure", ka_log)

            # 3rd failure wrote exec-alert and pushed Telegram alert!
            ea_path = os.path.join(tmpdir, "state", "s-20x-slot-02", "exec-alert")
            self.assertTrue(os.path.isfile(ea_path))
            ea_obj = json.loads(pathlib.Path(ea_path).read_text(encoding="utf-8"))
            self.assertEqual(ea_obj["fails"], 3)
            alerts_txt = pathlib.Path(notify_log).read_text(encoding="utf-8")
            self.assertIn("⚠️ 实例连接异常（账号 20x，已连续失败 3 次）", alerts_txt)

            # Panel MUST display degraded heartbeat warning instead of false-green "保活正常"!
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", side_effect=lambda u: "active" if u == tg_bot.KEEPALIVE_SERVICE else "inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "90.0", "rate": "2.00/hr"}),
            ):
                _, prof_deg, _ = tg_bot.get_active_profile()
                deg_panel = tg_bot.build_panel_text(prof_deg)
                self.assertNotIn("保活正常", deg_panel)
                self.assertIn("心跳异常", deg_panel)
                self.assertIn("连续 3 次", deg_panel)

            # Round 4: initial probe fails + list_runtimes transiently omits runtime -> confirm_gone probe_exec succeeds (rc=3) -> clears exec-alert & sends recovery notice!
            pathlib.Path(mode_flag).write_text("false_empty_1", encoding="utf-8")
            os.unlink(os.path.join(tmpdir, "want", "pro-slot-01"))
            r_rec = sp.run(["bash", ka_sh, "--once"], env=ka_env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r_rec.returncode, 0, r_rec.stderr or r_rec.stdout)
            self.assertFalse(os.path.exists(ea_path))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "state", "s-20x-slot-02", "exec-fails")))
            ka_log_after = pathlib.Path(tmpdir, "logs", "keepalive.log").read_text(encoding="utf-8")
            self.assertIn("gone-check: probe ok (false-empty recovered)", ka_log_after)
            alerts_after = pathlib.Path(notify_log).read_text(encoding="utf-8")
            self.assertIn("✅ 实例连接已恢复（账号 20x）", alerts_after)
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", side_effect=lambda u: "active" if u == tg_bot.KEEPALIVE_SERVICE else "inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "90.0", "rate": "2.00/hr"}),
            ):
                ok_panel = tg_bot.build_panel_text(prof_deg)
                self.assertNotIn("心跳异常", ok_panel)

    def test_hot_swap_three_phase_prepull_cutover_rollback_and_keepalive_port_upgrade(self) -> None:
        import http.server
        import socketserver
        import subprocess as sp
        import threading
        import threading
        import time
        import hot_swap

        probed_paths: list[str] = []

        class _HealthHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                probed_paths.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')

            def log_message(self, *_a: object) -> None:
                return

        with socketserver.TCPServer(("127.0.0.1", 0), _HealthHandler) as httpd:
            ep_port = int(httpd.server_address[1])
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "state/pro-slot-02"):
                        os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
                    # Script outside ka_dir and _REPO_ROOT must be rejected by realpath confinement
                    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as ext_f:
                        ext_f.write("#!/usr/bin/env python3\n")
                        ext_path = ext_f.name
                    try:
                        self.assertEqual(hot_swap._resolve_script_path(tmpdir, ext_path), "")
                        self.assertEqual(hot_swap._resolve_script_path(tmpdir, "../../" + os.path.basename(ext_path)), "")
                    finally:
                        os.unlink(ext_path)

                    phase_log = os.path.join(tmpdir, "phases.jsonl")
                    hook_py = os.path.join(tmpdir, "phase_hook.py")
                    pathlib.Path(hook_py).write_text(
                        "#!/usr/bin/env python3\n"
                        "# KESTREL_SUPPORTS_DEPLOY_PHASES = 1\n"
                        "import json, os, sys\n"
                        "phase = os.environ.get('KESTREL_DEPLOY_PHASE', '')\n"
                        "pid = os.environ.get('KESTREL_PROFILE_ID', '')\n"
                        "rec = {'phase': phase, 'pid': pid, 'sid': os.environ.get('KESTREL_MCP_SESSION_ID', ''), 'argv': sys.argv[1:]}\n"
                        f"with open({phase_log!r}, 'a', encoding='utf-8') as f: f.write(json.dumps(rec) + '\\n')\n"
                        "if pid == 'model-bad-prepull' and phase == 'prepull': sys.exit(11)\n"
                        "if pid == 'model-bad-cutover' and phase == 'cutover': sys.exit(12)\n"
                        "sys.exit(0)\n",
                        encoding="utf-8",
                    )
                    os.chmod(hook_py, 0o755)
                    cfg = {
                        "default": "keepalive-only",
                        "default_account": "primary_pro",
                        "default_spec": "l4",
                        "port_pool": [ep_port],
                        "accounts": {
                            "primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj-1", "max_slots": 4}
                        },
                        "profiles": {
                            "keepalive-only": {"name": "Keepalive", "deploy_script": ""},
                            "model-alpha": {
                                "name": "Alpha-LLM",
                                "short_name": "Alpha",
                                "local_port": ep_port,
                                "deploy_script": "phase_hook.py",
                                "compatible_specs": ["l4"],
                                "llama_swap": {"model_id": "alpha-v1", "cmd": "llama-server -m /content/a.gguf"},
                            },
                            "model-bad-prepull": {"name": "BadPre", "local_port": ep_port, "deploy_script": "phase_hook.py", "compatible_specs": ["l4"]},
                            "model-bad-cutover": {"name": "BadCut", "local_port": ep_port, "deploy_script": "phase_hook.py", "compatible_specs": ["l4"]},
                        },
                    }
                    pathlib.Path(tmpdir, "profiles.json").write_text(json.dumps(cfg), encoding="utf-8")
                    ka_sess_f = pathlib.Path(tmpdir, "state", "pro-slot-01", "mcp_session")
                    ka_sess_f.write_text("runtimes/rt-keep-01/sessions/pro-slot-01\n", encoding="utf-8")
                    for sl, rt in (("pro-slot-01", "runtimes/rt-keep-01"), ("pro-slot-02", "runtimes/rt-keep-02")):
                        pathlib.Path(tmpdir, "want", sl).write_text("", encoding="utf-8")
                        pathlib.Path(tmpdir, "bound", sl).write_text(rt + "\n", encoding="utf-8")
                        pathlib.Path(tmpdir, "state", "tasks", f"{sl}.json").write_text(
                            json.dumps({"slot": sl, "profile_id": "keepalive-only", "account": "primary_pro", "tier": "Pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "keepalive_only", "local_port": 0, "status": "online", "runtime_name": rt}),
                            encoding="utf-8",
                        )

                    fake_mcp = mock.Mock()
                    fake_mcp.call.return_value = {"sessions": []}
                    fake_mcp.call_reattaching.return_value = {"stdout": "KEEPALIVE_ROLLBACK_CLEAN_OK\n"}
                    with (
                        mock.patch.object(hot_swap, "_load_colab_mcp", return_value=fake_mcp),
                        mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value=set()),
                    ):
                        # 1) Pure-keepalive (port 0) upgrades in place to model-alpha and probes /upstream/alpha-v1/health
                        rc1 = hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-alpha", "--ka-dir", tmpdir])
                        self.assertEqual(rc1, hot_swap.EXIT_OK)
                        self.assertIn("/upstream/alpha-v1/health", probed_paths)
                        t1 = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
                        self.assertEqual((t1["profile_id"], t1["deploy_mode"], t1["local_port"], t1["status"]), ("model-alpha", "deploy", ep_port, "online"))
                        self.assertEqual(ka_sess_f.read_text(encoding="utf-8").strip(), "runtimes/rt-keep-01/sessions/pro-slot-01")
                        fake_mcp.call.assert_called_with("delete_session", {"name": "runtimes/rt-keep-01/sessions/swap-pro-slot-01"})

                        # 1b) Idempotent same-profile call without --force short-circuits with 0 extra hook invocations
                        cnt_before = len(pathlib.Path(phase_log).read_text(encoding="utf-8").splitlines())
                        self.assertEqual(hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-alpha", "--ka-dir", tmpdir]), hot_swap.EXIT_OK)
                        self.assertEqual(len(pathlib.Path(phase_log).read_text(encoding="utf-8").splitlines()), cnt_before)

                        # 2) Prepull failure leaves model-alpha online; if slot was stopped concurrently, returns EXIT_SLOT_ABORTED
                        rc2 = hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-bad-prepull", "--ka-dir", tmpdir])
                        self.assertEqual(rc2, hot_swap.EXIT_PREPULL_FAILED)
                        t2 = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
                        self.assertEqual((t2["profile_id"], t2["status"], t2["local_port"]), ("model-alpha", "online", ep_port))

                        orig_invoke = hot_swap._invoke_hook_phase

                        def _stop_mid_prepull(*a: object, **kw: object) -> int:
                            os.unlink(os.path.join(tmpdir, "want", "pro-slot-01"))
                            return 11

                        with mock.patch.object(hot_swap, "_invoke_hook_phase", side_effect=_stop_mid_prepull):
                            rc_aborted = hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-bad-prepull", "--ka-dir", tmpdir])
                        self.assertEqual(rc_aborted, hot_swap.EXIT_SLOT_ABORTED)
                        pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
                        _ = orig_invoke

                        # 3) Cutover failure automatically rolls back to model-alpha and preserves bound runtime
                        rc3 = hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-bad-cutover", "--ka-dir", tmpdir])
                        self.assertEqual(rc3, hot_swap.EXIT_CUTOVER_FAILED)
                        t3 = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
                        self.assertEqual((t3["profile_id"], t3["status"]), ("model-alpha", "online"))
                        self.assertIn("hot_swap_rolled_back:model-bad-cutover", t3["last_error"])
                        self.assertEqual(pathlib.Path(tmpdir, "bound", "pro-slot-01").read_text(encoding="utf-8").strip(), "runtimes/rt-keep-01")

                        # 4) Pure-keepalive pro-slot-02 (0 -> relay_port) cutover failure cleans remote + host relay listener & resets port=0
                        relay_holder = sp.Popen(
                            [
                                sys.executable,
                                "-c",
                                "import socket, sys, time\n"
                                "kestrel_test_relay = sys.argv[1]\n"
                                "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                                "s.bind(('127.0.0.1', 0)); s.listen(1)\n"
                                "sys.stdout.write(str(s.getsockname()[1]) + '\\n'); sys.stdout.flush()\n"
                                "time.sleep(20)\n",
                                "kestrel_test_relay_placeholder",
                            ],
                            stdout=sp.PIPE,
                            stderr=sp.DEVNULL,
                            text=True,
                        )
                        try:
                            assert relay_holder.stdout is not None
                            alloc_p = int(relay_holder.stdout.readline().strip())
                            relay_holder.stdout.close()
                            # Re-spawn binding exact alloc_p with port in argv so _is_relay_or_forwarder_pid matches cmdline
                            relay_holder.terminate()
                            relay_holder.wait(timeout=3)
                            relay_holder = sp.Popen(
                                [
                                    sys.executable,
                                    "-c",
                                    "import socket, sys, time\n"
                                    "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                                    "s.bind(('127.0.0.1', int(sys.argv[2]))); s.listen(1)\n"
                                    "sys.stdout.write('READY\\n'); sys.stdout.flush()\n"
                                    "time.sleep(20)\n",
                                    "kestrel_test_relay",
                                    str(alloc_p),
                                ],
                                stdout=sp.PIPE,
                                stderr=sp.DEVNULL,
                                text=True,
                            )
                            assert relay_holder.stdout is not None
                            self.assertEqual(relay_holder.stdout.readline().strip(), "READY")
                            relay_holder.stdout.close()

                            cfg["port_pool"] = [ep_port, alloc_p]
                            pathlib.Path(tmpdir, "profiles.json").write_text(json.dumps(cfg), encoding="utf-8")
                            fake_mcp.call_reattaching.reset_mock()
                            rc4 = hot_swap.main(["--slot", "pro-slot-02", "--profile", "model-bad-cutover", "--ka-dir", tmpdir])
                            self.assertEqual(rc4, hot_swap.EXIT_CUTOVER_FAILED)
                            self.assertTrue(fake_mcp.call_reattaching.called)
                            relay_holder.wait(timeout=3)
                            self.assertIsNotNone(relay_holder.poll())
                            t4 = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-02.json").read_text(encoding="utf-8"))
                            self.assertEqual((t4["deploy_mode"], t4["local_port"], t4["status"]), ("keepalive_only", 0, "online"))
                            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "bound", "pro-slot-02")))
                        finally:
                            if relay_holder.poll() is None:
                                relay_holder.kill()
                                relay_holder.wait(timeout=3)

                    recs = [json.loads(ln) for ln in pathlib.Path(phase_log).read_text(encoding="utf-8").splitlines()]
                    self.assertTrue(all(r["sid"].startswith("swap-pro-slot-0") for r in recs))
                    self.assertIn(("rollback", "model-alpha"), [(r["phase"], r["pid"]) for r in recs])
            finally:
                httpd.shutdown()

    def _hot_swap_transient_retry_fixture(self, tmpdir: str, ep_port: int) -> None:
        for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
            os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
        hook_py = os.path.join(tmpdir, "phase_hook.py")
        pathlib.Path(hook_py).write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
        os.chmod(hook_py, 0o755)
        cfg = {
            "default": "keepalive-only",
            "default_account": "primary_pro",
            "default_spec": "l4",
            "port_pool": [ep_port],
            "accounts": {
                "primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj-1", "max_slots": 4}
            },
            "profiles": {
                "keepalive-only": {"name": "Keepalive", "deploy_script": ""},
                "model-flaky": {"name": "Flaky", "local_port": ep_port, "deploy_script": "phase_hook.py", "compatible_specs": ["l4"]},
            },
        }
        pathlib.Path(tmpdir, "profiles.json").write_text(json.dumps(cfg), encoding="utf-8")
        rt = "runtimes/rt-keep-01"
        pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
        pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text(rt + "\n", encoding="utf-8")
        pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(
            json.dumps(
                {
                    "slot": "pro-slot-01",
                    "profile_id": "keepalive-only",
                    "account": "primary_pro",
                    "tier": "Pro",
                    "spec_id": "l4",
                    "spec_label": "L4",
                    "deploy_mode": "keepalive_only",
                    "local_port": 0,
                    "status": "online",
                    "runtime_name": rt,
                }
            ),
            encoding="utf-8",
        )

    def _start_hot_swap_health_server(self):
        import http.server
        import socketserver
        import threading

        class _HealthHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')

            def log_message(self, *_a: object) -> None:
                return

        httpd = socketserver.TCPServer(("127.0.0.1", 0), _HealthHandler)
        ep_port = int(httpd.server_address[1])
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return httpd, ep_port

    def test_hot_swap_prepull_transient_retry_then_success(self) -> None:
        import hot_swap

        transient_stderr = "colab_mcp.ToolError: The service is currently unavailable."
        httpd, ep_port = self._start_hot_swap_health_server()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                self._hot_swap_transient_retry_fixture(tmpdir, ep_port)
                pre_calls = {"n": 0}

                def _flaky_prepull_invoke(plan, script_path, phase_profile_id, phase_profile, phase, local_port, force_hook=False):
                    if phase == "prepull":
                        pre_calls["n"] += 1
                        if pre_calls["n"] <= 2:
                            plan.last_hook_stderr = transient_stderr
                            return 1
                        return 0
                    return 0

                fake_mcp = mock.Mock()
                fake_mcp.call.return_value = {"sessions": []}
                fake_mcp.call_reattaching.return_value = {"stdout": "KEEPALIVE_ROLLBACK_CLEAN_OK\n"}
                with (
                    mock.patch.object(hot_swap, "_load_colab_mcp", return_value=fake_mcp),
                    mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value=set()),
                    mock.patch.object(hot_swap, "_invoke_hook_phase", side_effect=_flaky_prepull_invoke),
                    mock.patch.dict(os.environ, {"KESTREL_PREPULL_RETRY_BASE_SEC": "0"}),
                ):
                    rc = hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-flaky", "--ka-dir", tmpdir])
                self.assertEqual(rc, hot_swap.EXIT_OK)
                self.assertEqual(pre_calls["n"], 3)
                t = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
                self.assertNotIn("prepull_failed", str(t.get("last_error", "")))
                self.assertEqual(t["profile_id"], "model-flaky")
        finally:
            httpd.shutdown()

    def test_hot_swap_prepull_non_transient_failure_no_retry(self) -> None:
        import hot_swap

        httpd, ep_port = self._start_hot_swap_health_server()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                self._hot_swap_transient_retry_fixture(tmpdir, ep_port)
                pre_calls = {"n": 0}

                def _hard_prepull_invoke(plan, script_path, phase_profile_id, phase_profile, phase, local_port, force_hook=False):
                    if phase == "prepull":
                        pre_calls["n"] += 1
                        plan.last_hook_stderr = "sha256 mismatch for weights blob"
                        return 1
                    return 0

                fake_mcp = mock.Mock()
                fake_mcp.call.return_value = {"sessions": []}
                fake_mcp.call_reattaching.return_value = {"stdout": "KEEPALIVE_ROLLBACK_CLEAN_OK\n"}
                with (
                    mock.patch.object(hot_swap, "_load_colab_mcp", return_value=fake_mcp),
                    mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value=set()),
                    mock.patch.object(hot_swap, "_invoke_hook_phase", side_effect=_hard_prepull_invoke),
                    mock.patch.dict(os.environ, {"KESTREL_PREPULL_RETRY_BASE_SEC": "0"}),
                ):
                    rc = hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-flaky", "--ka-dir", tmpdir])
                self.assertEqual(rc, hot_swap.EXIT_PREPULL_FAILED)
                self.assertEqual(pre_calls["n"], 1)
                t = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
                self.assertTrue(str(t.get("last_error", "")).startswith("prepull_failed:"))
        finally:
            httpd.shutdown()

    def test_hot_swap_prepull_transient_retry_exhausted(self) -> None:
        import hot_swap

        transient_stderr = "colab_mcp.ToolError: The service is currently unavailable."
        httpd, ep_port = self._start_hot_swap_health_server()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                self._hot_swap_transient_retry_fixture(tmpdir, ep_port)
                pre_calls = {"n": 0}

                def _always_transient_invoke(plan, script_path, phase_profile_id, phase_profile, phase, local_port, force_hook=False):
                    if phase == "prepull":
                        pre_calls["n"] += 1
                        plan.last_hook_stderr = transient_stderr
                        return 1
                    return 0

                fake_mcp = mock.Mock()
                fake_mcp.call.return_value = {"sessions": []}
                fake_mcp.call_reattaching.return_value = {"stdout": "KEEPALIVE_ROLLBACK_CLEAN_OK\n"}
                with (
                    mock.patch.object(hot_swap, "_load_colab_mcp", return_value=fake_mcp),
                    mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value=set()),
                    mock.patch.object(hot_swap, "_invoke_hook_phase", side_effect=_always_transient_invoke),
                    mock.patch.dict(os.environ, {"KESTREL_PREPULL_RETRY_BASE_SEC": "0"}),
                ):
                    rc = hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-flaky", "--ka-dir", tmpdir])
                self.assertEqual(rc, hot_swap.EXIT_PREPULL_FAILED)
                self.assertEqual(pre_calls["n"], 6)
                t = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
                self.assertTrue(str(t.get("last_error", "")).startswith("prepull_failed:"))
        finally:
            httpd.shutdown()

    def test_hot_swap_cutover_transient_retry_then_success_no_rollback(self) -> None:
        import hot_swap

        transient_stderr = "colab_mcp.ToolError: The service is currently unavailable."
        httpd, ep_port = self._start_hot_swap_health_server()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                self._hot_swap_transient_retry_fixture(tmpdir, ep_port)
                cut_calls = {"n": 0}
                rb_calls = {"n": 0}

                def _flaky_cutover_invoke(plan, script_path, phase_profile_id, phase_profile, phase, local_port, force_hook=False):
                    if phase == "prepull":
                        return 0
                    if phase == "cutover":
                        cut_calls["n"] += 1
                        if cut_calls["n"] == 1:
                            plan.last_hook_stderr = transient_stderr
                            return 1
                        return 0
                    rb_calls["n"] += 1
                    return 0

                fake_mcp = mock.Mock()
                fake_mcp.call.return_value = {"sessions": []}
                fake_mcp.call_reattaching.return_value = {"stdout": "KEEPALIVE_ROLLBACK_CLEAN_OK\n"}
                with (
                    mock.patch.object(hot_swap, "_load_colab_mcp", return_value=fake_mcp),
                    mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value=set()),
                    mock.patch.object(hot_swap, "_invoke_hook_phase", side_effect=_flaky_cutover_invoke),
                    mock.patch.dict(os.environ, {"KESTREL_PREPULL_RETRY_BASE_SEC": "0"}),
                ):
                    rc = hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-flaky", "--ka-dir", tmpdir])
                self.assertEqual(rc, hot_swap.EXIT_OK)
                self.assertEqual(cut_calls["n"], 2)
                self.assertEqual(rb_calls["n"], 0)
                t = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
                self.assertEqual((t["profile_id"], t["deploy_mode"]), ("model-flaky", "deploy"))
        finally:
            httpd.shutdown()

    def test_hot_swap_cutover_non_transient_failure_rolls_back_without_retry(self) -> None:
        import hot_swap

        httpd, ep_port = self._start_hot_swap_health_server()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                self._hot_swap_transient_retry_fixture(tmpdir, ep_port)
                cut_calls = {"n": 0}

                def _hard_cutover_invoke(plan, script_path, phase_profile_id, phase_profile, phase, local_port, force_hook=False):
                    if phase == "prepull":
                        return 0
                    if phase == "cutover":
                        cut_calls["n"] += 1
                        plan.last_hook_stderr = "sha256 mismatch for weights blob"
                        return 1
                    return 0

                fake_mcp = mock.Mock()
                fake_mcp.call.return_value = {"sessions": []}
                fake_mcp.call_reattaching.return_value = {"stdout": "KEEPALIVE_ROLLBACK_CLEAN_OK\n"}
                with (
                    mock.patch.object(hot_swap, "_load_colab_mcp", return_value=fake_mcp),
                    mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value=set()),
                    mock.patch.object(hot_swap, "_invoke_hook_phase", side_effect=_hard_cutover_invoke),
                    mock.patch.dict(os.environ, {"KESTREL_PREPULL_RETRY_BASE_SEC": "0"}),
                ):
                    rc = hot_swap.main(["--slot", "pro-slot-01", "--profile", "model-flaky", "--ka-dir", tmpdir])
                self.assertEqual(rc, hot_swap.EXIT_CUTOVER_FAILED)
                self.assertEqual(cut_calls["n"], 1)
                t = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
                self.assertIn("hot_swap_rolled_back:model-flaky", str(t.get("last_error", "")))
                self.assertEqual((t["profile_id"], t["deploy_mode"]), ("keepalive-only", "keepalive_only"))
        finally:
            httpd.shutdown()

    def test_hot_swap_slot_lock_mutex_and_midflight_slot_down_abort(self) -> None:
        import fcntl
        import signal
        import subprocess as sp
        import time
        import hot_swap

        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            ready_flag = os.path.join(tmpdir, "prepull_entered")
            hook_pid_f = os.path.join(tmpdir, "child_hook.pid")
            slow_hook = os.path.join(tmpdir, "slow_hook.py")
            pathlib.Path(slow_hook).write_text(
                "#!/usr/bin/env python3\n"
                "# KESTREL_SUPPORTS_DEPLOY_PHASES = 1\n"
                "import os, pathlib, sys, time\n"
                f"pathlib.Path({hook_pid_f!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
                f"pathlib.Path({ready_flag!r}).write_text('1', encoding='utf-8')\n"
                "time.sleep(25)\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            os.chmod(slow_hook, 0o755)
            p_path = os.path.join(tmpdir, "profiles.json")
            pathlib.Path(p_path).write_text(
                json.dumps({
                    "default": "keepalive-only",
                    "default_account": "primary_pro",
                    "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj-1"}},
                    "profiles": {"slow-model": {"name": "Slow-LLM", "short_name": "SlowLLM", "deploy_script": "slow_hook.py", "skip_local_health_check": True}},
                }),
                encoding="utf-8",
            )
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/rt-lock-01\n", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "profile_id": "keepalive-only", "account": "primary_pro", "tier": "Pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "keepalive_only", "local_port": 0, "status": "online", "runtime_name": "runtimes/rt-lock-01"}),
                encoding="utf-8",
            )

            # 1) Held switch.lock rejects concurrent swap with EXIT_LOCK_BUSY (73)
            lock_f = os.path.join(tmpdir, "state", "pro-slot-01", "switch.lock")
            with open(lock_f, "a+", encoding="utf-8") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                rc_busy = hot_swap.main(["--slot", "pro-slot-01", "--profile", "slow-model", "--ka-dir", tmpdir])
                self.assertEqual(rc_busy, hot_swap.EXIT_LOCK_BUSY)
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

            # 1b) Direct SIGTERM to foreground hot_swap.py triggers finally cleanup & kills child hook process group
            sig_proc = sp.Popen(
                [sys.executable, os.path.join(_REPO_ROOT, "scripts", "hot_swap.py"), "--slot", "pro-slot-01", "--profile", "slow-model", "--ka-dir", tmpdir],
                start_new_session=True,
                stdin=sp.DEVNULL,
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
            )
            try:
                for _ in range(60):
                    if os.path.isfile(ready_flag):
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.isfile(ready_flag))
                child_pid = int(pathlib.Path(hook_pid_f).read_text(encoding="utf-8").strip())
                os.kill(sig_proc.pid, signal.SIGTERM)
                sig_proc.wait(timeout=5)
                self.assertFalse(os.path.exists(os.path.join(tmpdir, "state", "pro-slot-01", "switch.pid")))
                self.assertFalse(os.path.exists(os.path.join(tmpdir, "state", "pro-slot-01", "switch_state.json")))
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)
            finally:
                if sig_proc.poll() is None:
                    sig_proc.kill()
                    sig_proc.wait(timeout=5)
            os.unlink(ready_flag)
            os.unlink(hook_pid_f)

            # 2) In-flight hot_swap shows live panel phase badge & gets cleanly terminated by execute_slot_down
            proc = sp.Popen(
                [sys.executable, os.path.join(_REPO_ROOT, "scripts", "hot_swap.py"), "--slot", "pro-slot-01", "--profile", "slow-model", "--ka-dir", tmpdir],
                start_new_session=True,
                stdin=sp.DEVNULL,
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
            )
            try:
                for _ in range(60):
                    if os.path.isfile(ready_flag):
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.isfile(ready_flag))
                self.assertFalse(tg_bot._is_verified_slot_hot_swap_pid(proc.pid, "pro-slot"))
                self.assertTrue(tg_bot._is_verified_slot_hot_swap_pid(proc.pid, "pro-slot-01"))
                fake_mcp_sh = os.path.join(tmpdir, "fake_mcp_acct.sh")
                pathlib.Path(fake_mcp_sh).write_text('#!/bin/bash\necho "{}"\nexit 0\n', encoding="utf-8")
                os.chmod(fake_mcp_sh, 0o755)
                with (
                    mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                    mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                    mock.patch.object(tg_bot, "MCP_ACCT", fake_mcp_sh),
                    mock.patch.object(tg_bot, "systemctl_is_active", return_value="active"),
                    mock.patch.object(tg_bot, "_stop_systemd_unit", return_value=""),
                    mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                    mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "80.0", "rate": "2.0/hr"}),
                ):
                    _, prof, _ = tg_bot.get_active_profile()
                    panel_mid = tg_bot.build_panel_text(prof)
                    self.assertIn("🔄 在线切换 → SlowLLM · 预拉取中", panel_mid)
                    _, _, warns = tg_bot.execute_slot_down("pro-slot-01", profile=prof)
                    self.assertEqual(warns, [])
                proc.wait(timeout=5)
                td_after = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
                self.assertEqual(td_after["status"], "stopped")
                self.assertFalse(os.path.exists(os.path.join(tmpdir, "bound", "pro-slot-01")))
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def _verify_remote_sandbox_prepull_and_cutover(
        self, llama_swap_hook: object, sample_mounts: str, yaml_txt: str, port: int, set_watched_cfg: object
    ) -> None:
        import hashlib
        import subprocess as sp
        import time

        hook = llama_swap_hook  # type: ignore[assignment]
        bind_watch = set_watched_cfg  # type: ignore[assignment]
        with tempfile.TemporaryDirectory() as sdir:
            shm_link = os.path.join(sdir, "sneaky_shm")
            os.symlink("/dev/shm", shm_link)
            with self.assertRaisesRegex(ValueError, "tmpfs"):
                hook.validate_weight_storage_target(os.path.join(shm_link, "m.gguf"), sample_mounts, 50 * 1024**3)

            # Remote prepull code rejects symlinked tmpfs in a real python3 -c subprocess
            bad_code = hook._build_remote_prepull_start_code(
                "pro-slot-01",
                [{"path": os.path.join(shm_link, "w.gguf"), "url": "file:///dev/null"}],
                "",
                0.0,
                run_id="bad1",
                work_dir=sdir,
                mounts_override=sample_mounts,
            )
            compile(bad_code, "<remote:bad_prepull>", "exec")
            bad_res = sp.run([sys.executable, "-c", bad_code], capture_output=True, text=True)
            self.assertNotEqual(bad_res.returncode, 0)
            self.assertIn("tmpfs", bad_res.stderr)

            # Adversarial quotes/newlines/hashes in weights & prepull_cmd compile and execute cleanly
            src_w = os.path.join(sdir, "src.bin")
            payload_b = b"gguf-test-weights"
            pathlib.Path(src_w).write_bytes(payload_b)
            dst_w = os.path.join(sdir, "models", "qwen'quote\"ok.gguf")
            marker_f = os.path.join(sdir, "cmd_ran.txt")
            start_code = hook._build_remote_prepull_start_code(
                "pro-slot-01",
                [{"path": dst_w, "url": f"file://{src_w}", "sha256": hashlib.sha256(payload_b).hexdigest()}],
                f"printf 'ok:#1' > {marker_f!r}",
                0.001,
                run_id="ok1",
                work_dir=sdir,
                mounts_override=sample_mounts,
            )
            compile(start_code, "<remote:prepull_start>", "exec")
            init_proc = sp.run([sys.executable, "-c", start_code], capture_output=True, text=True, check=True)
            st_path = hook._extract_prepull_status_path(init_proc.stdout)
            self.assertTrue(st_path.endswith("_ok1.json"))
            poll_code = hook._build_remote_prepull_poll_code(st_path)
            compile(poll_code, "<remote:prepull_poll>", "exec")
            for _ in range(40):
                p_out = sp.run([sys.executable, "-c", poll_code], capture_output=True, text=True, check=True).stdout.strip()
                st_obj = json.loads(p_out.splitlines()[-1])
                if st_obj.get("state") == "done":
                    break
                time.sleep(0.05)
            self.assertEqual(st_obj.get("state"), "done")
            self.assertEqual(pathlib.Path(dst_w).read_bytes(), payload_b)
            self.assertEqual(pathlib.Path(marker_f).read_text(encoding="utf-8"), "ok:#1")

            # Simulate an already-running process with '-listen 127.0.0.1:<port>' in cmdline; tunnel_cmd MUST still launch
            listen_addr = f"127.0.0.1:{port}"
            fake_swap_bin = os.path.join(sdir, "llama-swap")
            pathlib.Path(fake_swap_bin).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_swap_bin, 0o755)
            bind_watch(os.path.join(sdir, "config.yaml"))
            decoy = sp.Popen(
                [sys.executable, "-c", "import time; time.sleep(20)", "llama-swap", "-listen", listen_addr],
                stdin=sp.DEVNULL,
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
            )
            tun_marker = os.path.join(sdir, "tunnel_started.txt")
            cut_code = hook._build_remote_cutover_code(
                yaml_txt,
                "p-coder",
                "qwen-coder",
                False,
                f"{sys.executable} -c \"import pathlib, time; pathlib.Path({tun_marker!r}).write_text('up', encoding='utf-8'); time.sleep(20)\"",
                root_dir=sdir,
                listen_addr=listen_addr,
            )
            compile(cut_code, "<remote:cutover>", "exec")
            try:
                c_res = sp.run(
                    [sys.executable, "-c", cut_code],
                    env=dict(os.environ, LLAMA_SWAP_BIN=fake_swap_bin, KESTREL_SKIP_PROC_RETIRE="1"),
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("LLAMA_SWAP_READY:p-coder:qwen-coder", c_res.stdout)
                for _ in range(40):
                    if os.path.isfile(tun_marker):
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.isfile(tun_marker))
                tpid_parts = pathlib.Path(sdir, "tunnel.pid").read_text(encoding="utf-8").split()
                tpid = int(tpid_parts[0])
                self.assertNotEqual(tpid, decoy.pid)
                os.kill(tpid, 9)
                try:
                    os.waitpid(tpid, 0)
                except ChildProcessError:
                    pass
            finally:
                decoy.kill()
                decoy.wait(timeout=3)

    def test_llama_swap_hook_yaml_injection_tmpfs_guard_and_queued_http_switch(self) -> None:
        import http.server
        import socketserver
        import threading
        import time
        import llama_swap_hook

        sample_mounts = (
            "overlay / overlay rw,relatime 0 0\n"
            "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
            "tmpfs /run tmpfs rw,nosuid,nodev,mode=755 0 0\n"
            "tmpfs /mnt/ram\\040disk tmpfs rw 0 0\n"
        )
        with self.assertRaisesRegex(ValueError, "tmpfs"):
            llama_swap_hook.validate_weight_storage_target("/dev/shm/weights.gguf", sample_mounts, 50 * 1024**3)
        with self.assertRaisesRegex(ValueError, "tmpfs"):
            llama_swap_hook.validate_weight_storage_target("/mnt/ram disk/weights.gguf", sample_mounts, 50 * 1024**3)
        if os.path.islink("/var/run"):
            with self.assertRaisesRegex(ValueError, "tmpfs"):
                llama_swap_hook.validate_weight_storage_target("/var/run/weights.gguf", sample_mounts, 50 * 1024**3)
        with self.assertRaisesRegex(ValueError, "insufficient disk space"):
            llama_swap_hook.validate_weight_storage_target("/content/models/w.gguf", sample_mounts, 2 * 1024**3, 10 * 1024**3)
        self.assertNotIn("hf_sampleval12345", llama_swap_hook.redact_secrets("Authorization: Bearer hf_sampleval12345 https://u:p@h/m?auth=abc"))
        self.assertEqual(llama_swap_hook.DEFAULT_LLAMA_SWAP_URL, llama_swap_hook._resolve_llama_swap_download_url())
        self.assertEqual(llama_swap_hook.main(["runtimes/rt-1", "--slot", "../bad", "--profile", "p-coder"]), 2)
        self.assertEqual(llama_swap_hook.main(["runtimes/rt-1", "--local-port", "1022", "--profile", "p-coder"]), 2)

        profs = {
            "p-coder": {
                "llama_swap": {
                    "model_id": "qwen-coder",
                    "cmd": '/content/llama-server --host 127.0.0.1 --port ${PORT} --prompt "hi: #inject\npwn: 1"',
                    "aliases": ["coder:v1"],
                    "env": ["FLAG=a:b#c"],
                }
            },
            "p-reason": {
                "llama_swap": {
                    "model_id": "r1-reason",
                    "cmd": "/content/llama-server --host 127.0.0.1 --port ${PORT} -m /content/r1.gguf",
                }
            },
            "p-bad": {
                "llama_swap": {
                    "model_id": "broken-model",
                    "cmd": "/content/llama-server --host 127.0.0.1 --port ${PORT} -m /content/bad.gguf",
                }
            },
        }
        yaml_coder_single, act_mid = llama_swap_hook.generate_llama_swap_config("p-coder", profs)
        yaml_reason_single, reason_mid = llama_swap_hook.generate_llama_swap_config("p-reason", profs)
        self.assertEqual((act_mid, reason_mid), ("qwen-coder", "r1-reason"))
        self.assertIn("includeAliasesInList: false", yaml_coder_single)
        self.assertIn("# kestrel-pins: ", yaml_coder_single)
        self.assertNotIn("\nprofiles:\n", yaml_coder_single)
        self.assertIn('"qwen-coder":', yaml_coder_single)
        self.assertNotIn('"r1-reason":', yaml_coder_single)
        self.assertNotEqual(yaml_coder_single, yaml_reason_single)
        for p_cfg in profs.values():
            p_cfg["llama_swap"]["expose_all_compatible_models"] = True
        yaml_coder, _ = llama_swap_hook.generate_llama_swap_config("p-coder", profs)
        yaml_reason, _ = llama_swap_hook.generate_llama_swap_config("p-reason", profs)
        yaml_bad, _ = llama_swap_hook.generate_llama_swap_config("p-bad", profs)
        self.assertEqual(yaml_coder, yaml_reason)
        self.assertEqual(yaml_reason, yaml_bad)
        self.assertNotIn("on_startup", yaml_coder)
        self.assertNotIn("\npwn: 1", yaml_coder)
        self.assertIn("\\npwn: 1", yaml_coder)

        swap_calls: list[tuple[str, str]] = []
        state_lock = threading.Lock()
        swap_state: dict[str, object] = {"active": None, "profiles": set(), "watch_path": "", "paused": False}
        watch_sig: dict[str, tuple[int, int]] = {"last": (0, 0)}
        stop_watch = threading.Event()

        def _set_watched_cfg(path: str) -> None:
            with state_lock:
                swap_state["watch_path"] = path
                if os.path.isfile(path):
                    st = os.stat(path)
                    watch_sig["last"] = (st.st_ino, st.st_mtime_ns)
                    txt = pathlib.Path(path).read_text(encoding="utf-8")
                    swap_state["profiles"] = set(llama_swap_hook._parse_yaml_sections(txt)[1].keys())
                else:
                    watch_sig["last"] = (0, 0)
                    swap_state["profiles"] = set()
                swap_state["active"] = None

        def _async_watch_loop() -> None:
            while not stop_watch.is_set():
                time.sleep(0.02)
                with state_lock:
                    wp = str(swap_state["watch_path"])
                    paused = bool(swap_state["paused"])
                if paused or not wp or not os.path.isfile(wp):
                    continue
                try:
                    st = os.stat(wp)
                    cur_sig = (st.st_ino, st.st_mtime_ns)
                    if cur_sig == watch_sig["last"]:
                        continue
                    watch_sig["last"] = cur_sig
                    snap_txt = pathlib.Path(wp).read_text(encoding="utf-8")
                except OSError:
                    continue
                # Simulate llama-swap -watch-config 0.25s async debounce + ProxyManager rebuild resetting active=None
                time.sleep(0.25)
                new_pids = set(llama_swap_hook._parse_yaml_sections(snap_txt)[1].keys())
                with state_lock:
                    swap_state["profiles"] = new_pids
                    swap_state["active"] = None

        threading.Thread(target=_async_watch_loop, daemon=True).start()

        class _MockLlamaSwap(http.server.BaseHTTPRequestHandler):
            def do_PUT(self) -> None:
                ln = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(ln).decode("utf-8"))
                if "name" not in body:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b'{"error":"missing name field"}')
                    return
                pname = str(body["name"])
                swap_calls.append(("PUT", f"{self.path}:{pname}"))
                with state_lock:
                    ok_p = pname in swap_state["profiles"]  # type: ignore[operator]
                    if ok_p:
                        swap_state["active"] = pname
                self.send_response(200 if ok_p else 404)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def do_GET(self) -> None:
                swap_calls.append(("GET", self.path))
                if self.path == "/running":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"running":[]}')
                    return
                if self.path == "/api/profiles":
                    with state_lock:
                        payload = {"active": swap_state["active"], "profiles": sorted(swap_state["profiles"])}  # type: ignore[arg-type]
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps(payload).encode("utf-8"))
                    return
                code = 503 if "broken-model" in self.path else 200
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')

            def log_message(self, *_a: object) -> None:
                return

        with socketserver.TCPServer(("127.0.0.1", 0), _MockLlamaSwap) as httpd:
            port = int(httpd.server_address[1])
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                base_u = f"http://127.0.0.1:{port}"
                with tempfile.TemporaryDirectory() as tmpdir:
                    cfg_p = os.path.join(tmpdir, "config.yaml")
                    pathlib.Path(cfg_p).write_text("# bootstrap-v0\n", encoding="utf-8")
                    _set_watched_cfg(cfg_p)

                    # Round A: initial write waits for 0.25s async reload then activates p-coder
                    llama_swap_hook.switch_local_llama_swap(base_u, cfg_p, yaml_coder, "p-coder", "qwen-coder", timeout=5.0)
                    self.assertEqual(pathlib.Path(f"{cfg_p}.prev").read_text(encoding="utf-8"), "# bootstrap-v0\n")
                    inode_a = os.stat(cfg_p).st_ino

                    # Round A -> B: unchanged static routing table MUST NOT rewrite config.yaml
                    llama_swap_hook.switch_local_llama_swap(base_u, cfg_p, yaml_reason, "p-reason", "r1-reason", timeout=5.0)
                    self.assertEqual(os.stat(cfg_p).st_ino, inode_a)
                    self.assertIn(("PUT", "/api/profiles/active:p-reason"), swap_calls)

                    # Parameter edit on existing profile (same profile ID set!) MUST arm & wait past 0.25s async reset to None
                    with state_lock:
                        swap_state["active"] = None
                    profs_tuned = json.loads(json.dumps(profs))
                    profs_tuned["p-coder"]["llama_swap"]["cmd"] += " --ctx-size 16384"
                    yaml_tuned, _ = llama_swap_hook.generate_llama_swap_config("p-coder", profs_tuned)
                    llama_swap_hook.switch_local_llama_swap(base_u, cfg_p, yaml_tuned, "p-coder", "qwen-coder", timeout=5.0)
                    time.sleep(0.35)
                    st_chk, body_chk = llama_swap_hook._http_call(f"{base_u}/api/profiles", method="GET", timeout=2.0)
                    self.assertEqual((st_chk, json.loads(body_chk)["active"]), (200, "p-coder"))

                    # Legacy {"profile": ...} returns HTTP 400; unknown profile returns HTTP 404 RuntimeError
                    st_bad_body, _ = llama_swap_hook._http_call(
                        f"{base_u}/api/profiles/active", method="PUT", json_body={"profile": "p-coder"}, timeout=5.0
                    )
                    self.assertEqual(st_bad_body, 400)
                    with self.assertRaisesRegex(RuntimeError, "HTTP 404"):
                        llama_swap_hook.switch_local_llama_swap(base_u, cfg_p, yaml_tuned, "p-nonexistent", "r1-reason", timeout=5.0)

                    # Adding extra broken profile fails at upstream health -> rollback to p-reason skips disk rewrite (equiv!)
                    profs_extra = json.loads(json.dumps(profs_tuned))
                    profs_extra["p-extra-bad"] = {
                        "llama_swap": {"model_id": "broken-model-2", "cmd": "llama-server -m /bad2", "expose_all_compatible_models": True}
                    }
                    yaml_extra, _ = llama_swap_hook.generate_llama_swap_config("p-extra-bad", profs_extra)
                    with self.assertRaises(RuntimeError):
                        llama_swap_hook.switch_local_llama_swap(base_u, cfg_p, yaml_extra, "p-extra-bad", "broken-model-2", timeout=5.0)
                    inode_pre_rb = os.stat(cfg_p).st_ino
                    llama_swap_hook.switch_local_llama_swap(
                        base_u, cfg_p, yaml_tuned, "p-reason", "r1-reason", timeout=5.0, restore_prev_backup=True
                    )
                    self.assertEqual(os.stat(cfg_p).st_ino, inode_pre_rb)
                    time.sleep(0.35)
                    _, body_rb = llama_swap_hook._http_call(f"{base_u}/api/profiles", method="GET", timeout=2.0)
                    self.assertEqual(json.loads(body_rb)["active"], "p-reason")

                    # Hung watcher raises explicit timeout RuntimeError instead of silently continuing
                    with state_lock:
                        swap_state["paused"] = True
                    try:
                        with self.assertRaisesRegex(RuntimeError, "timed out waiting for llama-swap config reload"):
                            llama_swap_hook.switch_local_llama_swap(base_u, cfg_p, yaml_coder, "p-coder", "qwen-coder", timeout=0.6)
                    finally:
                        with state_lock:
                            swap_state["paused"] = False

                self._verify_remote_sandbox_prepull_and_cutover(llama_swap_hook, sample_mounts, yaml_coder, port, _set_watched_cfg)
            finally:
                stop_watch.set()
                httpd.shutdown()

    def test_telegram_switch_command_two_step_callbacks_and_nonblocking_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            hook_f = os.path.join(tmpdir, "noop_hook.py")
            pathlib.Path(hook_f).write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            os.chmod(hook_f, 0o755)
            p_path = os.path.join(tmpdir, "profiles.json")
            pathlib.Path(p_path).write_text(
                json.dumps({
                    "default": "p-coder",
                    "default_account": "primary_pro",
                    "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj-1", "max_slots": 4}},
                    "profiles": {
                        "p-coder": {"name": "Qwen Coder", "short_name": "Qwen-Coder", "deploy_script": hook_f, "compatible_specs": ["l4"]},
                        "p-reason": {"name": "R1 Distill", "short_name": "R1-Distill", "deploy_script": hook_f, "compatible_specs": ["l4"]},
                        "p-h100-only": {"name": "H100 Giant", "deploy_script": hook_f, "compatible_specs": ["h100"]},
                    },
                }),
                encoding="utf-8",
            )
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/rt-sw-1\n", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "profile_id": "p-coder", "account": "primary_pro", "tier": "Pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "deploy", "local_port": 18090, "status": "online", "runtime_name": "runtimes/rt-sw-1"}),
                encoding="utf-8",
            )
            fake_proc = mock.Mock(pid=43210)
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="active"),
                mock.patch.object(tg_bot, "check_health", return_value=(True, "ok")),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "95.0", "rate": "2.0/hr"}),
                mock.patch.object(tg_bot.subprocess, "Popen", return_value=fake_proc) as m_popen,
                mock.patch.object(tg_bot, "send_message") as m_send,
                mock.patch.object(tg_bot, "edit_message_text") as m_edit,
                mock.patch.object(tg_bot, "answer_callback_query") as m_ans,
            ):
                _, prof, _ = tg_bot.get_active_profile()
                self.assertIn("Qwen-Coder", tg_bot.build_panel_text(prof))

                # 1 bound slot: sw_menu jumps straight to compatible profile picker (h100-only hidden)
                tg_bot.handle_callback_action({"id": "c1", "data": "sw_menu", "message": {"message_id": 11}}, "tok", "1")
                mk1 = m_edit.call_args.kwargs["reply_markup"]
                cbs1 = [b["callback_data"] for r in mk1["inline_keyboard"] for b in r]
                exp_tok = tg_bot.make_swap_callback_token("pro-slot-01", "p-reason")
                self.assertIn(exp_tok, cbs1)
                self.assertNotIn(tg_bot.make_swap_callback_token("pro-slot-01", "p-h100-only"), cbs1)

                # Clicking sw_go:<digest12> dispatches background hot_swap.py with stdin=DEVNULL and reaps via wait()
                tg_bot.handle_callback_action({"id": "c2", "data": exp_tok, "message": {"message_id": 11}}, "tok", "1")
                self.assertEqual(m_popen.call_count, 1)
                self.assertEqual(m_popen.call_args.kwargs.get("stdin"), tg_bot.subprocess.DEVNULL)
                p_cmd = m_popen.call_args.args[0]
                self.assertIn("--slot", p_cmd)
                self.assertIn("p-reason", p_cmd)
                fake_proc.wait.assert_called()

                # /switch <profile> with 1 bound slot dispatches directly; with 2 bound slots prompts slot selection
                tg_bot.handle_text_action("/switch p-reason", "tok", "1")
                self.assertEqual(m_popen.call_count, 2)
                pathlib.Path(tmpdir, "want", "pro-slot-02").write_text("", encoding="utf-8")
                pathlib.Path(tmpdir, "bound", "pro-slot-02").write_text("runtimes/rt-sw-2\n", encoding="utf-8")
                tg_bot.handle_text_action("/switch p-reason", "tok", "1")
                self.assertEqual(m_popen.call_count, 2)
                self.assertIn("2</b> 个在线实例", m_send.call_args.args[2])
                tg_bot.handle_text_action("/switch pro-slot-02 p-reason", "tok", "1")
                self.assertEqual(m_popen.call_count, 3)
                _ = m_ans

    def _assert_warm_runner_fast_path(
        self, llama_swap_hook: object, runner_p: str, specs_p: str, up_port: int, sample_mounts: str
    ) -> None:
        import subprocess as sp
        import time

        hook = llama_swap_hook  # type: ignore[assignment]
        warm_proc = sp.Popen(
            [sys.executable, runner_p, "--spec-file", specs_p, "--model-id", "r1-reason", "--port", str(up_port)],
            env=dict(os.environ, KESTREL_MOUNTS_OVERRIDE=sample_mounts),
            stdin=sp.DEVNULL,
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
        )
        try:
            warm_ok = False
            for _ in range(40):
                try:
                    wst, wbody = hook._http_call(f"http://127.0.0.1:{up_port}/health", timeout=1.0)
                    self.assertNotEqual(wst, 503)
                    if wst == 200 and json.loads(wbody).get("pid") == warm_proc.pid:
                        warm_ok = True
                        break
                except OSError:
                    pass
                time.sleep(0.03)
            self.assertTrue(warm_ok)
            warm_proc.terminate()
            warm_proc.wait(timeout=3)
        finally:
            if warm_proc.poll() is None:
                warm_proc.kill()
                warm_proc.wait(timeout=3)

    def _assert_runner_truncation_guard(
        self, runner_p: str, dl_port: int, up_port: int, tmpdir: str, sample_mounts: str
    ) -> None:
        import subprocess as sp

        trunc_dst = os.path.join(tmpdir, "models", "trunc-unhashed.gguf")
        os.makedirs(os.path.dirname(trunc_dst), exist_ok=True)
        pathlib.Path(f"{trunc_dst}.999999.part").write_bytes(b"stale")
        trunc_specs = os.path.join(tmpdir, "trunc_specs.json")
        pathlib.Path(trunc_specs).write_text(
            json.dumps({
                "m-trunc": {
                    "raw_cmd": "/bin/true --port ${PORT}",
                    "weights": [{"url": f"http://127.0.0.1:{dl_port}/trunc.gguf", "path": trunc_dst}],
                }
            }),
            encoding="utf-8",
        )
        trunc_run = sp.run(
            [sys.executable, runner_p, "--spec-file", trunc_specs, "--model-id", "m-trunc", "--port", str(up_port)],
            env=dict(os.environ, KESTREL_MOUNTS_OVERRIDE=sample_mounts),
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(trunc_run.returncode, 0)
        self.assertIn("truncated download", trunc_run.stderr)
        self.assertFalse(os.path.exists(trunc_dst))
        self.assertFalse(os.path.exists(f"{trunc_dst}.sha256"))
        self.assertEqual([f for f in os.listdir(os.path.dirname(trunc_dst)) if f.startswith("trunc-unhashed.gguf")], [])

    def _assert_runner_sigterm_cleanup(
        self, runner_p: str, dl_port: int, up_port: int, tmpdir: str, sample_mounts: str
    ) -> None:
        import signal
        import subprocess as sp
        import time

        hang_dst = os.path.join(tmpdir, "models", "hang-dl.gguf")
        hang_specs = os.path.join(tmpdir, "hang_specs.json")
        child_pid_f = os.path.join(tmpdir, "prepull_child.pid")
        pathlib.Path(hang_specs).write_text(
            json.dumps({
                "m-hang-dl": {
                    "raw_cmd": "/bin/true --port ${PORT}",
                    "weights": [{"url": f"http://127.0.0.1:{dl_port}/hang.gguf", "path": hang_dst}],
                },
                "m-hang-cmd": {
                    "raw_cmd": "/bin/true --port ${PORT}",
                    "weights": [],
                    "prepull_cmd": f"{sys.executable} -c \"import os, pathlib, time; pathlib.Path({child_pid_f!r}).write_text(str(os.getpid())); time.sleep(30)\"",
                },
            }),
            encoding="utf-8",
        )
        dl_proc = sp.Popen(
            [sys.executable, runner_p, "--spec-file", hang_specs, "--model-id", "m-hang-dl", "--port", str(up_port)],
            env=dict(os.environ, KESTREL_MOUNTS_OVERRIDE=sample_mounts),
            stdin=sp.DEVNULL,
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
        )
        try:
            for _ in range(60):
                if any(f.startswith("hang-dl.gguf.") and f.endswith(".part") for f in os.listdir(os.path.dirname(hang_dst))):
                    break
                time.sleep(0.03)
            dl_proc.send_signal(signal.SIGTERM)
            self.assertEqual(dl_proc.wait(timeout=3), 128 + signal.SIGTERM)
            self.assertFalse(os.path.exists(hang_dst))
            self.assertEqual([f for f in os.listdir(os.path.dirname(hang_dst)) if f.startswith("hang-dl.gguf")], [])
        finally:
            if dl_proc.poll() is None:
                dl_proc.kill()
                dl_proc.wait(timeout=3)

        cmd_proc = sp.Popen(
            [sys.executable, runner_p, "--spec-file", hang_specs, "--model-id", "m-hang-cmd", "--port", str(up_port)],
            env=dict(os.environ, KESTREL_MOUNTS_OVERRIDE=sample_mounts),
            stdin=sp.DEVNULL,
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
        )
        try:
            for _ in range(60):
                if os.path.isfile(child_pid_f):
                    break
                time.sleep(0.03)
            self.assertTrue(os.path.isfile(child_pid_f))
            cpid = int(pathlib.Path(child_pid_f).read_text(encoding="utf-8").strip())
            cmd_proc.send_signal(signal.SIGTERM)
            self.assertEqual(cmd_proc.wait(timeout=3), 128 + signal.SIGTERM)
            with self.assertRaises(ProcessLookupError):
                os.kill(cpid, 0)
        finally:
            if cmd_proc.poll() is None:
                cmd_proc.kill()
                cmd_proc.wait(timeout=3)

    def _assert_nested_prepull_and_spec_rev_rollback(
        self, llama_swap_hook: object, runner_p: str, tmpdir: str
    ) -> None:
        import subprocess as sp

        hook = llama_swap_hook  # type: ignore[assignment]
        # 1) Nested llama_swap.models extraction in _extract_prepull_spec
        nested_prof = {
            "id": "p-nested",
            "llama_swap": {
                "prepull_timeout_sec": 900,
                "models": {
                    "m-alpha": {
                        "cmd": "llama-server -m /content/a.gguf",
                        "weights": [{"path": "/content/a.gguf", "url": "https://example.invalid/a.gguf"}],
                        "prepull_cmd": "echo alpha",
                        "min_free_gb": 4.0,
                    },
                    "m-beta": {
                        "cmd": "llama-server -m /content/b.gguf",
                        "weights": [{"path": "/content/b.gguf", "url": "https://example.invalid/b.gguf"}],
                        "min_free_gb": 12.5,
                    },
                },
            },
        }
        w_list, p_cmd, min_gb, t_sec, eff_mid = hook._extract_prepull_spec(nested_prof, "")
        self.assertEqual([w["path"] for w in w_list], ["/content/a.gguf", "/content/b.gguf"])
        self.assertEqual((p_cmd, min_gb, t_sec, eff_mid), ("echo alpha", 12.5, 900.0, "m-alpha"))

        # 2) model_specs.json.prev backup/restore + --spec-rev versioned lookup across failed cutover & rollback
        rb_dir = os.path.join(tmpdir, "rb_swap")
        os.makedirs(rb_dir, exist_ok=True)
        good_out = os.path.join(rb_dir, "ran_cmd.txt")
        good_w = os.path.join(rb_dir, "good.gguf")
        pathlib.Path(good_w).write_bytes(b"ok")
        good_profs = {
            "p-coder": {
                "llama_swap": {
                    "model_id": "qwen-coder",
                    "cmd": f"{sys.executable} -c \"import pathlib; pathlib.Path({good_out!r}).write_text('good:${{PORT}}')\"",
                    "weights": [{"path": good_w}],
                }
            }
        }
        _, specs_p, good_manifest = hook.materialize_swap_runner_assets(rb_dir, good_profs)
        good_rev = next(k.split("@", 1)[1] for k in good_manifest if k.startswith("qwen-coder@"))

        bad_profs = {
            "p-coder": {
                "llama_swap": {
                    "model_id": "qwen-coder",
                    "cmd": f"{sys.executable} -c \"import sys; sys.exit(9)\"",
                    "weights": [{"path": good_w}],
                }
            }
        }
        # Simulate failed cutover overwriting model_specs.json (while saving model_specs.json.prev)
        hook.materialize_swap_runner_assets(rb_dir, bad_profs, restore_prev_backup=False)
        self.assertTrue(os.path.isfile(f"{specs_p}.prev"))
        # Rollback (even while bad_profs is still passed from disk) restores model_specs.json.prev!
        hook.materialize_swap_runner_assets(rb_dir, bad_profs, restore_prev_backup=True)
        restored = json.loads(pathlib.Path(specs_p).read_text(encoding="utf-8"))
        self.assertIn("good:", restored["qwen-coder"]["raw_cmd"])
        self.assertIn("good:", restored[f"qwen-coder@{good_rev}"]["raw_cmd"])
        rb_run = sp.run(
            [sys.executable, runner_p, "--spec-file", specs_p, "--model-id", "qwen-coder", "--spec-rev", good_rev, "--port", "18095"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(rb_run.returncode, 0)
        self.assertEqual(pathlib.Path(good_out).read_text(encoding="utf-8"), "good:18095")

    def test_kestrel_model_runner_cold_pull_progress_keepalive_warm_exec_and_tmpfs_guard(self) -> None:
        import hashlib
        import http.server
        import signal
        import socket
        import socketserver
        import subprocess as sp
        import threading
        import time
        import llama_swap_hook

        weight_payload = b"GGUF-LAZY-MODEL-" * (32 * 1024)  # 512 KiB
        weight_sha = hashlib.sha256(weight_payload).hexdigest()
        dl_hits = {"count": 0}

        class _SlowWeightServer(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/trunc.gguf":
                    self.close_connection = True
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(weight_payload)))
                    self.end_headers()
                    self.wfile.write(weight_payload[:131072])
                    self.wfile.flush()
                    return
                if self.path == "/hang.gguf":
                    self.close_connection = True
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(weight_payload) * 2))
                    self.end_headers()
                    self.wfile.write(weight_payload[:65536])
                    self.wfile.flush()
                    time.sleep(1.2)
                    return
                dl_hits["count"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(weight_payload)))
                self.end_headers()
                step = 128 * 1024
                for off in range(0, len(weight_payload), step):
                    time.sleep(0.08)
                    self.wfile.write(weight_payload[off : off + step])
                    self.wfile.flush()

            def log_message(self, *_a: object) -> None:
                return

        with socketserver.TCPServer(("127.0.0.1", 0), _SlowWeightServer) as dl_srv:
            dl_port = int(dl_srv.server_address[1])
            threading.Thread(target=dl_srv.serve_forever, daemon=True).start()
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    fake_backend = os.path.join(tmpdir, "mock_llama_server.py")
                    pathlib.Path(fake_backend).write_text(
                        "#!/usr/bin/env python3\n"
                        "import argparse, http.server, json, os, socketserver\n"
                        "ap = argparse.ArgumentParser(); ap.add_argument('--port', type=int, required=True)\n"
                        "ap.add_argument('--model', required=True); ns = ap.parse_args()\n"
                        "assert os.path.isfile(ns.model)\n"
                        "class S(socketserver.TCPServer): allow_reuse_address = True\n"
                        "class H(http.server.BaseHTTPRequestHandler):\n"
                        "    def do_GET(self):\n"
                        "        b = json.dumps({'status': 'ok', 'pid': os.getpid(), 'size': os.path.getsize(ns.model)}).encode()\n"
                        "        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
                        "    def log_message(self, *a): pass\n"
                        "S(('127.0.0.1', ns.port), H).serve_forever()\n",
                        encoding="utf-8",
                    )
                    os.chmod(fake_backend, 0o755)

                    dst_weight = os.path.join(tmpdir, "models", "r1-cold.gguf")
                    pre_flag = os.path.join(tmpdir, "prepull_hook.txt")
                    profs = {
                        "p-plain": {"llama_swap": {"model_id": "plain-m", "cmd": "/bin/true --port ${PORT}"}},
                        "p-reason": {
                            "llama_swap": {
                                "model_id": "r1-reason",
                                "cmd": f"{sys.executable} {fake_backend} --model {dst_weight} --port ${{PORT}}",
                                "prepull_cmd": f"printf 'pre_ok' > {pre_flag!r}",
                                "weights": [{"url": f"http://127.0.0.1:{dl_port}/r1.gguf", "path": dst_weight, "sha256": weight_sha}],
                            }
                        },
                    }
                    yaml_txt, _ = llama_swap_hook.generate_llama_swap_config(
                        "p-reason", profs, work_dir=tmpdir, python_bin=sys.executable, expose_all_compatible_models=True
                    )
                    self.assertIn("kestrel_model_runner.py", yaml_txt)
                    self.assertIn('"/bin/true --port ${PORT}"', yaml_txt)

                    runner_p, specs_p, _ = llama_swap_hook.materialize_swap_runner_assets(tmpdir, profs)
                    ino_1 = (os.stat(runner_p).st_ino, os.stat(specs_p).st_ino)
                    llama_swap_hook.materialize_swap_runner_assets(tmpdir, profs)
                    self.assertEqual((os.stat(runner_p).st_ino, os.stat(specs_p).st_ino), ino_1)

                    with socket.socket() as probe_s:
                        probe_s.bind(("127.0.0.1", 0))
                        up_port = int(probe_s.getsockname()[1])

                    sample_mounts = "overlay / overlay rw 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n"
                    runner_proc = sp.Popen(
                        [sys.executable, runner_p, "--spec-file", specs_p, "--model-id", "r1-reason", "--port", str(up_port)],
                        env=dict(os.environ, KESTREL_MOUNTS_OVERRIDE=sample_mounts),
                        stdin=sp.DEVNULL,
                        stdout=sp.PIPE,
                        stderr=sp.PIPE,
                        text=True,
                    )
                    seen_503: list[float] = []
                    ready_body: dict = {}
                    try:
                        deadline = time.monotonic() + 8.0
                        while time.monotonic() < deadline:
                            try:
                                st, body = llama_swap_hook._http_call(f"http://127.0.0.1:{up_port}/health", timeout=1.0)
                            except OSError:
                                time.sleep(0.03)
                                continue
                            if st == 503:
                                seen_503.append(float(json.loads(body)["progress"]))
                            elif st == 200:
                                ready_body = json.loads(body)
                                break
                            time.sleep(0.05)
                        self.assertGreaterEqual(len(seen_503), 1)
                        self.assertEqual(seen_503, sorted(seen_503))
                        self.assertEqual(ready_body.get("status"), "ok")
                        self.assertEqual(ready_body.get("pid"), runner_proc.pid)
                        self.assertEqual(ready_body.get("size"), len(weight_payload))
                        self.assertTrue(os.path.isfile(f"{dst_weight}.sha256"))
                        self.assertEqual(pathlib.Path(pre_flag).read_text(encoding="utf-8"), "pre_ok")
                        os.kill(runner_proc.pid, signal.SIGTERM)
                        runner_proc.wait(timeout=3)
                    finally:
                        if runner_proc.poll() is None:
                            runner_proc.kill()
                            runner_proc.wait(timeout=3)
                        if runner_proc.stdout:
                            runner_proc.stdout.close()
                        if runner_proc.stderr:
                            runner_proc.stderr.close()

                    # Warm fast-path: .sha256 + .done stamps exec directly with 0 503s and 0 extra downloads
                    self.assertEqual(dl_hits["count"], 1)
                    self._assert_warm_runner_fast_path(llama_swap_hook, runner_p, specs_p, up_port, sample_mounts)
                    self.assertEqual(dl_hits["count"], 1)

                    # Symlinked tmpfs (/dev/shm) must also be rejected inside kestrel_model_runner.py
                    shm_lnk = os.path.join(tmpdir, "shm_lnk")
                    os.symlink("/dev/shm", shm_lnk)
                    bad_specs_p = os.path.join(tmpdir, "bad_specs.json")
                    pathlib.Path(bad_specs_p).write_text(
                        json.dumps({
                            "bad-m": {
                                "raw_cmd": "/bin/true --port ${PORT}",
                                "weights": [{"url": f"http://127.0.0.1:{dl_port}/r1.gguf", "path": os.path.join(shm_lnk, "x.gguf")}],
                            }
                        }),
                        encoding="utf-8",
                    )
                    bad_run = sp.run(
                        [sys.executable, runner_p, "--spec-file", bad_specs_p, "--model-id", "bad-m", "--port", str(up_port)],
                        env=dict(os.environ, KESTREL_MOUNTS_OVERRIDE=sample_mounts),
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(bad_run.returncode, 0)
                    self.assertIn("tmpfs", bad_run.stderr)

                    self._assert_runner_truncation_guard(runner_p, dl_port, up_port, tmpdir, sample_mounts)
                    self._assert_runner_sigterm_cleanup(runner_p, dl_port, up_port, tmpdir, sample_mounts)
                    self._assert_nested_prepull_and_spec_rev_rollback(llama_swap_hook, runner_p, tmpdir)
            finally:
                dl_srv.shutdown()

    def test_dual_mode_running_sync_panel_badges_and_hot_swap_drift_recovery(self) -> None:
        import http.server
        import socketserver
        import threading
        import hot_swap

        router_state: dict[str, object] = {"running_mids": ["qwen-coder"], "status_code": 200}

        class _LiveRouterHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/running":
                    code = int(router_state["status_code"])  # type: ignore[arg-type]
                    if code != 200:
                        self.send_response(code)
                        self.end_headers()
                        return
                    mids = list(router_state["running_mids"])  # type: ignore[arg-type]
                    items = [{"model": m, "state": "ready"} for m in mids if m]
                    body = json.dumps({"running": items}).encode("utf-8")
                else:
                    body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a: object) -> None:
                return

        with socketserver.TCPServer(("127.0.0.1", 0), _LiveRouterHandler) as httpd:
            port = int(httpd.server_address[1])
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                with tempfile.TemporaryDirectory() as tmpdir:
                    for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                        os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
                    hook_log = os.path.join(tmpdir, "hook_calls.jsonl")
                    state_f = os.path.join(tmpdir, "router_mid.txt")
                    pathlib.Path(state_f).write_text("qwen-coder", encoding="utf-8")
                    hook_py = os.path.join(tmpdir, "sync_hook.py")
                    pathlib.Path(hook_py).write_text(
                        "#!/usr/bin/env python3\n"
                        "# KESTREL_SUPPORTS_DEPLOY_PHASES = 1\n"
                        "import json, os, pathlib, sys\n"
                        "ph = os.environ.get('KESTREL_DEPLOY_PHASE', '')\n"
                        "pid = os.environ.get('KESTREL_PROFILE_ID', '')\n"
                        f"with open({hook_log!r}, 'a', encoding='utf-8') as f: f.write(json.dumps([ph, pid]) + '\\n')\n"
                        "if ph == 'cutover' and pid == 'p-coder':\n"
                        f"    pathlib.Path({state_f!r}).write_text('qwen-coder', encoding='utf-8')\n"
                        "sys.exit(0)\n",
                        encoding="utf-8",
                    )
                    os.chmod(hook_py, 0o755)
                    p_path = os.path.join(tmpdir, "profiles.json")
                    profs_cfg = {
                        "p-coder": {
                            "name": "Qwen Coder",
                            "short_name": "Qwen-Coder",
                            "local_port": port,
                            "deploy_script": "sync_hook.py",
                            "compatible_specs": ["l4"],
                            "llama_swap": {"model_id": "qwen-coder", "cmd": "llama-server -m /a.gguf"},
                        },
                        "p-reason": {
                            "name": "R1 Distill",
                            "short_name": "R1-Distill",
                            "local_port": port,
                            "deploy_script": "sync_hook.py",
                            "compatible_specs": ["l4"],
                            "llama_swap": {"model_id": "r1-reason", "cmd": "llama-server -m /b.gguf"},
                        },
                    }
                    pathlib.Path(p_path).write_text(
                        json.dumps({
                            "default": "p-coder",
                            "default_account": "primary_pro",
                            "port_pool": [port],
                            "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj-1", "max_slots": 4}},
                            "profiles": profs_cfg,
                        }),
                        encoding="utf-8",
                    )
                    pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("", encoding="utf-8")
                    pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/rt-dual-1\n", encoding="utf-8")
                    pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(
                        json.dumps({"slot": "pro-slot-01", "profile_id": "p-coder", "account": "primary_pro", "tier": "Pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "deploy", "local_port": port, "status": "online", "runtime_name": "runtimes/rt-dual-1"}),
                        encoding="utf-8",
                    )

                    with (
                        mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                        mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                        mock.patch.object(tg_bot, "systemctl_is_active", return_value="active"),
                        mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                        mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "90.0", "rate": "2.0/hr"}),
                    ):
                        _, prof, _ = tg_bot.get_active_profile()
                        # 1) Match + multi-model sidecar (any(m in def_mids)) + HTTP 405 non-llama-swap fallback are all no-op
                        self.assertIn("Qwen-Coder", tg_bot.build_panel_text(prof))
                        router_state["running_mids"] = ["embed-sidecar", "qwen-coder"]
                        self.assertIn("Qwen-Coder", tg_bot.build_panel_text(prof))
                        router_state["status_code"] = 405
                        self.assertEqual(hot_swap.main(["--slot", "pro-slot-01", "--profile", "p-coder", "--ka-dir", tmpdir]), 0)
                        router_state["status_code"] = 200
                        router_state["running_mids"] = ["qwen-coder"]
                        self.assertEqual(hot_swap.main(["--slot", "pro-slot-01", "--profile", "p-coder", "--ka-dir", tmpdir]), 0)
                        self.assertFalse(os.path.exists(hook_log))

                        # 2) Simulate API client auto-switching llama-swap VRAM to r1-reason without /switch
                        router_state["running_mids"] = ["r1-reason"]
                        panel_drifted = tg_bot.build_panel_text(prof)
                        self.assertIn("R1-Distill", panel_drifted)
                        sw_txt, sw_mk, _ = tg_bot._build_swap_entry_card(prof)
                        self.assertIn("📌 默认路由", sw_txt)
                        self.assertIn("🟢 当前运行", sw_txt)
                        btn_labels = [b["text"] for r in sw_mk["inline_keyboard"] for b in r]
                        self.assertTrue(any("📌 默认路由" in x for x in btn_labels))
                        self.assertTrue(any("🟢 当前运行" in x for x in btn_labels))

                        # 3) Switching back to p-coder WITHOUT --force detects /running drift and executes real cutover!
                        orig_inv = hot_swap._invoke_hook_phase

                        def _synced_invoke(*a: object, **kw: object) -> int:
                            rc = orig_inv(*a, **kw)
                            router_state["running_mids"] = [pathlib.Path(state_f).read_text(encoding="utf-8").strip()]
                            return rc

                        with mock.patch.object(hot_swap, "_invoke_hook_phase", side_effect=_synced_invoke):
                            rc_back = hot_swap.main(["--slot", "pro-slot-01", "--profile", "p-coder", "--ka-dir", tmpdir])
                        self.assertEqual(rc_back, 0)
                        calls = [json.loads(ln) for ln in pathlib.Path(hook_log).read_text(encoding="utf-8").splitlines()]
                        self.assertIn(["cutover", "p-coder"], calls)
                        self.assertIn("Qwen-Coder", tg_bot.build_panel_text(prof))
            finally:
                httpd.shutdown()

    def test_wave1_colab_token_freshness_locking_and_mcp_401_reattach(self) -> None:
        import datetime as dt
        import stat
        import types
        import colab_mcp
        import colab_token

        google_mod, auth_mod = types.ModuleType("google"), types.ModuleType("google.auth")
        trans_mod, req_mod = types.ModuleType("google.auth.transport"), types.ModuleType("google.auth.transport.requests")
        req_mod.Request = lambda session=None: ("req", session)  # type: ignore[attr-defined]
        exc_mod = types.ModuleType("google.auth.exceptions")
        exc_mod.RefreshError = type("RefreshError", (Exception,), {})  # type: ignore[attr-defined]
        oauth2_mod, creds_mod = types.ModuleType("google.oauth2"), types.ModuleType("google.oauth2.credentials")
        google_mod.auth, google_mod.oauth2 = auth_mod, oauth2_mod  # type: ignore[attr-defined]
        auth_mod.transport, auth_mod.exceptions = trans_mod, exc_mod  # type: ignore[attr-defined]
        trans_mod.requests, oauth2_mod.credentials = req_mod, creds_mod  # type: ignore[attr-defined]
        fake_mods = {
            "google": google_mod, "google.auth": auth_mod, "google.auth.transport": trans_mod,
            "google.auth.transport.requests": req_mod, "google.auth.exceptions": exc_mod,
            "google.oauth2": oauth2_mod, "google.oauth2.credentials": creds_mod,
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            missing_tf = os.path.join(tmpdir, "missing_token.json")
            with self.assertRaises(colab_token.ColabTokenError):
                colab_token.access_token(missing_tf)

            tf = os.path.join(tmpdir, "token.json")
            future_iso = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=20)).isoformat().replace("+00:00", "Z")
            pathlib.Path(tf).write_text(
                json.dumps({"token": "tok-cached", "refresh_token": "1//old", "client_id": "cid", "token_uri": "https://oauth2.googleapis.com/token", "expiry": future_iso, "custom_field": "keep"}),
                encoding="utf-8",
            )
            refreshes = {"n": 0}

            class StubCreds:
                def __init__(self, *_a: object, **_k: object) -> None:
                    self.scopes = [colab_token.SCOPE]
                    self.token = "tok-cached"
                    self.refresh_token = "1//old"
                    self.expiry = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=20)

                def refresh(self, _req: object) -> None:
                    refreshes["n"] += 1
                    self.token = "tok-rotated"
                    self.refresh_token = "1//rotated"
                    self.expiry = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)

            creds_mod.Credentials = types.SimpleNamespace(from_authorized_user_file=StubCreds)  # type: ignore[attr-defined]
            with mock.patch.dict(sys.modules, fake_mods):
                self.assertEqual(colab_token.access_token(tf), "tok-cached")
                self.assertEqual(refreshes["n"], 0)
                self.assertEqual(colab_token.access_token(tf, force_refresh=True), "tok-rotated")
                self.assertEqual(refreshes["n"], 1)

            saved = json.loads(pathlib.Path(tf).read_text(encoding="utf-8"))
            self.assertEqual(saved["token"], "tok-rotated")
            self.assertEqual(saved["refresh_token"], "1//rotated")
            self.assertEqual(saved["custom_field"], "keep")
            self.assertEqual(stat.S_IMODE(os.stat(tf).st_mode), 0o600)
            self.assertTrue(os.path.isfile(f"{tf}.lock"))

            self.assertFalse(colab_mcp.ToolError("FAILED_PRECONDITION: quota exceeded").reattach)
            self.assertFalse(colab_mcp.ToolError("GPU_UNAVAILABLE: out of stock").reattach)
            self.assertTrue(colab_mcp.ToolError("HTTP 503: upstream unavailable").reattach)
            self.assertTrue(colab_mcp.ToolError("DEADLINE_EXCEEDED: rpc timeout").reattach)
            self.assertTrue(colab_mcp.ToolError('{"code": 14, "message": "UNAVAILABLE: transport closing"}').reattach)

            hdr_calls: list[bool] = []

            def fake_headers(token_path=None, project_override=None, force_refresh=False):
                hdr_calls.append(bool(force_refresh))
                return {"Authorization": f"Bearer {'fresh' if force_refresh else 'stale'}", "x-goog-user-project": project_override or "p1"}

            r401 = mock.MagicMock()
            r401.__enter__.return_value = r401
            r401.status_code = 401
            r401.headers = {"content-type": "application/json"}
            r401.content = b'{"error":"unauthenticated"}'

            r200 = mock.MagicMock()
            r200.__enter__.return_value = r200
            r200.status_code = 200
            r200.headers = {"content-type": "text/event-stream"}
            r200.iter_lines.return_value = [
                b'data: {"jsonrpc":"2.0","id":1,',
                b'data: "result":{"tools":[{"name":"t_empty","description":""}]}}',
                b"",
            ]
            with mock.patch("colab_token.headers", side_effect=fake_headers):
                with colab_mcp.ColabMCP(timeout=5.0, token_file=tf, quota_project="qp-test", retry_base_delay=0.0) as mcp_c:
                    mcp_c.session.post = mock.Mock(side_effect=[r401, r200])  # type: ignore[method-assign]
                    tools = mcp_c.tools()
            self.assertEqual(hdr_calls, [False, True])
            self.assertEqual(tools, [{"name": "t_empty", "description": ""}])

            # Split \r and \n across TCP chunks + \x1c byte in real requests.Response.iter_lines(delimiter=b"\n")
            class _ChunkedRaw:
                def __init__(self, chunks: list[bytes]) -> None:
                    self._it = iter(chunks)

                def stream(self, *_a: object, **_k: object):
                    return self._it

            real_sse = colab_mcp.requests.Response()
            real_sse.status_code = 200
            real_sse.headers["content-type"] = "text/event-stream"
            real_sse.raw = _ChunkedRaw([
                b": keepalive\x1cping\r",
                b'\ndata: {"jsonrpc":"2.0","id":7,\r',
                b'\ndata: "result":{"val":"a\\u001cb"}}\r\n\r\n',
            ])
            self.assertEqual(colab_mcp._read_sse_terminal_message(real_sse, 7)["result"], {"val": "a\x1cb"})

    def test_wave1_tg_notify_safe_dotenv_redaction_and_mcp_session_prefix(self) -> None:
        import subprocess as sp
        import time

        with tempfile.TemporaryDirectory() as tmpdir:
            pwn_f = os.path.join(tmpdir, "pwned")
            curl_dump = os.path.join(tmpdir, "curl_dump.json")
            fake_bin = os.path.join(tmpdir, "fakebin")
            os.makedirs(fake_bin, exist_ok=True)
            fake_curl = os.path.join(fake_bin, "curl")
            pathlib.Path(fake_curl).write_text(
                f"#!{sys.executable}\nimport json, pathlib, sys\n"
                "argv = sys.argv[1:]\n"
                "cfg = ''\n"
                "if '-K' in argv:\n"
                "    kp = argv[argv.index('-K') + 1]\n"
                "    if kp != '-': cfg = pathlib.Path(kp).read_text(encoding='utf-8')\n"
                f"pathlib.Path({curl_dump!r}).write_text(json.dumps({{'argv': argv, 'stdin': sys.stdin.read(), 'cfg': cfg}}), encoding='utf-8')\n",
                encoding="utf-8",
            )
            os.chmod(fake_curl, 0o755)
            pathlib.Path(tmpdir, ".env").write_text(
                f"TG_BOT_TOKEN=9999999:ENV_FILE_BOT_TOKEN_1234567890ABC\nTG_CHAT_ID=88888\nBAD=$(touch {pwn_f})\n",
                encoding="utf-8",
            )
            env = dict(os.environ, KESTREL_HOME=tmpdir, KESTREL_USE_POSTBOX="0", TG_BOT_TOKEN="7777777:CALLER_OVERRIDE_TOKEN_1234567890", PATH=f"{fake_bin}:{os.environ.get('PATH', '')}")
            synth_ya = "ya29" + ".AccessTok123"
            raw_msg = f"leak hf_abcdef123456 1//0gRefreshTok {synth_ya} eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0 1234567:ABCDEFGHIJKLMNOPQRSTUVWX_12345"
            r = sp.run(["bash", os.path.join(_REPO_ROOT, "bin", "tg_notify.sh"), raw_msg], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(os.path.exists(pwn_f))
            recorded = json.loads(pathlib.Path(curl_dump).read_text(encoding="utf-8"))
            self.assertNotIn("CALLER_OVERRIDE_TOKEN", " ".join(recorded["argv"]))
            self.assertIn("7777777:CALLER_OVERRIDE_TOKEN_1234567890", recorded["cfg"])
            sent_args = " ".join(recorded["argv"])
            for tok_piece in ("hf_abcdef", "1//0gRefresh", "AccessTok123", "eyJhbGci", "ABCDEFGHIJKLMNOPQRSTUVWX"):
                self.assertNotIn(tok_piece, sent_args)
                self.assertNotIn(tok_piece, recorded["stdin"])

            # mcp_acct.sh missing <tool> exits 2; mcp_ensure_session rejects mismatched runtime session & mcp_stop_this_vm writes logs/mcp_stop.log
            r_no_tool = sp.run(["bash", os.path.join(_REPO_ROOT, "bin", "mcp_acct.sh"), "primary_pro"], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r_no_tool.returncode, 2)

            fake_mcp = os.path.join(tmpdir, "fake_mcp.py")
            mcp_calls = os.path.join(tmpdir, "mcp_calls.jsonl")
            pathlib.Path(fake_mcp).write_text(
                "import json, pathlib, sys\n"
                "tool = sys.argv[2]; args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}\n"
                f"with open({mcp_calls!r}, 'a', encoding='utf-8') as f: f.write(json.dumps([tool, args]) + '\\n')\n"
                "if tool == 'list_sessions': print(json.dumps({'sessions': []}))\n"
                "elif tool == 'create_session': print(json.dumps({'name': args['parent'] + '/sessions/' + args['sessionId']}))\n"
                "else: print('{}')\n",
                encoding="utf-8",
            )
            sess_f = os.path.join(tmpdir, "mcp_session")
            pathlib.Path(sess_f).write_text("runtimes/rt-old/sessions/k-pro-slot-01\n", encoding="utf-8")
            lib_sh = os.path.join(_REPO_ROOT, "bin", "mcp_lib.sh")
            cmd = (
                f"D={tmpdir!r}; MCP_PY={sys.executable!r}; MCP_BIN={fake_mcp!r}; "
                f"MCP_RUNTIME='runtimes/rt-new'; MCP_SESSION_ID='k-pro-slot-01'; MCP_SESSION_FILE={sess_f!r}; "
                f". {lib_sh!r}; s=$(mcp_ensure_session); echo S=$s; mcp_stop_this_vm 'unit-test-stop'"
            )
            out_lib = sp.check_output(["bash", "-c", cmd], text=True, timeout=10)
            self.assertIn("S=runtimes/rt-new/sessions/k-pro-slot-01", out_lib)
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "logs", "mcp_stop.log")))

            # wait_bounded reaps grandchild tree & waits >= 1.0s; mcp_exec exits 143 on SIGTERM without reattaching
            gpid_f = os.path.join(tmpdir, "grandchild.pid")
            t_wb0 = time.monotonic()
            wb_res = sp.run(
                [
                    "bash", "-c",
                    f"D={tmpdir!r}; . {lib_sh!r}; "
                    f"(trap '' TERM; bash -c 'sleep 30 & echo $! > {gpid_f!r}; wait') & "
                    "p=$!; wait_bounded \"$p\" 1 1",
                ],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(wb_res.returncode, 124)
            self.assertGreaterEqual(time.monotonic() - t_wb0, 0.95)
            gpid = int(pathlib.Path(gpid_f).read_text(encoding="utf-8").strip())
            with self.assertRaises(ProcessLookupError):
                os.kill(gpid, 0)

            slow_mcp = os.path.join(tmpdir, "slow_mcp.py")
            exec_cnt_f = os.path.join(tmpdir, "exec_cnt")
            ready_exec_f = os.path.join(tmpdir, "exec_ready")
            pathlib.Path(slow_mcp).write_text(
                "import os, pathlib, sys, time\n"
                f"p = pathlib.Path({exec_cnt_f!r}); n = int(p.read_text() if p.exists() else '0') + 1; p.write_text(str(n))\n"
                "sys.stderr.write('HTTP 503: transient\\n'); sys.stderr.flush()\n"
                f"pathlib.Path({ready_exec_f!r}).write_text(str(os.getpid()))\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            exec_proc = sp.Popen(
                [
                    "bash", "-c",
                    f"D={tmpdir!r}; MCP_PY={sys.executable!r}; MCP_BIN={slow_mcp!r}; . {lib_sh!r}; "
                    "mcp_exec 'runtimes/r/sessions/s' <<< 'print(1)'",
                ],
                start_new_session=True, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, text=True,
            )
            try:
                for _ in range(40):
                    if os.path.isfile(ready_exec_f):
                        break
                    time.sleep(0.05)
                os.killpg(exec_proc.pid, 15)
                exec_proc.communicate(timeout=5)
                self.assertIn(exec_proc.returncode, (143, -15))
                self.assertEqual(pathlib.Path(exec_cnt_f).read_text(encoding="utf-8"), "1")
            finally:
                if exec_proc.poll() is None:
                    os.killpg(exec_proc.pid, 9)
                exec_proc.communicate(timeout=5)

            fast503_mcp = os.path.join(tmpdir, "fast503_mcp.py")
            reatt_cnt_f = os.path.join(tmpdir, "reatt_cnt")
            pathlib.Path(fast503_mcp).write_text(
                "import pathlib, sys\n"
                f"p = pathlib.Path({reatt_cnt_f!r}); n = int(p.read_text() if p.exists() else '0') + 1; p.write_text(str(n))\n"
                "sys.stderr.write('HTTP 503: transient\\n'); sys.exit(1)\n",
                encoding="utf-8",
            )
            reatt_proc = sp.Popen(
                ["bash", "-c", f"D={tmpdir!r}; MCP_PY={sys.executable!r}; MCP_BIN={fast503_mcp!r}; . {lib_sh!r}; mcp_call_reattach list_runtimes '{{}}' 5"],
                start_new_session=True, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, text=True,
            )
            try:
                for _ in range(40):
                    if os.path.isfile(reatt_cnt_f):
                        break
                    time.sleep(0.05)
                time.sleep(0.1)
                os.killpg(reatt_proc.pid, 15)
                reatt_proc.communicate(timeout=5)
                self.assertIn(reatt_proc.returncode, (143, -15))
                self.assertEqual(pathlib.Path(reatt_cnt_f).read_text(encoding="utf-8"), "1")
            finally:
                if reatt_proc.poll() is None:
                    os.killpg(reatt_proc.pid, 9)
                reatt_proc.communicate(timeout=5)

    def test_tg_notify_routes_via_postbox_when_available(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmpdir:
            fake_bin = os.path.join(tmpdir, "fakebin")
            os.makedirs(fake_bin, exist_ok=True)
            postbox_dump = os.path.join(tmpdir, "postbox_dump.jsonl")
            curl_dump = os.path.join(tmpdir, "curl_dump.jsonl")
            fake_postbox = os.path.join(fake_bin, "postbox")
            pathlib.Path(fake_postbox).write_text(
                f"#!{sys.executable}\nimport json, os, pathlib, sys\n"
                f"with open({postbox_dump!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps({'argv': sys.argv[1:], 'token': os.environ.get('POSTBOX_TG_TOKEN'), "
                "'chat_id': os.environ.get('POSTBOX_TG_CHAT_ID'), 'stdin': sys.stdin.read()}) + '\\n')\n",
                encoding="utf-8",
            )
            os.chmod(fake_postbox, 0o755)
            fake_curl = os.path.join(fake_bin, "curl")
            pathlib.Path(fake_curl).write_text(
                f"#!{sys.executable}\nimport json, pathlib, sys\n"
                "argv = sys.argv[1:]\n"
                "cfg = ''\n"
                "if '-K' in argv:\n"
                "    kp = argv[argv.index('-K') + 1]\n"
                "    if kp != '-': cfg = pathlib.Path(kp).read_text(encoding='utf-8')\n"
                f"with open({curl_dump!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps({'argv': argv, 'stdin': sys.stdin.read(), 'cfg': cfg}) + '\\n')\n",
                encoding="utf-8",
            )
            os.chmod(fake_curl, 0o755)
            pathlib.Path(tmpdir, ".env").write_text(
                "TG_CHAT_ID=88888\n"
                "TG_PROXY=http://127.0.0.1:7890\n"
                "TG_TOPIC=42\n"
                "POSTBOX_PROFILE=ops\n",
                encoding="utf-8",
            )
            env = dict(os.environ)
            for key in (
                "KESTREL_USE_POSTBOX", "POSTBOX_BIN", "TG_CHAT_ID", "TG_PROXY", "POSTBOX_PROXY",
                "TG_TOPIC", "POSTBOX_PROFILE", "POSTBOX_TG_TOKEN", "POSTBOX_TG_CHAT_ID",
            ):
                env.pop(key, None)
            token = "7777777:POSTBOX_PATH_TOKEN_1234567890ABC"
            env.update({
                "KESTREL_HOME": tmpdir,
                "TG_BOT_TOKEN": token,
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            })
            synth_ya = "ya29" + ".AccessTok123"
            long_msg = "HEAD " + ("x" * 4400) + " TAIL_MARKER hf_abcdef123456 1//0gRefreshTok " + synth_ya
            r = sp.run(["bash", os.path.join(_REPO_ROOT, "bin", "tg_notify.sh"), long_msg], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(os.path.exists(curl_dump))
            posts = [json.loads(line) for line in pathlib.Path(postbox_dump).read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(posts), 1)
            post = posts[0]
            argv = post["argv"]
            self.assertEqual(argv[0], "send")
            self.assertEqual(post["token"], token)
            self.assertEqual(post["chat_id"], "88888")
            self.assertNotIn(token, " ".join(argv))
            self.assertNotIn("POSTBOX_PATH_TOKEN", " ".join(argv))
            for flag, val in (("--proxy", "http://127.0.0.1:7890"), ("--topic", "42"), ("--profile", "ops")):
                self.assertIn(flag, argv)
                self.assertEqual(argv[argv.index(flag) + 1], val)
            self.assertGreater(len(post["stdin"]), 4200)
            self.assertIn("TAIL_MARKER", post["stdin"])
            for piece in ("hf_abcdef", "0gRefreshTok", "AccessTok123"):
                self.assertNotIn(piece, post["stdin"])

            r_fallback = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "bin", "tg_notify.sh"), "fallback hello"],
                env=dict(env, KESTREL_USE_POSTBOX="0"), capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r_fallback.returncode, 0, r_fallback.stderr)
            self.assertEqual(len(pathlib.Path(postbox_dump).read_text(encoding="utf-8").splitlines()), 1)
            curls = [json.loads(line) for line in pathlib.Path(curl_dump).read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(curls), 1)
            self.assertIn(token, curls[0]["cfg"])
            self.assertNotIn(token, " ".join(curls[0]["argv"]))
            self.assertIn("--proxy", curls[0]["argv"])
            self.assertEqual(curls[0]["argv"][curls[0]["argv"].index("--proxy") + 1], "http://127.0.0.1:7890")
            self.assertNotIn("fallback hello", " ".join(curls[0]["argv"]))
            self.assertEqual(curls[0]["stdin"], "fallback hello")
            self.assertIn("text@-", curls[0]["argv"])

    def test_wave1_keepalive_custom_slots_disambig_and_midprobe_down_guard(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/train-l4"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            profs = {
                "accounts": {
                    "acct_east": {"tier": "Pro", "slot_prefix": "alpha_team_shared_inference_cluster_east", "quota_project": "p-east"},
                    "acct_west": {"tier": "Pro", "slot_prefix": "alpha_team_shared_inference_cluster_west", "quota_project": "p-west"},
                },
                "profiles": {"p1": {"name": "P1", "gpu": "L4"}},
            }
            pathlib.Path(tmpdir, "profiles.json").write_text(json.dumps(profs), encoding="utf-8")
            ka_sh = os.path.join(_REPO_ROOT, "keepalive.sh")
            base_out = sp.check_output(
                ["bash", "-c", f"export KESTREL_BIN_DIR='{_REPO_ROOT}/bin'; KA={tmpdir!r}; eval \"$(sed -n '/^load_base_machines()/,/^discover_machines$/p' {ka_sh!r} | sed '$d')\"; echo \"$BASE_MACHINES\""],
                text=True,
                timeout=10,
            ).strip().split()
            self.assertEqual(len(base_out), 2)
            self.assertNotEqual(base_out[0], base_out[1])

            # Custom non-NN slot 'train-l4' with state/train-l4/account + mid-probe /down guard vs genuine mark_dead
            pathlib.Path(tmpdir, "state", "train-l4", "account").write_text("acct_east\n", encoding="utf-8")
            pathlib.Path(tmpdir, "want", "train-l4").write_text("", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "train-l4").write_text("runtimes/rt-train\n", encoding="utf-8")
            pathlib.Path(tmpdir, "state", "train-l4", "mcp_session").write_text("runtimes/rt-train/sessions/k-train-l4\n", encoding="utf-8")
            task_f = pathlib.Path(tmpdir, "state", "tasks", "train-l4.json")
            task_f.write_text(json.dumps({"slot": "train-l4", "account": "acct_east", "status": "online", "runtime_name": "runtimes/rt-train"}), encoding="utf-8")

            mode_f = pathlib.Path(tmpdir, "probe_mode")
            fake_mcp = os.path.join(tmpdir, "fake_mcp.py")
            pathlib.Path(fake_mcp).write_text(
                "import json, os, pathlib, sys\n"
                "tool = sys.argv[2]\n"
                f"mode = pathlib.Path({str(mode_f)!r}).read_text(encoding='utf-8').strip()\n"
                "if tool == 'list_sessions': print(json.dumps({'sessions': [{'name': 'runtimes/rt-train/sessions/train-l4'}]}))\n"
                "elif tool == 'create_session':\n"
                "    a = json.loads(sys.argv[3]); print(json.dumps({'name': a['parent'] + '/sessions/' + a['sessionId']}))\n"
                "elif tool == 'execute_code':\n"
                "    if mode == 'clear_want':\n"
                f"        pathlib.Path({os.path.join(tmpdir, 'want', 'train-l4')!r}).unlink(missing_ok=True)\n"
                "    sys.stderr.write('ToolError: FAILED_PRECONDITION: kernel dead\\n'); sys.exit(1)\n"
                "elif tool == 'list_runtimes':\n"
                "    rts = [{'name': 'runtimes/rt-train'}] if mode == 'still_listed' else []\n"
                "    print(json.dumps({'runtimes': rts}))\n"
                "else: print('{}')\n",
                encoding="utf-8",
            )
            ka_env = dict(os.environ, KESTREL_HOME=tmpdir, MCP_PY=sys.executable, MCP_BIN=fake_mcp, KA_GONE_CONFIRM="1", KA_GONE_PAUSE="0", TG_NOTIFY="/bin/true")

            mode_f.write_text("still_listed", encoding="utf-8")
            self.assertEqual(sp.run(["bash", ka_sh, "--once"], env=ka_env, capture_output=True, text=True, timeout=15).returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "state", "train-l4", "mcp_session")))
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "state", "keepalive.lock")))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "keepalive.pid")))

            mode_f.write_text("clear_want", encoding="utf-8")
            self.assertEqual(sp.run(["bash", ka_sh, "--once"], env=ka_env, capture_output=True, text=True, timeout=15).returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "dead", "train-l4")))
            self.assertEqual(json.loads(task_f.read_text(encoding="utf-8"))["status"], "online")

            pathlib.Path(tmpdir, "want", "train-l4").write_text("", encoding="utf-8")
            mode_f.write_text("gone", encoding="utf-8")
            self.assertEqual(sp.run(["bash", ka_sh, "--once"], env=ka_env, capture_output=True, text=True, timeout=15).returncode, 0)
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "dead", "train-l4")))
            self.assertEqual(json.loads(task_f.read_text(encoding="utf-8"))["status"], "dead")

    def test_wave1_sniper_sigterm_inflight_utf8_quota_and_check_docs(self) -> None:
        import signal
        import subprocess as sp
        import time
        import check_docs

        # 1) check_docs.py: visible link label inspected, nested shorter fence respected, path not mistaken for bot command
        doc_lines = "````markdown\n```bash\nbad -- inside\n```\n````\nVisible [bad -- label](https://example.com/a--b)\n".splitlines()
        stripped = "\n".join(ln for _, ln in check_docs._strip_fenced_blocks(doc_lines))
        self.assertNotIn("bad -- inside", stripped)
        prose_clean = check_docs._strip_inline_non_prose(stripped)
        self.assertIn("bad -- label", prose_clean)
        self.assertNotIn("a--b", prose_clean)
        self.assertFalse(check_docs._has_bot_command_token("installed under /etc/systemd/system/x.service", "/etc"))
        self.assertTrue(check_docs._has_bot_command_token("run `/switch` now", "/switch"))

        # 2) snipe.sh: UTF-8 multi-byte QUOTA_CAPPED + standalone port_pool allocation + SIGTERM preserves create-inflight
        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "state/pro-slot-02"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            hook_py = os.path.join(tmpdir, "noop_hook.py")
            pathlib.Path(hook_py).write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
            os.chmod(hook_py, 0o755)
            pathlib.Path(tmpdir, "profiles.json").write_text(
                json.dumps({
                    "default": "p1",
                    "default_account": "primary_pro",
                    "port_pool": [39190, 39191],
                    "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "quota_project": "p1"}},
                    "profiles": {"p1": {"name": "P1", "gpu": "L4", "local_port": 39190, "deploy_script": "noop_hook.py", "compatible_specs": ["l4"]}},
                }),
                encoding="utf-8",
            )
            fake_mcp = os.path.join(tmpdir, "fake_mcp_acct.sh")
            utf8_err = "ToolError: FAILED_PRECONDITION: 配额已满 — You already have too many active runtimes 🚀 " + ("超限" * 160)
            pathlib.Path(fake_mcp).write_text(
                "#!/bin/bash\n"
                "if [ \"$2\" = \"list_runtimes\" ]; then echo '{\"runtimes\":[]}'; exit 0; fi\n"
                "if [ \"$2\" = \"create_runtime\" ]; then\n"
                "  if [ \"${FAKE_MODE:-quota}\" = \"sleep\" ]; then sleep 15; exit 1; fi\n"
                f"  printf '%s\\n' {utf8_err!r} >&2; exit 1\n"
                "fi\n"
                "echo '{}'\n",
                encoding="utf-8",
            )
            os.chmod(fake_mcp, 0o755)
            snipe_sh = os.path.join(_REPO_ROOT, "scripts", "snipe.sh")
            s_env = dict(os.environ, KESTREL_HOME=tmpdir, MCP_ACCT_BIN=fake_mcp, KA_TG_NOTIFY="/bin/true", SNIPE_INTERVAL="1", DISABLE_SYSTEMD_STOP="1", DISABLE_SYSTEMD_RUN="1")

            r1 = sp.run(["bash", snipe_sh, "--slot", "pro-slot-01"], env=s_env, capture_output=True, text=True, timeout=15)
            self.assertEqual(r1.returncode, 75, r1.stderr or r1.stdout)
            t1 = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(t1["status"], "quota_capped")
            self.assertEqual(t1["local_port"], 39190)

            # Mark pro-slot-01 as active online on 39190; pro-slot-02 standalone deploy allocates 39191 and preserves create-inflight on SIGTERM
            t1["status"] = "online"
            pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(json.dumps(t1), encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/rt-1\n", encoding="utf-8")
            proc = sp.Popen(["bash", snipe_sh, "--slot", "pro-slot-02"], env=dict(s_env, FAKE_MODE="sleep"), stdout=sp.PIPE, stderr=sp.PIPE, text=True)
            inf_p = os.path.join(tmpdir, "state", "pro-slot-02", "create-inflight")
            for _ in range(40):
                if os.path.isfile(inf_p):
                    break
                time.sleep(0.1)
            self.assertTrue(os.path.isfile(inf_p))
            proc.send_signal(signal.SIGTERM)
            proc.communicate(timeout=10)
            self.assertTrue(os.path.isfile(inf_p))
            os.unlink(inf_p)
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "state", "pro-slot-02", "sniper.pid")))
            t2 = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-02.json").read_text(encoding="utf-8"))
            self.assertEqual(t2["local_port"], 39191)

            # Tunnel-less deploy profile (local_port: 0) keeps LOCAL_PORT=0 and omits ':0' in notify_tg
            os.makedirs(os.path.join(tmpdir, "state", "pro-slot-03"), exist_ok=True)
            tg_rec = os.path.join(tmpdir, "tg_notes.txt")
            fake_tg = os.path.join(tmpdir, "rec_tg.sh")
            pathlib.Path(fake_tg).write_text(f"#!/bin/bash\nprintf '%s\\n' \"$1\" >> {tg_rec!r}\n", encoding="utf-8")
            os.chmod(fake_tg, 0o755)
            ok_mcp = os.path.join(tmpdir, "ok_mcp.sh")
            pathlib.Path(ok_mcp).write_text(
                "#!/bin/bash\n"
                "if [ \"$2\" = \"list_runtimes\" ]; then echo '{\"runtimes\":[]}'; exit 0; fi\n"
                "if [ \"$2\" = \"create_runtime\" ]; then echo '{\"name\":\"runtimes/rt-nt\"}'; exit 0; fi\n"
                "echo '{}'\n",
                encoding="utf-8",
            )
            os.chmod(ok_mcp, 0o755)
            p_raw = json.loads(pathlib.Path(tmpdir, "profiles.json").read_text(encoding="utf-8"))
            p_raw["profiles"]["gpu-post-boot"] = {"name": "PostBoot", "gpu": "L4", "local_port": 0, "deploy_script": "noop_hook.py", "compatible_specs": ["l4"]}
            pathlib.Path(tmpdir, "profiles.json").write_text(json.dumps(p_raw), encoding="utf-8")
            nt_env = dict(s_env, COLAB_PROFILE="gpu-post-boot", MCP_ACCT_BIN=ok_mcp, KA_TG_NOTIFY=fake_tg)
            cfg_nt = sp.check_output(["bash", snipe_sh, "--slot", "pro-slot-03", "--print-config"], env=nt_env, text=True, timeout=10)
            self.assertIn("DEPLOY_MODE=deploy\nLOCAL_PORT=0\n", cfg_nt)
            r_nt = sp.run(["bash", snipe_sh, "--slot", "pro-slot-03"], env=nt_env, capture_output=True, text=True, timeout=15)
            self.assertEqual(r_nt.returncode, 0, r_nt.stderr or r_nt.stdout)
            t3 = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-03.json").read_text(encoding="utf-8"))
            self.assertEqual((t3["deploy_mode"], t3["local_port"], t3["status"]), ("deploy", 0, "online"))
            self.assertNotIn(":0", pathlib.Path(tg_rec).read_text(encoding="utf-8"))

    def test_wave2_tg_bot_sanitize_html_truncation_entities_and_64b_callbacks(self) -> None:
        import tg_bot

        tok_k = "api_" + "token"
        raw_html = f"<b>Alert</b> <code>{tok_k}=val987654</code> monkey=banana port=&#18090; chat=18090"
        cleaned = tg_bot.sanitize(raw_html, token="BOT_TOK", chat_id="18090", limit=500)
        self.assertIn(f"<code>{tok_k}=***</code>", cleaned)
        self.assertIn("monkey=banana", cleaned)
        self.assertIn("port=&#18090;", cleaned)
        self.assertIn("chat=***", cleaned)

        reasons = tg_bot._describe_busy_reasons({"sniper_active": True, "sniper_state": "<activating&busy>", "rt_ok": True})
        self.assertTrue(any("&lt;activating&amp;busy&gt;" in r for r in reasons), reasons)

        deep_html = "<b>head <code>alpha &amp; omega " + ("x" * 160) + "</code></b>"
        trunc = tg_bot.truncate_telegram_html(deep_html, limit=56)
        self.assertLessEqual(len(trunc), 56)
        self.assertTrue(trunc.endswith("</code></b>\n...(已截断)"), trunc)
        self.assertNotIn("&am\n", trunc)

        tb_html = "<b>Trace</b> <module 'torch' from '/usr/lib/x.py'> " + ("z" * 80)
        tb_trunc = tg_bot.truncate_telegram_html(tb_html, limit=62)
        self.assertIn("&lt;module 'torch'", tb_trunc)
        self.assertNotIn("</module>", tb_trunc)
        short_trunc = tg_bot.truncate_telegram_html("<b><code>hello world</code></b>", limit=6)
        self.assertEqual(short_trunc, "hello ")
        self.assertNotIn("<", short_trunc)
        self.assertEqual(tg_bot._esc_clean("<module 'torch'> a < b", limit=40), "&lt;module 'torch'&gt; a &lt; b")
        self.assertIn("&lt;module &#x27;x&#x27;&gt;" if "&#x27;" in tg_bot.esc("'") else "&lt;module 'x'&gt;", tg_bot.format_log_lines(["[12:00:00] err in <module 'x'>"]))

        long_acct = "acct_alpha_inference_cluster_01"
        long_spec = "spec_nvidia_rtx_pro_6000_96gb_01"
        cat = {long_spec: {"id": long_spec, "label": "RTX PRO 6000", "short_label": "G4", "variant": "VARIANT_GPU", "accelerator": "G4", "shape": "SHAPE_STANDARD", "min_tier": "Pro"}}
        accts = {long_acct: {"id": long_acct, "tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "p1", "token_file": "/tmp/t.json", "max_slots": 4}}
        prof = {"id": "p1", "name": "Model1", "account": long_acct, "deploy_script": "examples/post_boot_hook.py", "compatible_specs": [long_spec]}

        mk_sp = tg_bot.build_launch_acct_specs_markup(long_acct, [long_spec], cat, prof)
        cb_sp = mk_sp["inline_keyboard"][0][0]["callback_data"]
        self.assertTrue(cb_sp.startswith("ln_sp_h:"), cb_sp)
        self.assertLessEqual(len(("cb:" + cb_sp).encode("utf-8")), 64)
        self.assertEqual(tg_bot.resolve_launch_pair_digest(cb_sp.split(":")[1], accts, cat), (long_acct, long_spec))

        mk_go = tg_bot.build_launch_deploy_choice_markup(long_acct, long_spec)
        cb_go = mk_go["inline_keyboard"][0][0]["callback_data"]
        self.assertTrue(cb_go.startswith("ln_go_h:") and cb_go.endswith(":d"), cb_go)
        self.assertLessEqual(len(("cb:" + cb_go).encode("utf-8")), 64)
        _, mk_race = tg_bot.build_race_spec_conflict_card(cat[long_spec], ultra_acct=long_acct, all_accts=accts, has_common=False)
        self.assertTrue(mk_race["inline_keyboard"][0][0]["callback_data"].startswith("ln_go_h:"))

        launched_args: list[tuple[str, str, str]] = []
        with (
            mock.patch.object(tg_bot, "get_active_profile", return_value=("p1", prof, {"p1": prof})),
            mock.patch.object(tg_bot, "_safe_load_accounts", return_value=accts),
            mock.patch.object(tg_bot, "load_hardware_catalog", return_value=(long_spec, cat)),
            mock.patch.object(tg_bot, "answer_callback_query"),
            mock.patch.object(tg_bot, "_edit_or_send"),
            mock.patch.object(tg_bot, "_refresh_panel_msg"),
            mock.patch.object(tg_bot, "launch_slot_task", side_effect=lambda acct, spec_id, deploy_mode="", **_: (launched_args.append((acct, spec_id, deploy_mode)) or {"ok": True, "toast": "ok"})),
        ):
            tg_bot.handle_callback_action({"id": "1", "data": "cb:" + cb_sp, "message": {"message_id": 10}}, "T", "C")
            tg_bot.handle_callback_action({"id": "2", "data": "cb:" + cb_go, "message": {"message_id": 10}}, "T", "C")
        self.assertEqual(launched_args, [(long_acct, long_spec, "deploy")])

    def test_wave2_tg_bot_pid_recycling_guard_and_reentrant_tasks_lock(self) -> None:
        import subprocess as sp
        import threading
        import hot_swap
        import tg_bot

        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("state/pro-slot-01", "state/tasks", "logs"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            sniper_pf = os.path.join(tmpdir, "state", "pro-slot-01", "sniper.pid")
            ka_pf = os.path.join(tmpdir, "state", "keepalive.pid")
            pathlib.Path(sniper_pf).write_text(f"{os.getpid()}\n", encoding="utf-8")
            pathlib.Path(ka_pf).write_text(f"{os.getpid()}\n", encoding="utf-8")

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "_run_systemctl", return_value=(3, "inactive")),
            ):
                self.assertEqual(tg_bot.systemctl_is_active("kestrel-sniper@pro-slot-01.service"), "inactive")
                self.assertFalse(os.path.exists(sniper_pf))
                pathlib.Path(sniper_pf).write_text(f"{os.getpid()}\n", encoding="utf-8")
                self.assertFalse(tg_bot._stop_local_sniper_fallback("pro-slot-01"))
                self.assertFalse(os.path.exists(sniper_pf))
                self.assertEqual(tg_bot.systemctl_is_active(tg_bot.KEEPALIVE_SERVICE), "inactive")
                self.assertFalse(os.path.exists(ka_pf))

                fake_ka = os.path.join(tmpdir, "keepalive.sh")
                pathlib.Path(fake_ka).write_text("#!/bin/bash\ntrap : EXIT\nsleep 10\n", encoding="utf-8")
                os.chmod(fake_ka, 0o755)
                ka_proc = sp.Popen(["bash", fake_ka], stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
                try:
                    pathlib.Path(ka_pf).write_text(f"{ka_proc.pid}\n", encoding="utf-8")
                    self.assertEqual(tg_bot.systemctl_is_active(tg_bot.KEEPALIVE_SERVICE), "active")
                finally:
                    ka_proc.terminate()
                    ka_proc.wait(timeout=5)

                errs: list[Exception] = []

                def _worker(idx: int) -> None:
                    try:
                        with tg_bot._TasksFileLock():
                            tg_bot.write_slot_task("pro-slot-01", {"account": "primary_pro", "status": "online", "seq": idx})
                            tg_bot.mark_slot_task_stopped("pro-slot-01")
                    except Exception as exc:  # pragma: no cover
                        errs.append(exc)

                threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=5)
                self.assertEqual(errs, [])
                leftovers = [fn for fn in os.listdir(os.path.join(tmpdir, "state", "tasks")) if fn.startswith(".")]
                self.assertEqual(leftovers, [])

                # BaseException (KeyboardInterrupt) in flock / os.replace never leaks _rlock or tempfiles
                with mock.patch.object(tg_bot.fcntl, "flock", side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        with tg_bot._TasksFileLock():
                            pass
                self.assertEqual(tg_bot._TasksFileLock._depth, 0)
                self.assertIsNone(tg_bot._TasksFileLock._shared_fp)
                lock_ok = {"acquired": False}
                t_chk = threading.Thread(target=lambda: (tg_bot._TasksFileLock().__enter__(), lock_ok.__setitem__("acquired", True), tg_bot._TasksFileLock().__exit__(None, None, None)))
                t_chk.start()
                t_chk.join(timeout=3)
                self.assertTrue(lock_ok["acquired"])

                st_target = os.path.join(tmpdir, "state", "atomic_kb.txt")
                with mock.patch.object(tg_bot.os, "replace", side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        tg_bot._write_state_atomic(st_target, "v")
                self.assertEqual([fn for fn in os.listdir(os.path.join(tmpdir, "state")) if fn.startswith(".atomic_kb")], [])

            p_cfg = os.path.join(tmpdir, "profiles.json")
            raw_accts = {
                "acct_east": {"tier": "Pro", "slot_prefix": "alpha_team_shared_inference_cluster_east", "quota_project": "pe"},
                "acct_west": {"tier": "Pro", "slot_prefix": "alpha_team_shared_inference_cluster_west", "quota_project": "pw"},
            }
            pathlib.Path(p_cfg).write_text(json.dumps({"accounts": raw_accts, "profiles": {"p": {}}}), encoding="utf-8")
            _, loaded_accts = tg_bot.load_accounts_config(p_cfg)
            pf_east = loaded_accts["acct_east"]["slot_prefix"]
            pf_west = loaded_accts["acct_west"]["slot_prefix"]
            self.assertNotEqual(pf_east, pf_west)
            self.assertEqual(hot_swap._match_slot_prefix_account(f"{pf_west}-02", raw_accts), "acct_west")

    def test_wave2_tg_bot_down_prestop_inflight_restore_final_sweep_and_not_found(self) -> None:
        import time
        import tg_bot

        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/pro-slot-01", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            p_path = os.path.join(tmpdir, "profiles.json")
            _write_two_account_fixture(p_path)
            inf_p = os.path.join(tmpdir, "state", "pro-slot-01", "create-inflight")
            pathlib.Path(inf_p).write_text(f"{int(time.time())} primary_pro req-prestop\n", encoding="utf-8")
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("1\n", encoding="utf-8")

            def _sim_stop_clearing_inflight(unit: str, *_a) -> str:
                if "pro-slot-01" in unit:
                    tg_bot.remove_file_if_exists(inf_p)
                return ""

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "INFLIGHT_RESWEEP_DELAYS", (0.0,)),
                mock.patch.object(tg_bot, "_stop_systemd_unit", side_effect=_sim_stop_clearing_inflight),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [{"name": "runtimes/rt-late-404"}], "")),
                mock.patch.object(tg_bot, "run_cmd", return_value=(1, "ToolError: NOT_FOUND: runtime already gone")),
            ):
                _, prof, _ = tg_bot.get_active_profile()
                _, rt_desc, warns = tg_bot.execute_slot_down("pro-slot-01", profile=prof)
                self.assertEqual(warns, [])
                self.assertIn("rt-late-40", rt_desc)
                self.assertFalse(os.path.exists(inf_p))

                # Expired create-inflight still performs one final list_runtimes sweep before expiring
                exp_snap = f"{int(time.time()) - 600} primary_pro req-expired"
                pathlib.Path(inf_p).write_text(exp_snap + "\n", encoding="utf-8")
                outcome = tg_bot._run_inflight_reaper_once("primary_pro", "pro-slot-01", prof, expected_inflight=exp_snap)
                self.assertEqual(outcome, "done")
                self.assertFalse(os.path.exists(inf_p))

            # drain_backlog > 5000 updates + malformed update resilience + fetch_hw_stats mcp.close()
            calls = {"n": 0}

            def _fake_tg_post(_sess, _tok, _cid, method, payload=None, **_kw):
                if method == "getUpdates":
                    calls["n"] += 1
                    if calls["n"] == 1:
                        raise RuntimeError("transient 502")
                    if calls["n"] <= 56:
                        base = (calls["n"] - 2) * 100
                        batch = [{"update_id": base + i} for i in range(100)]
                        if calls["n"] == 3:
                            batch.append("malformed_row")  # type: ignore[arg-type]
                        return {"ok": True, "result": batch}
                return {"ok": True, "result": []}

            with mock.patch.object(tg_bot, "tg_post", side_effect=_fake_tg_post), mock.patch.object(tg_bot.time, "sleep"):
                next_off = tg_bot.drain_backlog(mock.MagicMock(), "T", "C")
            self.assertEqual(next_off, 5500)
            self.assertFalse(tg_bot.is_authorized_message({"chat": "invalid-str"}, "123"))

            closed_flag = {"closed": False}
            fake_mcp = mock.MagicMock()
            fake_mcp.call.side_effect = RuntimeError("probe boom")
            fake_mcp.close.side_effect = lambda: closed_flag.__setitem__("closed", True)
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/rt-hw\n", encoding="utf-8")
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("1\n", encoding="utf-8")
            with mock.patch.object(tg_bot, "KA_DIR", tmpdir), mock.patch.object(tg_bot, "_load_colab_mcp", return_value=fake_mcp):
                hw_res = tg_bot.fetch_hw_stats({"slot": "pro-slot-01", "account": "primary_pro", "quota_project": "p1"})
            self.assertFalse(hw_res["ok"])
            self.assertTrue(closed_flag["closed"])

            # Tunnel-less deploy profile (local_port: 0) on pro-slot-01 never probes or cleans :18090
            nt_prof = {"id": "gpu-post-boot", "name": "PostBoot", "slot": "pro-slot-01", "account": "primary_pro", "local_port": 0, "deploy_script": "examples/post_boot_hook.py", "quota_project": "p1"}
            pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "profile_id": "gpu-post-boot", "account": "primary_pro", "spec_id": "l4", "deploy_mode": "deploy", "supports_deploy": True, "local_port": 0, "status": "online", "runtime_name": "runtimes/rt-hw"}),
                encoding="utf-8",
            )
            fake_hw_ok = mock.MagicMock()
            fake_hw_ok.call.side_effect = [{"sessions": [{"name": "runtimes/rt-hw/sessions/pro-slot-01"}]}, {"stdout": "HWSTAT_JSON {\"gpu\":[],\"mem\":{},\"disk\":{},\"cpu\":{\"cores\":2,\"load1\":\"0.1\"},\"has_tpu\":false,\"gpu_rc\":1}\n"}]
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "err")) as m_chk,
                mock.patch.object(tg_bot, "cleanup_relay_port", return_value=[]) as m_clean_p,
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="active"),
                mock.patch.object(tg_bot, "_stop_systemd_unit", return_value=""),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": "90.0", "rate": "1.0/hr"}),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "{}")),
                mock.patch.object(tg_bot, "_load_colab_mcp", return_value=fake_hw_ok),
            ):
                snap_nt = tg_bot.collect_snapshot(nt_prof)
                self.assertEqual(snap_nt["slot_states"][0]["local_port"], 0)
                hw_all = tg_bot.fetch_all_hw_stats(nt_prof)
                self.assertTrue(hw_all["ok"])
                tg_bot.execute_slot_down("pro-slot-01", profile=nt_prof)
                m_chk.assert_not_called()
                m_clean_p.assert_not_called()

    def test_wave2_hot_swap_interrupt_restore_cross_hook_and_deleted_profile_rollback(self) -> None:
        import signal
        import hot_swap
        import llama_swap_hook

        with tempfile.TemporaryDirectory() as tmpdir:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            pathlib.Path(tmpdir, "want", "pro-slot-01").write_text("1\n", encoding="utf-8")
            pathlib.Path(tmpdir, "bound", "pro-slot-01").write_text("runtimes/rt-w2\n", encoding="utf-8")
            noop_hook = os.path.join(tmpdir, "noop_hook.py")
            pathlib.Path(noop_hook).write_text("#!/usr/bin/env python3\n# KESTREL_SUPPORTS_DEPLOY_PHASES\nimport sys\nsys.exit(0)\n", encoding="utf-8")
            p_cfg = os.path.join(tmpdir, "profiles.json")
            base_profiles = {
                "p-swap": {
                    "name": "SwapModel",
                    "local_port": 18090,
                    "deploy_script": "examples/llama_swap_hook.py",
                    "compatible_specs": ["l4"],
                    "llama_swap": {"model_id": "m-old", "cmd": "llama-server --port ${PORT}"},
                },
                "p-notunnel": {
                    "name": "PostBootOnly",
                    "local_port": 0,
                    "deploy_script": "noop_hook.py",
                    "compatible_specs": ["l4"],
                },
            }
            pathlib.Path(p_cfg).write_text(
                json.dumps({
                    "port_pool": [45190],
                    "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "quota_project": "proj-1", "token_file": "creds/pro_tok.json"}},
                    "profiles": base_profiles,
                }),
                encoding="utf-8",
            )
            os.makedirs(os.path.join(tmpdir, "creds"), exist_ok=True)
            rel_tok_abs = os.path.abspath(os.path.join(tmpdir, "creds", "pro_tok.json"))
            pathlib.Path(rel_tok_abs).write_text(json.dumps({"refresh_token": "1//rel-ok"}), encoding="utf-8")
            t_path = os.path.join(tmpdir, "state", "tasks", "pro-slot-01.json")
            pathlib.Path(t_path).write_text(
                json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "deploy_mode": "keepalive_only", "supports_deploy": False, "local_port": 0, "status": "online"}),
                encoding="utf-8",
            )

            # 1) Mid-cutover _SwapInterrupted restores keepalive_only task state & closes MCP
            mcp_closed = {"n": 0}
            fake_mcp = mock.MagicMock()
            fake_mcp.call.return_value = {"sessions": []}
            fake_mcp.close.side_effect = lambda: mcp_closed.__setitem__("n", mcp_closed["n"] + 1)
            plan1, err1 = hot_swap.build_swap_plan(tmpdir, "pro-slot-01", "p-swap")
            self.assertIsNotNone(plan1, err1)
            self.assertEqual(hot_swap._resolve_mcp_creds(plan1), (rel_tok_abs, "proj-1", True))  # type: ignore[arg-type]
            self.assertEqual(tg_bot.load_accounts_config(p_cfg)[1]["primary_pro"]["token_file"], rel_tok_abs)
            with (
                mock.patch.object(hot_swap, "_load_colab_mcp", return_value=fake_mcp),
                mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value=set()),
                mock.patch.object(hot_swap, "_invoke_hook_phase", side_effect=[0, hot_swap._SwapInterrupted(signal.SIGTERM)]),
            ):
                rc_sig = hot_swap.execute_swap_plan(plan1)  # type: ignore[arg-type]
            self.assertEqual(rc_sig, 128 + signal.SIGTERM)
            restored = json.loads(pathlib.Path(t_path).read_text(encoding="utf-8"))
            self.assertEqual((restored["deploy_mode"], restored["supports_deploy"], restored["local_port"], restored["status"]), ("keepalive_only", False, 0, "online"))
            self.assertGreaterEqual(mcp_closed["n"], 1)

            # 2) Cross-hook transition llama-swap (:45190) -> tunnel-less p-notunnel (local_port: 0) + snapshot rollback after profile deletion
            pathlib.Path(t_path).write_text(
                json.dumps({
                    "slot": "pro-slot-01",
                    "account": "primary_pro",
                    "spec_id": "l4",
                    "profile_id": "p-swap",
                    "profile_snapshot": dict(base_profiles["p-swap"], id="p-swap", deploy_script="noop_hook.py"),
                    "deploy_mode": "deploy",
                    "supports_deploy": True,
                    "deploy_script": "examples/llama_swap_hook.py",
                    "local_port": 45190,
                    "status": "online",
                }),
                encoding="utf-8",
            )
            plan2, err2 = hot_swap.build_swap_plan(tmpdir, "pro-slot-01", "p-notunnel")
            self.assertIsNotNone(plan2, err2)
            with (
                mock.patch.object(hot_swap, "_cleanup_remote_keepalive_rollback") as m_clean_rt,
                mock.patch.object(hot_swap, "_cleanup_host_relay_port") as m_clean_pt,
                mock.patch.object(hot_swap, "_cleanup_swap_mcp_session"),
            ):
                self.assertEqual(hot_swap.execute_swap_plan(plan2), 0)  # type: ignore[arg-type]
            m_clean_rt.assert_called_once()
            m_clean_pt.assert_called_once_with(tmpdir, "pro-slot-01", 45190)
            after_nt = json.loads(pathlib.Path(t_path).read_text(encoding="utf-8"))
            self.assertEqual((after_nt["deploy_mode"], after_nt["supports_deploy"], after_nt["local_port"]), ("deploy", True, 0))

            # 3) Deleted active profile in profiles.json rolls back via profile_snapshot + config.yaml.prev pins.default
            cfg_yaml = os.path.join(tmpdir, "config.yaml")
            old_prof = dict(base_profiles["p-swap"], id="p-swap")
            prev_yaml, _ = llama_swap_hook.generate_llama_swap_config("p-swap", {"p-swap": old_prof})
            new_prof = {"id": "p-new", "llama_swap": {"model_id": "m-new", "cmd": "llama-server --port ${PORT}"}}
            cur_yaml, _ = llama_swap_hook.generate_llama_swap_config("p-new", {"p-new": new_prof})
            pathlib.Path(cfg_yaml).write_text(cur_yaml, encoding="utf-8")
            pathlib.Path(f"{cfg_yaml}.prev").write_text(prev_yaml, encoding="utf-8")
            calls_http: list[str] = []

            def _fake_http(url: str, method: str = "GET", json_body=None, timeout: float = 5.0):
                _ = (json_body, timeout)
                calls_http.append(f"{method} {url}")
                if url.endswith("/api/profiles"):
                    return 404, ""
                return 200, "ok"

            with mock.patch.object(llama_swap_hook, "_http_call", side_effect=_fake_http), mock.patch.object(llama_swap_hook.time, "sleep"):
                llama_swap_hook.switch_local_llama_swap(
                    "http://127.0.0.1:18090", cfg_yaml, "", "p-swap", "p-swap", restore_prev_backup=True
                )
            self.assertTrue(any("/upstream/m-old/health" in c for c in calls_http), calls_http)

    def test_wave2_llama_swap_double_fork_dead_worker_shared_model_and_post_boot_vram(self) -> None:
        import subprocess as sp
        import time
        import llama_swap_hook
        import post_boot_hook

        # 1) Shared model_id deterministic active-profile precedence regardless of dict insertion order
        p_fast = {"id": "p-fast", "llama_swap": {"model_id": "shared-qwen", "cmd": "llama-server --ctx-size 8192 --port ${PORT}", "weights": [{"url": "https://example.com/fast.gguf", "path": "/content/m/fast.gguf"}]}}
        p_long = {"id": "p-long", "llama_swap": {"model_id": "shared-qwen", "cmd": "llama-server --ctx-size 32768 --port ${PORT}", "weights": [{"url": "https://example.com/long.gguf", "path": "/content/m/long.gguf"}]}}
        compat_rev = {"p-fast": p_fast, "p-long": p_long}
        manifest_long = llama_swap_hook.build_model_specs_manifest(compat_rev, active_profile_id="p-long")
        self.assertIn("32768", manifest_long["shared-qwen"]["raw_cmd"])
        self.assertEqual(manifest_long["shared-qwen"]["weights"][0]["path"], "/content/m/long.gguf")
        p_fast_nw = {"id": "p-fast", "llama_swap": {"model_id": "shared-direct", "cmd": "llama-server --ctx-size 8192 --port ${PORT}"}}
        p_long_nw = {"id": "p-long", "llama_swap": {"model_id": "shared-direct", "cmd": "llama-server --ctx-size 32768 --port ${PORT}"}}
        yaml_long, _ = llama_swap_hook.generate_llama_swap_config("p-long", {"p-fast": p_fast_nw, "p-long": p_long_nw})
        self.assertIn("32768", yaml_long)
        self.assertNotIn("8192", yaml_long)

        # 2) Double-fork prepull worker writes <pid> <starttime>, leaves zero zombies, and poll detects dead worker
        with tempfile.TemporaryDirectory() as tmpdir:
            start_code = llama_swap_hook._build_remote_prepull_start_code(
                slot="pro-slot-01",
                weights=[],
                prepull_cmd="sh -c 'sleep 0.1; kill -9 $$'",
                min_free_gb=0.0,
                work_dir=tmpdir,
            )
            r_start = sp.run([sys.executable, "-c", start_code], capture_output=True, text=True, timeout=10, check=True)
            state_f = llama_swap_hook._extract_prepull_status_path(r_start.stdout)
            pid_f = os.path.join(tmpdir, "kestrel_prepull_pro-slot-01.pid")
            self.assertEqual(len(pathlib.Path(pid_f).read_text(encoding="utf-8").split()), 2)
            poll_code = llama_swap_hook._build_remote_prepull_poll_code(state_f, pid_file=pid_f)
            dead_detected = False
            for _ in range(30):
                r_poll = sp.run([sys.executable, "-c", poll_code], capture_output=True, text=True, timeout=5, check=True)
                if '"state": "error"' in r_poll.stdout:
                    dead_detected = True
                    break
                time.sleep(0.05)
            self.assertTrue(dead_detected)

            # Inherited non-CLOEXEC FDs >= 3 are closed in _spawn_double_fork_worker and spawn_double_fork
            leak_r, leak_w = os.pipe()
            hi_fd = 19
            os.dup2(leak_r, hi_fd, inheritable=True)
            try:
                fds_out = os.path.join(tmpdir, "worker_fds.json")
                fd_code = llama_swap_hook._build_remote_prepull_start_code(
                    slot="pro-slot-02",
                    weights=[],
                    prepull_cmd=f"{sys.executable} -c \"import json, os, pathlib; pathlib.Path({fds_out!r}).write_text(json.dumps(sorted(int(x) for x in os.listdir('/proc/self/fd') if x.isdigit())))\"",
                    min_free_gb=0.0,
                    work_dir=tmpdir,
                )
                sp.run([sys.executable, "-c", fd_code], pass_fds=(hi_fd,), capture_output=True, text=True, timeout=10, check=True)
                for _ in range(40):
                    if os.path.isfile(fds_out) and os.path.getsize(fds_out) > 0:
                        break
                    time.sleep(0.05)
                self.assertNotIn(hi_fd, json.loads(pathlib.Path(fds_out).read_text(encoding="utf-8")))
                fds_out2 = os.path.join(tmpdir, "cut_fds.json")
                cut_head = llama_swap_hook._REMOTE_CUTOVER_BODY.split("\ndef http_req(", 1)[0]
                sp_probe = (
                    f"import json; ns = {{'P_JSON': {json.dumps({'root_dir': tmpdir})!r}}}; "
                    f"exec({cut_head!r}, ns); "
                    f"ns['spawn_double_fork']([{sys.executable!r}, '-c', "
                    f"\"import json, os, pathlib; pathlib.Path({fds_out2!r}).write_text(json.dumps(sorted(int(x) for x in os.listdir('/proc/self/fd') if x.isdigit())))\"])"
                )
                sp.run([sys.executable, "-c", sp_probe], pass_fds=(hi_fd,), capture_output=True, text=True, timeout=10, check=True)
                for _ in range(40):
                    if os.path.isfile(fds_out2) and os.path.getsize(fds_out2) > 0:
                        break
                    time.sleep(0.05)
                self.assertNotIn(hi_fd, json.loads(pathlib.Path(fds_out2).read_text(encoding="utf-8")))
            finally:
                os.close(hi_fd)
                os.close(leak_r)
                os.close(leak_w)

        # 3) post_boot_hook.verify_deploy_vram handles [N/A] non-numeric output and main() always closes MCP
        fake_mcp = mock.MagicMock()
        fake_mcp.call_reattaching.return_value = {"stdout": "VRAM_PROBE_OK: NVIDIA-A100, [N/A]\n"}
        with self.assertRaises(RuntimeError) as ctx:
            post_boot_hook.verify_deploy_vram(fake_mcp, "runtimes/rt-tpu/sessions/s1", min_vram_mib=1000)
        self.assertIn("unable to parse GPU VRAM MiB", str(ctx.exception))
        fake_mcp.call.assert_called_once_with("delete_session", {"name": "runtimes/rt-tpu/sessions/s1"})

        fake_main_mcp = mock.MagicMock()
        fake_main_mcp.call.side_effect = [{"sessions": []}, {"name": "runtimes/rt-1/sessions/kestrel-hook"}, {}]
        fake_main_mcp.call_reattaching.return_value = {"stdout": "KESTREL_HOOK_OK\n"}
        with (
            mock.patch.object(post_boot_hook, "resolve_account_credentials", return_value=("/tmp/t.json", "p1", "Pro")),
            mock.patch.object(post_boot_hook, "_load_colab_mcp_class", return_value=mock.MagicMock(return_value=fake_main_mcp)),
        ):
            self.assertEqual(post_boot_hook.main(["runtimes/rt-1", "--account", "primary_pro"]), 0)
        fake_main_mcp.close.assert_called_once()

    def test_v025_llama_server_hook_resumable_range_cache_first_tunnel_heal_and_rollback(self) -> None:
        _run_v025_direct_hook_e2e_suite(self)

    def test_v025_mcp_429_quota_backoff_keepalive_tunnel_watchdog_and_snipe_health_gate(self) -> None:
        _run_v025_mcp_quota_and_watchdog_suite(self)

    def test_v025_tg_bot_degraded_badges_redeploy_recovery_loading_sync_and_hw_session_filter(self) -> None:
        _run_v025_tg_bot_and_download_security_suite(self)


def _v025_dispatch_local_mcp_tool(tname: str, targs: dict) -> dict:
    import subprocess as sp

    if tname == "list_sessions":
        return {"structuredContent": {"sessions": []}}
    if tname == "create_session":
        sid = targs.get("sessionId") or "s1"
        return {"structuredContent": {"name": f"{targs.get('parent')}/sessions/{sid}"}}
    if tname != "execute_code":
        return {"structuredContent": {}}
    env = dict(
        os.environ,
        KESTREL_MOUNTS_OVERRIDE="overlay / overlay rw 0 0\ntmpfs /dev/shm tmpfs rw 0 0\n",
        KESTREL_VRAM_RELEASE_GRACE_SEC="1.0",
    )
    cp = sp.run([sys.executable, "-c", str(targs.get("code") or "")], env=env, capture_output=True, text=True, timeout=25)
    err_s = "" if cp.returncode == 0 else f"rc={cp.returncode}"
    return {"isError": cp.returncode != 0, "structuredContent": {"stdout": cp.stdout, "stderr": cp.stderr, "error": err_s}}


def _v025_start_range_and_mcp_server(tc: unittest.TestCase, payload: bytes, range_hits: list[tuple[str, str]]) -> int:
    import http.server
    import threading

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            auth_h = str(self.headers.get("Authorization") or "")
            rng_h = str(self.headers.get("Range") or "")
            range_hits.append((rng_h, auth_h))
            start = int(rng_h.split("bytes=", 1)[1].split("-", 1)[0]) if rng_h.startswith("bytes=") else 0
            if start >= len(payload):
                self.send_response(416)
                self.end_headers()
                return
            chunk = payload[start:]
            self.send_response(206 if start > 0 else 200)
            self.send_header("Content-Length", str(len(chunk)))
            if start > 0:
                self.send_header("Content-Range", f"bytes {start}-{len(payload) - 1}/{len(payload)}")
            self.end_headers()
            self.wfile.write(chunk)

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or "0")
            req = json.loads(self.rfile.read(n).decode("utf-8"))
            method = req.get("method")
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "initialize":
                res = {"protocolVersion": "2025-03-26", "capabilities": {}}
            else:
                p = req.get("params") or {}
                res = _v025_dispatch_local_mcp_tool(str(p.get("name") or ""), dict(p.get("arguments") or {}))
            body = f"data: {json.dumps({'jsonrpc': '2.0', 'id': req.get('id', 1), 'result': res})}\n\n".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Mcp-Session-Id", "sess-v025")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tc.addCleanup(srv.server_close)
    tc.addCleanup(srv.shutdown)
    return int(srv.server_address[1])


def _v025_write_direct_fakes(tmp: str) -> tuple[str, str]:
    fake_srv = os.path.join(tmp, "bin", "llama-server")
    pathlib.Path(fake_srv).write_text(
        "import http.server, json, sys\n"
        "args = sys.argv[1:]\n"
        "if '--fail' in args: sys.exit(1)\n"
        "if '--hang' in args:\n"
        "    import time; time.sleep(30); sys.exit(0)\n"
        "port = int(args[args.index('--port') + 1])\n"
        "mid = args[args.index('--alias') + 1]\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def log_message(self, *a): pass\n"
        "    def do_GET(self):\n"
        "        b = (json.dumps({'data': [{'id': mid}]}) if self.path.startswith('/v1/models') else json.dumps({'status': 'ok'})).encode()\n"
        "        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
        "s = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)\n"
        "s.allow_reuse_address = True\n"
        "s.serve_forever()\n",
        encoding="utf-8",
    )
    fake_tun = os.path.join(tmp, "bin", "fake_tunnel.py")
    pathlib.Path(fake_tun).write_text(
        "import http.server, os, pathlib, sys, urllib.request\n"
        "lport, rport, pidf = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]\n"
        "pathlib.Path(pidf).write_text(str(os.getpid()))\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def log_message(self, *a): pass\n"
        "    def do_GET(self):\n"
        "        with urllib.request.urlopen(f'http://127.0.0.1:{rport}{self.path}', timeout=3) as r:\n"
        "            b = r.read(); self.send_response(r.status); self.end_headers(); self.wfile.write(b)\n"
        "s = http.server.ThreadingHTTPServer(('127.0.0.1', lport), H)\n"
        "s.allow_reuse_address = True\n"
        "s.serve_forever()\n",
        encoding="utf-8",
    )
    pathlib.Path(tmp, "repo", "bin", "colab_token.py").write_text(
        "class ColabTokenError(RuntimeError): pass\n"
        "def headers(token_path=None, project_override=None, force_refresh=False):\n"
        "    return {'Authorization': 'Bearer tok-v025', 'X-Goog-User-Project': project_override or 'proj'}\n"
        "if __name__ == '__main__': print('tok-v025')\n",
        encoding="utf-8",
    )
    return fake_srv, fake_tun


def _v025_build_direct_profiles(
    l_port: int, r_listen: int, work_direct: str, work_swap: str, fake_srv: str, fake_tun: str, child_pid_f: str, srv_port: int, w_path: str, payload_sha: str
) -> dict:
    return {
        "default": "keepalive-only",
        "default_account": "primary_pro",
        "default_spec": "l4",
        "port_pool": [l_port],
        "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj-1"}},
        "profiles": {
            "keepalive-only": {"name": "KA", "gpu": "L4", "deploy_script": ""},
            "direct-coder": {
                "name": "Direct Coder",
                "short_name": "Coder",
                "gpu": "L4",
                "local_port": l_port,
                "deploy_script": "examples/llama_server_hook.py",
                "compatible_specs": ["l4"],
                "llama_server": {
                    "model_id": "qwen-coder-direct",
                    "listen_port": r_listen,
                    "work_dir": work_direct,
                    "legacy_swap_dir": work_swap,
                    "cmd": f"{sys.executable} {fake_srv} --port ${{PORT}} --alias qwen-coder-direct",
                    "tunnel_cmd": f"{sys.executable} {fake_tun} {{local_port}} {{remote_port}} {child_pid_f}",
                    "weights": [{"url": f"http://127.0.0.1:{srv_port}/coder.gguf", "path": w_path, "sha256": payload_sha}],
                },
            },
            "direct-broken": {
                "name": "Direct Broken",
                "short_name": "Broken",
                "gpu": "L4",
                "local_port": l_port,
                "deploy_script": "examples/llama_server_hook.py",
                "compatible_specs": ["l4"],
                "llama_server": {
                    "model_id": "broken-direct",
                    "listen_port": r_listen,
                    "work_dir": work_direct,
                    "legacy_swap_dir": work_swap,
                    "startup_timeout_sec": 1.2,
                    "cmd": f"{sys.executable} {fake_srv} --port ${{PORT}} --alias broken-direct --hang",
                    "tunnel_cmd": f"{sys.executable} {fake_tun} {{local_port}} {{remote_port}} {child_pid_f}",
                },
            },
        },
    }


def _v025_wait_tunnel_respawn(child_pid_f: str, old_child_pid: int, l_port: int) -> bool:
    import time
    import urllib.request

    for _ in range(55):
        time.sleep(0.1)
        try:
            new_cpid = int(pathlib.Path(child_pid_f).read_text(encoding="utf-8").strip())
            if new_cpid != old_child_pid:
                with urllib.request.urlopen(f"http://127.0.0.1:{l_port}/health", timeout=1) as hr:
                    if hr.status == 200:
                        return True
        except Exception:
            pass
    return False


def _v025_cleanup_direct_daemons(work_direct: str, child_pid_f: str) -> None:
    import signal
    import time

    for p_fn in ("tunnel.pid", "server.pid"):
        pf = os.path.join(work_direct, p_fn)
        if not os.path.isfile(pf):
            continue
        try:
            pid = int(pathlib.Path(pf).read_text(encoding="utf-8").split()[0])
            os.kill(pid, signal.SIGTERM)
            for _ in range(20):
                time.sleep(0.03)
                os.kill(pid, 0)
        except Exception:
            pass
    if os.path.isfile(child_pid_f):
        try:
            os.kill(int(pathlib.Path(child_pid_f).read_text(encoding="utf-8").strip()), signal.SIGKILL)
        except Exception:
            pass


def _run_v025_direct_hook_e2e_suite(tc: unittest.TestCase) -> None:
    import hashlib
    import shutil
    import socket
    import subprocess as sp
    import time
    import urllib.request
    import llama_server_hook

    _ = llama_server_hook
    payload = b"GGUF_V025_DIRECT_WEIGHT_BLOCK_" * 2048
    payload_sha = hashlib.sha256(payload).hexdigest()
    range_hits: list[tuple[str, str]] = []
    srv_port = _v025_start_range_and_mcp_server(tc, payload, range_hits)

    with tempfile.TemporaryDirectory() as tmp:
        for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "remote/swap", "remote/direct", "models", "bin"):
            os.makedirs(os.path.join(tmp, d), exist_ok=True)
        for s in ("scripts", "examples", "bin"):
            shutil.copytree(os.path.join(_REPO_ROOT, s), os.path.join(tmp, "repo", s))
        fake_srv, fake_tun = _v025_write_direct_fakes(tmp)

        with socket.socket() as s1, socket.socket() as s2, socket.socket() as s3:
            s1.bind(("127.0.0.1", 0))
            r_listen = int(s1.getsockname()[1])
            s2.bind(("127.0.0.1", 0))
            l_port = int(s2.getsockname()[1])
            s3.bind(("127.0.0.1", 0))
            legacy_up_port = int(s3.getsockname()[1])

        # Seed legacy llama-swap (:r_listen) AND stray :18081 child llama-server (not in llama-swap.pid!)
        legacy_swap = sp.Popen([sys.executable, fake_srv, "--port", str(r_listen), "--alias", "legacy-swap"])
        legacy_up_srv = sp.Popen([sys.executable, fake_srv, "--port", str(legacy_up_port), "--alias", "legacy-18081"])
        tc.addCleanup(lambda: (legacy_swap.kill(), legacy_swap.wait()) if legacy_swap.poll() is None else None)
        tc.addCleanup(lambda: (legacy_up_srv.kill(), legacy_up_srv.wait()) if legacy_up_srv.poll() is None else None)
        time.sleep(0.15)
        st_tok = pathlib.Path(f"/proc/{legacy_swap.pid}/stat").read_text(encoding="utf-8").rsplit(") ", 1)[1].split()[19]
        swap_pid_f = os.path.join(tmp, "remote", "swap", "llama-swap.pid")
        pathlib.Path(swap_pid_f).write_text(f"{legacy_swap.pid} {st_tok}\n", encoding="utf-8")

        w_path = os.path.join(tmp, "models", "coder.gguf")
        half = len(payload) // 2
        pathlib.Path(f"{w_path}.part").write_bytes(payload[:half])
        child_pid_f = os.path.join(tmp, "tunnel_child.pid")
        work_direct = os.path.join(tmp, "remote", "direct")
        work_swap = os.path.join(tmp, "remote", "swap")
        profs = _v025_build_direct_profiles(l_port, r_listen, work_direct, work_swap, fake_srv, fake_tun, child_pid_f, srv_port, w_path, payload_sha)
        pathlib.Path(tmp, "profiles.json").write_text(json.dumps(profs), encoding="utf-8")
        tok_p = os.path.join(tmp, "accounts", "primary_pro", ".config", "colab-cli", "token.json")
        os.makedirs(os.path.dirname(tok_p), exist_ok=True)
        pathlib.Path(tok_p).write_text('{"access_token":"x"}', encoding="utf-8")
        pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
        pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-direct-1\n", encoding="utf-8")
        pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
            json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "keepalive_only", "local_port": 0, "status": "online", "profile_id": "keepalive-only", "runtime_name": "runtimes/rt-direct-1"}),
            encoding="utf-8",
        )
        os.symlink(os.path.join(tmp, "repo", "examples"), os.path.join(tmp, "examples"))
        env = dict(os.environ, KESTREL_HOME=tmp, COLAB_MCP_URL=f"http://127.0.0.1:{srv_port}/mcp", HF_TOKEN="hf_test_resume_tok", KESTREL_PREPULL_LONGPOLL_SEC="2")
        hs_copy = os.path.join(tmp, "repo", "scripts", "hot_swap.py")

        try:
            r1 = sp.run([sys.executable, hs_copy, "--slot", "pro-slot-01", "--profile", "direct-coder", "--ka-dir", tmp], env=env, capture_output=True, text=True, timeout=30)
            tc.assertEqual(r1.returncode, 0, r1.stderr + "\n" + r1.stdout)
            tc.assertTrue(any(r == f"bytes={half}-" and a == "Bearer hf_test_resume_tok" for r, a in range_hits), str(range_hits))
            tc.assertEqual(pathlib.Path(w_path).read_bytes(), payload)
            tc.assertFalse(os.path.exists(swap_pid_f), "legacy llama-swap.pid must be unlinked via legacy_swap_dir")
            tc.assertIsNotNone(legacy_swap.poll())
            tc.assertIsNotNone(legacy_up_srv.poll(), "stray :18081 llama-server child must be retired during cross-hook takeover")

            with urllib.request.urlopen(f"http://127.0.0.1:{l_port}/v1/models", timeout=3) as resp:
                tc.assertEqual([m["id"] for m in json.loads(resp.read().decode("utf-8"))["data"]], ["qwen-coder-direct"])

            # --force redeploy on identical cmd + healthy remote llama-server preserves server.pid while restarting tunnel.pid
            spid_before = int(pathlib.Path(work_direct, "server.pid").read_text(encoding="utf-8").split()[0])
            tpid_before = int(pathlib.Path(work_direct, "tunnel.pid").read_text(encoding="utf-8").split()[0])
            r_force = sp.run([sys.executable, hs_copy, "--slot", "pro-slot-01", "--profile", "direct-coder", "--ka-dir", tmp, "--force"], env=env, capture_output=True, text=True, timeout=25)
            tc.assertEqual(r_force.returncode, 0, r_force.stderr + "\n" + r_force.stdout)
            spid_after = int(pathlib.Path(work_direct, "server.pid").read_text(encoding="utf-8").split()[0])
            tpid_after = int(pathlib.Path(work_direct, "tunnel.pid").read_text(encoding="utf-8").split()[0])
            tc.assertEqual(spid_after, spid_before, "healthy same-cmd llama-server must survive --force tunnel heal")
            tc.assertNotEqual(tpid_after, tpid_before, "--force must restart tunnel supervisor")

            # Cache-first check: existing .sha256 stamp bypasses min_free_gb=999999 without network hit
            hits_before = len(range_hits)
            profs["profiles"]["direct-coder"]["llama_server"]["min_free_gb"] = 999999
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps(profs), encoding="utf-8")
            r_cache = sp.run(
                [sys.executable, os.path.join(tmp, "repo", "examples", "llama_server_hook.py"), "runtimes/rt-direct-1", "--account", "primary_pro", "--slot", "pro-slot-01", "--profile", "direct-coder", "--phase", "prepull", "--local-port", str(l_port)],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            tc.assertEqual(r_cache.returncode, 0, r_cache.stderr + "\n" + r_cache.stdout)
            tc.assertEqual(len(range_hits), hits_before)

            # Auto-reconnecting tunnel supervisor respawns killed child tunnel automatically
            old_child_pid = int(pathlib.Path(child_pid_f).read_text(encoding="utf-8").strip())
            os.kill(old_child_pid, 9)
            tc.assertTrue(_v025_wait_tunnel_respawn(child_pid_f, old_child_pid, l_port))

            # Health-timeout cutover unlinks stale server.pid and rolls back cleanly to direct-coder
            profs["profiles"]["direct-coder"]["llama_server"]["min_free_gb"] = 0
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps(profs), encoding="utf-8")
            r_bad = sp.run([sys.executable, hs_copy, "--slot", "pro-slot-01", "--profile", "direct-broken", "--ka-dir", tmp], env=env, capture_output=True, text=True, timeout=30)
            tc.assertNotEqual(r_bad.returncode, 0)
            tc.assertEqual(pathlib.Path(tmp, "bound", "pro-slot-01").read_text(encoding="utf-8").strip(), "runtimes/rt-direct-1")
            with urllib.request.urlopen(f"http://127.0.0.1:{l_port}/v1/models", timeout=3) as resp_rb:
                tc.assertEqual([m["id"] for m in json.loads(resp_rb.read().decode("utf-8"))["data"]], ["qwen-coder-direct"])
        finally:
            _v025_cleanup_direct_daemons(work_direct, child_pid_f)


def _v025_handle_quota_mcp_tool(p: dict, mode: dict, exec_ids: list[str]) -> tuple[int, dict | None]:
    tname = str(p.get("name") or "")
    targs = dict(p.get("arguments") or {})
    if tname == "execute_code":
        exec_ids.append(str(targs.get("executionId") or ""))
        mode["step"] += 1
        if mode["step"] == 1 or mode["step"] >= 100:
            return 429, None
        if mode["step"] == 2:
            return 200, {"isError": True, "content": [{"type": "text", "text": "RESOURCE_EXHAUSTED: Quota exceeded for Execute Code requests per minute"}]}
        return 200, {"isError": False, "structuredContent": {"stdout": "ka 1700000000.0\n"}}
    if tname == "create_runtime":
        return 200, {"isError": True, "content": [{"type": "text", "text": "RESOURCE_EXHAUSTED: Quota exceeded for accelerator L4"}]}
    if tname == "get_runtime":
        return 200, {"isError": False, "structuredContent": {"name": targs.get("name"), "state": "RUNNING"}}
    if tname == "list_runtimes":
        rt = {"name": "runtimes/rt-ka-1", "runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "L4", "shape": "SHAPE_STANDARD"}, "state": "RUNNING"}
        return 200, {"isError": False, "structuredContent": {"runtimes": [rt]}}
    return 200, {"isError": False, "structuredContent": {"name": "runtimes/rt-ka-1/sessions/pro-slot-01", "sessions": []}}


def _v025_start_quota_mcp_server(tc: unittest.TestCase, mode: dict, exec_ids: list[str]) -> int:
    import http.server
    import threading

    class _QuotaMcpHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or "0")
            req = json.loads(self.rfile.read(n).decode("utf-8"))
            method = req.get("method")
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "initialize":
                code, res = 200, {"protocolVersion": "2025-03-26", "capabilities": {}}
            else:
                code, res = _v025_handle_quota_mcp_tool(dict(req.get("params") or {}), mode, exec_ids)
            if code == 429:
                self.send_response(429)
                self.send_header("Retry-After", "0.05")
                self.end_headers()
                self.wfile.write(b"Too Many Requests")
                return
            body = f"data: {json.dumps({'jsonrpc': '2.0', 'id': req.get('id', 1), 'result': res})}\n\n".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Mcp-Session-Id", "sess-q")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _QuotaMcpHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tc.addCleanup(srv.server_close)
    tc.addCleanup(srv.shutdown)
    return int(srv.server_address[1])


def _v025_assert_colab_mcp_quota_rules(tc: unittest.TestCase, q_port: int, mode: dict, exec_ids: list[str]) -> None:
    import time
    import colab_mcp

    tc.assertTrue(colab_mcp.is_rate_limit_error_text("HTTP 429: Too Many Requests"))
    tc.assertTrue(colab_mcp.is_rate_limit_error_text("RESOURCE_EXHAUSTED: Rate limit exceeded: 60 requests per_minute"))
    tc.assertTrue(colab_mcp.is_rate_limit_error_text("RESOURCE_EXHAUSTED: Quota exceeded for Execute Code requests per minute"))
    tc.assertFalse(colab_mcp.is_rate_limit_error_text("RESOURCE_EXHAUSTED: Quota exceeded"))
    tc.assertFalse(colab_mcp.is_rate_limit_error_text("RESOURCE_EXHAUSTED: Quota exceeded for accelerator L4", tool_name="create_runtime"))
    tc.assertFalse(colab_mcp.is_rate_limit_error_text("HTTP 429: insufficient accelerator capacity", tool_name="create_runtime"))
    tc.assertFalse(colab_mcp.is_rate_limit_error_text("HTTP 429: unknown", tool_name="create_runtime"))
    tc.assertFalse(colab_mcp.is_rate_limit_error_text("RESOURCE_EXHAUSTED: GPU_UNAVAILABLE"))
    tc.assertFalse(colab_mcp.is_rate_limit_error_text("FAILED_PRECONDITION: quota exceeded for active runtimes"))
    tc.assertTrue(colab_mcp.is_reattachable_error_text("Service Unavailable"))
    tc.assertTrue(colab_mcp.is_reattachable_error_text("no JSON-RPC result in SSE response stream"))

    env_patch = {"KESTREL_MCP_429_INITIAL_DELAY_SEC": "0.05", "KESTREL_MCP_429_MAX_DELAY_SEC": "0.08", "KESTREL_QUOTA_RETRY_BUDGET_SEC": "5"}
    with (
        mock.patch.dict(os.environ, env_patch),
        mock.patch("colab_token.headers", return_value={"Authorization": "Bearer tok", "X-Goog-User-Project": "proj"}),
        mock.patch.object(colab_mcp, "ENDPOINT", f"http://127.0.0.1:{q_port}/mcp"),
    ):
        with colab_mcp.ColabMCP(timeout=5.0, token_file="tok", quota_project="proj") as client:
            out = client.call_reattaching("execute_code", {"runtime": "runtimes/rt-ka-1", "session": "runtimes/rt-ka-1/sessions/s1", "code": "print('ka', 1)"})
            tc.assertEqual(out.get("stdout"), "ka 1700000000.0\n")
            tc.assertEqual((len(exec_ids), len(set(exec_ids))), (3, 1))

            # create_runtime capacity "Quota exceeded for accelerator L4" fails fast with zero 30s backoff sleep
            t0 = time.monotonic()
            with tc.assertRaises(colab_mcp.ToolError):
                client.call_reattaching("create_runtime", {"runtimeSpec": {"accelerator": "L4"}}, attempts=3)
            tc.assertLess(time.monotonic() - t0, 0.4)

            # Shared quota_deadline across call_reattaching caps total wait to 1x budget (not attempts * budget)
            os.environ["KESTREL_QUOTA_RETRY_BUDGET_SEC"] = "0.11"
            mode["step"] = 100
            t1 = time.monotonic()
            with tc.assertRaises(colab_mcp.ToolError):
                client.call_reattaching("execute_code", {"runtime": "runtimes/rt-ka-1", "session": "runtimes/rt-ka-1/sessions/s1", "code": "1"}, attempts=8)
            tc.assertLess(time.monotonic() - t1, 0.45)


def _run_v025_mcp_quota_and_watchdog_suite(tc: unittest.TestCase) -> None:
    import fcntl
    import http.server
    import shutil
    import socket
    import subprocess as sp
    import threading
    import time

    exec_ids: list[str] = []
    mode = {"step": 0}
    q_port = _v025_start_quota_mcp_server(tc, mode, exec_ids)
    _v025_assert_colab_mcp_quota_rules(tc, q_port, mode, exec_ids)

    # HTTP 503 health server simulating llama-server loading weights over alive TCP tunnel
    class _Loading503Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(503)
            self.end_headers()

    srv_503 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Loading503Handler)
    port_503 = int(srv_503.server_address[1])
    threading.Thread(target=srv_503.serve_forever, daemon=True).start()
    tc.addCleanup(srv_503.server_close)
    tc.addCleanup(srv_503.shutdown)

    with tempfile.TemporaryDirectory() as tmp:
        for sub in ("bin", "scripts"):
            shutil.copytree(os.path.join(_REPO_ROOT, sub), os.path.join(tmp, sub))
        shutil.copy2(os.path.join(_REPO_ROOT, "keepalive.sh"), os.path.join(tmp, "keepalive.sh"))
        pathlib.Path(tmp, "bin", "colab_token.py").write_text(
            "class ColabTokenError(RuntimeError): pass\n"
            "def headers(token_path=None, project_override=None, force_refresh=False):\n"
            "    return {'Authorization': 'Bearer tok', 'X-Goog-User-Project': project_override or 'proj'}\n"
            "if __name__ == '__main__': print('tok')\n",
            encoding="utf-8",
        )
        heal_log = os.path.join(tmp, "heal_invocations.log")
        pathlib.Path(tmp, "scripts", "hot_swap.py").write_text(
            f"import pathlib, sys\nwith open({heal_log!r}, 'a', encoding='utf-8') as f: f.write(' '.join(sys.argv[1:]) + '\\n')\n",
            encoding="utf-8",
        )
        for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "accounts/primary_pro/.config/colab-cli"):
            os.makedirs(os.path.join(tmp, d), exist_ok=True)
        pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
        with socket.socket() as dead_s:
            dead_s.bind(("127.0.0.1", 0))
            dead_port = int(dead_s.getsockname()[1])
        pathlib.Path(tmp, "profiles.json").write_text(
            json.dumps({
                "default": "p-direct",
                "default_account": "primary_pro",
                "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
                "profiles": {"p-direct": {"name": "Direct", "gpu": "L4", "local_port": dead_port, "deploy_script": "examples/post_boot_hook.py"}},
            }),
            encoding="utf-8",
        )
        pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
        pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-ka-1\n", encoding="utf-8")
        sess_f = os.path.join(tmp, "state", "pro-slot-01", "mcp_session")
        pathlib.Path(sess_f).write_text("runtimes/rt-ka-1/sessions/pro-slot-01\n", encoding="utf-8")
        ka_env = dict(
            os.environ,
            KESTREL_HOME=tmp,
            COLAB_MCP_URL=f"http://127.0.0.1:{q_port}/mcp",
            KESTREL_SKIP_CU_CHECK="1",
            KESTREL_MCP_429_INITIAL_DELAY_SEC="0.02",
            KESTREL_MCP_429_MAX_DELAY_SEC="0.03",
            KESTREL_QUOTA_RETRY_BUDGET_SEC="0.04",
            KESTREL_TUNNEL_HEAL_COOLDOWN_SEC="180",
        )
        pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
            json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "deploy_mode": "deploy", "local_port": dead_port, "status": "online", "profile_id": "p-direct"}),
            encoding="utf-8",
        )
        mode["step"] = 100
        sp.run(["bash", os.path.join(tmp, "keepalive.sh"), "--once"], env=ka_env, capture_output=True, text=True, timeout=15, check=True)
        tc.assertTrue(os.path.isfile(sess_f), "mcp_session must NEVER be deleted on HTTP 429 rate limit")

        # HTTP 503 = engine still loading: tolerated inside the bounded startup grace
        # window (no strike, no heal, tunnel-fails untouched); only 200 clears failures.
        mode["step"] = 3
        ka_env["KESTREL_QUOTA_RETRY_BUDGET_SEC"] = "5"
        tf_file = os.path.join(tmp, "state", "pro-slot-01", "tunnel-fails")
        loading_p = os.path.join(tmp, "state", "pro-slot-01", "tunnel-loading-since")
        pathlib.Path(tf_file).write_text("1\n", encoding="utf-8")
        pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
            json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "deploy_mode": "deploy", "local_port": port_503, "status": "online", "profile_id": "p-direct"}),
            encoding="utf-8",
        )
        sp.run(["bash", os.path.join(tmp, "keepalive.sh"), "--once"], env=ka_env, capture_output=True, text=True, timeout=15, check=True)
        tc.assertTrue(os.path.exists(tf_file), "503 within loading grace must not clear tunnel-fails (only 200 does)")
        tc.assertTrue(os.path.isfile(loading_p), "first 503 must open the loading-grace window")
        tc.assertFalse(os.path.isfile(heal_log))
        # Stuck 503 past the grace window strikes like any other failure: 2 strikes self-heal.
        pathlib.Path(loading_p).write_text(str(int(time.time()) - 4096) + "\n", encoding="utf-8")
        sp.run(["bash", os.path.join(tmp, "keepalive.sh"), "--once"], env=dict(ka_env, KESTREL_TUNNEL_LOADING_GRACE_SEC="600"), capture_output=True, text=True, timeout=15, check=True)
        for _ in range(20):
            if os.path.isfile(heal_log):
                break
            time.sleep(0.05)
        tc.assertTrue(os.path.isfile(heal_log))
        tc.assertIn("--force", pathlib.Path(heal_log).read_text(encoding="utf-8"))
        os.unlink(heal_log)
        # the strike-heal just armed the 180s cooldown; clear it so the
        # deploy_failed section below can exercise its own heal trigger
        os.unlink(os.path.join(tmp, "state", "pro-slot-01", "tunnel-heal.cooldown"))

        pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
            json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "deploy_mode": "deploy", "local_port": dead_port, "status": "deploy_failed", "profile_id": "p-direct"}),
            encoding="utf-8",
        )
        sp.run(["bash", os.path.join(tmp, "keepalive.sh"), "--once"], env=ka_env, capture_output=True, text=True, timeout=15, check=True)
        sp.run(["bash", os.path.join(tmp, "keepalive.sh"), "--once"], env=ka_env, capture_output=True, text=True, timeout=15, check=True)
        for _ in range(20):
            if os.path.isfile(heal_log):
                break
            time.sleep(0.05)
        tc.assertTrue(os.path.isfile(heal_log))
        tc.assertIn("--force", pathlib.Path(heal_log).read_text(encoding="utf-8"))

        # snipe.sh holds switch.lock during DEPLOY_PY, exports valid JSON, and marks deploy_failed when local /health stays down
        env_dump = os.path.join(tmp, "hook_env_dump.json")
        noop_hook = os.path.join(tmp, "noop_hook.py")
        lock_p = os.path.join(tmp, "state", "pro-slot-01", "switch.lock")
        pathlib.Path(noop_hook).write_text(
            f"import errno, fcntl, json, os, pathlib\n"
            f"p = json.loads(os.environ['KESTREL_PROFILE_JSON'])\n"
            f"c = json.loads(os.environ['KESTREL_COMPATIBLE_PROFILES_JSON'])\n"
            f"locked = False\n"
            f"with open({lock_p!r}, 'a+', encoding='utf-8') as lf:\n"
            f"    try: fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            f"    except OSError as e: locked = e.errno in (errno.EAGAIN, errno.EACCES)\n"
            f"pathlib.Path({env_dump!r}).write_text(json.dumps({{'pid': p.get('name'), 'cnt': len(c), 'locked': locked}}))\n",
            encoding="utf-8",
        )
        os.chmod(noop_hook, 0o755)
        pathlib.Path(tmp, "profiles.json").write_text(
            json.dumps({
                "default": "p-noop",
                "default_account": "primary_pro",
                "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
                "profiles": {"p-noop": {"name": "NoopHook", "gpu": "L4", "local_port": dead_port, "deploy_script": noop_hook, "compatible_specs": ["l4"]}},
            }),
            encoding="utf-8",
        )
        snipe_env = dict(ka_env, KESTREL_SNIPE_HEALTH_WAIT_SEC="1", KESTREL_DEPLOY_FAIL_COOLDOWN_SEC="0")
        sn_res = sp.run(["bash", os.path.join(tmp, "scripts", "snipe.sh"), "--slot", "pro-slot-01"], env=snipe_env, capture_output=True, text=True, timeout=20)
        tc.assertEqual(sn_res.returncode, 69, sn_res.stderr + "\n" + sn_res.stdout)
        dumped = json.loads(pathlib.Path(env_dump).read_text(encoding="utf-8"))
        tc.assertEqual((dumped["pid"], dumped["locked"]), ("NoopHook", True))
        with open(lock_p, "a+", encoding="utf-8") as lf_chk:
            fcntl.flock(lf_chk.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(lf_chk.fileno(), fcntl.LOCK_UN)
        td_after = json.loads(pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
        tc.assertEqual((td_after["status"], td_after["last_error"]), ("deploy_failed", f"local_health_unreachable:{dead_port}"))
        tc.assertTrue(os.path.isfile(sess_f))

        # Rebinding same runtime from deploy_failed preserves tunnel-fails across arm_slot_keepalive, passes --force, and clears tunnel-fails on online
        tf_slot = os.path.join(tmp, "state", "pro-slot-01", "tunnel-fails")
        pathlib.Path(tf_slot).write_text("1\n", encoding="utf-8")
        rebound_dump = os.path.join(tmp, "rebound_args.json")
        pathlib.Path(noop_hook).write_text(
            f"#!{sys.executable}\n"
            "# KESTREL_SUPPORTS_DEPLOY_PHASES = 1\n"
            "import json, os, pathlib, sys\n"
            f"pathlib.Path({rebound_dump!r}).write_text(json.dumps({{'argv': sys.argv[1:], 'tf_alive': os.path.isfile({tf_slot!r})}}))\n",
            encoding="utf-8",
        )
        os.chmod(noop_hook, 0o755)
        sn_rebound = sp.run(
            ["bash", os.path.join(tmp, "scripts", "snipe.sh"), "--slot", "pro-slot-01"],
            env=dict(snipe_env, KESTREL_SKIP_LOCAL_HEALTH="1"),
            capture_output=True,
            text=True,
            timeout=20,
        )
        tc.assertEqual(sn_rebound.returncode, 0, sn_rebound.stderr + "\n" + sn_rebound.stdout)
        rb_info = json.loads(pathlib.Path(rebound_dump).read_text(encoding="utf-8"))
        tc.assertTrue(rb_info["tf_alive"])
        tc.assertIn("--force", rb_info["argv"])
        tc.assertFalse(os.path.exists(tf_slot))


def _v025_assert_tunnel_supervisor_fast_sigterm_and_dl_guards(tc: unittest.TestCase) -> None:
    import hashlib
    import http.server
    import signal
    import subprocess as sp
    import threading
    import time
    import llama_server_hook

    # 1) _TUNNEL_SUPERVISOR_CODE exits in < 0.3s on SIGTERM without _waitpid_lock deadlock and reaps grandchildren
    with tempfile.TemporaryDirectory() as tmp:
        gc_pid_f = os.path.join(tmp, "grandchild.pid")
        err_f = os.path.join(tmp, "tunnel.err")
        t_cmd = f"{sys.executable} -c \"import os, pathlib, time; pathlib.Path({gc_pid_f!r}).write_text(str(os.getpid())); time.sleep(30)\" & wait"
        sup = sp.Popen(
            [sys.executable, "-c", llama_server_hook._TUNNEL_SUPERVISOR_CODE],
            env=dict(os.environ, KESTREL_TUNNEL_CMD=t_cmd, KESTREL_TUNNEL_ERR=err_f),
        )
        try:
            for _ in range(40):
                if os.path.isfile(gc_pid_f):
                    break
                time.sleep(0.03)
            tc.assertTrue(os.path.isfile(gc_pid_f))
            gc_pid = int(pathlib.Path(gc_pid_f).read_text(encoding="utf-8").strip())
            t0 = time.monotonic()
            sup.send_signal(signal.SIGTERM)
            sup.wait(timeout=1.5)
            tc.assertLess(time.monotonic() - t0, 0.3)
            for _ in range(20):
                try:
                    os.kill(gc_pid, 0)
                    time.sleep(0.02)
                except ProcessLookupError:
                    break
            with tc.assertRaises(ProcessLookupError):
                os.kill(gc_pid, 0)
        finally:
            if sup.poll() is None:
                sup.kill()
                sup.wait()

        # 1b) Direct SIGKILL of supervisor still cascade-terminates compound '& wait' grandchildren via PDEATHSIG + /bin/sh trap
        gc_kill_f = os.path.join(tmp, "grandchild_sigkill.pid")
        t_cmd_kill = f"{sys.executable} -c \"import os, pathlib, time; pathlib.Path({gc_kill_f!r}).write_text(str(os.getpid())); time.sleep(30)\" & wait"
        sup_k = sp.Popen(
            [sys.executable, "-c", llama_server_hook._TUNNEL_SUPERVISOR_CODE],
            env=dict(os.environ, KESTREL_TUNNEL_CMD=t_cmd_kill, KESTREL_TUNNEL_ERR=err_f),
        )
        try:
            for _ in range(40):
                if os.path.isfile(gc_kill_f):
                    break
                time.sleep(0.03)
            tc.assertTrue(os.path.isfile(gc_kill_f))
            gc_kpid = int(pathlib.Path(gc_kill_f).read_text(encoding="utf-8").strip())
            sup_k.send_signal(signal.SIGKILL)
            sup_k.wait(timeout=1.5)
            for _ in range(30):
                try:
                    os.kill(gc_kpid, 0)
                    time.sleep(0.02)
                except ProcessLookupError:
                    break
            with tc.assertRaises(ProcessLookupError):
                os.kill(gc_kpid, 0)
        finally:
            if sup_k.poll() is None:
                sup_k.kill()
                sup_k.wait()

        cut_ns: dict[str, object] = {}
        cut_defs = (
            "import os\ndef _is_preserved_server_pid("
            + llama_server_hook._REMOTE_DIRECT_CUTOVER_BODY.split("\ndef retire_legacy_llama_swap(", 1)[0].split("\ndef _is_preserved_server_pid(", 1)[1]
        )
        exec(cut_defs, cut_ns)
        pres_fn = cut_ns["_is_preserved_server_pid"]  # type: ignore[assignment]
        my_pg = os.getpgrp()
        tc.assertTrue(pres_fn(os.getpid(), 999991, my_pg))  # type: ignore[operator]
        tc.assertFalse(pres_fn(os.getpid(), 999991, 999992))  # type: ignore[operator]

        # 2) HF_TOKEN domain allowlist + HTTP 416 instant promotion + strict 206 Content-Range check
        ns: dict[str, object] = {}
        worker_defs = llama_server_hook._REMOTE_PREPULL_WORKER_BODY.split("\ncfg = json.loads(", 1)[0]
        exec(worker_defs, ns)
        allow_fn = ns["_should_attach_hf_token"]  # type: ignore[assignment]
        dl_fn = ns["_download_weight_locked"]  # type: ignore[assignment]

        tc.assertTrue(allow_fn("https://huggingface.co/org/repo/resolve/main/m.gguf", "hf_tok"))  # type: ignore[operator]
        tc.assertTrue(allow_fn("https://cdn-lfs.hf.co/repos/a/b", "hf_tok"))  # type: ignore[operator]
        tc.assertTrue(allow_fn("http://127.0.0.1:18000/m.gguf", "hf_tok"))  # type: ignore[operator]
        tc.assertFalse(allow_fn("https://example.com/m.gguf", "hf_tok"))  # type: ignore[operator]
        tc.assertFalse(allow_fn("http://huggingface.co/org/m.gguf", "hf_tok"))  # type: ignore[operator]
        tc.assertFalse(allow_fn("https://cas.hf.co/x?X-Amz-Signature=abc", "hf_tok"))  # type: ignore[operator]

        blob = b"COMPLETE_PART_PAYLOAD_V025" * 128
        blob_sha = hashlib.sha256(blob).hexdigest()
        hits: list[str] = []

        class _416AndBad206Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                hits.append(f"{self.path}:{self.headers.get('Range') or ''}")
                if self.path == "/done416":
                    self.send_response(416)
                    self.end_headers()
                    return
                if self.headers.get("Range"):
                    self.send_response(206)
                    self.send_header("Content-Length", "4")
                    self.end_headers()
                    self.wfile.write(b"junk")
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(blob)))
                self.end_headers()
                self.wfile.write(blob)

        dl_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _416AndBad206Handler)
        dl_port = int(dl_srv.server_address[1])
        threading.Thread(target=dl_srv.serve_forever, daemon=True).start()
        tc.addCleanup(dl_srv.server_close)
        tc.addCleanup(dl_srv.shutdown)

        mounts = "overlay / overlay rw 0 0\n"
        dst_416 = os.path.join(tmp, "m416.gguf")
        pathlib.Path(f"{dst_416}.part").write_bytes(blob)
        dl_fn(dst_416, f"http://127.0.0.1:{dl_port}/done416", blob_sha, mounts, "hf_tok")  # type: ignore[operator]
        tc.assertEqual(pathlib.Path(dst_416).read_bytes(), blob)
        tc.assertEqual(len(hits), 1)

        dst_206 = os.path.join(tmp, "mbad206.gguf")
        pathlib.Path(f"{dst_206}.part").write_bytes(b"partial")
        with mock.patch.dict(os.environ, {"KESTREL_DL_RETRY_DELAY_SEC": "0.01"}):
            dl_fn(dst_206, f"http://127.0.0.1:{dl_port}/bad206", blob_sha, mounts, "hf_tok")  # type: ignore[operator]
        tc.assertEqual(pathlib.Path(dst_206).read_bytes(), blob)


def _run_v025_tg_bot_and_download_security_suite(tc: unittest.TestCase) -> None:
    import http.server
    import socket
    import threading
    import scripts.hot_swap as hot_swap

    _v025_assert_tunnel_supervisor_fast_sigterm_and_dl_guards(tc)
    tc.assertIn("tunnel-fails", tg_bot.SLOT_TRANSIENT_STATE_FILES)
    tc.assertIn("tunnel-heal.cooldown", tg_bot.SLOT_TRANSIENT_STATE_FILES)

    with tempfile.TemporaryDirectory() as tmp:
        for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "accounts/primary_pro/.config/colab-cli"):
            os.makedirs(os.path.join(tmp, d), exist_ok=True)
        pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
        profs = {
            "default": "p-direct",
            "default_account": "primary_pro",
            "default_spec": "l4",
            "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
            "profiles": {
                "p-direct": {
                    "name": "Qwen Direct",
                    "short_name": "Qwen",
                    "gpu": "L4",
                    "local_port": 18090,
                    "deploy_script": "examples/llama_server_hook.py",
                    "compatible_specs": ["l4"],
                    "llama_server": {"model_id": "qwen-direct", "cmd": "llama-server --port ${PORT}"},
                }
            },
        }
        pf_path = os.path.join(tmp, "profiles.json")
        pathlib.Path(pf_path).write_text(json.dumps(profs), encoding="utf-8")
        pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
        pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-deg-1\n", encoding="utf-8")
        pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
            json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "deploy", "local_port": 18090, "status": "deploying", "profile_id": "p-direct"}),
            encoding="utf-8",
        )
        plan_dep, err_dep = hot_swap.build_swap_plan(tmp, "pro-slot-01", "p-direct")
        tc.assertIsNone(plan_dep)
        tc.assertIn("currently deploying", err_dep)

        with (
            mock.patch.object(tg_bot, "KA_DIR", tmp),
            mock.patch.object(tg_bot, "PROFILES_FILE", pf_path),
            mock.patch.object(tg_bot, "check_health", return_value=(False, "unreachable")),
            mock.patch.object(tg_bot, "systemctl_is_active", side_effect=lambda u="": "active" if "keepalive" in str(u) else "inactive"),
            mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": 90.0, "paid_balance": 90.0, "free_quota": 0.0, "burn_rate": 1.8}),
            mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [{"name": "runtimes/rt-deg-1", "accelerator": "L4"}], "")),
        ):
            _, active_p, _ = tg_bot.get_active_profile()
            tc.assertEqual(tg_bot.get_swappable_bound_slots(active_p), [], "deploying slot must be excluded from swappable bound slots")

            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "deploy", "local_port": 18090, "status": "deploy_failed", "last_error": "local_health_unreachable:18090", "profile_id": "p-direct"}),
                encoding="utf-8",
            )
            tc.assertEqual(tg_bot.discover_slot_states(active_p)[0]["state"], "deploy_failed")
            txt_df, mk_df = tg_bot.build_panel_card(active_p)
            tc.assertIn("部署失败（实例已保留）", txt_df)
            tc.assertNotIn("🟢", txt_df)
            tc.assertIn("rd_slot:pro-slot-01", [b["callback_data"] for r in mk_df["inline_keyboard"] for b in r])

            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "deploy", "local_port": 18090, "status": "online", "profile_id": "p-direct"}),
                encoding="utf-8",
            )
            txt_td, _ = tg_bot.build_panel_card(active_p)
            tc.assertIn("连接断开（实例在线）", txt_td)
            tc.assertNotIn("🟢", txt_td)
            with mock.patch.object(tg_bot, "cleanup_relay_port") as m_clean_port:
                tg_bot._clean_unused_slot_port("pro-slot-02", 18090, active_p, tg_bot._safe_load_accounts(active_p))
                m_clean_port.assert_not_called()

            sent_msgs: list[str] = []
            with (
                mock.patch.object(tg_bot, "send_message", side_effect=lambda *a, **kw: sent_msgs.append(str(a[2]))),
                mock.patch.object(tg_bot, "answer_callback_query"),
                mock.patch.object(tg_bot, "edit_message_text"),
                mock.patch.object(tg_bot.subprocess, "Popen") as m_popen,
            ):
                fake_p = mock.MagicMock(pid=42424)
                fake_p.wait.return_value = 0
                m_popen.return_value = fake_p
                tg_bot.handle_text_action("/redeploy", "tok", "123")
                tc.assertIn("--force", m_popen.call_args[0][0])
                tc.assertTrue(any("重新部署服务" in m for m in sent_msgs))
                m_popen.reset_mock()
                tg_bot.handle_callback_action({"id": "cb1", "data": "rd_slot:pro-slot-01", "message": {"message_id": 7}}, "tok", "123")
                tc.assertIn("--force", m_popen.call_args[0][0])

            pathlib.Path(tmp, "state", "pro-slot-01", "mcp_session").write_text("runtimes/rt-deg-1/sessions/swap-pro-slot-01\n", encoding="utf-8")
            fake_hw_mcp = mock.MagicMock()
            fake_hw_mcp.call.return_value = {
                "sessions": [
                    {"name": "runtimes/rt-deg-1/sessions/swap-pro-slot-01"},
                    {"name": "runtimes/rt-deg-1/sessions/kestrel-hook"},
                    {"name": "runtimes/rt-deg-1/sessions/pro-slot-01"},
                ]
            }
            tc.assertEqual(tg_bot._find_hw_session(fake_hw_mcp, "runtimes/rt-deg-1", "pro-slot-01"), "runtimes/rt-deg-1/sessions/pro-slot-01")

    class _LoadingRunningHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            b = json.dumps({"running": [{"model": "r1-reason", "state": "loading"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    run_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoadingRunningHandler)
    run_port = int(run_srv.server_address[1])
    threading.Thread(target=run_srv.serve_forever, daemon=True).start()
    tc.addCleanup(run_srv.server_close)
    tc.addCleanup(run_srv.shutdown)

    swap_map = {
        "p-coder": {"short_name": "Coder", "deploy_script": "examples/llama_swap_hook.py", "llama_swap": {"model_id": "qwen-coder"}},
        "p-reason": {"short_name": "R1", "deploy_script": "examples/llama_swap_hook.py", "llama_swap": {"model_id": "r1-reason"}},
    }
    det = tg_bot._resolve_slot_live_model_meta("p-coder", "Coder", swap_map, "deploy", "online", run_port, True, None)
    tc.assertIn("⏳ 加载中", str(det["display_badge"]))
    tc.assertEqual(hot_swap._parse_running_models_payload('{"running": [{"model": "r1-reason", "state": "loading"}]}'), (True, []))
    fake_plan = mock.MagicMock(
        prev_local_port=run_port,
        target_profile=swap_map["p-reason"],
        target_raw_script="examples/llama_swap_hook.py",
        prev_deploy_mode="deploy",
        prev_status="online",
        prev_profile_id="p-reason",
        target_profile_id="p-reason",
        force=False,
    )
    tc.assertFalse(hot_swap._is_noop_same_profile(fake_plan))

    class _404HealthHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(404)
            self.end_headers()

    h404_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _404HealthHandler)
    p404 = int(h404_srv.server_address[1])
    threading.Thread(target=h404_srv.serve_forever, daemon=True).start()
    tc.addCleanup(h404_srv.server_close)
    tc.addCleanup(h404_srv.shutdown)

    tc.assertTrue(hot_swap._is_local_tunnel_responsive(p404))
    relay_plan = mock.MagicMock(ka_dir="/tmp/ka-unused", slot="pro-slot-01", force=False)
    with mock.patch.object(hot_swap, "_cleanup_host_relay_port") as m_clean_relay:
        tc.assertFalse(hot_swap._ensure_clean_target_relay_port(relay_plan, p404, p404))
        m_clean_relay.assert_not_called()
        tc.assertTrue(hot_swap._ensure_clean_target_relay_port(relay_plan, p404, 0))
        m_clean_relay.assert_called_once_with("/tmp/ka-unused", "pro-slot-01", p404)
        m_clean_relay.reset_mock()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_dead:
            s_dead.bind(("127.0.0.1", 0))
            p_dead = int(s_dead.getsockname()[1])
        tc.assertFalse(hot_swap._is_local_tunnel_responsive(p_dead, timeout=0.3))
        tc.assertTrue(hot_swap._ensure_clean_target_relay_port(relay_plan, p_dead, p_dead))
        m_clean_relay.assert_called_once_with("/tmp/ka-unused", "pro-slot-01", p_dead)


class AuditSecurityReliabilityRegressionTest(unittest.TestCase):
    """Regression coverage for audit findings M1-M4 / S1-S5 (fix/audit-security-reliability)."""

    _KEEPALIVE_SH = os.path.join(_REPO_ROOT, "keepalive.sh")

    @staticmethod
    def _dead_pid() -> int:
        pid_max = 4194304
        try:
            pid_max = int(pathlib.Path("/proc/sys/kernel/pid_max").read_text(encoding="utf-8"))
        except OSError:
            pass
        return pid_max + 1

    @staticmethod
    def _write_stub_mcp(tmp: str, listed: str = "runtimes/rt-ka-1") -> None:
        os.makedirs(os.path.join(tmp, "bin"), exist_ok=True)
        pathlib.Path(tmp, "bin", "colab_mcp.py").write_text(
            "import json, sys\n"
            "tool = sys.argv[2] if len(sys.argv) > 2 else ''\n"
            f"if tool == 'list_runtimes': print(json.dumps({{'runtimes':[{{'name': {listed!r}}}]}})); sys.exit(0)\n"
            "if tool == 'execute_code': print(json.dumps({'stdout': 'ka 123\\n', 'stderr': ''})); sys.exit(0)\n"
            "print('{}'); sys.exit(0)\n",
            encoding="utf-8",
        )

    def test_m1_tg_bot_and_colab_mcp_sanitize_hf_and_refresh_tokens(self) -> None:
        import colab_mcp

        raw = (
            "leak hf_abcdef123456 and 1//0gRefreshTokXYZ plus ya29" ".AccessTok123 "
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig bot12345:ABCDEFGHIJKLMNOPQRSTUVWX "
            "pass" "word=hunter2 https://u:p@host/path"
        )
        clean_tg = tg_bot.sanitize(raw, limit=600, plain_text=True)
        clean_mcp = colab_mcp.sanitize_error_text(raw)
        for leak in ("hf_abcdef123456", "1//0gRefreshTokXYZ", "AccessTok123", "eyJhbGci", "bot12345:ABCDEFGHIJKLMNOPQRSTUVWX", "hunter2"):
            self.assertNotIn(leak, clean_tg)
            self.assertNotIn(leak, clean_mcp)
        self.assertNotIn("u:p@host", clean_mcp)
        for masked in ("hf_***", "1//***", "ya29.***", "eyJ***", "bot***"):
            self.assertIn(masked, clean_tg)
            self.assertIn(masked, clean_mcp)

    def test_m1_keepalive_sanitize_exec_err_masks_secrets(self) -> None:
        import subprocess as sp

        script = (
            f'eval "$(sed -n \'/^sanitize_log_stream()/,/^}}/p\' \'{self._KEEPALIVE_SH}\')"; '
            f'eval "$(sed -n \'/^sanitize_exec_err()/,/^}}/p\' \'{self._KEEPALIVE_SH}\')"; '
            'sanitize_exec_err "leak hf_abcdef123456 1//0gTokXYZ eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.s bot77:AAAAAAAAAAAAAAAA pass' 'word=hunter2"'
        )
        out = sp.check_output(["bash", "-c", script], text=True, timeout=15)
        for leak in ("hf_abcdef123456", "1//0gTokXYZ", "eyJhbGci", "bot77:", "hunter2"):
            self.assertNotIn(leak, out)
        for masked in ("hf_***", "1//***", "eyJ***", "bot***"):
            self.assertIn(masked, out)

    def test_m2_tg_bot_rejects_out_of_root_deploy_script(self) -> None:
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as ka:
            evil = os.path.join(outer, "evil_hook.py")
            pathlib.Path(evil).write_text("print('evil')\n", encoding="utf-8")
            os.symlink(evil, os.path.join(ka, "link_hook.py"))
            with mock.patch.object(tg_bot, "KA_DIR", ka):
                self.assertFalse(tg_bot._deploy_script_path_allowed("/opt/hook.py"))
                self.assertFalse(tg_bot._deploy_script_path_allowed("link_hook.py"))
                self.assertFalse(tg_bot._deploy_script_path_allowed("../evil_hook.py"))
                self.assertTrue(tg_bot._deploy_script_path_allowed("examples/post_boot_hook.py"))
                prof_link = {"id": "p-link", "deploy_script": "link_hook.py", "compatible_specs": ["l4"]}
                self.assertFalse(tg_bot.profile_supports_spec_deploy(prof_link, "l4"))
                self.assertEqual(tg_bot._resolve_profile_deploy_script({"deploy_script": "/opt/hook.py"}), "")
                self.assertEqual(tg_bot._resolve_profile_deploy_script({"deploy_script": "examples/post_boot_hook.py"}), "examples/post_boot_hook.py")

    def test_m3_invalid_cu_min_falls_back_to_safe_default(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmp:
            ka_log = os.path.join(tmp, "ka.log")
            env = dict(
                os.environ,
                KESTREL_HOME=tmp,
                KA_DIR=tmp,
                KESTREL_CU_MIN="abc",
                KA_LOG=ka_log,
            )
            res = sp.run(["bash", self._KEEPALIVE_SH, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            log_txt = pathlib.Path(ka_log).read_text(encoding="utf-8")
            self.assertIn("cu_min=5", log_txt)
            self.assertIn("invalid CU_MIN", res.stderr)

    def test_m4_shared_quota_backoff_file_cross_call(self) -> None:
        import http.server
        import threading
        import time

        import colab_mcp

        mode = {"rl": True}

        class _QuotaFlagHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                if mode["rl"]:
                    self.send_response(429)
                    self.send_header("Retry-After", "1")
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b"rate limited")
                    return
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "{\"stdout\": \"ok\\n\"}"}]}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _QuotaFlagHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        q_url = f"http://127.0.0.1:{int(srv.server_address[1])}/mcp"

        with tempfile.TemporaryDirectory() as tmp:
            bf = os.path.join(tmp, "state", "quota-backoff", "acct.json")
            env_patch = {
                "KESTREL_MCP_429_INITIAL_DELAY_SEC": "0.05",
                "KESTREL_MCP_429_MAX_DELAY_SEC": "0.1",
                "KESTREL_QUOTA_RETRY_BUDGET_SEC": "0.2",
                "KESTREL_QUOTA_BACKOFF_FILE": bf,
            }
            with (
                mock.patch.dict(os.environ, env_patch),
                mock.patch("colab_token.headers", return_value={"Authorization": "Bearer tok", "X-Goog-User-Project": "proj"}),
                mock.patch.object(colab_mcp, "ENDPOINT", q_url),
            ):
                c1 = colab_mcp.ColabMCP(timeout=5.0, token_file="tok", quota_project="proj")
                with self.assertRaises(colab_mcp.ToolError):
                    c1.call("execute_code", {"code": "1"})
                self.assertTrue(os.path.isfile(bf), "shared backoff file must be created on 429")
                data = json.loads(pathlib.Path(bf).read_text(encoding="utf-8"))
                self.assertGreater(float(data.get("until") or 0), 0)
                self.assertGreaterEqual(int(data.get("hits") or 0), 1)
                self.assertEqual(oct(os.stat(bf).st_mode)[-3:], "600")

                # A second client (different process slot) honors the shared file:
                # with an active window and KESTREL_QUOTA_FAST_FAIL=1 it raises immediately.
                colab_mcp._record_shared_backoff(bf, 30.0)
                os.environ["KESTREL_QUOTA_FAST_FAIL"] = "1"
                try:
                    c2 = colab_mcp.ColabMCP(timeout=5.0, token_file="tok", quota_project="proj")
                    t0 = time.monotonic()
                    with self.assertRaises(colab_mcp.ToolError) as cm:
                        c2.call("execute_code", {"code": "1"})
                    self.assertLess(time.monotonic() - t0, 0.5)
                    self.assertIsNotNone(cm.exception.retry_after)
                    self.assertGreater(float(cm.exception.retry_after or 0), 0)
                finally:
                    os.environ.pop("KESTREL_QUOTA_FAST_FAIL", None)

            # Backward compat: without KESTREL_QUOTA_BACKOFF_FILE a successful call
            # keeps the legacy behavior exactly and touches no shared state file.
            mode["rl"] = False
            with tempfile.TemporaryDirectory() as tmp3:
                with (
                    mock.patch.dict(os.environ, {"KESTREL_QUOTA_BACKOFF_FILE": ""}),
                    mock.patch("colab_token.headers", return_value={"Authorization": "Bearer tok", "X-Goog-User-Project": "proj"}),
                    mock.patch.object(colab_mcp, "ENDPOINT", q_url),
                ):
                    c3 = colab_mcp.ColabMCP(timeout=5.0, token_file="tok", quota_project="proj")
                    out3 = c3.call("execute_code", {"code": "1"})
                    self.assertEqual(out3.get("stdout"), "ok\n")
                self.assertEqual(os.listdir(tmp3), [], "no shared backoff state may be written when unset")

    def test_s1_stale_switch_pid_does_not_block_tunnel_self_heal(self) -> None:
        import socket
        import subprocess as sp
        import time

        with tempfile.TemporaryDirectory() as tmp:
            self._write_stub_mcp(tmp)
            heal_log = os.path.join(tmp, "heal_invocations.log")
            os.makedirs(os.path.join(tmp, "scripts"), exist_ok=True)
            pathlib.Path(tmp, "scripts", "hot_swap.py").write_text(
                f"import pathlib, sys\nwith open({heal_log!r}, 'a', encoding='utf-8') as f: f.write(' '.join(sys.argv[1:]) + '\\n')\n",
                encoding="utf-8",
            )
            for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "accounts/primary_pro/.config/colab-cli"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
            with socket.socket() as dead_s:
                dead_s.bind(("127.0.0.1", 0))
                dead_port = int(dead_s.getsockname()[1])
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps({
                    "default": "p-direct",
                    "default_account": "primary_pro",
                    "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
                    "profiles": {"p-direct": {"name": "Direct", "gpu": "L4", "local_port": dead_port, "deploy_script": "examples/post_boot_hook.py"}},
                }),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-ka-1\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "mcp_session").write_text("runtimes/rt-ka-1/sessions/pro-slot-01\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "deploy_mode": "deploy", "local_port": dead_port, "status": "online", "profile_id": "p-direct"}),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "state", "pro-slot-01", "tunnel-fails").write_text("1\n", encoding="utf-8")
            # Stale marker from a crashed hot-swap: dead PID must not block self-heal.
            stale_pid = os.path.join(tmp, "state", "pro-slot-01", "switch.pid")
            pathlib.Path(stale_pid).write_text(f"{self._dead_pid()}\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "switch_state.json").write_text('{"phase":"stale"}', encoding="utf-8")
            ka_log = os.path.join(tmp, "ka.log")
            env = dict(
                os.environ,
                KESTREL_HOME=tmp,
                KA_DIR=tmp,
                KA_LOG=ka_log,
                KESTREL_TUNNEL_PROBE_TIMEOUT_SEC="1",
            )
            res = sp.run(["bash", self._KEEPALIVE_SH, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and not os.path.isfile(heal_log):
                time.sleep(0.2)
            self.assertTrue(os.path.isfile(heal_log), "tunnel self-heal must fire despite stale switch.pid")
            self.assertIn("--force", pathlib.Path(heal_log).read_text(encoding="utf-8"))
            self.assertFalse(os.path.exists(stale_pid), "stale switch.pid must be cleaned")
            log_txt = pathlib.Path(ka_log).read_text(encoding="utf-8")
            self.assertIn("clearing stale hot-swap markers", log_txt)

    def test_s2_group_chat_fail_closed_and_user_whitelist(self) -> None:
        msg_group = {"chat": {"id": -1001234567890, "type": "group"}, "from": {"id": 42}, "text": "/up"}
        msg_private = {"chat": {"id": 18090, "type": "private"}, "from": {"id": 42}, "text": "/up"}
        msg_private_no_type = {"chat": {"id": 18090}, "from": {"id": 42}, "text": "/up"}
        msg_neg_id_no_type = {"chat": {"id": -5}, "from": {"id": 42}, "text": "/up"}
        msg_other_sender = {"chat": {"id": 18090, "type": "private"}, "from": {"id": 999}, "text": "/up"}
        env_clean = dict(os.environ)
        env_clean.pop("TG_ALLOWED_USER_IDS", None)
        with mock.patch.dict(os.environ, env_clean, clear=True):
            self.assertFalse(tg_bot.is_authorized_message(msg_group, "18090"), "group chat without whitelist must fail closed")
            self.assertFalse(tg_bot.is_authorized_message(msg_neg_id_no_type, "18090"))
            self.assertFalse(tg_bot.is_authorized_callback({"message": msg_group}, "18090"))
            self.assertTrue(tg_bot.is_authorized_message(msg_private, "18090"))
            self.assertTrue(tg_bot.is_authorized_message(msg_private_no_type, "18090"), "private chat without type stays backward compatible")
            self.assertFalse(tg_bot.is_authorized_message(msg_private, "999"))
        with mock.patch.dict(os.environ, dict(env_clean, TG_ALLOWED_USER_IDS="42, 777"), clear=True):
            self.assertFalse(
                tg_bot.is_authorized_message(msg_group, "18090"),
                "whitelisted user must never bypass TG_CHAT_ID from another group",
            )
            msg_group_auth = {"chat": {"id": 18090, "type": "group"}, "from": {"id": 42}, "text": "/up"}
            self.assertTrue(tg_bot.is_authorized_message(msg_group_auth, "18090"), "whitelisted sender in the matching chat passes")
            self.assertTrue(tg_bot.is_authorized_message(msg_private, "18090"))
            self.assertFalse(tg_bot.is_authorized_message(msg_other_sender, "18090"), "non-whitelisted from.id rejected even in private chat")
            # Realistic callback_query payloads: cb["from"] is the clicking user,
            # cb["message"]["from"] is the bot itself -- the bot id must never authenticate.
            cb_click_allowed = {
                "id": "cb1",
                "from": {"id": 42},
                "message": {"chat": {"id": 18090, "type": "private"}, "from": {"id": 888, "is_bot": True}, "text": "/up"},
            }
            cb_click_denied = {
                "id": "cb2",
                "from": {"id": 999},
                "message": {"chat": {"id": 18090, "type": "private"}, "from": {"id": 42}, "text": "/up"},
            }
            cb_group_other_chat = {
                "id": "cb3",
                "from": {"id": 42},
                "message": {"chat": {"id": -1001234567890, "type": "group"}, "from": {"id": 888, "is_bot": True}, "text": "/up"},
            }
            self.assertTrue(tg_bot.is_authorized_callback(cb_click_allowed, "18090"), "whitelisted click passes")
            self.assertFalse(
                tg_bot.is_authorized_callback(cb_click_denied, "18090"),
                "non-whitelisted click rejected even when message.from looks whitelisted",
            )
            self.assertFalse(
                tg_bot.is_authorized_callback(cb_group_other_chat, "18090"),
                "group chat != TG_CHAT_ID rejected even for a whitelisted clicker",
            )

    def test_s3_protective_stop_keeps_replaced_binding(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmp:
            self._write_stub_mcp(tmp, listed="runtimes/rt-old")
            for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "accounts/primary_pro/.config/colab-cli"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps({
                    "default": "p-direct",
                    "default_account": "primary_pro",
                    "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
                    "profiles": {"p-direct": {"name": "Direct", "gpu": "L4"}},
                }),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-old\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "stop-pending").write_text("", encoding="utf-8")
            ka_log = os.path.join(tmp, "ka.log")
            stop_cmd = (
                f'printf "runtimes/rt-new\\n" > {tmp!r}/bound/pro-slot-01; '
                'echo "boom token=supersecret99 hf_zzzzzzzz9999 1//REFRESHtok"'
            )
            env = dict(
                os.environ,
                KESTREL_HOME=tmp,
                KA_DIR=tmp,
                KA_LOG=ka_log,
                KA_STOP_CMD=stop_cmd,
            )
            res = sp.run(["bash", self._KEEPALIVE_SH, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            log_txt = pathlib.Path(ka_log).read_text(encoding="utf-8")
            self.assertIn("replaced concurrently", log_txt)
            # New binding survives; want kept; stop-pending consumed.
            self.assertEqual(pathlib.Path(tmp, "bound", "pro-slot-01").read_text(encoding="utf-8").strip(), "runtimes/rt-new")
            self.assertTrue(os.path.isfile(os.path.join(tmp, "want", "pro-slot-01")))
            self.assertFalse(os.path.isfile(os.path.join(tmp, "state", "pro-slot-01", "stop-pending")))
            # Stop output must be sanitized into keepalive.log (M1).
            self.assertNotIn("supersecret99", log_txt)
            self.assertNotIn("hf_zzzzzzzz9999", log_txt)
            self.assertNotIn("1//REFRESHtok", log_txt)
            self.assertIn("hf_***", log_txt)
            self.assertIn("1//***", log_txt)

    def test_s4_mcp_stop_this_vm_propagates_delete_runtime_rc_without_pipefail(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmp:
            fake_mcp = os.path.join(tmp, "fake_mcp.py")
            pathlib.Path(fake_mcp).write_text(
                "import sys\n"
                "tool = sys.argv[2] if len(sys.argv) > 2 else ''\n"
                "if tool == 'delete_runtime':\n"
                "    print('ERROR: NOT_FOUND: runtime gone', file=sys.stderr)\n"
                "    sys.exit(9)\n"
                "print('{}')\n",
                encoding="utf-8",
            )
            lib_sh = os.path.join(_REPO_ROOT, "bin", "mcp_lib.sh")
            # Default bash (no pipefail) must still surface mcp_call's rc; the
            # explicit pipefail variant must behave identically.
            for extra in ("", "set -o pipefail; "):
                cmd = (
                    f"D={tmp!r}; MCP_PY={sys.executable!r}; MCP_BIN={fake_mcp!r}; MCP_RUNTIME='runtimes/rt-x'; "
                    f"{extra}. {lib_sh!r}; mcp_stop_this_vm 'unit-test-stop'; echo RC=$?"
                )
                out = sp.check_output(["bash", "-c", cmd], text=True, timeout=15)
                self.assertIn("RC=9", out, f"delete_runtime rc must propagate (extra={extra!r})")
            stop_log = pathlib.Path(tmp, "logs", "mcp_stop.log").read_text(encoding="utf-8")
            self.assertIn("rc=9", stop_log)

    def test_s5_shared_backoff_future_until_kept_and_clock_skew_self_heals(self) -> None:
        import time as _time

        import colab_mcp

        with tempfile.TemporaryDirectory() as tmp:
            bf = os.path.join(tmp, "quota-backoff.json")
            future_until = _time.time() + 120.0
            pathlib.Path(bf).write_text(json.dumps({"until": future_until, "hits": 2}), encoding="utf-8")
            # A concurrent success must NOT clear a still-future window, and the
            # file must never be unlinked (other processes may hold it open).
            colab_mcp._clear_shared_backoff(bf)
            self.assertTrue(os.path.isfile(bf))
            data = json.loads(pathlib.Path(bf).read_text(encoding="utf-8"))
            self.assertAlmostEqual(float(data.get("until") or 0), future_until, delta=1.0)
            self.assertEqual(int(data.get("hits") or 0), 2)

            # An expired window is reset under the lock.
            pathlib.Path(bf).write_text(json.dumps({"until": _time.time() - 5.0, "hits": 1}), encoding="utf-8")
            colab_mcp._clear_shared_backoff(bf)
            data = json.loads(pathlib.Path(bf).read_text(encoding="utf-8"))
            self.assertEqual(float(data.get("until") or 0), 0.0)
            self.assertEqual(int(data.get("hits") or 0), 0)

            # Wall-clock skew: an absurd future until must be clamped/reset so a
            # rolled-back clock can never lock the account out forever.
            absurd = _time.time() + 10 * 365 * 86400
            pathlib.Path(bf).write_text(json.dumps({"until": absurd, "hits": 1}), encoding="utf-8")
            until, hits = colab_mcp._read_shared_backoff(bf)
            self.assertEqual(until, 0.0)
            self.assertEqual(hits, 0)
            data = json.loads(pathlib.Path(bf).read_text(encoding="utf-8"))
            self.assertEqual(float(data.get("until") or 0), 0.0)
            self.assertEqual(int(data.get("hits") or 0), 0)

    def test_s6_secret_kv_json_quoted_and_call_once_iserror_sanitized(self) -> None:
        import colab_mcp

        raw = ('{"error": {"code": 401, "message": "bad client_secret: "'
               'AIzaSySECRET123456789 and token=ya29' '.AAA"}}')
        clean = colab_mcp.sanitize_error_text(raw)
        self.assertNotIn("AIzaSySECRET123456789", clean)
        self.assertNotIn("ya29" ".AAA", clean)
        self.assertIn("client_secret", clean)

        # _call_once must sanitize isError text before raising ToolError.
        leaked = ('isError with "client_secret": "' 'AIzaSyLeakMe99" and pass' 'word=hunter2')
        client = colab_mcp.ColabMCP.__new__(colab_mcp.ColabMCP)
        with mock.patch.object(
            colab_mcp.ColabMCP,
            "_rpc_once",
            return_value={"isError": True, "content": [{"type": "text", "text": leaked}]},
        ):
            with self.assertRaises(colab_mcp.ToolError) as cm:
                client._call_once("execute_code", {"code": "1"})
            msg = str(cm.exception)
            self.assertNotIn("AIzaSyLeakMe99", msg)
            self.assertNotIn("hunter2", msg)

    def test_s7_cutover_body_hashlib_import_and_sha256_passthrough(self) -> None:
        import ast
        import hashlib
        import http.server
        import io
        import shutil
        import tarfile
        import threading
        import urllib

        import llama_swap_hook

        body = llama_swap_hook._REMOTE_CUTOVER_BODY
        first_code_line = next(ln for ln in body.splitlines() if ln.strip())
        self.assertEqual(first_code_line.strip(), "import hashlib", "remote cutover body must import hashlib")

        with mock.patch.dict(os.environ, {"LLAMA_SWAP_SHA256": "  abc123  "}):
            code = llama_swap_hook._build_remote_cutover_code(
                yaml_text="x", active_pid="p1", active_mid="m1", restore_prev=False,
                tunnel_cmd="", download_url="http://127.0.0.1:1/x.tgz",
            )
        m = re.search(r"^P_JSON = (.+)$", code, re.M)
        self.assertIsNotNone(m)
        params = json.loads(ast.literal_eval(m.group(1)))
        self.assertEqual(params.get("llama_swap_sha256"), "abc123", "host must pass LLAMA_SWAP_SHA256 through to the remote payload")

        # Behavior of the remote download helper: P wins, env fallback, mismatch refuses.
        bin_bytes = b"#!/bin/sh\n# fake llama-swap binary\n"
        want_sha = hashlib.sha256(bin_bytes).hexdigest()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo("llama-swap")
            info.size = len(bin_bytes)
            tf.addfile(info, io.BytesIO(bin_bytes))
        tgz = buf.getvalue()

        class _TgzHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(len(tgz)))
                self.end_headers()
                self.wfile.write(tgz)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TgzHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{int(srv.server_address[1])}/llama-swap.tgz"

        fn_src = body[body.index("def download_llama_swap_binary"):body.index("def merge_versioned_specs")]

        def _run_download(p_dict: dict, env_sha: str | None, out_bin: str) -> None:
            ns = {
                "os": os,
                "urllib": urllib,
                "tarfile": tarfile,
                "shutil": shutil,
                "hashlib": hashlib,
                "P": p_dict,
            }
            exec(compile(fn_src, "<cutover-body>", "exec"), ns)
            env_patch = {"LLAMA_SWAP_SHA256": env_sha} if env_sha is not None else {}
            with mock.patch.dict(os.environ, env_patch, clear=False):
                if env_sha is None:
                    os.environ.pop("LLAMA_SWAP_SHA256", None)
                ns["download_llama_swap_binary"](url, out_bin, tmp_dir)

        with tempfile.TemporaryDirectory() as tmp_dir:
            # Matching sha via P installs the binary.
            _run_download({"llama_swap_sha256": want_sha}, "f" * 64, os.path.join(tmp_dir, "bin-ok"))
            self.assertTrue(os.path.isfile(os.path.join(tmp_dir, "bin-ok")), "matching sha256 must install")
            # Mismatching sha refuses to install.
            with self.assertRaises(RuntimeError) as cm:
                _run_download({"llama_swap_sha256": "0" * 64}, None, os.path.join(tmp_dir, "bin-bad"))
            self.assertIn("sha256 mismatch", str(cm.exception))
            self.assertFalse(os.path.exists(os.path.join(tmp_dir, "bin-bad")))
            # Env fallback when P carries no key.
            _run_download({}, want_sha, os.path.join(tmp_dir, "bin-env"))
            self.assertTrue(os.path.isfile(os.path.join(tmp_dir, "bin-env")), "LLAMA_SWAP_SHA256 env fallback must work")

    def test_s8_busy_swap_lock_keeps_inflight_skip_marker(self) -> None:
        import fcntl

        import hot_swap

        with tempfile.TemporaryDirectory() as tmp:
            slot_state = os.path.join(tmp, "state", "pro-slot-01")
            os.makedirs(slot_state, exist_ok=True)
            lock_path = os.path.join(slot_state, "switch.lock")
            skip_flag = os.path.join(slot_state, "skip-swap-rollback")
            pathlib.Path(skip_flag).write_text("", encoding="utf-8")
            lock_fh = open(lock_path, "a+", encoding="utf-8")
            self.addCleanup(lock_fh.close)
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)

            class _Plan:  # only ka_dir/slot are touched before the lock gate
                ka_dir = tmp
                slot = "pro-slot-01"

            rc = hot_swap.execute_swap_plan(_Plan())
            self.assertEqual(rc, hot_swap.EXIT_LOCK_BUSY)
            self.assertTrue(
                os.path.isfile(skip_flag),
                "a busy slot must not delete an in-flight skip-swap-rollback marker",
            )

    def test_s9_reused_pid_foreign_cmdline_cleaned_and_tunnel_heals(self) -> None:
        import socket
        import subprocess as sp
        import time

        # PID-reuse scenario: switch.pid points at a LIVE unrelated process
        # (e.g. sleep), not a dead PID. kill -0 alone would call this swap
        # active forever and block tunnel self-heal.
        sleeper = sp.Popen(["sleep", "30"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        self.addCleanup(lambda: (sleeper.kill(), sleeper.wait()))

        with tempfile.TemporaryDirectory() as tmp:
            self._write_stub_mcp(tmp)
            heal_log = os.path.join(tmp, "heal_invocations.log")
            os.makedirs(os.path.join(tmp, "scripts"), exist_ok=True)
            pathlib.Path(tmp, "scripts", "hot_swap.py").write_text(
                f"import pathlib, sys\nwith open({heal_log!r}, 'a', encoding='utf-8') as f: f.write(' '.join(sys.argv[1:]) + '\\n')\n",
                encoding="utf-8",
            )
            for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "accounts/primary_pro/.config/colab-cli"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
            with socket.socket() as dead_s:
                dead_s.bind(("127.0.0.1", 0))
                dead_port = int(dead_s.getsockname()[1])
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps({
                    "default": "p-direct",
                    "default_account": "primary_pro",
                    "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
                    "profiles": {"p-direct": {"name": "Direct", "gpu": "L4", "local_port": dead_port, "deploy_script": "examples/post_boot_hook.py"}},
                }),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-ka-1\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "mcp_session").write_text("runtimes/rt-ka-1/sessions/pro-slot-01\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "deploy_mode": "deploy", "local_port": dead_port, "status": "online", "profile_id": "p-direct"}),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "state", "pro-slot-01", "tunnel-fails").write_text("1\n", encoding="utf-8")
            reused_pid = os.path.join(tmp, "state", "pro-slot-01", "switch.pid")
            pathlib.Path(reused_pid).write_text(f"{sleeper.pid}\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "switch_state.json").write_text('{"phase":"stale"}', encoding="utf-8")
            ka_log = os.path.join(tmp, "ka.log")
            env = dict(
                os.environ,
                KESTREL_HOME=tmp,
                KA_DIR=tmp,
                KA_LOG=ka_log,
                KESTREL_TUNNEL_PROBE_TIMEOUT_SEC="1",
            )
            res = sp.run(["bash", self._KEEPALIVE_SH, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and not os.path.isfile(heal_log):
                time.sleep(0.2)
            self.assertTrue(os.path.isfile(heal_log), "tunnel self-heal must fire when switch.pid is a reused foreign PID")
            self.assertIn("--force", pathlib.Path(heal_log).read_text(encoding="utf-8"))
            self.assertFalse(os.path.exists(reused_pid), "reused-PID switch.pid must be cleaned")
            log_txt = pathlib.Path(ka_log).read_text(encoding="utf-8")
            self.assertIn("clearing stale hot-swap markers", log_txt)

    def test_s10_protective_stop_cleans_want_when_bound_emptied(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmp:
            self._write_stub_mcp(tmp, listed="runtimes/rt-old")
            for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "accounts/primary_pro/.config/colab-cli"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps({
                    "default": "p-direct",
                    "default_account": "primary_pro",
                    "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
                    "profiles": {"p-direct": {"name": "Direct", "gpu": "L4"}},
                }),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-old\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "stop-pending").write_text("", encoding="utf-8")
            ka_log = os.path.join(tmp, "ka.log")
            # The stop command empties bound/<slot> concurrently (cur == ""),
            # which must NOT be mistaken for a replaced binding.
            stop_cmd = f"rm -f {tmp!r}/bound/pro-slot-01; echo emptied"
            env = dict(
                os.environ,
                KESTREL_HOME=tmp,
                KA_DIR=tmp,
                KA_LOG=ka_log,
                KA_STOP_CMD=stop_cmd,
            )
            res = sp.run(["bash", self._KEEPALIVE_SH, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            log_txt = pathlib.Path(ka_log).read_text(encoding="utf-8")
            self.assertIn("want+bound+task cleared", log_txt)
            self.assertNotIn("replaced concurrently", log_txt)
            self.assertFalse(os.path.isfile(os.path.join(tmp, "want", "pro-slot-01")), "want must be deleted when bound is empty")
            self.assertFalse(os.path.isfile(os.path.join(tmp, "bound", "pro-slot-01")))
            self.assertFalse(os.path.isfile(os.path.join(tmp, "state", "pro-slot-01", "stop-pending")))

    def test_keepalive_sigterm_reaps_stubborn_grandchild_tree(self) -> None:
        import shutil
        import signal as sig_mod
        import subprocess as sp
        import time

        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(os.path.join(_REPO_ROOT, "bin"), os.path.join(tmp, "bin"))
            shutil.copy2(os.path.join(_REPO_ROOT, "keepalive.sh"), os.path.join(tmp, "keepalive.sh"))
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps({"accounts": {}}), encoding="utf-8")
            for d in ("want", "bound", "dead", "logs", "state"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            fakebin = os.path.join(tmp, "fakebin")
            os.makedirs(fakebin, exist_ok=True)
            fake_sleep = os.path.join(fakebin, "sleep")
            pathlib.Path(fake_sleep).write_text(
                "#!/bin/bash\n"
                "if [ \"${1:-}\" = \"240\" ]; then\n"
                "  bash -c 'trap \"\" TERM; sleep 60 & echo $! > \"$STUBBORN_F\"; wait' &\n"
                "  printf '%s\\n' \"$!\" > \"$CPID_F\"\n"
                "  wait \"$!\"\n"
                "  exit 0\n"
                "fi\n"
                "exec /bin/sleep \"$@\"\n",
                encoding="utf-8",
            )
            os.chmod(fake_sleep, 0o755)
            cpid_f = os.path.join(tmp, "cpid")
            stubborn_f = os.path.join(tmp, "stubborn")
            env = dict(
                os.environ,
                KESTREL_HOME=tmp,
                KESTREL_INTERVAL="240",
                PATH=fakebin + os.pathsep + os.environ.get("PATH", ""),
                KESTREL_SKIP_CU_CHECK="1",
                CPID_F=cpid_f,
                STUBBORN_F=stubborn_f,
            )
            proc = sp.Popen(
                ["bash", os.path.join(tmp, "keepalive.sh")], env=env, stdout=sp.DEVNULL, stderr=sp.DEVNULL
            )
            try:
                for _ in range(200):
                    if os.path.isfile(cpid_f) and os.path.isfile(stubborn_f) and pathlib.Path(stubborn_f).read_text(encoding="utf-8").strip():
                        break
                    time.sleep(0.05)
                self.assertTrue(os.path.isfile(cpid_f), "keepalive never reached the interval sleep")
                self.assertTrue(os.path.isfile(stubborn_f), "stubborn grandchild never spawned")
                cpid = int(pathlib.Path(cpid_f).read_text(encoding="utf-8").strip())
                gpid = int(pathlib.Path(stubborn_f).read_text(encoding="utf-8").strip())
                self.assertTrue(_pid_running(gpid))
                proc.send_signal(sig_mod.SIGTERM)
                self.assertEqual(proc.wait(timeout=10), 0)
                self.assertFalse(_pid_running(gpid), "stubborn grandchild survived keepalive SIGTERM exit")
                self.assertFalse(_pid_running(cpid), "keepalive interval child must be reaped")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                for pf in (cpid_f, stubborn_f):
                    if os.path.isfile(pf):
                        try:
                            pid = int(pathlib.Path(pf).read_text(encoding="utf-8").strip())
                        except ValueError:
                            continue
                        if _pid_running(pid):
                            os.kill(pid, 9)
                _terminate_test_procs([], [tmp])

    def test_collect_cleanup_targets_marker_scan_finds_setsid_orphan_and_terminates_it(self) -> None:
        import signal as sig_mod
        import subprocess as sp
        import time

        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "orphan.sh")
            pidfile = os.path.join(tmp, "orphan.pid")
            pathlib.Path(script).write_text(
                "#!/bin/bash\n"
                "trap '' TERM\n"
                "printf '%s\\n' \"$$\" > \"$1\"\n"
                "while :; do sleep 5; done\n",
                encoding="utf-8",
            )
            os.chmod(script, 0o755)
            launcher = sp.Popen(
                ["setsid", "--fork", "bash", script, pidfile, tmp],
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
            )
            orphan_pid = 0
            try:
                launcher.wait(timeout=10)
                for _ in range(200):
                    if os.path.isfile(pidfile):
                        raw = pathlib.Path(pidfile).read_text(encoding="utf-8").strip()
                        if raw.isdigit():
                            orphan_pid = int(raw)
                            break
                    time.sleep(0.05)
                self.assertGreater(orphan_pid, 1, "setsid orphan never wrote its pid")
                self.assertTrue(_pid_running(orphan_pid), "setsid orphan is not running")
                self.assertIn(tmp, _proc_cmdline(orphan_pid), "orphan cmdline must carry the marker path")
                found, pgids = _collect_cleanup_targets(set(), (tmp,))
                self.assertIn(orphan_pid, found, "marker scan must collect the setsid orphan")
                for own in (os.getpid(), os.getppid(), os.getpgrp()):
                    self.assertNotIn(own, found, f"collector leaked own pid {own}")
                    self.assertNotIn(own, pgids, f"collector leaked own pgid {own}")
                _terminate_test_procs([], [tmp])
                self.assertFalse(_pid_running(orphan_pid), "setsid orphan survived _terminate_test_procs")
            finally:
                if orphan_pid > 1 and _pid_running(orphan_pid):
                    for killer in (os.killpg, os.kill):
                        try:
                            killer(orphan_pid, sig_mod.SIGKILL)
                        except OSError:
                            pass
                if launcher.poll() is None:
                    launcher.kill()
                    launcher.wait(timeout=5)


class SimplifyCommonLocksUpgradeRegressionTest(unittest.TestCase):
    """Regressions for the lock-decoupling / shared-module / lossless-upgrade changes."""

    def test_tg_bot_readonly_dispatch_bypasses_cmd_lock(self) -> None:
        import threading

        lock = threading.Lock()
        started_read = threading.Event()
        release_read = threading.Event()
        write_dispatched = threading.Event()
        seen: list[tuple[str, bool]] = []

        def read_cb_worker(cb, acquired):
            seen.append((str(cb.get("data")), acquired))
            started_read.set()
            release_read.wait(5)

        def write_text_worker(text, acquired):
            seen.append((text, acquired))
            write_dispatched.set()

        with (
            mock.patch.object(tg_bot, "is_authorized_callback", return_value=True),
            mock.patch.object(tg_bot, "is_authorized_message", return_value=True),
        ):
            # Slow read-only callback (/hw) starts and stays in flight...
            tg_bot._dispatch_polled_update(
                {"callback_query": {"id": "1", "data": "cb:hw", "from": {"id": 7}, "message": {"from": {"id": 999}}}},
                lock, read_cb_worker, write_text_worker, "tok", "7",
            )
            self.assertTrue(started_read.wait(5))
            # Read-only dispatch never takes the lock; the lock is still free.
            self.assertTrue(lock.acquire(blocking=False))
            lock.release()
            # ...an urgent write (/down) must still dispatch immediately (no cmd_lock wait).
            tg_bot._dispatch_polled_update(
                {"message": {"text": "/down", "from": {"id": 7}}},
                lock, read_cb_worker, write_text_worker, "tok", "7",
            )
            self.assertTrue(write_dispatched.wait(5))
            self.assertIn(("cb:hw", False), seen)
            self.assertIn(("/down", True), seen)
            # The write dispatch DID take the lock (mutual exclusion preserved).
            self.assertFalse(lock.acquire(blocking=False))
            # Read-only text commands bypass the lock too; arg-sensitive ones do not.
            for txt, expected in (("/status", True), ("/hw", True), ("/account", True), ("/account primary_pro", False), ("/spec", True), ("/spec l4", False), ("/up", False)):
                self.assertEqual(tg_bot._is_readonly_text(txt), expected, txt)
            for data, expected in (("cb:refresh", True), ("cb:specs", True), ("cb:spec:l4", False), ("cb:ln_sp_h:x", True), ("cb:sw_slot:a", True), ("cb:up", False), ("cb:down_confirm", False), ("cb:ln_go:a:l4:d", False), ("cb:sw_go:a", False), ("cb:rd_slot:a", False), ("cb:use:p1", False), ("cb:acct:primary_pro", False)):
                self.assertEqual(tg_bot._is_readonly_callback(data), expected, data)
        release_read.set()

    def test_tg_bot_read_cache_ttl_hit_and_write_invalidation(self) -> None:
        calls = {"hw": 0, "cu": 0}

        def fake_hw(profile, token="", chat_id=""):
            calls["hw"] += 1
            return {"ok": True, "slots": [], "sampled_at": "t"}

        def fake_cu(acct, token="", chat_id=""):
            calls["cu"] += 1
            return {"ok": True, "balance": "9.5", "rate": "x", "assignments": "1", "error": ""}

        prof = {"id": "p1", "account": "primary_pro"}
        with (
            mock.patch.object(tg_bot, "_fetch_all_hw_stats_uncached", side_effect=fake_hw),
            mock.patch.object(tg_bot, "_get_cu_usage_uncached", side_effect=fake_cu),
        ):
            tg_bot.invalidate_read_cache()
            with mock.patch.dict(os.environ, {"KESTREL_READ_CACHE_TTL_SEC": "30"}):
                tg_bot.fetch_all_hw_stats(prof)
                tg_bot.fetch_all_hw_stats(prof)
                self.assertEqual(calls["hw"], 1, "second /hw must be served from TTL cache")
                tg_bot.get_cu_usage("primary_pro")
                tg_bot.get_cu_usage("primary_pro")
                self.assertEqual(calls["cu"], 1, "second CU query must be served from TTL cache")
                tg_bot.invalidate_read_cache()
                tg_bot.fetch_all_hw_stats(prof)
                tg_bot.get_cu_usage("primary_pro")
                self.assertEqual((calls["hw"], calls["cu"]), (2, 2), "invalidation must force re-collection")
            with mock.patch.dict(os.environ, {"KESTREL_READ_CACHE_TTL_SEC": "0"}):
                tg_bot.invalidate_read_cache()
                tg_bot.fetch_all_hw_stats(prof)
                tg_bot.fetch_all_hw_stats(prof)
                self.assertEqual(calls["hw"], 4, "TTL=0 must disable the cache")

    def test_install_upgrade_no_restart_end_to_end(self) -> None:
        import glob
        import hashlib
        import stat
        import subprocess as sp

        repo_root = _REPO_ROOT
        new_ver = pathlib.Path(repo_root, "VERSION").read_text(encoding="utf-8").strip()
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "target")
            for sub in ("want", "state", "logs"):
                os.makedirs(os.path.join(target, sub))
            pathlib.Path(target, "VERSION").write_text("0.0.0\n", encoding="utf-8")
            pathlib.Path(target, "keepalive.sh").write_text("#!/bin/bash\necho old\n", encoding="utf-8")
            os.chmod(os.path.join(target, "keepalive.sh"), 0o755)
            env_p = pathlib.Path(target, ".env")
            env_p.write_text("SECR" "ET=keep-me\n", encoding="utf-8")
            os.chmod(env_p, 0o600)
            prof_p = pathlib.Path(target, "profiles.json")
            prof_p.write_text('{"profiles": {"mine": {"name": "Mine"}}}', encoding="utf-8")
            os.chmod(prof_p, 0o600)
            pathlib.Path(target, "want", "slot-1").write_text("runtimes/rt-1\n", encoding="utf-8")
            pathlib.Path(target, "state", "x").write_text("1\n", encoding="utf-8")
            custom = pathlib.Path(target, "my_hook.sh")
            custom.write_text("#!/bin/bash\necho custom\n", encoding="utf-8")
            os.chmod(custom, 0o755)

            res = sp.run(
                ["bash", os.path.join(repo_root, "install.sh"), "--upgrade", "--dir", target, "--no-restart"],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            backups = glob.glob(os.path.join(target, "backups", f"pre-upgrade-0.0.0-to-{new_ver}-*.tar.gz"))
            self.assertEqual(len(backups), 1, "exactly one backup tarball")
            self.assertEqual(stat.S_IMODE(os.stat(backups[0]).st_mode), 0o600)
            import tarfile

            with tarfile.open(backups[0], "r:gz") as tf:
                names = set(tf.getnames())
            self.assertIn("VERSION", names)
            self.assertIn("keepalive.sh", names)

            for rel in ("bin/kestrel_common.py", "examples/_hook_common.py", "scripts/tg_bot.py", "keepalive.sh", "VERSION"):
                src_h = hashlib.sha256(pathlib.Path(repo_root, rel).read_bytes()).hexdigest()
                dst_h = hashlib.sha256(pathlib.Path(target, rel).read_bytes()).hexdigest()
                self.assertEqual(src_h, dst_h, f"{rel} must be byte-identical after upgrade")
            self.assertEqual(pathlib.Path(target, "VERSION").read_text(encoding="utf-8").strip(), new_ver)

            # User state untouched.
            self.assertEqual(env_p.read_text(encoding="utf-8"), "SECR" "ET=keep-me\n")
            self.assertEqual(stat.S_IMODE(os.stat(env_p).st_mode), 0o600)
            self.assertEqual(prof_p.read_text(encoding="utf-8"), '{"profiles": {"mine": {"name": "Mine"}}}')
            self.assertTrue(pathlib.Path(target, "want", "slot-1").is_file())
            self.assertTrue(pathlib.Path(target, "state", "x").is_file())
            self.assertEqual(custom.read_text(encoding="utf-8"), "#!/bin/bash\necho custom\n")
            self.assertFalse(any(f.startswith("pre-upgrade") and f.endswith(".tmp") for f in os.listdir(target)))

    def test_keepalive_heartbeat_ok_log_has_elapsed_and_backoff_markers(self) -> None:
        import subprocess as sp
        import time

        ka_sh = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        self.assertIn('log "[$M] ok (${_ka_hb_elapsed}s)${_ka_hb_bo}"', ka_sh)
        self.assertIn("(network/5xx/timeout; ${_ka_hb_elapsed}s)", ka_sh)
        self.assertIn('exec failed (${FAILS[$M]}; ${_ka_hb_elapsed}s)', ka_sh)

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "state", "quota-backoff"))
            bf = pathlib.Path(tmp, "state", "quota-backoff", "acct_x.json")
            now = int(time.time())
            bf.write_text(json.dumps({"until": now + 60}), encoding="utf-8")
            cmd = (
                "KA=" + repr(tmp) + "; eval \"$(sed -n '/^heartbeat_backoff_suffix()/,/^}/p' '" + _REPO_ROOT + "/keepalive.sh')\"; "
                'M_ACCT=acct_x; echo "[$M_ACCT] ok (1.2s)$(heartbeat_backoff_suffix "$M_ACCT")"'
            )
            out = sp.check_output(["bash", "-c", cmd], text=True, timeout=10).strip()
            self.assertRegex(out, r"\[acct_x\] ok \(1\.2s\); backoff=\d+s")
            bf.write_text(json.dumps({"until": now - 10}), encoding="utf-8")
            out2 = sp.check_output(["bash", "-c", cmd], text=True, timeout=10).strip()
            self.assertIn("(1.2s)", out2)
            self.assertNotIn("backoff=", out2)

    def test_shared_modules_slot_redact_whitelist_and_hook_compat(self) -> None:
        import hot_swap
        import kestrel_common
        import llama_server_hook
        import llama_swap_hook

        # Slot normalization: shared module is byte-equivalent to hot_swap semantics.
        samples = ["", None, "OK Slot", "2fa-user", "x" * 40, "a--b", "s" * 30 + "-tail"]
        pf_map_a: dict[str, str] = {}
        pf_map_b: dict[str, str] = {}
        for raw in samples:
            self.assertEqual(kestrel_common.normalize_slot_id(raw), hot_swap.normalize_slot_id(raw))
            self.assertEqual(kestrel_common.normalize_full_slot_stem(raw), hot_swap._normalize_full_slot_stem(raw))
        for pf in ("alpha_team_shared_inference_cluster_east", "alpha_team_shared_inference_cluster_west", "pro-slot"):
            a = kestrel_common.disambiguate_slot_prefix(pf, pf_map_a)
            b = hot_swap._disambiguate_slot_prefix(pf, pf_map_b)
            self.assertEqual(a, b)
            self.assertLessEqual(len(a), 32)

        # Redaction covers every credential shape.
        leaky = (
            "hf_abcdef123456 1//0gRefreshTok ya29" ".AccessTok123 "
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig bot12345:ABCDEFGHIJKLMNOPQRSTUVWX "
            "Bearer zzTOKEN https://user:pass@host/path passw" "ord=hunter2 token=abc123"
        )
        out = kestrel_common.redact_secrets_text(leaky)
        for frag in ("hf_abcdef", "0gRefreshTok", "AccessTok123", "eyJhbGci", "bot12345:", "zzTOKEN", "user:pass@", "hunter2", "abc123"):
            self.assertNotIn(frag, out)
        for marker in ("hf_***", "1//***", "ya29.***", "eyJ***", "bot***", "Bearer ***"):
            self.assertIn(marker, out)

        # deploy_script whitelist.
        with tempfile.TemporaryDirectory() as tmp:
            inside = pathlib.Path(tmp, "ok.sh")
            inside.write_text("#!/bin/bash\n", encoding="utf-8")
            os.chmod(inside, 0o755)
            self.assertEqual(
                kestrel_common.resolve_allowed_deploy_script("ok.sh", tmp, _REPO_ROOT),
                os.path.realpath(str(inside)),
            )
            self.assertEqual(kestrel_common.resolve_allowed_deploy_script("/etc/passwd", tmp, _REPO_ROOT), "")
            self.assertTrue(kestrel_common.deploy_script_path_allowed("ok.sh", tmp, _REPO_ROOT))
            self.assertFalse(kestrel_common.deploy_script_path_allowed("../../etc/passwd", tmp, _REPO_ROOT))

        # Hook compatibility: shared bodies compile and keep per-hook behaviour.
        for hook in (llama_server_hook, llama_swap_hook):
            compile(hook._TUNNEL_SUPERVISOR_CODE, "<tunnel>", "exec")
            compile(hook._REMOTE_PREPULL_WORKER_BODY, "<worker>", "exec")
            compile(hook._REMOTE_PREPULL_INIT_BODY, "<init>", "exec")
            self.assertNotIn("hf_sampleval12345", hook.redact_secrets("Authorization: Bearer hf_sampleval12345 https://u:p@h/m?auth=abc"))
        self.assertIn("/content/kestrel-direct", llama_server_hook._REMOTE_PREPULL_WORKER_BODY)
        self.assertIn("/content/kestrel-swap", llama_swap_hook._REMOTE_PREPULL_WORKER_BODY)
        self.assertIn("KESTREL_MOUNTS_OVERRIDE", llama_server_hook._REMOTE_PREPULL_INIT_BODY)
        self.assertNotIn("KESTREL_MOUNTS_OVERRIDE", llama_swap_hook._REMOTE_PREPULL_INIT_BODY)

    def test_redaction_covers_mixed_case_credential_kv(self) -> None:
        import kestrel_common

        # Case-insensitive KV key matching; the mask placeholder format stays.
        self.assertEqual(kestrel_common.redact_secrets_text("PASSW" "ORD=Sup3rSecretValue"), "PASSWORD=***")
        self.assertEqual(kestrel_common.redact_secrets_text("SECR" "ET=TopSecret999"), "SECRET=***")
        self.assertEqual(kestrel_common.redact_secrets_text("TOKEN=abcd1234efgh"), "TOKEN=***")
        self.assertEqual(kestrel_common.redact_secrets_text("Passw" "ord=PaSsWoRd123"), "Password=***")
        self.assertEqual(kestrel_common.redact_secrets_text("Cookie: abc123"), "Cookie: ***")
        out = kestrel_common.redact_secrets_text("Authorization: Basic Zm9vQmFyU2VjcmV0")
        self.assertNotIn("Zm9vQmFyU2VjcmV0", out)
        self.assertIn("Authorization: Basic ***", out)
        # Mixed-case query params keep working after the char-class cleanup.
        self.assertEqual(kestrel_common.redact_secrets_text("?Token=leakme&x=1"), "?Token=***&x=1")
        # JSON/dict quoted Authorization KV pairs are redacted too.
        out = kestrel_common.redact_secrets_text('{"Authorization": "Basic Zm9vQmFyU2VjcmV0"}')
        self.assertNotIn("Zm9vQmFyU2VjcmV0", out)
        self.assertIn('"Authorization": "Basic ***"', out)
        out = kestrel_common.redact_secrets_text("{'Authorization': 'RawSecret'}")
        self.assertNotIn("RawSecret", out)
        self.assertIn("'Authorization': '***'", out)
        out = kestrel_common.redact_secrets_text("Authorization: Digest abcDEF123xyz")
        self.assertNotIn("abcDEF123xyz", out)
        self.assertIn("Digest ***", out)
        out = kestrel_common.redact_secrets_text("Authorization: Token tokABC123")
        self.assertNotIn("tokABC123", out)
        self.assertIn("Token ***", out)
        # Bearer scheme keeps its historical 'Bearer ***' mask.
        out = kestrel_common.redact_secrets_text("Authorization: Bearer abc123XYZ")
        self.assertNotIn("abc123XYZ", out)
        self.assertIn("Bearer ***", out)
        # Double redaction stays idempotent; plain English is untouched.
        once = kestrel_common.redact_secrets_text('{"Authorization": "Basic Zm9vQmFyU2VjcmV0"}')
        self.assertEqual(kestrel_common.redact_secrets_text(once), once)
        self.assertEqual(kestrel_common.redact_secrets_text("authorization failed"), "authorization failed")

    def test_tg_bot_read_cache_generation_and_failed_slot_not_cached(self) -> None:
        prof = {"id": "p1", "account": "primary_pro"}
        calls = {"slow": 0, "degraded": 0}

        def slow_then_invalidated(profile, token="", chat_id=""):
            calls["slow"] += 1
            # A write op lands while the slow read-only collection is in flight.
            tg_bot.invalidate_read_cache()
            return {"ok": True, "slots": [], "sampled_at": "t"}

        with mock.patch.object(tg_bot, "_fetch_all_hw_stats_uncached", side_effect=slow_then_invalidated):
            tg_bot.invalidate_read_cache()
            with mock.patch.dict(os.environ, {"KESTREL_READ_CACHE_TTL_SEC": "30"}):
                tg_bot.fetch_all_hw_stats(prof)
                tg_bot.fetch_all_hw_stats(prof)
                self.assertEqual(
                    calls["slow"], 2,
                    "a slow read-only must not back-fill stale data after mid-flight invalidation",
                )

        def degraded(profile, token="", chat_id=""):
            calls["degraded"] += 1
            return {"ok": True, "slots": [{"slot": "s-x", "stats": {"ok": False}}], "sampled_at": "t"}

        with mock.patch.object(tg_bot, "_fetch_all_hw_stats_uncached", side_effect=degraded):
            tg_bot.invalidate_read_cache()
            with mock.patch.dict(os.environ, {"KESTREL_READ_CACHE_TTL_SEC": "30"}):
                tg_bot.fetch_all_hw_stats(prof)
                tg_bot.fetch_all_hw_stats(prof)
                self.assertEqual(
                    calls["degraded"], 2,
                    "a sample with any failed slot must not be pinned in cache",
                )

    def test_install_upgrade_relative_dir_and_self_upgrade_refusal(self) -> None:
        import subprocess as sp

        repo_root = _REPO_ROOT
        new_ver = pathlib.Path(repo_root, "VERSION").read_text(encoding="utf-8").strip()
        with tempfile.TemporaryDirectory() as tmp:
            # (a) A relative --dir is normalized to an absolute path and upgrades cleanly.
            work = os.path.join(tmp, "work")
            target = os.path.join(work, "target")
            os.makedirs(target)
            pathlib.Path(target, "VERSION").write_text("0.0.0\n", encoding="utf-8")
            pathlib.Path(target, "keepalive.sh").write_text("#!/bin/bash\necho old\n", encoding="utf-8")
            res = sp.run(
                ["bash", os.path.join(repo_root, "install.sh"), "--upgrade", "--dir", "target", "--no-restart"],
                capture_output=True, text=True, timeout=120, cwd=work,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(pathlib.Path(target, "VERSION").read_text(encoding="utf-8").strip(), new_ver)

            # (b) Same-directory self-upgrade is refused before any backup/copy.
            self_dir = os.path.join(tmp, "self")
            os.makedirs(self_dir)
            pathlib.Path(self_dir, "install.sh").write_bytes(pathlib.Path(repo_root, "install.sh").read_bytes())
            pathlib.Path(self_dir, "VERSION").write_text("9.9.9\n", encoding="utf-8")
            pathlib.Path(self_dir, "keepalive.sh").write_text("#!/bin/bash\n", encoding="utf-8")
            res2 = sp.run(
                ["bash", os.path.join(self_dir, "install.sh"), "--upgrade", "--no-restart"],
                capture_output=True, text=True, timeout=120,
            )
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("self-upgrade", res2.stderr)
            self.assertEqual(pathlib.Path(self_dir, "VERSION").read_text(encoding="utf-8"), "9.9.9\n")

    def test_install_upgrade_symlink_sha256_and_rollback(self) -> None:
        import glob
        import hashlib
        import stat
        import subprocess as sp

        repo_root = _REPO_ROOT

        def run_upgrade(src, target):
            return sp.run(
                ["bash", os.path.join(repo_root, "install.sh"), "--upgrade",
                 "--dir", target, "--from", src, "--no-restart"],
                capture_output=True, text=True, timeout=120,
            )

        with tempfile.TemporaryDirectory() as tmp:
            # (a) Source-side symlink: refused, out-of-tree file untouched, target rolled back.
            src = os.path.join(tmp, "src")
            tgt = os.path.join(tmp, "tgt")
            os.makedirs(os.path.join(src, "bin"))
            os.makedirs(os.path.join(src, "examples"))
            os.makedirs(os.path.join(tgt, "bin"))
            os.makedirs(os.path.join(tgt, "examples"))
            pathlib.Path(src, "VERSION").write_text("NEW\n", encoding="utf-8")
            pathlib.Path(src, "outside_kc.py").write_text("OUTSIDE\n", encoding="utf-8")
            os.symlink(os.path.join(src, "outside_kc.py"), os.path.join(src, "bin", "kestrel_common.py"))
            pathlib.Path(src, "examples", "_hook_common.py").write_text("NEW-HC\n", encoding="utf-8")
            pathlib.Path(tgt, "VERSION").write_text("OLD\n", encoding="utf-8")
            pathlib.Path(tgt, "keepalive.sh").write_text("OLD-KA\n", encoding="utf-8")
            pathlib.Path(tgt, "bin", "kestrel_common.py").write_text("OLD-KC\n", encoding="utf-8")
            pathlib.Path(tgt, "examples", "_hook_common.py").write_text("OLD-HC\n", encoding="utf-8")
            res = run_upgrade(src, tgt)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("refusing symlinked managed file", res.stderr)
            self.assertEqual(pathlib.Path(src, "outside_kc.py").read_text(encoding="utf-8"), "OUTSIDE\n")
            self.assertEqual(pathlib.Path(tgt, "bin", "kestrel_common.py").read_text(encoding="utf-8"), "OLD-KC\n")
            self.assertEqual(pathlib.Path(tgt, "keepalive.sh").read_text(encoding="utf-8"), "OLD-KA\n")

            # (b) Target-side symlink: refused; the link target stays untouched.
            src2 = os.path.join(tmp, "src2")
            tgt2 = os.path.join(tmp, "tgt2")
            os.makedirs(src2)
            os.makedirs(tgt2)
            pathlib.Path(src2, "VERSION").write_text("1.0.0\n", encoding="utf-8")
            pathlib.Path(src2, "keepalive.sh").write_text("#!/bin/bash\n", encoding="utf-8")
            pathlib.Path(tgt2, "VERSION").write_text("0.0.0\n", encoding="utf-8")
            outside = pathlib.Path(tmp, "outside_host")
            outside.write_text("HOST\n", encoding="utf-8")
            os.symlink(outside, os.path.join(tgt2, "keepalive.sh"))
            res = run_upgrade(src2, tgt2)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("refusing symlinked managed file", res.stderr)
            self.assertEqual(outside.read_text(encoding="utf-8"), "HOST\n")
            self.assertEqual(pathlib.Path(tgt2, "VERSION").read_text(encoding="utf-8"), "0.0.0\n")

            # (c) Fake .sha256 manifest (hashes an unrelated file): refused.
            tb = os.path.join(tmp, "tb")
            src3 = os.path.join(tb, "s")
            os.makedirs(src3)
            pathlib.Path(src3, "VERSION").write_text("2.0.0\n", encoding="utf-8")
            pathlib.Path(src3, "keepalive.sh").write_text("#!/bin/bash\n", encoding="utf-8")
            bundle = os.path.join(tb, "bundle.tar.gz")
            sp.run(["tar", "-czf", bundle, "-C", src3, "VERSION", "keepalive.sh"], check=True, timeout=60)
            unrelated = pathlib.Path(tb, "unrelated.bin")
            unrelated.write_bytes(b"x")
            digest = hashlib.sha256(unrelated.read_bytes()).hexdigest()
            pathlib.Path(bundle + ".sha256").write_text(f"{digest}  unrelated.bin\n", encoding="utf-8")
            tgt3 = os.path.join(tb, "t")
            os.makedirs(tgt3)
            pathlib.Path(tgt3, "VERSION").write_text("0.0.0\n", encoding="utf-8")
            pathlib.Path(tgt3, "keepalive.sh").write_text("#!/bin/bash\n", encoding="utf-8")
            res = run_upgrade(bundle, tgt3)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("SHA-256 verification failed", res.stderr)
            self.assertEqual(pathlib.Path(tgt3, "VERSION").read_text(encoding="utf-8"), "0.0.0\n")

            # (d) Mid-copy failure: automatically restored from the backup tarball.
            mk = os.path.join(tmp, "mk")
            src4 = os.path.join(mk, "s")
            tgt4 = os.path.join(mk, "t")
            os.makedirs(os.path.join(src4, "bin"))
            os.makedirs(os.path.join(src4, "examples"))
            os.makedirs(os.path.join(tgt4, "bin"))
            pathlib.Path(src4, "VERSION").write_text("9.0.0\n", encoding="utf-8")
            pathlib.Path(src4, "bin", "kestrel_common.py").write_text("NEW-KC\n", encoding="utf-8")
            pathlib.Path(src4, "examples", "_hook_common.py").write_text("NEW-HC\n", encoding="utf-8")
            pathlib.Path(tgt4, "VERSION").write_text("OLD-VER\n", encoding="utf-8")
            pathlib.Path(tgt4, "bin", "kestrel_common.py").write_text("OLD-KC\n", encoding="utf-8")
            # 'examples' exists as a regular file in the target -> mkdir fails mid-copy.
            pathlib.Path(tgt4, "examples").write_text("not-a-dir\n", encoding="utf-8")
            res = run_upgrade(src4, tgt4)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("restoring", res.stderr)
            self.assertEqual(pathlib.Path(tgt4, "bin", "kestrel_common.py").read_text(encoding="utf-8"), "OLD-KC\n")
            self.assertEqual(pathlib.Path(tgt4, "VERSION").read_text(encoding="utf-8"), "OLD-VER\n")

            # (e) Target-side symlinked intermediate directory: refused before
            # any write; files outside the tree stay untouched.
            src5 = os.path.join(tmp, "src5")
            tgt5 = os.path.join(tmp, "tgt5")
            outside_dir = os.path.join(tmp, "outside_dir")
            os.makedirs(src5)
            os.makedirs(os.path.join(src5, "bin"))
            os.makedirs(tgt5)
            os.makedirs(outside_dir)
            outside_file = pathlib.Path(outside_dir, "kestrel_common.py")
            outside_file.write_text("SECRET-OUTSIDE\n", encoding="utf-8")
            outside_st_ino = outside_file.stat().st_ino
            outside_content = outside_file.read_text(encoding="utf-8")
            pathlib.Path(src5, "VERSION").write_text("1.0.0\n", encoding="utf-8")
            pathlib.Path(src5, "keepalive.sh").write_text("#!/bin/bash\n", encoding="utf-8")
            pathlib.Path(src5, "bin", "kestrel_common.py").write_text("NEW-KC\n", encoding="utf-8")
            pathlib.Path(tgt5, "VERSION").write_text("0.0.0\n", encoding="utf-8")
            pathlib.Path(tgt5, "keepalive.sh").write_text("#!/bin/bash\n", encoding="utf-8")
            os.symlink(outside_dir, os.path.join(tgt5, "bin"))
            res = run_upgrade(src5, tgt5)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("intermediate directory", res.stderr)
            # The pre-flight refuses BEFORE any backup exists: the out-of-tree
            # file keeps its exact inode and content (never replaced, never
            # written through), and no backup tarball was created.
            self.assertEqual(outside_file.stat().st_ino, outside_st_ino,
                "out-of-tree file must keep its inode (never replaced)")
            self.assertEqual(outside_file.read_text(encoding="utf-8"), outside_content,
                "out-of-tree file content must be untouched")
            self.assertFalse(os.path.lexists(os.path.join(tgt5, "backups")),
                "refusal must happen before any backup tarball is created")
            self.assertEqual(pathlib.Path(tgt5, "VERSION").read_text(encoding="utf-8"), "0.0.0\n")

            # (f) Mid-copy failure also deletes managed files created during
            # this run (no residue of bin/kestrel_common.py in the target).
            mk2 = os.path.join(tmp, "mk2")
            src6 = os.path.join(mk2, "s")
            tgt6 = os.path.join(mk2, "t")
            os.makedirs(os.path.join(src6, "bin"))
            os.makedirs(os.path.join(src6, "examples"))
            os.makedirs(os.path.join(tgt6, "bin"))
            pathlib.Path(src6, "VERSION").write_text("9.0.0\n", encoding="utf-8")
            pathlib.Path(src6, "bin", "kestrel_common.py").write_text("NEW-KC\n", encoding="utf-8")
            pathlib.Path(src6, "examples", "_hook_common.py").write_text("NEW-HC\n", encoding="utf-8")
            pathlib.Path(tgt6, "VERSION").write_text("OLD-VER\n", encoding="utf-8")
            pathlib.Path(tgt6, "keepalive.sh").write_text("OLD-KA\n", encoding="utf-8")
            # 'examples' exists as a regular file in the target -> the copy of
            # examples/_hook_common.py fails after bin/kestrel_common.py was
            # already created in the target.
            pathlib.Path(tgt6, "examples").write_text("not-a-dir\n", encoding="utf-8")
            res = run_upgrade(src6, tgt6)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("restoring", res.stderr)
            self.assertFalse(
                pathlib.Path(tgt6, "bin", "kestrel_common.py").exists(),
                "rollback must delete managed files created during this run",
            )
            self.assertEqual(pathlib.Path(tgt6, "VERSION").read_text(encoding="utf-8"), "OLD-VER\n")

            # (g) Symlinked backups directory: refused before any backup is
            # written; the out-of-tree directory keeps mode 0755 and no
            # tarball is created inside it.
            mk3 = os.path.join(tmp, "mk3")
            src7 = os.path.join(mk3, "s")
            tgt7 = os.path.join(mk3, "t")
            outside_bk = os.path.join(mk3, "outside_bk")
            os.makedirs(src7)
            os.makedirs(tgt7)
            os.makedirs(outside_bk)
            os.chmod(outside_bk, 0o755)
            pathlib.Path(src7, "VERSION").write_text("1.0.0\n", encoding="utf-8")
            pathlib.Path(src7, "keepalive.sh").write_text("#!/bin/bash\n", encoding="utf-8")
            pathlib.Path(tgt7, "VERSION").write_text("0.0.0\n", encoding="utf-8")
            pathlib.Path(tgt7, "keepalive.sh").write_text("#!/bin/bash\n", encoding="utf-8")
            os.symlink(outside_bk, os.path.join(tgt7, "backups"))
            res = run_upgrade(src7, tgt7)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("symlinked backups", res.stderr)
            self.assertEqual(stat.S_IMODE(os.stat(outside_bk).st_mode), 0o755,
                "chmod 700 must never be applied to the out-of-tree link target")
            self.assertEqual(glob.glob(os.path.join(outside_bk, "pre-upgrade-*.tar.gz")), [],
                "no backup tarball may be created inside the symlinked directory")

    def test_install_upgrade_restart_exact_kestrel_home_token(self) -> None:
        import subprocess as sp

        repo_root = _REPO_ROOT
        with tempfile.TemporaryDirectory() as tmp:
            fake_dir = os.path.join(tmp, "fakebin")
            os.makedirs(fake_dir)
            fake_systemctl = os.path.join(fake_dir, "systemctl")
            pathlib.Path(fake_systemctl).write_text(
                '#!/bin/bash\n'
                'case " $* " in\n'
                '  *" is-active --quiet kestrel-keepalive.service "*) exit 0 ;;\n'
                '  *" is-active --quiet "*) exit 3 ;;\n'
                '  *" --property=WorkingDirectory "*) echo "${FAKE_WD:-}"; exit 0 ;;\n'
                '  *" --property=Environment "*) echo "${FAKE_ENVLINE:-}"; exit 0 ;;\n'
                'esac\n'
                'exit 0\n',
                encoding="utf-8",
            )
            os.chmod(fake_systemctl, 0o755)
            env_base = {k: v for k, v in os.environ.items() if k not in ("FAKE_WD", "FAKE_ENVLINE")}
            env_base["PATH"] = fake_dir + os.pathsep + env_base.get("PATH", "")

            tgt = os.path.join(tmp, "tgt")
            os.makedirs(tgt)
            pathlib.Path(tgt, "VERSION").write_text("0.0.0\n", encoding="utf-8")
            pathlib.Path(tgt, "keepalive.sh").write_text("#!/bin/bash\n", encoding="utf-8")

            # (a) A different install's KESTREL_HOME must NOT restart this
            # target: the real prefix/suffix trap KESTREL_HOME=<tgt>-prod
            # (a bare substring match would hit it) plus a NOTKESTREL_HOME=<tgt>
            # decoy token both fail the exact-token match.
            env_a = dict(env_base, FAKE_WD="",
                         FAKE_ENVLINE=f"NOTKESTREL_HOME={tgt} KESTREL_HOME={tgt}-prod")
            res = sp.run(["bash", os.path.join(repo_root, "install.sh"), "--upgrade", "--dir", tgt],
                         capture_output=True, text=True, timeout=120, env=env_a)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("Skipping restart of kestrel-keepalive.service", res.stdout)
            self.assertNotIn("Restarting kestrel-keepalive.service", res.stdout)

            # (b) An exact KESTREL_HOME=<tgt> token still restarts the unit.
            env_b = dict(env_base, FAKE_WD="", FAKE_ENVLINE=f"KESTREL_HOME={tgt}")
            res2 = sp.run(["bash", os.path.join(repo_root, "install.sh"), "--upgrade", "--dir", tgt],
                          capture_output=True, text=True, timeout=120, env=env_b)
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertIn("Restarting kestrel-keepalive.service", res2.stdout)
            self.assertIn("is active after restart", res2.stdout)

    def test_keepalive_fallback_bin_dir_single_layer(self) -> None:
        import subprocess as sp

        ka_sh = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        self.assertNotIn("os.path.dirname(os.path.dirname(os.path.abspath(sys.argv[1])))", ka_sh)
        with tempfile.TemporaryDirectory() as tmp:
            ka = pathlib.Path(tmp, "ka")
            os.makedirs(ka / "bin")
            (ka / "bin" / "kestrel_common.py").write_bytes(
                pathlib.Path(_REPO_ROOT, "bin", "kestrel_common.py").read_bytes()
            )
            (ka / "profiles.json").write_text(
                '{"accounts": {"acct_x": {"slot": "x-slot-01"}}}', encoding="utf-8"
            )
            env = {k: v for k, v in os.environ.items() if k != "KESTREL_BIN_DIR"}
            fn = "eval \"$(sed -n '/^load_base_machines(){/,/^}/p' '" + _REPO_ROOT + "/keepalive.sh')\""
            cmd = f"KA='{ka}'; {fn}; load_base_machines"
            res = sp.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("x-slot-01", res.stdout)
            # A missing shared module must fail loudly, not silently idle empty.
            os.remove(ka / "bin" / "kestrel_common.py")
            res2 = sp.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=30, env=env)
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("load_base_machines", res2.stderr)
            # acct_of must surface the real Python diagnostic (mktemp-backed
            # stderr capture) when the shared module is missing.
            fn_acct = "eval \"$(sed -n '/^acct_of(){/,/^}/p' '" + _REPO_ROOT + "/keepalive.sh')\""
            fn_fallback = "eval \"$(sed -n '/^fallback_valid_acct_token(){/,/^}/p' '" + _REPO_ROOT + "/keepalive.sh')\""
            cmd3 = f"KA='{ka}'; {fn_fallback}; {fn_acct}; acct_of x-slot-01"
            res3 = sp.run(["bash", "-c", cmd3], capture_output=True, text=True, timeout=30, env=env)
            self.assertNotEqual(res3.returncode, 0)
            self.assertIn("ModuleNotFoundError", res3.stderr)
            # acct_of on the no-profiles.json fallback branch must not leak
            # /tmp/kestrel-acct.* temp files.
            import glob as _glob
            os.remove(ka / "profiles.json")
            before_acct = set(_glob.glob("/tmp/kestrel-acct.*"))
            res4 = sp.run(["bash", "-c", cmd3], capture_output=True, text=True, timeout=30, env=env)
            self.assertEqual(res4.returncode, 0, res4.stderr)
            self.assertEqual(res4.stdout.strip(), "")
            self.assertFalse(set(_glob.glob("/tmp/kestrel-acct.*")) - before_acct,
                "acct_of must not leak /tmp/kestrel-acct.* when profiles.json is absent")

    def test_symlinked_hook_entrypoint_resolves_repo_root(self) -> None:
        import subprocess as sp

        env = {k: v for k, v in os.environ.items() if k not in ("KESTREL_HOME", "KA_DIR")}
        with tempfile.TemporaryDirectory() as tmp:
            for hook in ("llama_server_hook.py", "llama_swap_hook.py"):
                link = os.path.join(tmp, hook)
                os.symlink(os.path.join(_REPO_ROOT, "examples", hook), link)
                res = sp.run(["python3", link, "--help"], capture_output=True, text=True, timeout=60, env=env)
                self.assertEqual(res.returncode, 0, f"{hook}: {res.stdout}{res.stderr}")


class PanelUxRefactorTest(unittest.TestCase):
    """主面板 UX 重构回归：标题跟随实际在线模型、主面板去技术黑话、二级菜单收纳。"""

    @staticmethod
    def _snap(slot_states, cu=None, accounts=None, health_ok=True, sniper_state="inactive"):
        return {
            "health_ok": health_ok, "health_info": "ok", "sniper_state": sniper_state, "ka_state": "active",
            "rt_ok": True, "runtimes": [], "rt_err": "", "rts_by_acct": {}, "slot_states": slot_states,
            "cu_by_acct": cu or {}, "catalog": {}, "accounts": accounts or {},
        }

    def test_title_follows_running_slot_model_not_default_profile(self) -> None:
        # 默认模板为 qwen4-l4-abliterated，实际在线槽位运行的是 qwen4-l4 → 标题必须显示 Qwen4
        profile = {
            "id": "qwen4-l4-abliterated", "name": "Qwen4-35B-A3B-abliterated",
            "short_name": "Qwen4 Abliterated", "gpu": "L4", "tier": "Pro", "account": "acct_x",
        }
        slot = {
            "slot": "pro-slot-01", "tier": "Pro", "spec_short": "L4", "local_port": 18090, "state": "online",
            "profile_id": "qwen4-l4", "profile_short": "Qwen4", "running_short": "Qwen4",
            "runtime": "runtimes/r-demo0001", "exec_alert": None, "account": "acct_x",
        }
        text = tg_bot.render_panel_text(profile, self._snap([slot], accounts={"acct_x": {"tier": "Pro"}}), now_str="12:00")
        self.assertIn("🟢 <b>运行中 · Qwen4</b>", text)
        self.assertNotIn("Qwen4 Abliterated", text)

    def test_main_panel_has_no_internal_identifiers(self) -> None:
        profile = {
            "id": "qwen4-l4", "short_name": "Qwen4", "gpu": "L4", "tier": "Pro", "account": "acct_demo",
            "desc": "Q4_K_M · 128K", "short_desc": "Q4_K_M · 128K",
        }
        slot = {
            "slot": "pro-slot-01", "tier": "Pro", "spec_short": "L4", "local_port": 18090, "state": "online",
            "profile_id": "qwen4-l4", "profile_short": "Qwen4", "running_short": "Qwen4",
            "desc": "Q4_K_M · 128K", "short_desc": "Q4_K_M · 128K",
            "runtime": "runtimes/r-demo0001", "exec_alert": None, "account": "acct_demo",
        }
        snap = self._snap(
            [slot],
            cu={"acct_demo": {"ok": True, "balance": "100.0", "rate": "0.5/hr"}},
            accounts={"acct_demo": {"tier": "Pro"}},
        )
        text = tg_bot.render_panel_text(profile, snap, now_str="12:34")
        for banned in ("pro-slot-01", ":18090", "r-demo0001", "acct_demo", "Q4_K_M · 128K", "保活正常"):
            self.assertNotIn(banned, text)
        self.assertIn("🟢 <b>运行中 · Qwen4</b>", text)
        self.assertIn("显卡：L4（Pro）", text)
        self.assertIn("预计可用约 190h", text)
        self.assertIn("💳 账号余量", text)
        self.assertIn("🕒 更新于 12:34", text)

    def test_idle_panel_subtitle_and_secondary_menus(self) -> None:
        profile = {"id": "qwen4-l4", "short_name": "Qwen4", "gpu": "L4", "tier": "Pro"}
        snap = self._snap([], accounts={"acct_demo": {"tier": "Pro"}}, health_ok=False)
        text = tg_bot.render_panel_text(profile, snap, now_str="09:00")
        self.assertIn("⚪ <b>当前无运行中的实例（不扣费）</b>", text)
        self.assertIn("默认启动：Qwen4 · L4 · Pro", text)

        idle_markup = tg_bot.build_panel_markup(profile, slot_states=[])
        self.assertEqual(
            [b["callback_data"] for r in idle_markup["inline_keyboard"] for b in r],
            ["up", "prefs", "refresh", "hwlogs"],
        )
        prefs_markup = tg_bot.build_prefs_markup(profile)
        self.assertEqual(
            [b["callback_data"] for r in prefs_markup["inline_keyboard"] for b in r],
            ["specs", "accounts", "profiles", "launch_menu", "refresh"],
        )
        launch_btns = [b for r in prefs_markup["inline_keyboard"] for b in r if b["callback_data"] == "launch_menu"]
        self.assertTrue(launch_btns)
        self.assertIn("组合", launch_btns[0]["text"])
        hwlogs_markup = tg_bot.build_hwlogs_markup([])
        back_btns = [b for r in hwlogs_markup["inline_keyboard"] for b in r if b["callback_data"] == "refresh"]
        self.assertTrue(back_btns)
        self.assertEqual(back_btns[0]["text"], "⬅️ 返回主面板")

    def test_multi_online_and_multi_state_titles(self) -> None:
        base = {"slot": "x", "tier": "Pro", "spec_short": "L4", "local_port": 18090, "state": "online", "exec_alert": None}
        same = tg_bot.render_panel_text(
            {"short_name": "Qwen4"},
            self._snap([dict(base, slot="a", running_short="Qwen4"), dict(base, slot="b", running_short="Qwen4")]),
            now_str="10:00",
        )
        self.assertIn("🟢 <b>运行中 · Qwen4（2 台）</b>", same)
        diff = tg_bot.render_panel_text(
            {"short_name": "Qwen4"},
            self._snap([dict(base, slot="a", running_short="Qwen4"), dict(base, slot="b", running_short="Qwen4 Abliterated")]),
            now_str="10:00",
        )
        self.assertIn("🟢 <b>运行中 · 2 个模型在线</b>", diff)

        mixed = tg_bot.render_panel_text(
            {"short_name": "Qwen4"},
            self._snap([
                {"slot": "a", "tier": "Pro", "spec_short": "L4", "state": "online", "running_short": "Qwen4", "exec_alert": None},
                {"slot": "b", "tier": "Pro", "spec_short": "L4", "state": "deploying", "profile_short": "Qwen4"},
                {"slot": "c", "tier": "Pro", "spec_short": "L4", "state": "tunnel_down", "runtime": "runtimes/r-x", "profile_short": "Qwen4"},
            ]),
            now_str="11:00",
        )
        self.assertIn("• 🟢 Qwen4（Pro · <b>L4</b>）", mixed)
        self.assertIn("• ⏳ 启动中 · Qwen4（Pro · <b>L4</b>）", mixed)
        self.assertIn("• ⚠️ 异常 · Qwen4（Pro · <b>L4</b>） — 连接断开（实例在线）", mixed)

    def test_readonly_callbacks_cover_hwlogs_and_prefs(self) -> None:
        # hwlogs / prefs 属只读查询，不得与写操作争抢全局 cmd_lock。
        for data in ("hwlogs", "prefs", "cb:hwlogs", "cb:prefs", "refresh", "hw", "logs"):
            self.assertTrue(tg_bot._is_readonly_callback(data), data)

    def test_single_slot_shows_hot_swap_and_heartbeat_alert(self) -> None:
        base = {"slot": "demo-slot-01", "tier": "Pro", "spec_short": "L4", "local_port": 18090, "state": "online", "exec_alert": None}
        swap_slot = dict(
            base, running_short="Qwen4",
            switch_state={"to_profile": "qwen4-l4-m2", "to_name": "Qwen4-M2", "phase": "cutover", "phase_label": "切换服务中"},
        )
        text = tg_bot.render_panel_text(
            {"short_name": "Qwen4"},
            self._snap([swap_slot], accounts={"acct_demo": {"tier": "Pro"}}),
            now_str="13:00",
        )
        self.assertIn("[🔄 在线切换 → Qwen4-M2 · 切换服务中]", text)

        alert_slot = dict(base, running_short="Qwen4", exec_alert={"fails": 3, "last_error": "heartbeat failed"})
        text2 = tg_bot.render_panel_text(
            {"short_name": "Qwen4"},
            self._snap([alert_slot], accounts={"acct_demo": {"tier": "Pro"}}),
            now_str="13:05",
        )
        self.assertIn("心跳异常，连续 3 次", text2)
        self.assertNotIn("显卡：L4（Pro）", text2)

    def test_push_scripts_syntax(self) -> None:
        import subprocess as sp

        r_snipe = sp.run(["bash", "-n", os.path.join(_REPO_ROOT, "scripts", "snipe.sh")], capture_output=True, text=True)
        self.assertEqual(r_snipe.returncode, 0, r_snipe.stderr)
        r_py = sp.run(
            [sys.executable, "-m", "py_compile",
             os.path.join(_REPO_ROOT, "scripts", "tg_bot.py"), os.path.join(_REPO_ROOT, "scripts", "hot_swap.py")],
            capture_output=True, text=True,
        )
        self.assertEqual(r_py.returncode, 0, r_py.stderr)
        # 仓库不携带 profiles.json（凭证零落盘），语法校验以 profiles.example.json 为准。
        r_json = sp.run([sys.executable, "-m", "json.tool", os.path.join(_REPO_ROOT, "profiles.example.json")], capture_output=True, text=True)
        self.assertEqual(r_json.returncode, 0, r_json.stderr)

    def test_proc_retire_matches_only_target_argv_not_prompt_args(self) -> None:
        import ast
        import textwrap

        def _extract_fn(src: str, fn_name: str):
            def _find_in(code_txt: str):
                try:
                    t = ast.parse(code_txt)
                except SyntaxError:
                    return None
                for n in ast.walk(t):
                    if isinstance(n, ast.FunctionDef) and n.name == fn_name:
                        seg = ast.get_source_segment(code_txt, n)
                        ns: dict = {"os": os}
                        exec(textwrap.dedent(seg), ns)
                        return ns[fn_name]
                return None

            fn = _find_in(src)
            if fn is not None:
                return fn
            for node in ast.walk(ast.parse(src)):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and f"def {fn_name}(" in node.value:
                    fn = _find_in(node.value)
                    if fn is not None:
                        return fn
            self.fail(f"{fn_name} not found")

        swap_src = pathlib.Path(_REPO_ROOT, "examples", "llama_swap_hook.py").read_text(encoding="utf-8")
        srv_src = pathlib.Path(_REPO_ROOT, "examples", "llama_server_hook.py").read_text(encoding="utf-8")
        hs_src = pathlib.Path(_REPO_ROOT, "scripts", "hot_swap.py").read_text(encoding="utf-8")
        fn_direct = _extract_fn(swap_src, "_matches_direct_server")
        fn_legacy = _extract_fn(srv_src, "_matches_legacy_server")
        fn_rb = _extract_fn(hs_src, "_matches_rollback_target")
        fn_tunnel = _extract_fn(srv_src, "is_live_tunnel_pid")

        agent_cmd = b"/usr/local/bin/agent\x00--prompt\x00do not touch llama-server, llama-swap, kestrel_model_runner.py, flyx, flyx-server, run_flyx.sh, run_flyx_server.sh, vllm, sglang or KESTREL_TUNNEL_SUPERVISOR\x00"
        self.assertFalse(fn_direct(agent_cmd))
        self.assertFalse(fn_legacy(agent_cmd))
        self.assertFalse(fn_rb(agent_cmd))

        self.assertTrue(fn_direct(b"/content/llama-bin/llama-server\x00-m\x00model.gguf\x00"))
        self.assertTrue(fn_direct(b"/bin/bash\x00/content/kestrel-direct/bin/run_llama_server.sh\x00-m\x00m.gguf\x00"))
        self.assertTrue(fn_legacy(b"/content/bin/llama-swap\x00-config\x00c.yaml\x00"))
        self.assertTrue(fn_legacy(b"/usr/bin/python3\x00/content/kestrel_model_runner.py\x00"))
        self.assertTrue(fn_rb(b"/content/llama-bin/llama-server\x00-m\x00m.gguf\x00"))
        self.assertTrue(fn_rb(b"/usr/bin/python3\x00-c\x00# KESTREL_TUNNEL_SUPERVISOR\npass\x00"))
        self.assertTrue(fn_rb(b"/content/venv/bin/vllm\x00serve\x00--model\x00m.gguf\x00"))
        self.assertTrue(fn_rb(b"/content/venv/bin/sglang\x00launch-server\x00--model\x00m\x00"))
        self.assertTrue(fn_rb(b"/usr/bin/python3\x00/content/bin/vllm\x00"))
        self.assertTrue(fn_rb(b"/bin/bash\x00/content/bin/sglang\x00"))

        server_cmds = tuple(
            b"/content/bin/" + name + b"\x00--port\x0018080\x00"
            for name in (b"flyx", b"flyx-server", b"run_flyx.sh", b"run_flyx_server.sh")
        ) + (
            b"/bin/sh\x00/content/bin/run_flyx.sh\x00",
            b"/bin/bash\x00/content/bin/run_flyx_server.sh\x00",
            b"/usr/bin/python3\x00/content/bin/flyx-server\x00",
        )
        for cmd in server_cmds:
            for fn in (fn_direct, fn_legacy, fn_rb):
                with self.subTest(matcher=fn.__name__, server_cmd=cmd):
                    self.assertTrue(fn(cmd))
            with self.subTest(matcher=fn_tunnel.__name__, server_cmd=cmd):
                live_pid = mock.Mock(return_value=True)
                with (
                    mock.patch.dict(fn_tunnel.__globals__, {"pathlib": pathlib, "is_live_pid": live_pid}),
                    mock.patch.object(pathlib.Path, "read_bytes", return_value=cmd) as read_cmd,
                ):
                    self.assertFalse(fn_tunnel(4242, "123"))
                    live_pid.assert_called_once_with(4242, "123")
                    read_cmd.assert_called_once_with()

        for cmd in (
            b"/content/basalt-runtime/bin/basalt\x00serve\x00model.basalt\x00",
            b"/bin/sh\x00/content/basalt-runtime/bin/basalt\x00serve\x00",
            b"/usr/bin/python3\x00/content/basalt-runtime/bin/basalt\x00serve\x00",
        ):
            for fn in (fn_legacy, fn_rb):
                with self.subTest(matcher=fn.__name__, basalt_cmd=cmd):
                    self.assertTrue(fn(cmd))
            live_pid = mock.Mock(return_value=True)
            with (
                mock.patch.dict(fn_tunnel.__globals__, {"pathlib": pathlib, "is_live_pid": live_pid}),
                mock.patch.object(pathlib.Path, "read_bytes", return_value=cmd) as read_cmd,
            ):
                self.assertFalse(fn_tunnel(4242, "123"))
                live_pid.assert_called_once_with(4242, "123")
                read_cmd.assert_called_once_with()
        for cmd in (
            b"/usr/local/bin/agent\x00--prompt\x00do not stop basalt\x00",
            b"/bin/bash\x00-c\x00echo basalt\x00",
            b"/content/bin/not-basalt\x00",
            b"/usr/local/bin/agent\x00--prompt\x00restart vllm and sglang any time\x00",
            b"/bin/bash\x00-c\x00echo vllm sglang\x00",
            b"/content/bin/not-vllm\x00",
        ):
            for fn in (fn_legacy, fn_rb):
                self.assertFalse(fn(cmd))

        for cmd in (
            b"/bin/bash\x00-c\x00echo flyx\x00",
            b"/content/bin/not-flyx-server\x00",
        ):
            for fn in (fn_direct, fn_legacy, fn_rb):
                with self.subTest(matcher=fn.__name__, unrelated_cmd=cmd):
                    self.assertFalse(fn(cmd))
        for cmd in (
            b"/usr/bin/ssh\x00-N\x00-R\x0018080:localhost:8080\x00",
            b"/usr/bin/ssh\x00-i\x00/home/flyx/.ssh/id_rsa\x00-N\x00-R\x0018090:127.0.0.1:18080\x00relay@host\x00",
            b"/content/flyx-venv/bin/python3\x00-c\x00# KESTREL_TUNNEL_SUPERVISOR\x00",
        ):
            with self.subTest(matcher=fn_tunnel.__name__, tunnel_cmd=cmd):
                live_pid = mock.Mock(return_value=True)
                with (
                    mock.patch.dict(fn_tunnel.__globals__, {"pathlib": pathlib, "is_live_pid": live_pid}),
                    mock.patch.object(pathlib.Path, "read_bytes", return_value=cmd) as read_cmd,
                ):
                    self.assertTrue(fn_tunnel(4242, "123"))
                    live_pid.assert_called_once_with(4242, "123")
                    read_cmd.assert_called_once_with()

    def test_shutdown_ghost_tunnel_never_flips_idle_panel_and_unbound_runtime_warns(self) -> None:
        tg_bot.invalidate_read_cache()
        with tempfile.TemporaryDirectory() as tmp:
            for d in ("want", "bound", "dead", "logs", "state/tasks", "state/ultra-slot-01"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            pf = os.path.join(tmp, "profiles.json")
            base_profs = {"qwen4-l4": {"short_name": "Qwen4", "gpu": "L4", "local_port": 18090, "deploy_script": "examples/llama_server_hook.py", "compatible_specs": ["l4"]}}
            pathlib.Path(pf).write_text(json.dumps({
                "default": "qwen4-l4", "default_account": "acct_ultra",
                "accounts": {"acct_ultra": {"tier": "Ultra", "slot_prefix": "ultra-slot", "slot": "ultra-slot-01", "quota_project": "p"}},
                "profiles": base_profs,
            }), encoding="utf-8")
            pathlib.Path(tmp, "want", "ultra-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "ultra-slot-01").write_text("runtimes/r-ghost99\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "tasks", "ultra-slot-01.json").write_text(json.dumps({
                "slot": "ultra-slot-01", "account": "acct_ultra", "spec_id": "l4", "spec_label": "L4",
                "deploy_mode": "deploy", "local_port": 18090, "status": "online", "profile_id": "qwen4-l4",
            }), encoding="utf-8")
            fake_mcp = os.path.join(tmp, "mcp_acct.sh")
            pathlib.Path(fake_mcp).write_text('#!/bin/bash\necho "{}"\n', encoding="utf-8")
            os.chmod(fake_mcp, 0o755)
            cu_burn = {"ok": True, "balance": "120.0", "rate": "2.15/hr", "assignments": "1"}
            cu_idle = {"ok": True, "balance": "119.8", "rate": "0/hr", "assignments": "0"}
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmp), mock.patch.object(tg_bot, "PROFILES_FILE", pf),
                mock.patch.object(tg_bot, "MCP_ACCT", fake_mcp),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive") as m_sys,
                mock.patch.object(tg_bot, "_stop_systemd_unit", return_value=""),
                mock.patch.object(tg_bot, "cleanup_relay_port"),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")) as m_rts,
                mock.patch.object(tg_bot, "_get_cu_usage_uncached", return_value=cu_burn) as m_cu_raw,
                mock.patch.object(tg_bot, "check_health", side_effect=lambda p, timeout=3.0, path="/health": (p == 18090, "ok")) as m_h,
            ):
                _, prof, _ = tg_bot.get_active_profile()
                self.assertEqual(tg_bot.get_cu_usage("acct_ultra")["rate"], "2.15/hr")
                m_cu_raw.return_value = cu_idle
                tg_bot.execute_slot_down("ultra-slot-01", profile=prof)
                td = tg_bot.read_slot_task("ultra-slot-01")
                self.assertEqual((td.get("status"), td.get("local_port")), ("stopped", 18090))
                m_h.reset_mock()
                snap = tg_bot.collect_snapshot(prof)
                m_h.assert_not_called()
                self.assertFalse(snap["health_ok"])
                txt, mk = tg_bot.build_panel_card(prof)
                self.assertIn("⚪ <b>当前无运行中的实例（不扣费）</b>", txt)
                self.assertIn("默认启动：", txt)
                self.assertIn("（空闲）", txt)
                self.assertNotIn("2.15", txt)
                self.assertNotIn("🟢 <b>运行中", txt)
                self.assertEqual([b["callback_data"] for r in mk["inline_keyboard"] for b in r], ["up", "prefs", "refresh", "hwlogs"])
                self.assertIn("⚪ <b>当前无运行中的实例（不扣费）</b>", tg_bot.render_panel_text(prof, self._snap([], health_ok=True), now_str="14:00"))

                # Canonical runtime ID matching + sniping pending slot deduction
                sn_pref = self._snap(
                    [{"slot": "ultra-slot-01", "account": "acct_ultra", "tier": "Ultra", "spec_short": "L4", "state": "online", "runtime": "r-same1", "running_short": "Qwen4"}],
                    accounts={"acct_ultra": {"tier": "Ultra"}},
                )
                sn_pref["rts_by_acct"] = {"acct_ultra": (True, [{"name": "runtimes/r-same1", "accelerator": "L4"}], "")}
                self.assertEqual(tg_bot._collect_unbound_account_runtimes(sn_pref, sn_pref["accounts"]), [])
                sn_pend = self._snap(
                    [{"slot": "ultra-slot-01", "account": "acct_ultra", "tier": "Ultra", "spec_short": "L4", "state": "sniping", "runtime": ""}],
                    accounts={"acct_ultra": {"tier": "Ultra"}},
                )
                sn_pend["rts_by_acct"] = {"acct_ultra": (True, [{"name": "runtimes/r-new1", "accelerator": "L4"}], "")}
                self.assertEqual(tg_bot._collect_unbound_account_runtimes(sn_pend, sn_pend["accounts"]), [])
                sn_pend["rts_by_acct"] = {"acct_ultra": (True, [{"name": "runtimes/r-new1", "accelerator": "L4"}, {"name": "r-extra2", "accelerator": "A100"}], "")}
                self.assertEqual(tg_bot._collect_unbound_account_runtimes(sn_pend, sn_pend["accounts"]), [("Ultra", "A100")])

                # Unbound runtime warning + omitted 'tier' sanitization + standalone legacy sniper markup
                pathlib.Path(pf).write_text(json.dumps({
                    "default": "qwen4-l4", "default_account": "acct_corp_secret",
                    "accounts": {"acct_corp_secret": {"slot_prefix": "corp-slot", "slot": "corp-slot-01", "quota_project": "p"}},
                    "profiles": base_profs,
                }), encoding="utf-8")
                _, corp_prof, _ = tg_bot.get_active_profile()
                idle_corp_txt, _ = tg_bot.build_panel_card(corp_prof)
                self.assertIn("默认启动：Qwen4 · L4 · 账号", idle_corp_txt)
                self.assertNotIn("acct_corp_secret", idle_corp_txt)
                corp_online = tg_bot.render_panel_text(
                    corp_prof,
                    self._snap(
                        [{"slot": "corp-slot-01", "account": "acct_corp_secret", "tier": "acct_corp_secret", "spec_short": "L4", "state": "online", "running_short": "Qwen4"}],
                        accounts={"acct_corp_secret": {"tier": "acct_corp_secret"}},
                    ),
                )
                self.assertIn("显卡：L4（账号）", corp_online)
                self.assertNotIn("acct_corp_secret", corp_online)
                m_rts.return_value = (True, [{"name": "runtimes/r-leak777", "accelerator": "L4"}], "")
                tg_bot.invalidate_read_cache()
                u_txt, u_mk = tg_bot.build_panel_card(corp_prof)
                self.assertIn("🟠 <b>发现未纳管实例（1 个计费中）</b>", u_txt)
                self.assertIn("未纳管实例（账号 · <b>L4</b>）", u_txt)
                for secret_id in ("r-leak777", "acct_corp_secret"):
                    self.assertNotIn(secret_id, u_txt)
                self.assertIn("down_menu", [b["callback_data"] for r in u_mk["inline_keyboard"] for b in r])
                m_sys.return_value = "active"
                leg_mk = tg_bot.build_panel_markup({"sniper_service": "kestrel-legacy.service"}, slot_states=[])
                self.assertIn("down_menu", [b["callback_data"] for r in leg_mk["inline_keyboard"] for b in r])
        tg_bot.invalidate_read_cache()


class HostHealthProbePathTest(unittest.TestCase):
    def test_host_probes_honor_slot_path_and_http_status(self) -> None:
        import http.server
        import subprocess as sp
        import threading

        hits: list[str] = []
        reply = {"path": "/health", "status": 200}

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                hits.append(self.path)
                self.send_response(reply["status"] if self.path == reply["path"] else 404)
                self.end_headers()
                self.wfile.write(b'{"status":"ready","service":"flyx"}')

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.addCleanup(srv.server_close)
        worker = threading.Thread(target=srv.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(srv.shutdown)
        port = int(srv.server_address[1])
        for path, status in (("/health", 200), ("ready", 200), ("/ready", 404), ("/ready", 503)):
            with self.subTest(probe="telegram", path=path, status=status):
                reply.update(path="/" + path.lstrip("/"), status=status)
                hits.clear()
                args = {} if path == "/health" else {"path": path}
                ok, info = tg_bot.check_health(port, **args)
                self.assertEqual(hits, [reply["path"]])
                self.assertEqual(ok, status == 200, info)
                if status != 200:
                    self.assertTrue(info.startswith(f"HTTP {status}:"), info)

        snipe_source = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
        probe_fn = snipe_source.split("probe_local_http_health() {", 1)[1].split("\n}\n", 1)[0]
        probe_fn = "probe_local_http_health() {" + probe_fn + "\n}\n"
        ka_source = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        watchdog_fns = ka_source.split("resolve_slot_tunnel_target(){", 1)[1].split("\nprobe_exec(){", 1)[0]
        watchdog_fns = "resolve_slot_tunnel_target(){" + watchdog_fns
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        state = pathlib.Path(tmp, "state", "pro-slot-01")
        state.mkdir(parents=True)
        pathlib.Path(tmp, "state", "tasks").mkdir()
        task_path = pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json")
        config_path = pathlib.Path(tmp, "profiles.json")
        cases = (
            ({"llama_server": {"health_path": " ready ", "check_endpoint": "/wrong"}}, "/ready"),
            ({"llama_server": {"check_endpoint": "ready"}}, "/ready"),
            ({"llama_server": {"health_path": ""}}, "/health"),
            ({}, "/health"),
            ({"llama_swap": {"health_path": "/upstream/model/health"}}, "/health"),
        )
        for extra, expected_path in cases:
            prof = {"name": "Probe", "gpu": "L4", "local_port": port, "deploy_script": "examples/post_boot_hook.py", **extra}
            cfg = _build_two_account_fixture()
            cfg["profiles"]["slot-probe"] = prof
            config_path.write_text(json.dumps(cfg), encoding="utf-8")
            td = {"slot": "pro-slot-01", "account": "primary_pro", "profile_id": "slot-probe", "status": "online", "deploy_mode": "deploy", "local_port": port}
            task_path.write_text(json.dumps(td), encoding="utf-8")
            reply.update(path=expected_path, status=200)
            env = dict(os.environ, KESTREL_HOME=tmp, COLAB_PROFILE="", COLAB_ACCOUNT="", COLAB_SLOT="")
            with self.subTest(probe="sniper-config", profile=extra):
                result = sp.run(["bash", os.path.join(_REPO_ROOT, "scripts", "snipe.sh"), "--slot", "pro-slot-01", "--print-config"], env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                config = dict(line.split("=", 1) for line in result.stdout.splitlines())
                self.assertEqual(config.get("HEALTH_PATH"), expected_path)
            with self.subTest(probe="sniper-http", profile=extra):
                hits.clear()
                path_arg = "" if expected_path == "/health" else expected_path.lstrip("/")
                result = sp.run(["bash", "-c", probe_fn + 'probe_local_http_health "$1" 3 "$2"', "probe", str(port), path_arg], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(hits, [expected_path])
            with self.subTest(probe="watchdog", profile=extra):
                fails = state / "tunnel-fails"
                for status in (200, 503, 404):
                    reply["status"] = status
                    fails.write_text("1\n", encoding="utf-8")
                    hits.clear()
                    script = watchdog_fns + '\n_slot_swap_active(){ return 1; }\n_clear_stale_swap_markers(){ :; }\nlog(){ :; }\ntrigger_slot_tunnel_self_heal(){ echo heal; }\nKA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; check_slot_tunnel_watchdog\n'
                    result = sp.run(["bash", "-c", script, "watchdog", tmp], capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(hits, [expected_path])
                    self.assertEqual(fails.exists(), status != 200)
                    self.assertEqual(result.stdout.strip(), "heal" if status == 404 else "")
                    if status == 503:
                        self.assertTrue((state / "tunnel-loading-since").exists())
            with self.subTest(probe="slot-state", profile=extra):
                reply["status"] = 200
                hits.clear()
                with (
                    mock.patch.object(tg_bot, "KA_DIR", tmp),
                    mock.patch.object(tg_bot, "_read_slot_liveness_flags", return_value=("runtimes/probe", True, False, False, False)),
                    mock.patch.object(tg_bot, "_read_slot_switch_state", return_value=None),
                    mock.patch.object(tg_bot, "_resolve_slot_live_model_meta", return_value={"display_badge": "Probe", "is_llama_swap": False, "running_models": [], "running_profile_id": "", "running_short": ""}),
                ):
                    acct = {"id": "primary_pro", "tier": "Pro", "slot": "pro-slot-01", "token_file": "", "quota_project": ""}
                    record = tg_bot._build_discovered_slot_record("pro-slot-01", {"primary_pro": acct}, cfg["hardware_catalog"], cfg["profiles"][cfg["default"]], cfg["profiles"])
                    self.assertEqual(hits, [expected_path])
                    self.assertEqual((record["state"], record["health_ok"]), ("online", True))

    def test_watchdog_probe_falls_back_when_profiles_json_corrupt(self) -> None:
        import http.server
        import subprocess as sp
        import threading

        hits: list[str] = []
        reply = {"path": "/ready", "status": 200}

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                hits.append(self.path)
                self.send_response(reply["status"] if self.path == reply["path"] else 404)
                self.end_headers()
                self.wfile.write(b'{"status":"ready"}')

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.addCleanup(srv.server_close)
        worker = threading.Thread(target=srv.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(srv.shutdown)
        port = int(srv.server_address[1])

        ka_source = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        watchdog_fns = ka_source.split("resolve_slot_tunnel_target(){", 1)[1].split("\nprobe_exec(){", 1)[0]
        watchdog_fns = "resolve_slot_tunnel_target(){" + watchdog_fns
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        state = pathlib.Path(tmp, "state", "pro-slot-01")
        state.mkdir(parents=True)
        pathlib.Path(tmp, "state", "tasks").mkdir()
        task_path = pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json")
        config_path = pathlib.Path(tmp, "profiles.json")
        td = {"slot": "pro-slot-01", "account": "primary_pro", "profile_id": "slot-probe", "status": "online", "deploy_mode": "deploy", "local_port": port}
        task_path.write_text(json.dumps(td), encoding="utf-8")

        # Corrupt profiles.json: watchdog must not bail out silently; it falls back to
        # profile_snapshot (/ready) and keeps probing + self-healing.
        config_path.write_text("{corrupt", encoding="utf-8")
        task_path.write_text(json.dumps({**td, "profile_snapshot": {"llama_server": {"health_path": "ready"}}}), encoding="utf-8")
        reply.update(path="/ready", status=200)
        for status, expect_heal in ((200, False), (404, True)):
            with self.subTest(probe="corrupt-profiles-snapshot", status=status):
                reply["status"] = status
                fails = state / "tunnel-fails"
                fails.write_text("1\n", encoding="utf-8")
                hits.clear()
                script = watchdog_fns + '\n_slot_swap_active(){ return 1; }\n_clear_stale_swap_markers(){ :; }\nlog(){ :; }\ntrigger_slot_tunnel_self_heal(){ echo heal; }\nKA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; check_slot_tunnel_watchdog\n'
                result = sp.run(["bash", "-c", script, "watchdog", tmp], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(hits, ["/ready"])
                self.assertEqual(fails.exists(), expect_heal)
                self.assertEqual(result.stdout.strip(), "heal" if expect_heal else "")

        # Both sources unusable (corrupt / non-dict): fall back to /health, never exit silently.
        for content in ("{corrupt", "[]"):
            config_path.write_text(content, encoding="utf-8")
            task_path.write_text(json.dumps(td), encoding="utf-8")
            reply.update(path="/health", status=200)
            with self.subTest(probe="corrupt-profiles-default-health", content=content):
                fails = state / "tunnel-fails"
                fails.write_text("1\n", encoding="utf-8")
                hits.clear()
                script = watchdog_fns + '\n_slot_swap_active(){ return 1; }\n_clear_stale_swap_markers(){ :; }\nlog(){ :; }\ntrigger_slot_tunnel_self_heal(){ echo heal; }\nKA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; check_slot_tunnel_watchdog\n'
                result = sp.run(["bash", "-c", script, "watchdog", tmp], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(hits, ["/health"])
                self.assertFalse(fails.exists())
                self.assertEqual(result.stdout.strip(), "")

        # Whitespace-only health_path must not mask a valid check_endpoint.
        config_path.write_text(json.dumps({"profiles": {"slot-probe": {"llama_server": {"health_path": "  ", "check_endpoint": "ready"}}}}), encoding="utf-8")
        reply.update(path="/ready", status=200)
        with self.subTest(probe="blank-health-path-check-endpoint"):
            fails = state / "tunnel-fails"
            fails.write_text("1\n", encoding="utf-8")
            hits.clear()
            script = watchdog_fns + '\n_slot_swap_active(){ return 1; }\n_clear_stale_swap_markers(){ :; }\nlog(){ :; }\ntrigger_slot_tunnel_self_heal(){ echo heal; }\nKA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; check_slot_tunnel_watchdog\n'
            result = sp.run(["bash", "-c", script, "watchdog", tmp], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(hits, ["/ready"])
            self.assertFalse(fails.exists())
            self.assertEqual(result.stdout.strip(), "")

    def test_check_account_busy_honors_custom_slot_probe_path(self) -> None:
        import http.server
        import threading

        hits: list[tuple[int, str]] = []
        reply = {"path": "/ready", "status": 200}

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                hits.append((self.server.server_port, self.path))
                self.send_response(reply["status"] if self.path == reply["path"] else 404)
                self.end_headers()
                self.wfile.write(b'{"status":"ready"}')

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.addCleanup(srv.server_close)
        worker = threading.Thread(target=srv.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(srv.shutdown)
        port = int(srv.server_address[1])

        tmp = self.enterContext(tempfile.TemporaryDirectory())
        for sub in ("want", "bound", "dead", "logs", "state", "state/tasks"):
            os.makedirs(os.path.join(tmp, sub), exist_ok=True)
        cfg = _build_two_account_fixture()
        cfg["profiles"]["slot-probe"] = {"name": "Probe", "gpu": "L4", "local_port": port, "llama_server": {"health_path": "ready"}}
        pathlib.Path(tmp, "profiles.json").write_text(json.dumps(cfg), encoding="utf-8")
        with mock.patch.object(tg_bot, "KA_DIR", tmp), mock.patch.object(tg_bot, "PROFILES_FILE", f"{tmp}/profiles.json"):
            tg_bot.write_slot_task("pro-slot-01", {
                "slot": "pro-slot-01", "account": "primary_pro", "profile_id": "slot-probe", "tier": "Pro",
                "spec_label": "L4", "deploy_mode": "deploy", "local_port": port, "status": "online",
                "runtime_name": "runtimes/r-probe",
            })
        prof = {
            "id": "slot-probe", "name": "Probe", "account": "primary_pro", "tier": "Pro",
            "slot": "pro-slot-01", "gpu": "L4", "local_port": port,
            "sniper_service": "kestrel-sniper@pro-slot-01.service",
            "log_file": os.path.join(tmp, "logs", "snipe.log"),
        }
        tg_bot.invalidate_read_cache()
        self.addCleanup(tg_bot.invalidate_read_cache)
        hits.clear()
        with (
            mock.patch.object(tg_bot, "KA_DIR", tmp),
            mock.patch.object(tg_bot, "PROFILES_FILE", f"{tmp}/profiles.json"),
            mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
            mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
        ):
            busy = tg_bot.check_account_busy(prof)
        self.assertTrue(busy["health_ok"], busy)
        self.assertIn("ready", busy["health_info"])
        self.assertEqual(hits, [(port, "/ready")])

        # Stopped legacy slot (enumerated first, same port, /health) must not mask the active slot's /ready probe path.
        with mock.patch.object(tg_bot, "KA_DIR", tmp), mock.patch.object(tg_bot, "PROFILES_FILE", f"{tmp}/profiles.json"):
            tg_bot.write_slot_task("pro-slot-01", {
                "slot": "pro-slot-01", "account": "primary_pro", "profile_id": "hooked-l4",
                "deploy_mode": "deploy", "local_port": port, "status": "stopped",
            })
            tg_bot.write_slot_task("pro-slot-02", {
                "slot": "pro-slot-02", "account": "primary_pro", "profile_id": "slot-probe", "tier": "Pro",
                "spec_label": "L4", "deploy_mode": "deploy", "local_port": port, "status": "online",
                "runtime_name": "runtimes/r-probe2",
            })
        tg_bot.invalidate_read_cache()
        prof2 = dict(prof, slot="pro-slot-02")
        hits.clear()
        with (
            mock.patch.object(tg_bot, "KA_DIR", tmp),
            mock.patch.object(tg_bot, "PROFILES_FILE", f"{tmp}/profiles.json"),
            mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
            mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [], "")),
        ):
            busy2 = tg_bot.check_account_busy(prof2)
        self.assertTrue(busy2["health_ok"], busy2)
        self.assertEqual(hits, [(port, "/ready")])


class SnipeProbeRoundHelperTest(unittest.TestCase):
    """opt-4: bin/snipe_probe_round.py single-process round helper + snipe.sh wiring."""

    @staticmethod
    def _venv_py(repo_root: str) -> str:
        cand = os.path.join(repo_root, ".venv", "bin", "python")
        return cand if os.path.isfile(cand) else sys.executable

    @staticmethod
    def _write_token(ka_dir: str, acct: str) -> str:
        tok_path = pathlib.Path(ka_dir, "accounts", acct, ".config", "colab-cli", "token.json")
        tok_path.parent.mkdir(parents=True, exist_ok=True)
        tok_path.write_text(json.dumps({
            "token": "mock-access-token",
            "refresh_token": "mock-refresh",
            "token_uri": "https://oauth2.googleapis.com/token",
            "client_id": "mock-client.apps.googleusercontent.com",
            "client_secret": "mock-secret",
            "scopes": ["https://www.googleapis.com/auth/colaboratory"],
            "expiry": "2035-01-01T00:00:00Z",
        }), encoding="utf-8")
        return str(tok_path)

    @staticmethod
    def _write_mock_colab_bin(ka_dir: str, balance_line: str) -> tuple[str, str]:
        log_p = os.path.join(ka_dir, "mock_colab_calls.log")
        bin_p = os.path.join(ka_dir, "mock_colab.sh")
        pathlib.Path(bin_p).write_text(
            "#!/bin/bash\n"
            f'printf "%s\\n" "$*" >> {log_p!r}\n'
            "printf 'Subscription tier: Pro\\n'\n"
            f"printf 'Current balance: {balance_line}\\n'\n",
            encoding="utf-8",
        )
        os.chmod(bin_p, 0o755)
        return bin_p, log_p

    def _start_mock_mcp(self, list_payload: dict, create_outcome: str = "ok", list_outcome: str = "ok"):
        import http.server
        import threading

        calls: list[tuple[str, dict]] = []
        state = {"create_outcome": create_outcome, "list_outcome": list_outcome}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                req_id = body.get("id")
                params = body.get("params") or {}
                name = str(params.get("name") or "")
                arguments = params.get("arguments") or {}
                calls.append((name, arguments))
                if name == "list_runtimes":
                    if state["list_outcome"] == "error":
                        frame = {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [
                            {"type": "text", "text": "FAILED_PRECONDITION: runtime listing exploded"}]}}
                    else:
                        frame = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [
                            {"type": "text", "text": json.dumps(list_payload)}]}}
                elif name == "create_runtime":
                    outcome = state["create_outcome"]
                    if outcome == "quota":
                        frame = {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [
                            {"type": "text", "text": "FAILED_PRECONDITION: You already have too many active runtimes"}]}}
                    elif outcome == "429":
                        frame = {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [
                            {"type": "text", "text": "HTTP 429: Too many requests per minute"}]}}
                    else:
                        frame = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [
                            {"type": "text", "text": json.dumps({"name": "runtimes/r-created-1"})}]}}
                else:
                    frame = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"unknown tool {name}"}}
                payload = json.dumps(frame).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        def _stop() -> None:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)

        self.addCleanup(_stop)
        return srv, calls, state

    def _make_ka(self, tmpdir: str, list_payload: dict, balance: str = "100.00 compute units",
                 create_outcome: str = "ok", list_outcome: str = "ok") -> dict:
        _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
        for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/races"):
            os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
        tok = self._write_token(tmpdir, "primary_pro")
        colab_bin, colab_log = self._write_mock_colab_bin(tmpdir, balance)
        srv, calls, state = self._start_mock_mcp(list_payload, create_outcome, list_outcome)
        pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
            "slot": "pro-slot-01", "profile_id": "hooked-l4", "account": "primary_pro", "tier": "Pro",
            "spec_id": "l4", "spec_label": "L4", "variant": "VARIANT_GPU", "accelerator": "L4",
            "shape": "SHAPE_STANDARD", "supports_deploy": False, "deploy_mode": "keepalive_only",
            "local_port": 0,
        }), encoding="utf-8")
        env = dict(os.environ)
        env.pop("MCP_ACCT_BIN", None)
        env.update({
            "KA_DIR": tmpdir,
            "KESTREL_HOME": tmpdir,
            "COLAB_MCP_URL": f"http://127.0.0.1:{srv.server_address[1]}/mcp",
            "KESTREL_COLAB_BIN": colab_bin,
            "KESTREL_QUOTA_BACKOFF_FILE": os.path.join(tmpdir, "quota-backoff.json"),
            "SNIPE_INTERVAL": "1",
            "DISABLE_SYSTEMD_STOP": "1",
            "DISABLE_SYSTEMD_RUN": "1",
        })
        return {"env": env, "calls": calls, "state": state, "colab_log": colab_log, "token": tok}

    def test_helper_probe_single_process_frames_list_and_usage(self):
        import subprocess as sp
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        helper = os.path.join(repo_root, "bin", "snipe_probe_round.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            fx = self._make_ka(
                tmpdir,
                {"runtimes": [{"name": "runtimes/r-exist", "runtimeSpec": {
                    "variant": "VARIANT_GPU", "accelerator": "G4", "shape": "SHAPE_STANDARD"}}]},
                balance="88.50 compute units",
            )
            proc = sp.run(
                [self._venv_py(repo_root), helper, "--ka", tmpdir, "--acct", "primary_pro",
                 "--token-file", fx["token"], "--colab-bin", fx["env"]["KESTREL_COLAB_BIN"], "probe", "--with-usage"],
                capture_output=True, text=True, env=fx["env"], timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            head, marker, usage = proc.stdout.partition("===SNIPE-PROBE-USAGE===\n")
            self.assertTrue(marker, proc.stdout[:300])
            self.assertEqual(json.loads(head)["runtimes"][0]["name"], "runtimes/r-exist")
            self.assertIn("Current balance: 88.50", usage)
            self.assertEqual([c[0] for c in fx["calls"]], ["list_runtimes"])
            self.assertEqual(pathlib.Path(fx["colab_log"]).read_text(encoding="utf-8").strip().splitlines(), ["usage"])
            self.assertNotIn("mock-access-token", proc.stdout + proc.stderr)

    def test_helper_call_mode_passes_429_and_precondition_errors(self):
        import subprocess as sp
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        helper = os.path.join(repo_root, "bin", "snipe_probe_round.py")
        create_args = json.dumps({"runtime": {"runtimeSpec": {
            "variant": "VARIANT_GPU", "accelerator": "L4", "shape": "SHAPE_STANDARD"}}, "requestId": "req-1"})
        with tempfile.TemporaryDirectory() as tmpdir:
            fx = self._make_ka(tmpdir, {"runtimes": []}, create_outcome="quota")
            proc = sp.run(
                [self._venv_py(repo_root), helper, "--ka", tmpdir, "--acct", "primary_pro",
                 "call", "create_runtime", create_args],
                capture_output=True, text=True, env=fx["env"], timeout=60,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("FAILED_PRECONDITION: You already have too many active runtimes", proc.stderr)
            self.assertNotIn("mock-access-token", proc.stdout + proc.stderr)
            fx["state"]["create_outcome"] = "429"
            env429 = dict(fx["env"], KESTREL_QUOTA_RETRY_BUDGET_SEC="0")
            proc = sp.run(
                [self._venv_py(repo_root), helper, "--ka", tmpdir, "--acct", "primary_pro",
                 "call", "create_runtime", create_args],
                capture_output=True, text=True, env=env429, timeout=60,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("HTTP 429: Too many requests per minute", proc.stderr)

    def test_helper_token_errors_exit_1_sanitized_for_probe_and_call(self):
        import subprocess as sp
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        helper = os.path.join(repo_root, "bin", "snipe_probe_round.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            fx = self._make_ka(tmpdir, {"runtimes": []})
            tok = pathlib.Path(fx["token"])
            # Corrupt token.json: ColabMCP.__init__ -> colab_token.headers raises
            # ColabTokenError inside _open_mcp; probe must frame it as ERROR: + rc=1.
            tok.write_text("{corrupt-not-json", encoding="utf-8")
            proc = sp.run(
                [self._venv_py(repo_root), helper, "--ka", tmpdir, "--acct", "primary_pro", "probe"],
                capture_output=True, text=True, env=fx["env"], timeout=60,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("ERROR:", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("mock-secret", proc.stdout + proc.stderr)
            # Missing token.json in call mode: same sanitized rc=1 contract.
            tok.unlink()
            proc = sp.run(
                [self._venv_py(repo_root), helper, "--ka", tmpdir, "--acct", "primary_pro",
                 "call", "list_runtimes", "{}"],
                capture_output=True, text=True, env=fx["env"], timeout=60,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("ERROR:", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("mock-access-token", proc.stdout + proc.stderr)

    def test_helper_probe_early_error_reaps_usage_thread_and_scratch_home(self):
        import subprocess as sp
        import time as time_mod
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        helper = os.path.join(repo_root, "bin", "snipe_probe_round.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            fx = self._make_ka(tmpdir, {"runtimes": []}, list_outcome="error")
            # A slow `colab usage` keeps the worker thread inside run_colab_cli
            # (and its .cli-home-* scratch HOME alive) when list_runtimes fails
            # first and cmd_probe returns early via _emit_list_error.
            slow_bin = os.path.join(tmpdir, "slow_colab.sh")
            pathlib.Path(slow_bin).write_text(
                "#!/bin/bash\n"
                f'printf "%s\\n" "$*" >> {fx["colab_log"]!r}\n'
                "sleep 2\n"
                "printf 'Current balance: 42.00 compute units\\n'\n",
                encoding="utf-8",
            )
            os.chmod(slow_bin, 0o755)
            env = dict(fx["env"], KESTREL_COLAB_BIN=slow_bin)
            started = time_mod.monotonic()
            proc = sp.run(
                [self._venv_py(repo_root), helper, "--ka", tmpdir, "--acct", "primary_pro",
                 "--colab-bin", slow_bin, "probe", "--with-usage"],
                capture_output=True, text=True, env=env, timeout=60,
            )
            elapsed = time_mod.monotonic() - started
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("ERROR:", proc.stderr)
            self.assertIn("FAILED_PRECONDITION: runtime listing exploded", proc.stderr)
            # finally-block join: the process waits out the slow usage worker ...
            self.assertGreaterEqual(elapsed, 1.5)
            # ... instead of exiting while colab_keyring still holds the scratch HOME.
            self.assertEqual(list(pathlib.Path(tmpdir, "accounts", "primary_pro").glob(".cli-home-*")), [])
            self.assertEqual(pathlib.Path(fx["colab_log"]).read_text(encoding="utf-8").strip().splitlines(), ["usage"])

    def test_snipe_round_reuses_existing_runtime_via_helper(self):
        import subprocess as sp
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")
        with tempfile.TemporaryDirectory() as tmpdir:
            fx = self._make_ka(
                tmpdir,
                {"runtimes": [{"name": "runtimes/r-exist-l4", "runtimeSpec": {
                    "variant": "VARIANT_GPU", "accelerator": "L4", "shape": "SHAPE_STANDARD"}}]},
            )
            proc = sp.run(["bash", snipe_sh, "--slot", "pro-slot-01"], capture_output=True, text=True,
                          env=fx["env"], timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertEqual(pathlib.Path(tmpdir, "bound", "pro-slot-01").read_text(encoding="utf-8").strip(),
                             "runtimes/r-exist-l4")
            self.assertEqual([c[0] for c in fx["calls"]], ["list_runtimes"])
            self.assertEqual(pathlib.Path(fx["colab_log"]).read_text(encoding="utf-8").strip().splitlines(), ["usage"])
            task = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task["status"], "online")
            self.assertIn("found existing L4 runtime", pathlib.Path(tmpdir, "logs", "sniper_pro-slot-01.log").read_text(encoding="utf-8"))

    def test_snipe_round_low_cu_guard_blocks_create(self):
        import subprocess as sp
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")
        with tempfile.TemporaryDirectory() as tmpdir:
            fx = self._make_ka(tmpdir, {"runtimes": []}, balance="2.50 compute units")
            proc = sp.run(["bash", snipe_sh, "--slot", "pro-slot-01"], capture_output=True, text=True,
                          env=fx["env"], timeout=60)
            self.assertEqual(proc.returncode, 75, proc.stderr + proc.stdout)
            task = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task["status"], "stopped")
            self.assertTrue(str(task.get("last_error") or "").startswith("low_cu_guard:"), task.get("last_error"))
            self.assertEqual([c[0] for c in fx["calls"]], ["list_runtimes"])
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "bound", "pro-slot-01")))
            self.assertIn("LOW_CU_GUARD", pathlib.Path(tmpdir, "logs", "sniper_pro-slot-01.log").read_text(encoding="utf-8"))

    def test_snipe_round_creates_runtime_via_helper_call_mode(self):
        import subprocess as sp
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")
        with tempfile.TemporaryDirectory() as tmpdir:
            fx = self._make_ka(tmpdir, {"runtimes": []}, balance="100.00 compute units", create_outcome="ok")
            proc = sp.run(["bash", snipe_sh, "--slot", "pro-slot-01"], capture_output=True, text=True,
                          env=fx["env"], timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertEqual(pathlib.Path(tmpdir, "bound", "pro-slot-01").read_text(encoding="utf-8").strip(),
                             "runtimes/r-created-1")
            self.assertEqual([c[0] for c in fx["calls"]], ["list_runtimes", "create_runtime"])
            task = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task["status"], "online")
            self.assertEqual(task["runtime_name"], "runtimes/r-created-1")
            self.assertIn("ACQUIRED L4 runtime: runtimes/r-created-1",
                          pathlib.Path(tmpdir, "logs", "sniper_pro-slot-01.log").read_text(encoding="utf-8"))

    def test_snipe_round_quota_precondition_passthrough_exit_75(self):
        import subprocess as sp
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        snipe_sh = os.path.join(repo_root, "scripts", "snipe.sh")
        with tempfile.TemporaryDirectory() as tmpdir:
            fx = self._make_ka(tmpdir, {"runtimes": []}, balance="100.00 compute units", create_outcome="quota")
            proc = sp.run(["bash", snipe_sh, "--slot", "pro-slot-01"], capture_output=True, text=True,
                          env=fx["env"], timeout=60)
            self.assertEqual(proc.returncode, 75, proc.stderr + proc.stdout)
            task = json.loads(pathlib.Path(tmpdir, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task["status"], "quota_capped")
            self.assertIn("QUOTA_CAPPED",
                          pathlib.Path(tmpdir, "logs", "sniper_pro-slot-01.log").read_text(encoding="utf-8"))


class DualModelHardeningRegressionTest(unittest.TestCase):
    """Red-team audit P0-1/P0-2/P1-1/P1-2/P2-1 regressions for the dual-Basalt G4 stack."""

    @staticmethod
    def _load_bootstrap_mod():
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "kestrel_dual_bootstrap",
            os.path.join(_REPO_ROOT, "scripts", "bootstrap_qwen4_g4_basalt_dual.py"),
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def _check_hf_venv_bootstrap(self, uv):
        import subprocess as sp

        mod = self._load_bootstrap_mod()
        with tempfile.TemporaryDirectory() as tmp:
            venv = pathlib.Path(tmp, "hf-venv")
            python, cli = venv / "bin/python", venv / "bin/hf"
            python.parent.mkdir(parents=True)
            stale = venv / "partial"
            stale.touch()
            if uv:
                python.symlink_to(venv / "missing-python")  # A broken interpreter is unusable.
            create = ([uv, "venv", "--clear", str(venv)] if uv else
                      [sys.executable, "-m", "venv", str(venv)])
            install = ([uv, "pip", "install", "--python", str(python),
                        "huggingface_hub", "hf_transfer"] if uv else
                       [str(python), "-m", "pip", "install", "--disable-pip-version-check",
                        "huggingface_hub", "hf_transfer"])
            check = [str(python), "-c", "import huggingface_hub, hf_transfer"]
            env = dict(os.environ)
            installed = False

            def fake_subprocess(args, **kwargs):
                nonlocal installed
                self.assertEqual(kwargs["env"], env)
                if uv and args[:3] == [sys.executable, "-m", "venv"]:
                    return sp.CompletedProcess(args=args, returncode=1, stdout=b"",
                                               stderr=b"ensurepip is not available")
                if args == create:
                    python.parent.mkdir(parents=True, exist_ok=True)
                    python.touch()
                    python.chmod(0o755)
                elif args == install:
                    cli.touch()
                    cli.chmod(0o755)
                    installed = True
                elif args == check:
                    return sp.CompletedProcess(
                        args=args, returncode=int(not installed), stdout=b"",
                        stderr=b"" if installed else b"ModuleNotFoundError: huggingface_hub",
                    )
                else:
                    self.fail(f"unexpected bootstrap command: {args}")
                return sp.CompletedProcess(args=args, returncode=0, stdout=b"", stderr=b"")

            with (
                mock.patch.object(mod, "HF_VENV", venv),
                mock.patch.object(mod.shutil, "which", return_value=uv) as which,
                mock.patch.object(mod.subprocess, "run", side_effect=fake_subprocess) as proc,
            ):
                self.assertEqual(mod.ensure_hf(env), cli)
                self.assertEqual([call.args[0] for call in proc.call_args_list],
                                 [create, check, install])
                self.assertFalse(stale.exists(), "partial venv must be cleared before creation")
                which.assert_called_once_with("uv")
                self.assertTrue(os.access(python, os.X_OK))
                self.assertTrue(os.access(cli, os.X_OK))
                installed = False  # Import failure must trigger repair even with an existing CLI.
                proc.reset_mock()
                self.assertEqual(mod.ensure_hf(env), cli)
                self.assertEqual([call.args[0] for call in proc.call_args_list], [check, install])
                proc.reset_mock()
                self.assertEqual(mod.ensure_hf(env), cli)
                proc.assert_called_once_with(check, stdout=sp.DEVNULL, stderr=sp.DEVNULL, env=env)
                self.assertEqual(which.call_args_list, [mock.call("uv")] * 3)

    def test_ensure_hf_prefers_uv_without_ensurepip_and_is_idempotent(self):
        self._check_hf_venv_bootstrap(uv="/tools/uv")

    def test_ensure_hf_falls_back_to_venv_and_pip(self):
        self._check_hf_venv_bootstrap(uv=None)

    # ---------------- P0-1: setsid descendants survive same-spec --force retire ----------------

    def test_p01_is_preserved_server_pid_walks_ppid_ancestors(self):
        import subprocess as sp
        import time

        import llama_server_hook

        cut_body = llama_server_hook._REMOTE_DIRECT_CUTOVER_BODY
        defs = (
            "import os\ndef _is_preserved_server_pid("
            + cut_body.split("\ndef retire_legacy_llama_swap(", 1)[0].split("\ndef _is_preserved_server_pid(", 1)[1]
        )
        ns: dict[str, object] = {}
        exec(defs, ns)
        pres_fn = ns["_is_preserved_server_pid"]

        with tempfile.TemporaryDirectory() as tmp:
            fixture_targets: list[object] = []
            self.addCleanup(_terminate_test_procs, fixture_targets, [tmp])
            pidf = os.path.join(tmp, "engine.pid")
            # wrapper W in its own session; engine E = setsid child (fresh pgid, ppid = W)
            wrapper = sp.Popen(
                ["/bin/bash", "-c", f'setsid sleep 20 & echo $! > {pidf!r}; wait'],
                start_new_session=True,
            )
            fixture_targets.append(wrapper)
            e_pid = 0
            for _ in range(60):
                if os.path.isfile(pidf):
                    e_pid = int(pathlib.Path(pidf).read_text(encoding="utf-8").strip())
                    break
                time.sleep(0.05)
            self.assertGreater(e_pid, 1)
            fixture_targets.append(e_pid)
            w_pid = wrapper.pid
            # old rule (pid or pgid match) failed E: setsid gave it a fresh pgid
            self.assertNotEqual(os.getpgid(e_pid), os.getpgid(w_pid))
            self.assertTrue(pres_fn(e_pid, w_pid, os.getpgid(w_pid)))
            self.assertTrue(pres_fn(w_pid, w_pid, os.getpgid(w_pid)))
            # unrelated setsid session reparented to init is NOT preserved
            orphan = sp.Popen(["setsid", "sleep", "20"], start_new_session=True)
            fixture_targets.append(orphan)
            self.assertFalse(pres_fn(orphan.pid, w_pid, os.getpgid(w_pid)))
            # preserve_spid<=0 disables preservation entirely
            self.assertFalse(pres_fn(e_pid, 0, 0))

    def test_p01_same_spec_force_keeps_setsid_engine_and_kills_orphans(self):
        import shutil
        import socket
        import subprocess as sp
        import threading
        import time
        import urllib.request

        import llama_server_hook

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("bin", "accounts/primary_pro/.config/colab-cli", "want", "bound", "state/tasks", "remote/direct", "remote/swap"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            shutil.copytree(os.path.join(_REPO_ROOT, "bin"), os.path.join(tmp, "repo_bin"), dirs_exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text(
                json.dumps({
                    "token": "mock-access-token-dual",
                    "refresh_token": "1//mock-refresh",
                    "token_uri": "https://oauth2.googleapis.com/token",
                    "client_id": "mock-client.apps.googleusercontent.com",
                    "client_secret": "mock-secret",
                    "scopes": ["https://www.googleapis.com/auth/colaboratory"],
                    "expiry": "2035-01-01T00:00:00Z",
                }),
                encoding="utf-8",
            )

            def _free_port() -> int:
                with socket.socket() as s:
                    s.bind(("127.0.0.1", 0))
                    return int(s.getsockname()[1])

            l_port = _free_port()
            l_port2 = _free_port()
            r_listen = _free_port()
            r_listen2 = _free_port()
            o_port = _free_port()

            pathlib.Path(tmp, "bin/fake_engine.py").write_text(
                "import http.server, sys\n"
                "port = int(sys.argv[1])\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def log_message(self, *a): pass\n"
                "    def do_GET(self):\n"
                "        b = b'{\"loaded\": true}'\n"
                "        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
                "s = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)\n"
                "s.allow_reuse_address = True\n"
                "s.serve_forever()\n",
                encoding="utf-8",
            )
            pathlib.Path(tmp, "bin/fake_tunnel.py").write_text(
                "import http.server, os, pathlib, sys, threading, urllib.request\n"
                "ports = [int(x) for x in sys.argv[1:5]]\n"
                "pidf = sys.argv[5]\n"
                "pathlib.Path(pidf).write_text(str(os.getpid()))\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def log_message(self, *a): pass\n"
                "    def do_GET(self):\n"
                "        with urllib.request.urlopen(f'http://127.0.0.1:{sys.argv[0] and self.server.rport}{self.path}', timeout=3) as r:\n"
                "            b = r.read(); self.send_response(r.status); self.end_headers(); self.wfile.write(b)\n"
                "servers = []\n"
                "for lp, rp in ((ports[0], ports[1]), (ports[2], ports[3])):\n"
                "    s = http.server.ThreadingHTTPServer(('127.0.0.1', lp), H)\n"
                "    s.allow_reuse_address = True\n"
                "    s.rport = rp\n"
                "    servers.append(s)\n"
                "    threading.Thread(target=s.serve_forever, daemon=True).start()\n"
                "threading.Event().wait()\n",
                encoding="utf-8",
            )
            pathlib.Path(tmp, "bin/basalt").write_text(
                '#!/bin/bash\n'
                'PIDF="${2:-/dev/null}"\n'
                'echo $$ > "$PIDF"\n'
                'DIR="$(dirname "$0")"\n'
                'python3 "$DIR/fake_engine.py" "$1" &\n'
                'wait\n',
                encoding="utf-8",
            )
            os.chmod(os.path.join(tmp, "bin/basalt"), 0o755)
            pathlib.Path(tmp, "bin/dual_wrap.sh").write_text(
                '#!/bin/bash\n'
                'HPORT="$1"\n'
                'PIDF="$2"\n'
                'EPORT="$3"\n'
                'setsid "$(dirname "$0")/basalt" "$HPORT" "$PIDF" &\n'
                'setsid "$(dirname "$0")/basalt" "$EPORT" /dev/null &\n'
                'wait\n',
                encoding="utf-8",
            )
            os.chmod(os.path.join(tmp, "bin/dual_wrap.sh"), 0o755)

            engine_pid_f = os.path.join(tmp, "remote/direct/engine.pid")
            child_pid_f = os.path.join(tmp, "tunnel_child.pid")
            ex = json.loads(pathlib.Path(_REPO_ROOT, "profiles.example.json").read_text(encoding="utf-8"))
            profs = {
                "default": "keepalive-only",
                "default_account": "primary_pro",
                "default_spec": "g4",
                "port_pool": [l_port],
                "accounts": {"primary_pro": {"tier": "Ultra", "slot_prefix": "ultra-slot", "slot": "ultra-slot-01", "quota_project": "proj-dual"}},
                "hardware_catalog": ex["hardware_catalog"],
                "profiles": {
                    "keepalive-only": {"name": "KA", "gpu": "G4", "deploy_script": ""},
                    "dual-same": {
                        "name": "Dual Same",
                        "gpu": "G4",
                        "shape": "SHAPE_STANDARD",
                        "local_port": l_port,
                        "extra_local_ports": [l_port2],
                        "deploy_script": "examples/llama_server_hook.py",
                        "compatible_specs": ["g4"],
                        "llama_server": {
                            "model_id": "dual-m1",
                            "work_dir": os.path.join(tmp, "remote/direct"),
                            "legacy_swap_dir": os.path.join(tmp, "remote/swap"),
                            "listen_port": r_listen,
                            "extra_listen_ports": [r_listen2],
                            "check_endpoint": "/health",
                            "startup_timeout_sec": 30,
                            "cmd": f"/bin/bash {tmp}/bin/dual_wrap.sh ${{PORT}} {engine_pid_f} {r_listen2}",
                            "tunnel_cmd": f"{sys.executable} {tmp}/bin/fake_tunnel.py {{local_port}} {r_listen} {l_port2} {r_listen2} {child_pid_f}",
                        },
                    },
                },
            }
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps(profs), encoding="utf-8")
            pathlib.Path(tmp, "want/ultra-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound/ultra-slot-01").write_text("runtimes/rt-dual-1\n", encoding="utf-8")
            pathlib.Path(tmp, "state/tasks/ultra-slot-01.json").write_text(
                json.dumps({"slot": "ultra-slot-01", "account": "primary_pro", "spec_id": "g4", "spec_label": "G4", "deploy_mode": "keepalive_only", "local_port": 0, "status": "online", "profile_id": "keepalive-only", "runtime_name": "runtimes/rt-dual-1"}),
                encoding="utf-8",
            )
            os.symlink(os.path.join(_REPO_ROOT, "examples"), os.path.join(tmp, "examples"))

            # local MCP stand-in executing the embedded cutover code in-process children
            import http.server

            class _McpHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *a):
                    return

                def do_POST(self):
                    n = int(self.headers.get("Content-Length") or "0")
                    req = json.loads(self.rfile.read(n).decode("utf-8"))
                    method = req.get("method")
                    if method == "notifications/initialized":
                        self.send_response(202)
                        self.end_headers()
                        return
                    if method == "initialize":
                        res = {"protocolVersion": "2025-03-26", "capabilities": {}}
                    else:
                        p = req.get("params") or {}
                        tname = str(p.get("name") or "")
                        targs = dict(p.get("arguments") or {})
                        if tname == "list_sessions":
                            res = {"structuredContent": {"sessions": []}}
                        elif tname == "create_session":
                            res = {"structuredContent": {"name": f"{targs.get('parent')}/sessions/{targs.get('sessionId') or 's1'}"}}
                        elif tname == "execute_code":
                            cp = sp.run(
                                [sys.executable, "-c", str(targs.get("code") or "")],
                                env=dict(os.environ, KESTREL_VRAM_RELEASE_GRACE_SEC="1.0"),
                                capture_output=True,
                                text=True,
                                timeout=30,
                            )
                            res = {
                                "isError": cp.returncode != 0,
                                "structuredContent": {"stdout": cp.stdout, "stderr": cp.stderr},
                            }
                        else:
                            res = {"structuredContent": {}}
                    body = f"data: {json.dumps({'jsonrpc': '2.0', 'id': req.get('id', 1), 'result': res})}\n\n".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _McpHandler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            mcp_port = int(srv.server_address[1])

            env = dict(
                os.environ,
                KESTREL_HOME=tmp,
                COLAB_MCP_URL=f"http://127.0.0.1:{mcp_port}/mcp",
                KESTREL_VRAM_RELEASE_GRACE_SEC="1.0",
            )
            hs = os.path.join(_REPO_ROOT, "scripts", "hot_swap.py")
            hook = os.path.join(_REPO_ROOT, "examples", "llama_server_hook.py")

            def _run_hs(force: bool) -> int:
                cmd = [sys.executable, hs, "--slot", "ultra-slot-01", "--profile", "dual-same", "--ka-dir", tmp]
                if force:
                    cmd.append("--force")
                r = sp.run(cmd, env=env, capture_output=True, text=True, timeout=90)
                self.assertEqual(r.returncode, 0, r.stderr + "\n" + r.stdout)
                return r.returncode

            def _pid_alive(pid: int) -> bool:
                try:
                    os.kill(pid, 0)
                    return True
                except OSError:
                    return False

            fixture_targets: list[object] = []
            self.addCleanup(_terminate_test_procs, fixture_targets, [tmp])

            def _record_aux_pids() -> None:
                for pf in (os.path.join(tmp, "remote/direct/tunnel.pid"), child_pid_f):
                    if os.path.isfile(pf):
                        fixture_targets.append(int(pathlib.Path(pf).read_text(encoding="utf-8").split()[0]))

            _run_hs(False)
            wrapper_pid = int(pathlib.Path(tmp, "remote/direct/server.pid").read_text(encoding="utf-8").split()[0])
            engine_pid = int(pathlib.Path(engine_pid_f).read_text(encoding="utf-8").strip())
            fixture_targets.extend([wrapper_pid, engine_pid])
            _record_aux_pids()
            self.assertGreater(wrapper_pid, 1)
            self.assertGreater(engine_pid, 1)
            self.assertNotEqual(os.getpgid(engine_pid), os.getpgid(wrapper_pid), "fixture must reproduce the setsid pgid split")
            with urllib.request.urlopen(f"http://127.0.0.1:{l_port}/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["loaded"])
            with urllib.request.urlopen(f"http://127.0.0.1:{l_port2}/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)

            # orphan basalt from a dead wrapper generation: reparented to init, matches legacy scan
            orphan_p = sp.Popen(["setsid", "/bin/bash", "-c", f'"{tmp}/bin/basalt" {o_port} "{tmp}/orphan.pid" & exit 0'])
            orphan_p.wait(timeout=10)
            orphan_pid = 0
            for _ in range(60):
                if os.path.isfile(os.path.join(tmp, "orphan.pid")):
                    orphan_pid = int(pathlib.Path(tmp, "orphan.pid").read_text(encoding="utf-8").strip())
                    if orphan_pid > 1 and pathlib.Path(f"/proc/{orphan_pid}/stat").is_file():
                        st = pathlib.Path(f"/proc/{orphan_pid}/stat").read_text(encoding="utf-8")
                        ppid = int(st[st.rfind(")") + 2 :].split()[1])
                        if ppid <= 1:
                            break
                time.sleep(0.05)
            fixture_targets.append(orphan_pid)
            self.assertGreater(orphan_pid, 1)
            self.assertTrue(_pid_alive(orphan_pid), "orphan basalt must be alive before the force reload")

            _run_hs(True)
            _record_aux_pids()

            # P0-1 core: the preserved wrapper AND its setsid'd engine survive the force retire
            self.assertTrue(_pid_alive(wrapper_pid), "wrapper must survive same-spec --force")
            self.assertTrue(_pid_alive(engine_pid), "setsid engine child of the preserved wrapper must NOT be retired (pgid split regression)")
            self.assertEqual(
                int(pathlib.Path(tmp, "remote/direct/server.pid").read_text(encoding="utf-8").split()[0]),
                wrapper_pid,
                "same-spec force must keep server.pid",
            )
            self.assertFalse(_pid_alive(orphan_pid), "orphan basalt outside the preserved tree must still be retired")
            with urllib.request.urlopen(f"http://127.0.0.1:{l_port}/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
            with urllib.request.urlopen(f"http://127.0.0.1:{l_port2}/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
            task = json.loads(pathlib.Path(tmp, "state/tasks/ultra-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task["status"], "online")
            self.assertEqual(task.get("extra_local_ports"), [l_port2])
            _ = llama_server_hook

    # ---------------- P0-2: deferred-health timeout + multi-port host health gate ----------------

    def test_p02_deferred_health_timeout_defaults_and_multiport_gate(self):
        import http.server
        import threading

        import hot_swap

        # timeout resolution
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("KESTREL_SWAP_HEALTH_TIMEOUT", None)
            self.assertEqual(hot_swap._resolve_swap_health_timeout({"llama_server": {"deferred_health": True, "startup_timeout_sec": 240}}), 1200.0)
            self.assertEqual(hot_swap._resolve_swap_health_timeout({"llama_server": {"deferred_health": True, "health_timeout_sec": 1800}}), 1800.0)
            self.assertEqual(hot_swap._resolve_swap_health_timeout({"deferred_health": True}), 1200.0)
            self.assertEqual(hot_swap._resolve_swap_health_timeout({"llama_server": {"deferred_health": False}}), 15.0)
            self.assertEqual(hot_swap._resolve_swap_health_timeout({}), 15.0)
        with mock.patch.dict(os.environ, {"KESTREL_SWAP_HEALTH_TIMEOUT": "30"}):
            self.assertEqual(hot_swap._resolve_swap_health_timeout({"llama_server": {"deferred_health": True}}), 30.0)
            self.assertEqual(hot_swap._resolve_swap_health_timeout({}), 30.0)

        # multi-port host gate: main + extra must BOTH be 200 (loaded-aware)
        state = {"main": (200, b'{"loaded": true}'), "extra": (200, b'{"loaded": true}')}

        class _H(http.server.BaseHTTPRequestHandler):
            which = "main"

            def log_message(self, *a):
                return

            def do_GET(self):
                code, body = state[self.which]
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _H2(_H):
            which = "extra"

        srv1 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H2)
        for s in (srv1, srv2):
            threading.Thread(target=s.serve_forever, daemon=True).start()
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
        p1 = int(srv1.server_address[1])
        p2 = int(srv2.server_address[1])
        prof = {"extra_local_ports": [p2]}
        with mock.patch.dict(os.environ, {"KESTREL_SWAP_HEALTH_TIMEOUT": "1.2"}):
            self.assertTrue(hot_swap._wait_local_health(p1, prof))
            state["extra"] = (503, b"")
            self.assertFalse(hot_swap._wait_local_health(p1, prof), "extra port 503 must block commit")
            state["extra"] = (200, b'{"loaded": false}')
            self.assertFalse(hot_swap._wait_local_health(p1, prof), "loaded:false must block commit")
            state["extra"] = (200, b"")
            self.assertTrue(hot_swap._wait_local_health(p1, prof), "bodyless 200 stays compatible")
            state["main"] = (503, b"")
            state["extra"] = (200, b"")
            self.assertFalse(hot_swap._wait_local_health(p1, prof), "main port 503 must block commit")
            state["main"] = (200, b'{"loaded": true}')
            # single-port profiles keep working (no extra_local_ports)
            self.assertTrue(hot_swap._wait_local_health(p1, {}))

    # ---------------- P0-2 + P1-1: keepalive watchdog 200-only, 503 grace, multi-port ----------------

    def test_p02_keepalive_watchdog_503_grace_and_extra_ports(self):
        import http.server
        import subprocess as sp
        import threading

        state = {"extra": 200}

        class _Main(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_GET(self):
                b = b'{"loaded": true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        class _Extra(_Main):
            def do_GET(self):
                code = state["extra"]
                b = b"" if code != 200 else b'{"loaded": true}'
                self.send_response(code)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        srv1 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Main)
        srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Extra)
        for s in (srv1, srv2):
            threading.Thread(target=s.serve_forever, daemon=True).start()
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
        p1 = int(srv1.server_address[1])
        p2 = int(srv2.server_address[1])

        ka_source = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        watchdog_fns = "resolve_slot_tunnel_target(){" + ka_source.split("resolve_slot_tunnel_target(){", 1)[1].split("\nprobe_exec(){", 1)[0]

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = pathlib.Path(tmp, "state", "pro-slot-01")
            state_dir.mkdir(parents=True)
            pathlib.Path(tmp, "state", "tasks").mkdir()
            pathlib.Path(tmp, "state/tasks/pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "profile_id": "slot-probe", "status": "online", "deploy_mode": "deploy", "local_port": p1, "extra_local_ports": [p2]}),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps({"profiles": {"slot-probe": {"llama_server": {"check_endpoint": "/health"}}}}),
                encoding="utf-8",
            )
            fails = state_dir / "tunnel-fails"
            loading = state_dir / "tunnel-loading-since"

            def run_watchdog(env_extra: dict | None = None) -> str:
                script = (
                    watchdog_fns
                    + '\n_slot_swap_active(){ return 1; }\n_clear_stale_swap_markers(){ :; }\nlog(){ :; }\ntrigger_slot_tunnel_self_heal(){ echo heal; }\n'
                    + 'KA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; check_slot_tunnel_watchdog\n'
                )
                r = sp.run(["bash", "-c", script, "watchdog", tmp], capture_output=True, text=True, timeout=10,
                           env=dict(os.environ, **(env_extra or {})))
                self.assertEqual(r.returncode, 0, r.stderr)
                return r.stdout.strip()

            # all-200: clears failures and grace state
            fails.write_text("1\n", encoding="utf-8")
            state["extra"] = 200
            self.assertEqual(run_watchdog(), "")
            self.assertFalse(fails.exists())
            self.assertFalse(loading.exists())

            # first 503: opens grace window, does NOT clear tunnel-fails, no heal
            fails.write_text("1\n", encoding="utf-8")
            state["extra"] = 503
            self.assertEqual(run_watchdog(), "")
            self.assertTrue(fails.exists())
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "1")
            self.assertTrue(loading.exists())

            # 503 within grace: tolerated, counter untouched
            self.assertEqual(run_watchdog(), "")
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "1")

            # stuck 503 past grace: strikes and heals at threshold. The expired
            # strike KEEPS the stamp (S2-R1) so the next still-loading probe
            # keeps advancing the counter instead of re-arming a fresh window;
            # the stubbed heal does not clear it (the real self-heal does).
            stale_p02 = str(int(__import__("time").time()) - 4096)
            loading.write_text(stale_p02 + "\n", encoding="utf-8")
            out = run_watchdog({"KESTREL_TUNNEL_LOADING_GRACE_SEC": "600"})
            self.assertEqual(out, "heal")
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "2")
            self.assertTrue(loading.exists())
            self.assertEqual(loading.read_text(encoding="utf-8").strip(), stale_p02)

            # hard failure on the extra port strikes immediately (no grace for non-503)
            fails.write_text("1\n", encoding="utf-8")
            state["extra"] = 404
            out = run_watchdog()
            self.assertEqual(out, "heal")
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "2")

    # ---------------- P1-1: dual wrapper single-side restart + exit codes ----------------

    def _write_fake_dual_stack(self, tmp: str, m1_die_after: str = "0", m2_never_healthy: bool = False) -> None:
        bin_d = pathlib.Path(tmp, "bin")
        bin_d.mkdir(parents=True, exist_ok=True)
        pathlib.Path(tmp, "engine_srv.py").write_text(
            "import http.server, os, sys, threading, time\n"
            "port = int(sys.argv[1])\n"
            "die_after = float(os.environ.get('ENGINE_DIE_AFTER', '0') or 0)\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            "        b = b'{\"loaded\": true}'\n"
            "        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
            "s = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)\n"
            "s.allow_reuse_address = True\n"
            "if die_after > 0:\n"
            "    threading.Thread(target=lambda: (time.sleep(die_after), os._exit(0)), daemon=True).start()\n"
            "s.serve_forever()\n",
            encoding="utf-8",
        )
        engine_py = os.path.join(tmp, "engine_srv.py")
        for side, die_after in (("m1", m1_die_after), ("m2", "0")):
            body = (
                "#!/bin/bash\n"
                'PORT=""\n'
                'prev=""\n'
                'for a in "$@"; do if [ "$prev" = "--port" ]; then PORT="$a"; fi; prev="$a"; done\n'
                f'echo $$ > "$ENGINE_PID_DIR/{side}.pid"\n'
                f"sleep 300 &\n"
                f'echo $! > "$ENGINE_PID_DIR/{side}.sidecar"\n'
                f'export ENGINE_DIE_AFTER="${{DUAL_TEST_{side.upper()}_DIE_AFTER:-{die_after}}}"\n'
                f'exec python3 {engine_py!r} "$PORT"\n'
            )
            if side == "m2" and m2_never_healthy:
                body = '#!/bin/bash\nsleep 60\n'
            p = bin_d / f"{side}bin"
            p.write_text(body, encoding="utf-8")
            os.chmod(p, 0o755)

    def test_p11_dual_wrapper_single_side_restart_and_exit_codes(self):
        import socket
        import subprocess as sp
        import threading
        import time
        import urllib.request

        mod = self._load_bootstrap_mod()
        wrapper_path = os.path.join(tempfile.gettempdir(), f"dual_wrapper_p11_{os.getpid()}.sh")
        pathlib.Path(wrapper_path).write_text(mod.DUAL_WRAPPER, encoding="utf-8")
        self.addCleanup(lambda: pathlib.Path(wrapper_path).unlink(missing_ok=True))
        fixture_targets: list[object] = []
        fixture_markers: list[str] = []
        self.addCleanup(_terminate_test_procs, fixture_targets, fixture_markers)

        def _free_pair() -> tuple[int, int]:
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                p = int(s.getsockname()[1])
            with socket.socket() as s:
                s.bind(("127.0.0.1", p + 1))
                return p, p + 1

        def _start_wrapper(tmp: str, m1_port: int, env_extra: dict) -> tuple[sp.Popen, list]:
            lines: list[str] = []
            env = dict(
                os.environ,
                DUAL_M1_BIN=os.path.join(tmp, "bin/m1bin"),
                DUAL_M2_BIN=os.path.join(tmp, "bin/m2bin"),
                DUAL_LOG_DIR=os.path.join(tmp, "logs"),
                DUAL_CONV_DIR=os.path.join(tmp, "conv"),
                DUAL_HEALTH_TIMEOUT_M1="15",
                DUAL_HEALTH_TIMEOUT_M2="15",
                DUAL_HEALTH_POLL_SEC="1",
                DUAL_SIDE_RESTART_BACKOFF="1",
                DUAL_SIDE_RESTART_MAX="3",
                DUAL_SIDE_RESTART_WINDOW="600",
                ENGINE_PID_DIR=os.path.join(tmp, "pids"),
            )
            env.update(env_extra)
            os.makedirs(env["ENGINE_PID_DIR"], exist_ok=True)
            proc = sp.Popen(["bash", wrapper_path, str(m1_port)], env=env, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)

            def _reader() -> None:
                assert proc.stdout is not None
                for ln in proc.stdout:
                    lines.append(ln.rstrip("\n"))

            t = threading.Thread(target=_reader, daemon=True)
            t.start()
            return proc, lines

        def _wait_line(lines: list, prefix: str, proc: sp.Popen, timeout: float = 40.0) -> bool:
            dl = time.monotonic() + timeout
            while time.monotonic() < dl:
                if any(prefix in ln for ln in lines):
                    return True
                if proc.poll() is not None:
                    return any(prefix in ln for ln in lines)
                time.sleep(0.1)
            return False

        def _read_pid(tmp: str, name: str) -> int:
            return int(pathlib.Path(tmp, "pids", name).read_text(encoding="utf-8").strip())

        def _alive(pid: int) -> bool:
            try:
                os.kill(pid, 0)
                return True
            except OSError:
                return False

        # Scenario A: healthy both sides; killing M2 restarts ONLY M2 in place; SIGTERM exits 0
        with tempfile.TemporaryDirectory() as tmp:
            self._write_fake_dual_stack(tmp)
            fixture_markers.append(tmp)
            m1_port, m2_port = _free_pair()
            proc, lines = _start_wrapper(tmp, m1_port, {})
            fixture_targets.append(proc)
            self.assertTrue(_wait_line(lines, "DUAL_BOTH_READY", proc), "\n".join(lines))
            m1_pid, m2_pid = _read_pid(tmp, "m1.pid"), _read_pid(tmp, "m2.pid")
            m2_sidecar = _read_pid(tmp, "m2.sidecar")
            with urllib.request.urlopen(f"http://127.0.0.1:{m1_port}/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
            os.kill(m2_pid, 9)
            self.assertTrue(_wait_line(lines, "DUAL_SIDE_RESTARTED side=model2", proc), "\n".join(lines))
            time.sleep(0.5)
            self.assertTrue(_alive(m1_pid), "healthy M1 must not be touched by an M2 failure")
            self.assertEqual(_read_pid(tmp, "m1.pid"), m1_pid)
            new_m2_pid = _read_pid(tmp, "m2.pid")
            self.assertNotEqual(new_m2_pid, m2_pid)
            self.assertTrue(_alive(new_m2_pid))
            self.assertFalse(_alive(m2_sidecar), "dead M2 engine's reparented sidecar must be purged")
            proc.send_signal(15)
            rc = proc.wait(timeout=20)
            self.assertEqual(rc, 0, "SIGTERM must exit 0 after tearing both trees down")
            joined = "\n".join(lines)
            self.assertIn("DUAL_SHUTDOWN_DONE rc=0", joined)
            self.assertFalse(_alive(m1_pid))
            self.assertFalse(_alive(new_m2_pid))

        # Scenario B: M2 startup health timeout -> shutdown with exit 1, M1 not left running
        with tempfile.TemporaryDirectory() as tmp:
            self._write_fake_dual_stack(tmp, m2_never_healthy=True)
            fixture_markers.append(tmp)
            m1_port, _m2_port = _free_pair()
            env_extra = {"DUAL_HEALTH_TIMEOUT_M2": "2"}
            proc, lines = _start_wrapper(tmp, m1_port, env_extra)
            fixture_targets.append(proc)
            rc = proc.wait(timeout=40)
            joined = "\n".join(lines)
            self.assertEqual(rc, 1, "startup health timeout must exit 1, not mask as clean stop")
            self.assertIn("DUAL_HEALTH_TIMEOUT model2", joined)
            self.assertIn("DUAL_SHUTDOWN_DONE rc=1", joined)
            m1_pid = _read_pid(tmp, "m1.pid")
            time.sleep(0.3)
            self.assertFalse(_alive(m1_pid), "M1 tree must be torn down when M2 never becomes healthy")

        # Scenario C: M1 flapping dies 4x -> restart budget (3 per window) exhausted -> exit 1
        with tempfile.TemporaryDirectory() as tmp:
            self._write_fake_dual_stack(tmp, m1_die_after="2")
            fixture_markers.append(tmp)
            m1_port, m2_port = _free_pair()
            proc, lines = _start_wrapper(tmp, m1_port, {"DUAL_TEST_M1_DIE_AFTER": "2"})
            fixture_targets.append(proc)
            self.assertTrue(_wait_line(lines, "DUAL_SIDE_RESTART_BUDGET_EXHAUSTED side=model1", proc, timeout=90.0), "\n".join(lines))
            rc = proc.wait(timeout=20)
            joined = "\n".join(lines)
            self.assertEqual(rc, 1)
            self.assertIn("DUAL_SHUTDOWN_DONE rc=1", joined)
            self.assertEqual(joined.count("DUAL_SIDE_RESTARTED side=model1"), 3, "exactly SIDE_RESTART_MAX in-place restarts before giving up")
            m2_pid = _read_pid(tmp, "m2.pid")
            time.sleep(0.3)
            self.assertFalse(_alive(m2_pid), "final shutdown must take M2 down with exit 1")
            _ = m2_port

    # ---------------- P1-2: disk_guard real free + LRU conv-cache eviction ----------------

    def test_p12_disk_guard_real_free_lru_eviction_and_engine_guard(self):
        import contextlib
        import io
        import time
        import types

        GIB = 1024 ** 3
        mod = self._load_bootstrap_mod()

        def _mk(tmp: str):
            content = pathlib.Path(tmp)
            out_d = content / "basalt-out"
            conv_d = content / "basalt-conv"
            models_d = content / "models"
            out_d.mkdir(parents=True, exist_ok=True)
            conv_d.mkdir(parents=True, exist_ok=True)
            models_d.mkdir(parents=True, exist_ok=True)
            mod.CONTENT = content
            mod.OUT = out_d
            mod.CONV_DIR = conv_d
            mod.ARTIFACTS = {"ple.bin": (55 * GIB, "d1")}
            mod.PUBLIC_MODELS = {}
            mod.V090_ARCHIVE = ("v.tar.gz", (2, "d2"))
            mod.OLD_MODELS = ("qwen4-fp8-pi",)
            obsolete = models_d / "qwen4-fp8-pi"
            obsolete.mkdir()
            (obsolete / "weights.bin").write_bytes(b"x" * 10)
            now = time.time()
            for name, size, age in (("old.bin", 20 * GIB, 300), ("mid.bin", 25 * GIB, 200), ("new.bin", 30 * GIB, 100)):
                fp = conv_d / name
                with fp.open("wb") as fh:
                    fh.truncate(size)
                os.utime(fp, (now - age, now - age))
            return content, conv_d

        # required = max(10 GiB floor, pending 55 GiB + 2 B + 5 GiB headroom) ~= 60 GiB.
        # Real free starts at 20 GiB; conv cache (75 GiB) is only spendable by DELETING it.
        # Old logic counted free + conv_cache = 95 GiB and waved the download through.
        def _make_disk_usage(conv_d: pathlib.Path, base_free: int, total_conv: int):
            import types

            def _du(_path):
                conv_now = 0
                stack = [os.fspath(conv_d)]
                while stack:
                    cur = stack.pop()
                    try:
                        with os.scandir(cur) as entries:
                            for entry in entries:
                                try:
                                    if entry.is_symlink():
                                        continue
                                    if entry.is_file(follow_symlinks=False):
                                        conv_now += entry.stat(follow_symlinks=False).st_size
                                    elif entry.is_dir(follow_symlinks=False):
                                        stack.append(entry.path)
                                except OSError:
                                    continue
                    except OSError:
                        continue
                free = base_free + (total_conv - conv_now)
                return types.SimpleNamespace(free=free, total=free, used=0)

            return _du

        with tempfile.TemporaryDirectory() as tmp:
            content, conv_d = _mk(tmp)
            buf = io.StringIO()
            with (
                mock.patch.object(mod.shutil, "disk_usage", _make_disk_usage(conv_d, 20 * GIB, 75 * GIB)),
                mock.patch.object(mod, "_proc_cmdlines", lambda: iter(())),
                contextlib.redirect_stdout(buf),
            ):
                mod.disk_guard()
            out = buf.getvalue()
            self.assertIn("DISK_REMOVE_OBSOLETE qwen4-fp8-pi", out)
            self.assertIn("DISK_EVICT_CONV_CACHE removed=2", out)
            self.assertFalse((conv_d / "old.bin").exists())
            self.assertFalse((conv_d / "mid.bin").exists())
            self.assertTrue((conv_d / "new.bin").exists(), "LRU must evict oldest-first only")
            self.assertIn("DISK_OK", out)

        # Engine actively holding CONV_DIR: no eviction possible -> hard failure instead of ENOSPC later
        with tempfile.TemporaryDirectory() as tmp:
            content, conv_d = _mk(tmp)
            buf = io.StringIO()
            fake_procs = [(str(os.getpid()), b"basalt\x00serve\x00--conversation-cache-dir\x00" + os.fsencode(conv_d) + b"\x00")]
            with (
                mock.patch.object(mod.shutil, "disk_usage", _make_disk_usage(conv_d, 20 * GIB, 75 * GIB)),
                mock.patch.object(mod, "_proc_cmdlines", lambda: iter(fake_procs)),
                contextlib.redirect_stdout(buf),
            ):
                with self.assertRaises(RuntimeError) as cm:
                    mod.disk_guard()
            self.assertIn("conv-cache held by active engine", str(cm.exception))
            self.assertTrue((conv_d / "old.bin").exists(), "no eviction while the engine holds the cache dir")
            self.assertTrue((conv_d / "mid.bin").exists())
            self.assertTrue((conv_d / "new.bin").exists())

        # All artifacts verified: floor-only requirement (10 GiB), no download headroom
        with tempfile.TemporaryDirectory() as tmp:
            content, conv_d = _mk(tmp)
            buf = io.StringIO()
            with (
                mock.patch.object(mod.shutil, "disk_usage", lambda _p: types.SimpleNamespace(free=11 * GIB, total=11 * GIB, used=0)),
                mock.patch.object(mod, "_proc_cmdlines", lambda: iter(())),
                mock.patch.object(mod, "verified", lambda *_a: True),
                contextlib.redirect_stdout(buf),
            ):
                mod.disk_guard()
            self.assertIn("DISK_OK", buf.getvalue())
            with (
                mock.patch.object(mod.shutil, "disk_usage", lambda _p: types.SimpleNamespace(free=9 * GIB, total=9 * GIB, used=0)),
                mock.patch.object(mod, "_proc_cmdlines", lambda: iter(())),
                mock.patch.object(mod, "verified", lambda *_a: True),
                contextlib.redirect_stdout(buf),
            ):
                with self.assertRaises(RuntimeError):
                    mod.disk_guard()

    # ---------------- P2-1/E2BIG: oversized compat JSON spills to 0600 file, cleaned after hook ----------------

    def test_e2big_compat_profiles_spill_to_file_and_cleanup(self):
        import hot_swap

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("scripts", "accounts/primary_pro/.config/colab-cli", "want", "bound", "state/tasks"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
            with __import__("socket").socket() as s:
                s.bind(("127.0.0.1", 0))
                free_port = int(s.getsockname()[1])
            pathlib.Path(tmp, "want/pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound/pro-slot-01").write_text("runtimes/rt-e2big-1\n", encoding="utf-8")
            pathlib.Path(tmp, "state/tasks/pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "spec_id": "l4", "spec_label": "L4", "deploy_mode": "keepalive_only", "local_port": 0, "status": "online", "profile_id": "keepalive-only", "runtime_name": "runtimes/rt-e2big-1"}),
                encoding="utf-8",
            )
            envdump = pathlib.Path(tmp, "scripts/envdump_hook.py")
            envdump.write_text(
                "#!/usr/bin/env python3\n"
                "KESTREL_SUPPORTS_DEPLOY_PHASES = 1\n"
                "import json, os, pathlib, sys\n"
                "rec = {\n"
                "    'phase': os.environ.get('KESTREL_DEPLOY_PHASE', ''),\n"
                "    'json_env': os.environ.get('KESTREL_COMPATIBLE_PROFILES_JSON', '<unset>'),\n"
                "    'file_env': os.environ.get('KESTREL_COMPATIBLE_PROFILES_FILE', ''),\n"
                "}\n"
                "fp = rec['file_env']\n"
                "if fp:\n"
                "    rec['file_exists'] = os.path.isfile(fp)\n"
                "    rec['file_mode'] = oct(os.stat(fp).st_mode & 0o777) if rec['file_exists'] else ''\n"
                "    rec['file_head'] = pathlib.Path(fp).read_text(encoding='utf-8')[:20] if rec['file_exists'] else ''\n"
                "pathlib.Path(os.environ['KESTREL_ENVDBG_OUT']).write_text(json.dumps(rec), encoding='utf-8')\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            ex = json.loads(pathlib.Path(_REPO_ROOT, "profiles.example.json").read_text(encoding="utf-8"))
            profs = {
                "default": "keepalive-only",
                "default_account": "primary_pro",
                "default_spec": "l4",
                "port_pool": [free_port],
                "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj-e2b"}},
                "hardware_catalog": ex["hardware_catalog"],
                "profiles": {
                    "keepalive-only": {"name": "KA", "gpu": "L4", "deploy_script": ""},
                    "fat-compat": {
                        "name": "Fat Compat",
                        "gpu": "L4",
                        "deploy_script": "scripts/envdump_hook.py",
                        "compatible_specs": ["l4"],
                        "desc": "F" * 130000,
                    },
                    "fat-target": {
                        "name": "Fat Target",
                        "gpu": "L4",
                        "deploy_script": "scripts/envdump_hook.py",
                        "compatible_specs": ["l4"],
                        "skip_local_health_check": True,
                        "llama_server": {"model_id": "e2b-model", "cmd": "true", "min_free_gb": 0},
                    },
                },
            }
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps(profs), encoding="utf-8")
            envdbg = os.path.join(tmp, "envdbg.json")
            with mock.patch.dict(os.environ, {"KESTREL_ENVDBG_OUT": envdbg}):
                rc = hot_swap.main(["--slot", "pro-slot-01", "--profile", "fat-target", "--ka-dir", tmp])
            self.assertEqual(rc, 0)
            rec = json.loads(pathlib.Path(envdbg).read_text(encoding="utf-8"))
            self.assertEqual(rec["phase"], "cutover")
            self.assertEqual(rec["json_env"], "", "oversized compat JSON must not stay in the env (128 KiB cap)")
            self.assertTrue(os.path.basename(rec["file_env"]).startswith(".compat-profiles-"))
            self.assertTrue(rec["file_env"].endswith(".json"))
            self.assertTrue(rec["file_exists"])
            self.assertEqual(rec["file_mode"], "0o600")
            self.assertTrue(rec["file_head"].startswith("{"))
            self.assertIn("fat-compat", rec["file_head"] + json.dumps(json.loads(pathlib.Path(envdbg).read_text(encoding="utf-8")).get("file_head", "")))
            self.assertFalse(os.path.exists(rec["file_env"]), "compat-profiles.json must be cleaned up after the hook exits")
            task = json.loads(pathlib.Path(tmp, "state/tasks/pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task["status"], "online")

    def test_basalt_auto_resolve_release_and_fallback(self):
        import contextlib, io, urllib.error, urllib.request
        mod = self._load_bootstrap_mod()
        orig_archive, orig_url = mod.V090_ARCHIVE, mod.GITHUB_RELEASE_URL
        self.assertEqual(orig_archive[0], "basalt-v0.10.0-linux-x64.tar.gz")
        digest = "a" * 64
        meta = json.dumps({"assets": [
            {"platform": "darwin-arm64", "name": "basalt-v0.11.0-darwin.tar.gz", "size": 10, "sha256": "b" * 64},
            {"platform": "linux-x64", "name": "../bad.tar.gz", "size": 10, "sha256": "c" * 64},
            {"platform": "linux-x64", "name": "basalt-v0.11.0-linux-x64.tar.gz", "size": 12345, "sha256": digest},
        ]}).encode("utf-8")

        class _Resp:
            def __init__(self, url, body=b""):
                self._url, self._body = url, body
            def geturl(self):
                return self._url
            def read(self, size=-1):
                return self._body if size is None or size < 0 else self._body[:size]
            def __enter__(self):
                return self
            def __exit__(self, *_a):
                return False

        def _fake_open(req, timeout=15):
            if req.full_url.endswith("/releases/latest"):
                return _Resp("https://github.com/jesdga95/basalt/releases/tag/v0.11.0")
            if req.full_url.endswith("/v0.11.0/release.json"):
                return _Resp(req.full_url, meta)
            raise AssertionError(req.full_url)

        buf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("KESTREL_BASALT_RELEASE_URL", None)
            os.environ.pop("KESTREL_BASALT_V090_URL", None)
            with mock.patch.object(urllib.request, "urlopen", side_effect=_fake_open), contextlib.redirect_stdout(buf):
                mod.resolve_latest_basalt_release()
        self.assertEqual(mod.V090_ARCHIVE, ("basalt-v0.11.0-linux-x64.tar.gz", (12345, digest)))
        self.assertEqual(mod.GITHUB_RELEASE_URL, "https://github.com/jesdga95/basalt/releases/download/v0.11.0/basalt-v0.11.0-linux-x64.tar.gz")
        self.assertIn("BASALT_RELEASE_RESOLVED tag=v0.11.0 asset=basalt-v0.11.0-linux-x64.tar.gz", buf.getvalue())

        mod.V090_ARCHIVE, mod.GITHUB_RELEASE_URL = orig_archive, orig_url
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("KESTREL_BASALT_RELEASE_URL", None)
            os.environ.pop("KESTREL_BASALT_V090_URL", None)
            with mock.patch.object(urllib.request, "urlopen", side_effect=urllib.error.URLError("down")):
                mod.resolve_latest_basalt_release()
        self.assertEqual(mod.V090_ARCHIVE, orig_archive)
        self.assertEqual(mod.GITHUB_RELEASE_URL, orig_url)

        with mock.patch.dict(os.environ, {"KESTREL_BASALT_RELEASE_URL": "https://mirror/x.tar.gz"}), \
             mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("must not fetch")):
            mod.resolve_latest_basalt_release()

    def test_ensure_v090_runtime_upgrade_vs_refusal(self):
        import io, tarfile
        mod = self._load_bootstrap_mod()
        with tempfile.TemporaryDirectory() as tmp:
            content = pathlib.Path(tmp)
            out_d, v090_d = content / "basalt-out", content / "basalt-v090-runtime"
            out_d.mkdir()
            mod.CONTENT, mod.OUT, mod.V090_DIR = content, out_d, v090_d
            new_digest = "f" * 64
            mod.V090_ARCHIVE = ("basalt-new.tar.gz", (1, new_digest))
            with tarfile.open(out_d / "basalt-new.tar.gz", "w:gz") as tf:
                for rel, data, mode in (
                    ("pkg/bin/basalt", b"new-bin", 0o755),
                    ("pkg/bin/basalt-vision", b"new-vis", 0o755),
                    ("pkg/pyproject.toml", b"[project]\n", 0o644),
                    ("pkg/uv.lock", b"version = 1\n", 0o644),
                ):
                    ti = tarfile.TarInfo(rel)
                    ti.size, ti.mode = len(data), mode
                    tf.addfile(ti, io.BytesIO(data))

            # Unstamped existing directory must be refused.
            v090_d.mkdir()
            with self.assertRaisesRegex(RuntimeError, "without matching verified stamp"):
                mod.ensure_v090_runtime({})

            # Symlinked runtime directory must be refused even if target has a stamp.
            target_d = content / "real-target"
            target_d.mkdir()
            (target_d / ".bootstrap-basalt-dual-v090.json").write_text(json.dumps({"archive_sha256": "e" * 64}))
            v090_d.rmdir()
            v090_d.symlink_to(target_d)
            with self.assertRaisesRegex(RuntimeError, "without matching verified stamp"):
                mod.ensure_v090_runtime({})
            v090_d.unlink()

            # Valid old stamp: stamp write failure leaves old runtime untouched, retry succeeds.
            v090_d.mkdir()
            old_stamp = {"archive_sha256": "e" * 64}
            (v090_d / "bin").mkdir()
            (v090_d / "bin/basalt").write_bytes(b"old-bin")
            (v090_d / ".bootstrap-basalt-dual-v090.json").write_text(json.dumps(old_stamp))
            with mock.patch.object(mod, "atomic_json", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    mod.ensure_v090_runtime({})
            self.assertEqual((v090_d / "bin/basalt").read_bytes(), b"old-bin")
            self.assertEqual(json.loads((v090_d / ".bootstrap-basalt-dual-v090.json").read_text()), old_stamp)
            self.assertFalse(list(content.glob(".basalt-v090-old-*")))
            with mock.patch.object(mod, "serve_environment_ready", return_value=True):
                mod.ensure_v090_runtime({})
            self.assertEqual((v090_d / "bin/basalt").read_bytes(), b"new-bin")
            self.assertEqual(json.loads((v090_d / ".bootstrap-basalt-dual-v090.json").read_text()), {"archive_sha256": new_digest})
            self.assertFalse(list(content.glob(".basalt-v090-old-*")))

    # ---------------- P2-1: llama_swap_hook *_FILE fallback + multi-port stray sweep ----------------

    def test_p21_llama_swap_hook_compat_file_env_fallback(self):
        import llama_swap_hook

        with tempfile.TemporaryDirectory() as tmp:
            fp = os.path.join(tmp, "compat-profiles.json")
            pathlib.Path(fp).write_text(json.dumps({"p-coder": {"name": "Coder"}}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"KESTREL_COMPATIBLE_PROFILES_JSON": "", "KESTREL_COMPATIBLE_PROFILES_FILE": fp}):
                self.assertEqual(llama_swap_hook._load_env_json_dict("KESTREL_COMPATIBLE_PROFILES_JSON"), {"p-coder": {"name": "Coder"}})
            with mock.patch.dict(os.environ, {"KESTREL_COMPATIBLE_PROFILES_JSON": "", "KESTREL_COMPATIBLE_PROFILES_FILE": os.path.join(tmp, "missing.json")}):
                self.assertIsNone(llama_swap_hook._load_env_json_dict("KESTREL_COMPATIBLE_PROFILES_JSON"))
            with mock.patch.dict(os.environ, {"KESTREL_COMPATIBLE_PROFILES_JSON": json.dumps({"inline": 1}), "KESTREL_COMPATIBLE_PROFILES_FILE": fp}):
                self.assertEqual(llama_swap_hook._load_env_json_dict("KESTREL_COMPATIBLE_PROFILES_JSON"), {"inline": 1})

    def test_clear_stray_listen_port_covers_port_list(self):
        import subprocess as sp
        import time

        import llama_server_hook

        body = llama_server_hook._REMOTE_DIRECT_CUTOVER_BODY
        proc_stat_seg = "def proc_stat_info(" + body.split("def proc_stat_info(", 1)[1].split("\ndef parse_pid_record", 1)[0]
        seg = body.split("def clear_stray_listen_port(", 1)[1].split("\nvram_grace_s", 1)[0]
        func_code = "import os, pathlib, signal, time\n" + proc_stat_seg + "\ndef clear_stray_listen_port(" + seg

        listener_src = (
            "import http.server, pathlib, sys\n"
            "port_f, pid_f = sys.argv[1], sys.argv[2]\n"
            "s = http.server.ThreadingHTTPServer(('127.0.0.1', 0), http.server.BaseHTTPRequestHandler)\n"
            "s.allow_reuse_address = True\n"
            "pathlib.Path(port_f).write_text(str(s.server_address[1]))\n"
            "pathlib.Path(pid_f).write_text(str(__import__('os').getpid()))\n"
            "s.serve_forever()\n"
        )

        def _spawn_listener(tmp: str, tag: str) -> tuple[object, int, int]:
            port_f = os.path.join(tmp, f"{tag}.port")
            pid_f = os.path.join(tmp, f"{tag}.pid")
            proc = sp.Popen([sys.executable, "-c", listener_src, port_f, pid_f], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            self.addCleanup(lambda: proc.kill() if proc.poll() is None else None)
            for _ in range(80):
                if os.path.isfile(pid_f) and os.path.isfile(port_f):
                    return proc, int(pathlib.Path(pid_f).read_text(encoding="utf-8").strip()), int(pathlib.Path(port_f).read_text(encoding="utf-8").strip())
                time.sleep(0.05)
            self.fail(f"listener {tag} never came up")
            return proc, 0, 0

        def _wait_dead(proc) -> None:
            try:
                rc = proc.wait(timeout=5)
            except Exception:
                rc = None
            self.assertIsNotNone(rc, "swept listener never exited")

        with tempfile.TemporaryDirectory() as tmp:
            proc1, pid1, port1 = _spawn_listener(tmp, "l1")
            proc2, pid2, port2 = _spawn_listener(tmp, "l2")
            runner = (
                func_code
                + f"\nclear_stray_listen_port([{port1}, {port2}])\n"
                + "print('SWEPT')\n"
            )
            r = sp.run([sys.executable, "-c", runner], capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("SWEPT", r.stdout)
            _wait_dead(proc1)
            _wait_dead(proc2)

            # single-int backward compatibility
            proc3, pid3, port3 = _spawn_listener(tmp, "l3")
            runner3 = func_code + f"\nclear_stray_listen_port({port3})\nprint('SWEPT3')\n"
            r3 = sp.run([sys.executable, "-c", runner3], capture_output=True, text=True, timeout=15)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            _wait_dead(proc3)


class GateFixRegressionTest(unittest.TestCase):
    """C-gate reviewer R1-R5 / oracle S1-S2 / consider regressions for the dual-model stack."""

    _KEEPALIVE_SH = os.path.join(_REPO_ROOT, "keepalive.sh")

    @staticmethod
    def _free_port() -> int:
        with __import__("socket").socket() as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    @staticmethod
    def _alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    @staticmethod
    def _load_bootstrap_mod():
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "kestrel_dual_bootstrap_gate",
            os.path.join(_REPO_ROOT, "scripts", "bootstrap_qwen4_g4_basalt_dual.py"),
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    # ---------------- R1: self-heal passes KESTREL_SWAP_HEALTH_TIMEOUT through only ----------------

    def test_r1_self_heal_does_not_override_health_timeout_budget(self):
        import subprocess as sp
        import time

        import hot_swap

        # python side: the per-profile budgets must survive untouched -- plain
        # profiles 15s (NOT a baked-in 1200s), deferred profiles >=1200s with a
        # larger configured timeout never truncated to 1200s.
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("KESTREL_SWAP_HEALTH_TIMEOUT", None)
            self.assertEqual(hot_swap._resolve_swap_health_timeout({"llama_server": {"deferred_health": False}}), 15.0)
            self.assertEqual(hot_swap._resolve_swap_health_timeout({}), 15.0)
            self.assertEqual(hot_swap._resolve_swap_health_timeout({"llama_server": {"deferred_health": True}}), 1200.0)
            self.assertEqual(
                hot_swap._resolve_swap_health_timeout({"llama_server": {"deferred_health": True, "health_timeout_sec": 1800}}),
                1800.0,
                "operator/profile budget above 1200s must not be truncated",
            )

        # shell side: trigger_slot_tunnel_self_heal must NOT export a :-1200 default.
        ka_source = pathlib.Path(self._KEEPALIVE_SH).read_text(encoding="utf-8")
        heal_fns = "resolve_slot_tunnel_target(){" + ka_source.split("resolve_slot_tunnel_target(){", 1)[1].split("\nprobe_exec(){", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = pathlib.Path(tmp, "state", "pro-slot-01")
            state_dir.mkdir(parents=True)
            os.makedirs(os.path.join(tmp, "scripts"), exist_ok=True)
            record = os.path.join(tmp, "hs_record.txt")
            pathlib.Path(tmp, "scripts", "hot_swap.py").write_text(
                "import os, pathlib, sys\n"
                f"pathlib.Path({record!r}).write_text(os.environ.get('KESTREL_SWAP_HEALTH_TIMEOUT', '<unset>'))\n",
                encoding="utf-8",
            )
            script = (
                heal_fns
                + '\nlog(){ :; }\n_slot_swap_lock_busy(){ return 1; }\n'
                + 'KA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; trigger_slot_tunnel_self_heal 18090 slot-probe\n'
            )

            def _run_heal(env_extra: dict) -> str:
                pathlib.Path(record).unlink(missing_ok=True)
                pathlib.Path(tmp, "state", "pro-slot-01", "tunnel-heal.cooldown").unlink(missing_ok=True)
                r = sp.run(
                    ["bash", "-c", script, "heal", tmp],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    env=dict(os.environ, MCP_PY=sys.executable, **env_extra),
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                dl = time.monotonic() + 10
                while time.monotonic() < dl and not os.path.isfile(record):
                    time.sleep(0.05)
                self.assertTrue(os.path.isfile(record), "self-heal never spawned hot_swap.py")
                return pathlib.Path(record).read_text(encoding="utf-8")

            # no operator value -> hot_swap sees it UNSET (profile-based resolution applies)
            self.assertEqual(_run_heal({}), "<unset>", "keepalive must not bake a :-1200 default into the self-heal env")
            # operator value -> passed through verbatim, both below and above 1200
            self.assertEqual(_run_heal({"KESTREL_SWAP_HEALTH_TIMEOUT": "45"}), "45")
            self.assertEqual(_run_heal({"KESTREL_SWAP_HEALTH_TIMEOUT": "1800"}), "1800")

    # ---------------- R2: extra-listen-port drift / 503 blocks same-spec reuse ----------------

    def test_r2_extra_port_503_forces_rebuild_and_loaded_probe_semantics(self):
        import subprocess as sp
        import time

        import llama_server_hook

        body = llama_server_hook._REMOTE_DIRECT_CUTOVER_BODY

        # -- probe_http_200 loaded-aware semantics (unit) --
        probe_seg = "import json, urllib.error, urllib.request\n" + "def probe_http_200(" + body.split("def probe_http_200(", 1)[1].split("\nactive_p", 1)[0]
        ns: dict = {}
        exec(probe_seg, ns)
        probe_fn = ns["probe_http_200"]
        import http.server
        import threading

        pstate = {"code": 200, "body": b'{"loaded": true}'}

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_GET(self):
                self.send_response(pstate["code"])
                self.send_header("Content-Length", str(len(pstate["body"])))
                self.end_headers()
                self.wfile.write(pstate["body"])

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        probe_url = f"http://127.0.0.1:{srv.server_address[1]}/health"
        pstate.update(code=200, body=b'{"loaded": false}')
        self.assertFalse(probe_fn(probe_url), '200 with {"loaded": false} must NOT count as ready')
        pstate.update(code=200, body=b'{"loaded": true}')
        self.assertTrue(probe_fn(probe_url))
        pstate.update(code=200, body=b"")
        self.assertTrue(probe_fn(probe_url), "bodyless 200 stays compatible")
        pstate.update(code=200, body=b"not-json")
        self.assertTrue(probe_fn(probe_url), "non-JSON 200 stays compatible")
        pstate.update(code=503, body=b"")
        self.assertFalse(probe_fn(probe_url))

        # -- full cutover body: M1=200 healthy, M2=503 -> --force cutover rebuilds --
        srv_py = (
            "import http.server, os, pathlib, sys\n"
            "port, flag = int(sys.argv[1]), sys.argv[2]\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, *a): pass\n"
            "    def do_GET(self):\n"
            "        fp = pathlib.Path(flag)\n"
            "        fault = fp.exists() and (fp.read_text(encoding='utf-8').strip() in ('503', str(os.getppid())))\n"
            "        if fault:\n"
            "            code, b = 503, b''\n"
            "        else:\n"
            "            b = b'{\"loaded\": true}'; code = 200\n"
            "        self.send_response(code); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
            "s = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)\n"
            "s.allow_reuse_address = True\n"
            "s.serve_forever()\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = os.path.join(tmp, "direct")
            swapd = os.path.join(tmp, "swap")
            os.makedirs(work)
            os.makedirs(swapd)
            p1, p2 = self._free_port(), self._free_port()
            flag2 = os.path.join(tmp, "flag.m2")
            srv_file = os.path.join(tmp, "srv.py")
            pathlib.Path(srv_file).write_text(srv_py, encoding="utf-8")
            wrap = os.path.join(tmp, "wrap.sh")
            pathlib.Path(wrap).write_text(
                "#!/bin/bash\n"
                f"python3 {srv_file} {p1} {tmp}/flag.m1.none &\n"
                f"python3 {srv_file} {p2} {flag2} &\n"
                "wait\n",
                encoding="utf-8",
            )
            os.chmod(wrap, 0o755)
            spec = {
                "profile_id": "dual-gate",
                "model_id": "m1",
                "work_dir": work,
                "legacy_swap_dir": swapd,
                "listen_port": p1,
                "extra_listen_ports": [p2],
                "check_endpoint": "/health",
                "rendered_cmd": f"/bin/bash {wrap} {p1} {p2} {flag2}",
                "startup_timeout_sec": 30,
                "deferred_health": False,
                "env": {},
                "tunnel_cmd": "",
            }
            pidf = os.path.join(work, "server.pid")

            def _run_cutover(force: bool) -> str:
                params = {"work_dir": work, "legacy_swap_dir": swapd, "spec": spec, "restore": False, "force": force}
                code = f"P_JSON = {json.dumps(params)!r}\nTUNNEL_SUP_CODE = ''\n" + body
                r = sp.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr + "\n" + r.stdout)
                self.assertIn("LLAMA_SERVER_READY:dual-gate:m1", r.stdout)
                return pathlib.Path(pidf).read_text(encoding="utf-8").split()[0]

            fixture_targets: list[object] = []
            self.addCleanup(_terminate_test_procs, fixture_targets, [tmp])

            spid1 = int(_run_cutover(False))
            fixture_targets.append(spid1)
            self.assertTrue(self._alive(spid1))

            # M2 flips to 503 while M1 stays 200: a --force cutover must NOT reuse
            # via same_server_spec (old single-port probe would have kept it).
            pathlib.Path(flag2).write_text(str(spid1), encoding="utf-8")
            spid2 = int(_run_cutover(True))
            fixture_targets.append(spid2)
            self.assertNotEqual(spid2, spid1, "M2=503 must force a rebuild instead of same-spec reuse")
            self.assertFalse(self._alive(spid1), "old server tree must be torn down on rebuild")
            self.assertTrue(self._alive(spid2))

            # M2 healthy again -> the next cutover reuses the running tree.
            pathlib.Path(flag2).unlink(missing_ok=True)
            time.sleep(0.5)
            spid3 = int(_run_cutover(True))
            self.assertEqual(spid3, spid2, "all ports healthy must reuse the running server")
            self.assertTrue(self._alive(spid2))

    # ---------------- R3: second-setsid grandchild purge + killpg friendly-fire ----------------

    def test_r3_second_setsid_grandchild_purged_via_port_scan(self):
        import subprocess as sp
        import time

        mod = self._load_bootstrap_mod()
        wrapper = mod.DUAL_WRAPPER
        marker = "collect_tree() {" if "collect_tree() {" in wrapper else "collect_tree(){"
        fns = marker + wrapper.split(marker, 1)[1].split("\nshutdown() {", 1)[0]
        runner = (
            "set -u\n"
            + fns
            + '\npurge_tree "$1" "$2" "$3"\necho PURGED\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            p1, p2 = self._free_port(), self._free_port()
            rt1 = "/content/basalt-runtime/bin/basalt"
            g_pidf = os.path.join(tmp, "g.pid")
            # X: spawns the grandchild with a SECOND setsid (own pgid/sid), then dies.
            pathlib.Path(tmp, "x.sh").write_text(
                "#!/bin/bash\n"
                f"setsid python3 -c 'import time; time.sleep(300)' --port {p1} {rt1} &\n"
                f"echo $! > {g_pidf!r}\n"
                "exit 0\n",
                encoding="utf-8",
            )
            # P (the engine): keeps X's orphan alive after X exits, then idles.
            pathlib.Path(tmp, "p.sh").write_text(
                "#!/bin/bash\n"
                f"bash {tmp}/x.sh &\n"
                "wait\n"
                "sleep 300\n",
                encoding="utf-8",
            )
            fixture_targets: list[object] = []
            self.addCleanup(_terminate_test_procs, fixture_targets, [tmp])
            # H: the healthy OTHER side (different port + runtime token) -- must survive.
            h = sp.Popen(
                [sys.executable, "-c", "import time; time.sleep(300)", "--port", str(p2), "/content/basalt-v090-runtime/bin/basalt"],
                start_new_session=True,
            )
            fixture_targets.append(h)
            # P = the engine: start_new_session makes THIS bash the session leader
            # (pgid=sid=pid), exactly like the wrapper's setsid'd engines.
            p_proc = sp.Popen(["/bin/bash", os.path.join(tmp, "p.sh")], start_new_session=True)
            fixture_targets.append(p_proc)
            g_pid = 0
            dl = time.monotonic() + 10
            while time.monotonic() < dl:
                if os.path.isfile(g_pidf):
                    g_pid = int(pathlib.Path(g_pidf).read_text(encoding="utf-8").strip())
                    if g_pid > 1:
                        break
                time.sleep(0.05)
            fixture_targets.append(g_pid)
            self.assertGreater(g_pid, 1, "grandchild never spawned")
            self.assertTrue(self._alive(g_pid))
            # engine P is alive; X (the grandchild's parent) has exited, so G is
            # reparented with pgid/sid of its own second setsid -- the exact leak
            # case collect_tree/session_pids cannot see.
            self.assertTrue(self._alive(p_proc.pid))
            time.sleep(0.5)
            r = sp.run(["bash", "-c", runner, "purge", str(p_proc.pid), str(p1), rt1], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("PURGED", r.stdout)
            try:
                p_proc.wait(timeout=10)  # reap P so kill -0 stops answering after death
            except Exception:
                pass
            dl = time.monotonic() + 8
            while time.monotonic() < dl and (self._alive(g_pid) or self._alive(p_proc.pid)):
                time.sleep(0.1)

            def _gone(pid: int) -> bool:
                # dead OR unreaped zombie both count as purged
                try:
                    st = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
                    return st[st.rfind(")") + 2 :].split()[0] == "Z" or not self._alive(pid)
                except (OSError, IndexError, ValueError):
                    return True

            self.assertTrue(_gone(g_pid), "second-setsid reparented grandchild must be purged by the --port scan")
            self.assertTrue(_gone(p_proc.pid), "the dead engine itself must be purged too")
            self.assertTrue(self._alive(h.pid), "the healthy side (different port/runtime) must NOT be touched")

    def test_r3_killpg_victim_sharing_preserved_pgid_signal_single_pid(self):
        import subprocess as sp
        import time

        import llama_server_hook

        body = llama_server_hook._REMOTE_DIRECT_CUTOVER_BODY
        seg = (
            "import json, os, pathlib, re, signal, sys, time, urllib.error, urllib.request\n"
            "def proc_stat_info(" + body.split("def proc_stat_info(", 1)[1].split("\ndef build_shell_exec_cmd(", 1)[0]
        )
        runner = seg + '\nretire_legacy_llama_swap("", int(sys.argv[1]))\nprint("RETIRE_DONE")\n'
        with tempfile.TemporaryDirectory() as tmp:
            # W = preserved server wrapper (session leader via start_new_session).
            # P = setsid'd engine child (preserved via the ppid walk). X = P's
            # short-lived child spawning V inside P's pgid, then dying; V reparents
            # out of the tree but keeps pgid P.
            pathlib.Path(tmp, "x.sh").write_text(
                "#!/bin/bash\n"
                f"bash -c 'exec -a basalt sleep 600' &\n"
                f"echo $! > {tmp + '/v.pid'!r}\n"
                "exit 0\n",
                encoding="utf-8",
            )
            pathlib.Path(tmp, "p.sh").write_text(
                "#!/bin/bash\n"
                f"bash {tmp}/x.sh &\n"
                "wait\n"
                "sleep 600\n",
                encoding="utf-8",
            )
            pathlib.Path(tmp, "w.sh").write_text(
                "#!/bin/bash\n"
                f"setsid /bin/bash {tmp}/p.sh &\n"
                f"echo $! > {tmp + '/p.pid'!r}\n"
                "sleep 600\n",
                encoding="utf-8",
            )
            fixture_targets: list[object] = []
            self.addCleanup(_terminate_test_procs, fixture_targets, [tmp])
            w = sp.Popen(["/bin/bash", os.path.join(tmp, "w.sh")], start_new_session=True)
            fixture_targets.append(w)
            p_pid = 0
            v_pid = 0
            dl = time.monotonic() + 10
            while time.monotonic() < dl:
                if os.path.isfile(os.path.join(tmp, "p.pid")) and os.path.isfile(os.path.join(tmp, "v.pid")):
                    p_pid = int(pathlib.Path(tmp, "p.pid").read_text(encoding="utf-8").strip())
                    v_pid = int(pathlib.Path(tmp, "v.pid").read_text(encoding="utf-8").strip())
                    if p_pid > 1 and v_pid > 1:
                        break
                time.sleep(0.05)
            fixture_targets.extend([p_pid, v_pid])
            self.assertGreater(p_pid, 1)
            self.assertGreater(v_pid, 1)
            # wait until X died and V reparented (ppid changed) so V is a genuine
            # orphan victim whose ppid chain no longer reaches W
            def _ppid_of(pid: int) -> int:
                try:
                    st = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
                    return int(st[st.rfind(")") + 2 :].split()[1])
                except (OSError, ValueError, IndexError):
                    return -1

            v_ppid0 = _ppid_of(v_pid)
            dl = time.monotonic() + 10
            while time.monotonic() < dl and _ppid_of(v_pid) == v_ppid0:
                time.sleep(0.05)
            self.assertTrue(self._alive(v_pid))
            # V shares pgid P (the LIVE preserved setsid engine). Old code killpg'd P's
            # group and took the serving engine down; new code must single-PID signal V.
            r = sp.run(
                [sys.executable, "-c", runner, str(w.pid)],
                capture_output=True,
                text=True,
                timeout=30,
                env={k: v for k, v in os.environ.items() if k != "KESTREL_SKIP_PROC_RETIRE"},
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("RETIRE_DONE", r.stdout)
            dl = time.monotonic() + 8
            while time.monotonic() < dl and self._alive(v_pid):
                time.sleep(0.1)
            self.assertFalse(self._alive(v_pid), "the legacy-pattern victim must still be retired")
            self.assertTrue(self._alive(p_pid), "killpg must NOT take down the live preserved setsid engine sharing the victim's pgid")
            self.assertTrue(self._alive(w.pid), "the preserved wrapper must survive")


    def test_r3_wait_health_detects_dead_engine_pid_fast(self):
        import socket
        import subprocess as sp
        import threading
        import time

        mod = self._load_bootstrap_mod()
        wrapper_path = os.path.join(tempfile.gettempdir(), f"dual_wrapper_r3_{os.getpid()}.sh")
        pathlib.Path(wrapper_path).write_text(mod.DUAL_WRAPPER, encoding="utf-8")
        self.addCleanup(lambda: pathlib.Path(wrapper_path).unlink(missing_ok=True))
        with tempfile.TemporaryDirectory() as tmp:
            bin_d = pathlib.Path(tmp, "bin")
            bin_d.mkdir(parents=True)
            # m1 engine: writes its pid, then DIES (~2s) without ever serving health.
            # It becomes an unreaped zombie: kill -0 alone would still answer 0.
            pathlib.Path(tmp, "bin", "m1bin").write_text(
                "#!/bin/bash\n"
                'echo $$ > "$ENGINE_PID_DIR/m1.pid"\n'
                "sleep 2\n"
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(tmp + "/bin/m1bin", 0o755)
            pathlib.Path(tmp, "bin", "m2bin").write_text("#!/bin/bash\nsleep 60\n", encoding="utf-8")
            os.chmod(tmp + "/bin/m2bin", 0o755)
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                m1_port = int(s.getsockname()[1])
            env = dict(
                os.environ,
                DUAL_M1_BIN=os.path.join(tmp, "bin/m1bin"),
                DUAL_M2_BIN=os.path.join(tmp, "bin/m2bin"),
                DUAL_LOG_DIR=os.path.join(tmp, "logs"),
                DUAL_CONV_DIR=os.path.join(tmp, "conv"),
                DUAL_HEALTH_TIMEOUT_M1="60",
                DUAL_HEALTH_TIMEOUT_M2="60",
                DUAL_HEALTH_POLL_SEC="1",
                ENGINE_PID_DIR=os.path.join(tmp, "pids"),
            )
            os.makedirs(env["ENGINE_PID_DIR"], exist_ok=True)
            t0 = time.monotonic()
            fixture_targets: list[object] = []
            self.addCleanup(_terminate_test_procs, fixture_targets, [tmp])
            proc = sp.Popen(["bash", wrapper_path, str(m1_port)], env=env, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
            fixture_targets.append(proc)
            rc = proc.wait(timeout=40)
            joined = (proc.stdout.read() if proc.stdout else "")
            elapsed = time.monotonic() - t0
            self.assertEqual(rc, 1)
            self.assertIn("DUAL_HEALTH_PROCESS_DEAD model1", joined, "dead engine must abort the health wait early")
            self.assertIn("DUAL_SHUTDOWN_DONE rc=1", joined)
            self.assertLess(elapsed, 30, f"must not burn the full 60s timeout; elapsed={elapsed:.1f}s")
            m1_pid = int(pathlib.Path(env["ENGINE_PID_DIR"], "m1.pid").read_text(encoding="utf-8").strip())
            fixture_targets.append(m1_pid)
            time.sleep(0.3)
            self.assertFalse(self._alive(m1_pid))

    # ---------------- R4: compat spill file 0600 + unconditional unlink ----------------

    def test_r4_compat_file_0600_and_unlinked_on_popen_failure(self):
        import types

        import hot_swap

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "state", "pro-slot-01"), exist_ok=True)
            hook = os.path.join(tmp, "hook.py")
            pathlib.Path(hook).write_text("", encoding="utf-8")
            plan = types.SimpleNamespace(
                ka_dir=tmp,
                slot="pro-slot-01",
                runtime="runtimes/rt-r4",
                account="primary_pro",
                tier="Pro",
                spec_id="l4",
                spec_label="L4",
                log_file=os.path.join(tmp, "slot.log"),
                swap_session_id="swap-pro-slot-01",
                compat_profiles={"big": {"desc": "F" * 130000}},
                force=False,
                prev_profile_id="keepalive-only",
                target_profile_id="fat",
            )
            observed: dict = {}

            def _fake_popen(cmd, **kw):
                cf = kw["env"]["KESTREL_COMPATIBLE_PROFILES_FILE"]
                observed["path"] = cf
                observed["mode"] = oct(os.stat(cf).st_mode & 0o777)
                observed["size"] = os.path.getsize(cf)
                raise FileNotFoundError(2, "No such file or directory")

            with mock.patch.object(hot_swap.subprocess, "Popen", _fake_popen):
                with self.assertRaises(FileNotFoundError):
                    hot_swap._invoke_hook_phase(plan, hook, "fat", {}, "cutover", 18090)
            compat_p = observed.get("path", "")
            self.assertTrue(os.path.basename(compat_p).startswith(".compat-profiles-"))
            self.assertTrue(compat_p.endswith(".json"))
            self.assertEqual(observed.get("mode"), "0o600", "compat file must be 0600 from creation (no 0644 window)")
            self.assertGreater(observed.get("size", 0), 120000)
            self.assertFalse(os.path.exists(compat_p), "Popen failure must still unlink the secret-carrying spill file")

    # ---------------- R5: tunnel-loading-since cleared at every tunnel-fails reset ----------------

    def test_r5_tunnel_loading_since_cleared_at_every_reset_point(self):
        import subprocess as sp

        # (a) tg_bot /down transient sweep
        with tempfile.TemporaryDirectory() as tmp:
            st = pathlib.Path(tmp, "state", "pro-slot-01")
            st.mkdir(parents=True)
            (st / "tunnel-fails").write_text("1\n", encoding="utf-8")
            (st / "tunnel-loading-since").write_text("123\n", encoding="utf-8")
            with mock.patch.object(tg_bot, "KA_DIR", tmp):
                tg_bot._clear_slot_transient_state("pro-slot-01")
            self.assertFalse((st / "tunnel-fails").exists())
            self.assertFalse((st / "tunnel-loading-since").exists(), "tg_bot slot reset must clear tunnel-loading-since too")

        # (b) hot_swap cutover commit
        import hot_swap

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("scripts", "accounts/primary_pro/.config/colab-cli", "want", "bound", "state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
            pathlib.Path(tmp, "want/pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound/pro-slot-01").write_text("runtimes/rt-r5-1\n", encoding="utf-8")
            pathlib.Path(tmp, "state/tasks/pro-slot-01.json").write_text(
                json.dumps(
                    {
                        "slot": "pro-slot-01",
                        "account": "primary_pro",
                        "spec_id": "l4",
                        "spec_label": "L4",
                        "deploy_mode": "keepalive_only",
                        "local_port": 0,
                        "status": "online",
                        "profile_id": "keepalive-only",
                        "runtime_name": "runtimes/rt-r5-1",
                    }
                ),
                encoding="utf-8",
            )
            hook = os.path.join(tmp, "scripts", "noop_hook.py")
            pathlib.Path(hook).write_text("KESTREL_SUPPORTS_DEPLOY_PHASES = 1\n", encoding="utf-8")
            ex = json.loads(pathlib.Path(_REPO_ROOT, "profiles.example.json").read_text(encoding="utf-8"))
            free_port = self._free_port()
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps(
                    {
                        "default": "keepalive-only",
                        "default_account": "primary_pro",
                        "default_spec": "l4",
                        "port_pool": [free_port],
                        "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj-r5"}},
                        "hardware_catalog": ex["hardware_catalog"],
                        "profiles": {
                            "keepalive-only": {"name": "KA", "gpu": "L4", "deploy_script": ""},
                            "r5-target": {
                                "name": "R5 Target",
                                "gpu": "L4",
                                "deploy_script": "scripts/noop_hook.py",
                                "compatible_specs": ["l4"],
                                "skip_local_health_check": True,
                                "llama_server": {"model_id": "r5", "cmd": "true", "min_free_gb": 0},
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            (pathlib.Path(tmp, "state/pro-slot-01/tunnel-fails")).write_text("1\n", encoding="utf-8")
            (pathlib.Path(tmp, "state/pro-slot-01/tunnel-loading-since")).write_text("123\n", encoding="utf-8")
            rc = hot_swap.main(["--slot", "pro-slot-01", "--profile", "r5-target", "--ka-dir", tmp])
            self.assertEqual(rc, 0)
            self.assertFalse(os.path.exists(os.path.join(tmp, "state/pro-slot-01/tunnel-fails")))
            self.assertFalse(
                os.path.exists(os.path.join(tmp, "state/pro-slot-01/tunnel-loading-since")),
                "cutover commit must clear tunnel-loading-since together with tunnel-fails",
            )

        # (c) keepalive mark_dead + protective-stop cleanup
        ka_source = pathlib.Path(self._KEEPALIVE_SH).read_text(encoding="utf-8")
        mark_dead_fns = "mark_dead(){" + ka_source.split("mark_dead(){", 1)[1].split("\ncu_balance(){", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            st = pathlib.Path(tmp, "state", "pro-slot-01")
            st.mkdir(parents=True)
            os.makedirs(os.path.join(tmp, "state", "tasks"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "dead"), exist_ok=True)
            for name in ("tunnel-fails", "tunnel-loading-since", "tunnel-heal.cooldown"):
                (st / name).write_text("1\n", encoding="utf-8")
            pathlib.Path(tmp, "state/tasks/pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "status": "online"}), encoding="utf-8"
            )
            script = (
                mark_dead_fns
                + '\nlog(){ :; }\nnotify_tg(){ :; }\n'
                + 'KA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; M_DEAD="$KA/dead/$M"; '
                + 'M_EXEC_ALERT="$M_STATE/exec-alert"; M_EXEC_FAILS="$M_STATE/exec-fails"; '
                + 'mark_dead ""\necho MDEAD\n'
            )
            r = sp.run(["bash", "-c", script, "md", tmp], capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("MDEAD", r.stdout)
            self.assertFalse((st / "tunnel-fails").exists())
            self.assertFalse((st / "tunnel-loading-since").exists(), "mark_dead must clear tunnel-loading-since")
            self.assertTrue((pathlib.Path(tmp, "dead", "pro-slot-01")).exists())

        # (d) keepalive protective-stop PY cleanup list
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "bin"), exist_ok=True)
            pathlib.Path(tmp, "bin", "colab_mcp.py").write_text(
                "import json, sys\n"
                "tool = sys.argv[2] if len(sys.argv) > 2 else ''\n"
                "if tool == 'list_runtimes': print(json.dumps({'runtimes':[{'name': 'runtimes/rt-r5-2'}]})); sys.exit(0)\n"
                "print('{}'); sys.exit(0)\n",
                encoding="utf-8",
            )
            for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "accounts/primary_pro/.config/colab-cli"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps(
                    {
                        "default": "p-direct",
                        "default_account": "primary_pro",
                        "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
                        "profiles": {"p-direct": {"name": "Direct", "gpu": "L4"}},
                    }
                ),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-r5-2\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "stop-pending").write_text("", encoding="utf-8")
            (pathlib.Path(tmp, "state/pro-slot-01/tunnel-fails")).write_text("1\n", encoding="utf-8")
            (pathlib.Path(tmp, "state/pro-slot-01/tunnel-loading-since")).write_text("123\n", encoding="utf-8")
            env = dict(
                os.environ,
                KESTREL_HOME=tmp,
                KA_DIR=tmp,
                KA_LOG=os.path.join(tmp, "ka.log"),
                KA_STOP_CMD=":",
            )
            res = sp.run(["bash", self._KEEPALIVE_SH, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            log_txt = pathlib.Path(tmp, "ka.log").read_text(encoding="utf-8")
            self.assertIn("stop ok; want+bound+task cleared", log_txt)
            self.assertFalse(os.path.isfile(os.path.join(tmp, "state/pro-slot-01/tunnel-fails")))
            self.assertFalse(
                os.path.isfile(os.path.join(tmp, "state/pro-slot-01/tunnel-loading-since")),
                "protective stop must clear tunnel-loading-since together with tunnel-fails",
            )

        # (e) snipe.sh reset points clear tunnel-loading-since next to tunnel-fails
        snipe_source = pathlib.Path(os.path.join(_REPO_ROOT, "scripts", "snipe.sh")).read_text(encoding="utf-8")
        tf_lines = [ln for ln in snipe_source.splitlines() if "rm -f" in ln and "tunnel-fails" in ln]
        self.assertGreaterEqual(len(tf_lines), 3, "snipe.sh must keep its three tunnel-fails reset points")
        for ln in tf_lines:
            self.assertIn("tunnel-loading-since", ln, f"snipe.sh tunnel-fails reset must clear tunnel-loading-since too: {ln.strip()}")

    # ---------------- S2: watchdog loading-state variants ----------------

    def test_s2_watchdog_loading_variants_primary_000_and_loaded_false(self):
        import http.server
        import subprocess as sp
        import threading
        import time

        state = {"main": (200, b'{"loaded": true}')}

        class _Main(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_GET(self):
                code, body = state["main"]
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _Extra(_Main):
            def do_GET(self):
                code, body = 200, b'{"loaded": true}'
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv_main = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Main)
        srv_extra = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Extra)
        for s in (srv_main, srv_extra):
            threading.Thread(target=s.serve_forever, daemon=True).start()
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
        p_main = int(srv_main.server_address[1])
        p_extra = int(srv_extra.server_address[1])
        p_dead = self._free_port()  # nothing ever binds this one -> curl 000 / refused

        ka_source = pathlib.Path(self._KEEPALIVE_SH).read_text(encoding="utf-8")
        watchdog_fns = "resolve_slot_tunnel_target(){" + ka_source.split("resolve_slot_tunnel_target(){", 1)[1].split("\nprobe_exec(){", 1)[0]

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = pathlib.Path(tmp, "state", "pro-slot-01")
            state_dir.mkdir(parents=True)
            pathlib.Path(tmp, "state", "tasks").mkdir()

            def _write_task(extra_port: int) -> None:
                pathlib.Path(tmp, "state/tasks/pro-slot-01.json").write_text(
                    json.dumps(
                        {
                            "slot": "pro-slot-01",
                            "account": "primary_pro",
                            "profile_id": "slot-probe",
                            "status": "online",
                            "deploy_mode": "deploy",
                            "local_port": p_main,
                            "extra_local_ports": [extra_port],
                        }
                    ),
                    encoding="utf-8",
                )

            _write_task(p_dead)
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps({"profiles": {"slot-probe": {"llama_server": {"check_endpoint": "/health"}}}}), encoding="utf-8"
            )
            fails = state_dir / "tunnel-fails"
            loading = state_dir / "tunnel-loading-since"

            def run_watchdog(env_extra: dict | None = None) -> str:
                script = (
                    watchdog_fns
                    + '\n_slot_swap_active(){ return 1; }\n_clear_stale_swap_markers(){ :; }\nlog(){ :; }\ntrigger_slot_tunnel_self_heal(){ echo heal; }\n'
                    + 'KA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; check_slot_tunnel_watchdog\n'
                )
                r = sp.run(
                    ["bash", "-c", script, "watchdog", tmp],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    env=dict(os.environ, **(env_extra or {})),
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                return r.stdout.strip()

            # Case 1: primary 503 + secondary unbound (000, nothing listening) -> grace, no strike.
            fails.write_text("1\n", encoding="utf-8")
            state["main"] = (503, b"")
            _write_task(p_dead)
            self.assertEqual(run_watchdog(), "")
            self.assertTrue(fails.exists(), "loading grace must not clear tunnel-fails")
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "1")
            self.assertTrue(loading.exists(), "primary-loading + unbound secondary must open the grace window")

            # Case 2: primary 200 {"loaded": false} + secondary healthy -> loading,
            # tunnel-fails untouched (never cleared on a loaded:false 200).
            loading.unlink(missing_ok=True)
            fails.write_text("2\n", encoding="utf-8")
            state["main"] = (200, b'{"loaded": false}')
            _write_task(p_extra)
            self.assertEqual(run_watchdog(), "")
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "2", "loaded:false must not reset the failure counter")
            self.assertTrue(loading.exists())

            # Case 3: loaded:false stuck past the grace -> strike + heal. The
            # expired strike KEEPS the stamp (S2-R1) so the next still-loading
            # probe keeps advancing the counter; the stubbed heal does not
            # clear it (the real self-heal does).
            stale_s2 = str(int(time.time()) - 4096)
            loading.write_text(stale_s2 + "\n", encoding="utf-8")
            out = run_watchdog({"KESTREL_TUNNEL_LOADING_GRACE_SEC": "600"})
            self.assertEqual(out, "heal")
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "3")
            self.assertTrue(loading.exists())
            self.assertEqual(loading.read_text(encoding="utf-8").strip(), stale_s2)

            # Case 4: primary itself down (000) while secondary is healthy ->
            # hard failure strikes immediately, no grace.
            fails.write_text("1\n", encoding="utf-8")
            srv_main.shutdown()
            srv_main.server_close()
            _write_task(p_extra)
            out = run_watchdog()
            self.assertEqual(out, "heal", "primary 000 must strike immediately (threshold reached)")
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "2")

    # ---------------- S1-R1/R2/R3 + S2-R1: second-round oracle regressions ----------------

    def test_s1r1_shutdown_purges_second_setsid_grandchild_when_health_wait_dies(self):
        # S1-R1: wait_health sees the supervised pid die mid-startup -> shutdown 1
        # must purge the second-setsid grandchild detached from the dead engine
        # (collect_tree/session_pids cannot see it: ppid reparents to 1, own
        # pgid/sid) while tearing the healthy M1 side down by design.
        import socket
        import subprocess as sp
        import time

        mod = self._load_bootstrap_mod()
        wrapper_path = os.path.join(tempfile.gettempdir(), f"dual_wrapper_s1r1_{os.getpid()}.sh")
        pathlib.Path(wrapper_path).write_text(mod.DUAL_WRAPPER, encoding="utf-8")
        self.addCleanup(lambda: pathlib.Path(wrapper_path).unlink(missing_ok=True))
        with tempfile.TemporaryDirectory() as tmp:
            bin_d = pathlib.Path(tmp, "bin")
            bin_d.mkdir(parents=True)
            pathlib.Path(tmp, "engine_srv.py").write_text(
                "import http.server, sys\n"
                "port = int(sys.argv[1])\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def log_message(self, *a): pass\n"
                "    def do_GET(self):\n"
                "        b = b'{\"loaded\": true}'\n"
                "        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
                "http.server.ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()\n",
                encoding="utf-8",
            )
            engine_py = os.path.join(tmp, "engine_srv.py")
            # M1: healthy resident engine writing its pid.
            pathlib.Path(bin_d, "m1bin").write_text(
                "#!/bin/bash\n"
                'PORT=""; prev=""\n'
                'for a in "$@"; do if [ "$prev" = "--port" ]; then PORT="$a"; fi; prev="$a"; done\n'
                'echo $$ > "$ENGINE_PID_DIR/m1.pid"\n'
                f"exec python3 {engine_py!r} \"$PORT\"\n",
                encoding="utf-8",
            )
            os.chmod(bin_d / "m1bin", 0o755)
            # M2: parses --port from its argv, spawns a second-setsid grandchild
            # whose argv carries --port + the runtime path, then exits at once.
            pathlib.Path(bin_d, "m2bin").write_text(
                "#!/bin/bash\n"
                'PORT=""; prev=""\n'
                'for a in "$@"; do if [ "$prev" = "--port" ]; then PORT="$a"; fi; prev="$a"; done\n'
                "setsid python3 -c 'import time; time.sleep(300)' --port \"$PORT\" \"$0\" &\n"
                'echo $! > "$GRANDPID_FILE"\n'
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(bin_d / "m2bin", 0o755)
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                m1_port = int(s.getsockname()[1])
            os.makedirs(os.path.join(tmp, "pids"), exist_ok=True)
            env = dict(
                os.environ,
                DUAL_M1_BIN=str(bin_d / "m1bin"),
                DUAL_M2_BIN=str(bin_d / "m2bin"),
                DUAL_LOG_DIR=os.path.join(tmp, "logs"),
                DUAL_CONV_DIR=os.path.join(tmp, "conv"),
                DUAL_HEALTH_TIMEOUT_M1="30",
                DUAL_HEALTH_TIMEOUT_M2="30",
                DUAL_HEALTH_POLL_SEC="1",
                ENGINE_PID_DIR=os.path.join(tmp, "pids"),
                GRANDPID_FILE=os.path.join(tmp, "g.pid"),
            )
            fixture_targets: list[object] = []
            self.addCleanup(_terminate_test_procs, fixture_targets, [tmp])
            proc = sp.Popen(["bash", wrapper_path, str(m1_port)], env=env, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
            fixture_targets.append(proc)
            rc = proc.wait(timeout=40)
            joined = proc.stdout.read() if proc.stdout else ""
            g_pid = 0
            g_pidf = pathlib.Path(env["GRANDPID_FILE"])
            if g_pidf.is_file():
                try:
                    g_pid = int(g_pidf.read_text(encoding="utf-8").strip())
                except ValueError:
                    g_pid = 0
            if g_pid > 1:
                fixture_targets.append(g_pid)
            self.assertEqual(rc, 1)
            self.assertIn("DUAL_MODEL1_READY", joined)
            self.assertIn("DUAL_HEALTH_PROCESS_DEAD model2", joined)
            self.assertIn("DUAL_SHUTDOWN_DONE rc=1", joined)
            self.assertGreater(g_pid, 1, "M2 must have spawned its second-setsid grandchild before dying")
            m1_pid = int(pathlib.Path(env["ENGINE_PID_DIR"], "m1.pid").read_text(encoding="utf-8").strip())
            fixture_targets.append(m1_pid)
            time.sleep(0.3)

            def _gone(pid: int) -> bool:
                # dead OR unreaped zombie both count as purged
                try:
                    st = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
                    return st[st.rfind(")") + 2 :].split()[0] == "Z" or not self._alive(pid)
                except (OSError, IndexError, ValueError):
                    return True

            dl = time.monotonic() + 8
            while time.monotonic() < dl and not _gone(g_pid):
                time.sleep(0.1)
            self.assertTrue(_gone(g_pid), "second-setsid grandchild must be purged by shutdown's side token scan")
            self.assertTrue(_gone(m1_pid), "healthy M1 must be torn down by the rc=1 full stop")

    def test_s1r2_purge_tree_expands_second_setsid_session_to_tokenless_workers(self):
        # S1-R2: a second-setsid leader hit by the token scan must drag its whole
        # pgrp/session along, so a tokenless worker (argv is bare `sleep 300`,
        # no --port / no runtime path) dies with it; an unrelated process on a
        # different port/runtime survives.
        import subprocess as sp
        import time

        mod = self._load_bootstrap_mod()
        wrapper = mod.DUAL_WRAPPER
        marker = "collect_tree() {" if "collect_tree() {" in wrapper else "collect_tree(){"
        fns = marker + wrapper.split(marker, 1)[1].split("\nshutdown() {", 1)[0]
        runner = "set -u\n" + fns + '\npurge_tree "$1" "$2" "$3"\necho PURGED\n'
        with tempfile.TemporaryDirectory() as tmp:
            p1, p2 = self._free_port(), self._free_port()
            rt1 = "/content/basalt-runtime/bin/basalt"
            g_pidf = os.path.join(tmp, "g.pid")
            c_pidf = os.path.join(tmp, "c.pid")
            # G: second-setsid leader carrying --port + runtime tokens; forks C
            # (tokenless `sleep 300`, inherits G's pgid/sid), then idles.
            pathlib.Path(tmp, "g.py").write_text(
                "import os, sys, time\n"
                "c_pidf = sys.argv[1]\n"
                "pid = os.fork()\n"
                "if pid == 0:\n"
                "    os.execv('/bin/sleep', ['sleep', '300'])\n"
                "open(c_pidf, 'w').write(str(pid))\n"
                "time.sleep(300)\n",
                encoding="utf-8",
            )
            # X spawns G with a SECOND setsid, then dies; P (the engine) exits
            # too, reparenting G to pid 1.
            pathlib.Path(tmp, "x.sh").write_text(
                "#!/bin/bash\n"
                f"setsid {sys.executable} {tmp}/g.py {c_pidf!r} {p1} {rt1} &\n"
                f"echo $! > {g_pidf!r}\n"
                "exit 0\n",
                encoding="utf-8",
            )
            pathlib.Path(tmp, "p.sh").write_text(
                "#!/bin/bash\n"
                f"bash {tmp}/x.sh &\n"
                "wait\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fixture_targets: list[object] = []
            self.addCleanup(_terminate_test_procs, fixture_targets, [tmp])
            # H: the healthy OTHER side (different port + runtime) -- must survive.
            h = sp.Popen(
                [sys.executable, "-c", "import time; time.sleep(300)", "--port", str(p2), "/content/basalt-v090-runtime/bin/basalt"],
                start_new_session=True,
            )
            fixture_targets.append(h)
            p_proc = sp.Popen(["/bin/bash", os.path.join(tmp, "p.sh")], start_new_session=True)
            fixture_targets.append(p_proc)
            g_pid = c_pid = 0
            dl = time.monotonic() + 10
            while time.monotonic() < dl:
                if os.path.isfile(g_pidf) and os.path.isfile(c_pidf):
                    g_pid = int(pathlib.Path(g_pidf).read_text(encoding="utf-8").strip())
                    c_pid = int(pathlib.Path(c_pidf).read_text(encoding="utf-8").strip())
                    if g_pid > 1 and c_pid > 1:
                        break
                time.sleep(0.05)
            fixture_targets.extend([g_pid, c_pid])
            self.assertGreater(g_pid, 1, "second-setsid leader never spawned")
            self.assertGreater(c_pid, 1, "tokenless worker never spawned")
            p_proc.wait(timeout=10)  # engine parent exits -> G reparents to pid 1
            self.assertTrue(self._alive(g_pid))
            self.assertTrue(self._alive(c_pid))
            time.sleep(0.3)
            r = sp.run(["bash", "-c", runner, "purge", str(p_proc.pid), str(p1), rt1], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("PURGED", r.stdout)
            dl = time.monotonic() + 8
            while time.monotonic() < dl and (self._alive(g_pid) or self._alive(c_pid)):
                time.sleep(0.1)

            def _running(pid: int) -> bool:
                # alive AND not an unreaped zombie (kill -0 answers 0 for zombies)
                if not self._alive(pid):
                    return False
                try:
                    st = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
                    return st[st.rfind(")") + 2 :].split()[0] != "Z"
                except (OSError, IndexError, ValueError):
                    return True

            self.assertFalse(self._alive(g_pid), "token-hit leader must be purged")
            self.assertFalse(self._alive(c_pid), "tokenless worker in the leader's session must be purged with it")
            self.assertTrue(_running(h.pid), "unrelated different-port/runtime process must survive")

    def test_s1r3_shared_bin_path_purge_skips_other_side_port(self):
        # S1-R3: both sides pointing at ONE binary path -- purging the dead side
        # must skip the healthy side's process even though its argv carries the
        # shared runtime path, because it holds a different --port.
        import subprocess as sp
        import time

        mod = self._load_bootstrap_mod()
        wrapper = mod.DUAL_WRAPPER
        marker = "collect_tree() {" if "collect_tree() {" in wrapper else "collect_tree(){"
        fns = marker + wrapper.split(marker, 1)[1].split("\nshutdown() {", 1)[0]
        runner = "set -u\n" + fns + '\npurge_tree "$1" "$2" "$3"\necho PURGED\n'
        with tempfile.TemporaryDirectory() as tmp:
            p1, p2 = self._free_port(), self._free_port()
            rt = os.path.join(tmp, "shared-basalt")  # ONE path for BOTH sides
            pathlib.Path(rt).write_text("#!/bin/bash\nsleep 600 &\nwait\n", encoding="utf-8")
            os.chmod(rt, 0o755)
            g_pidf = os.path.join(tmp, "g.pid")
            # P: the dead engine; it spawned G (second setsid) with the shared
            # path and its own port, then exits.
            pathlib.Path(tmp, "p.sh").write_text(
                "#!/bin/bash\n"
                f"setsid {rt} serve model --host 127.0.0.1 --port {p1} &\n"
                f"echo $! > {g_pidf!r}\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fixture_targets: list[object] = []
            self.addCleanup(_terminate_test_procs, fixture_targets, [tmp])
            # H: the healthy side, SAME binary path, different port -- survives.
            h = sp.Popen([rt, "serve", "model", "--host", "127.0.0.1", "--port", str(p2)], start_new_session=True)
            fixture_targets.append(h)
            p_proc = sp.Popen(["/bin/bash", os.path.join(tmp, "p.sh")], start_new_session=True)
            fixture_targets.append(p_proc)
            g_pid = 0
            dl = time.monotonic() + 10
            while time.monotonic() < dl:
                if os.path.isfile(g_pidf):
                    g_pid = int(pathlib.Path(g_pidf).read_text(encoding="utf-8").strip())
                    if g_pid > 1:
                        break
                time.sleep(0.05)
            fixture_targets.append(g_pid)
            self.assertGreater(g_pid, 1, "second-setsid grandchild never spawned")
            p_proc.wait(timeout=10)
            time.sleep(0.3)
            r = sp.run(["bash", "-c", runner, "purge", str(p_proc.pid), str(p1), rt], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("PURGED", r.stdout)
            dl = time.monotonic() + 8
            while time.monotonic() < dl and self._alive(g_pid):
                time.sleep(0.1)

            def _gone(pid: int) -> bool:
                try:
                    st = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
                    return st[st.rfind(")") + 2 :].split()[0] == "Z" or not self._alive(pid)
                except (OSError, IndexError, ValueError):
                    return True

            self.assertTrue(_gone(g_pid), "dead side's second-setsid grandchild must be purged")
            self.assertTrue(self._alive(h.pid) and not _gone(h.pid), "healthy side sharing the same binary path on a different port must NOT be killed")

    def test_s2r1_grace_expiry_keeps_stamp_and_strikes_every_probe(self):
        # S2-R1: a grace-expired loading strike must KEEP tunnel-loading-since,
        # so the next still-loading probe keeps advancing the counter (reaching
        # the threshold -> heal) instead of re-arming a fresh grace window.
        import http.server
        import subprocess as sp
        import threading
        import time

        state = {"main": (503, b"")}

        class _Main(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_GET(self):
                code, body = state["main"]
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Main)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        p_main = int(srv.server_address[1])

        ka_source = pathlib.Path(self._KEEPALIVE_SH).read_text(encoding="utf-8")
        watchdog_fns = "resolve_slot_tunnel_target(){" + ka_source.split("resolve_slot_tunnel_target(){", 1)[1].split("\nprobe_exec(){", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = pathlib.Path(tmp, "state", "pro-slot-01")
            state_dir.mkdir(parents=True)
            pathlib.Path(tmp, "state", "tasks").mkdir()
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps(
                    {
                        "slot": "pro-slot-01",
                        "account": "primary_pro",
                        "profile_id": "slot-probe",
                        "status": "online",
                        "deploy_mode": "deploy",
                        "local_port": p_main,
                    }
                ),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps({"profiles": {"slot-probe": {"llama_server": {"check_endpoint": "/health"}}}}), encoding="utf-8"
            )
            fails = state_dir / "tunnel-fails"
            loading = state_dir / "tunnel-loading-since"

            def run_watchdog() -> str:
                script = (
                    watchdog_fns
                    + '\n_slot_swap_active(){ return 1; }\n_clear_stale_swap_markers(){ :; }\nlog(){ :; }\ntrigger_slot_tunnel_self_heal(){ echo heal; }\n'
                    + 'KA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; check_slot_tunnel_watchdog\n'
                )
                r = sp.run(
                    ["bash", "-c", script, "watchdog", tmp],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    env=dict(os.environ, KESTREL_TUNNEL_LOADING_GRACE_SEC="600"),
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                return r.stdout.strip()

            # Probe 1: stuck 503 opens the grace window; no strike yet.
            self.assertEqual(run_watchdog(), "")
            self.assertTrue(loading.exists())
            self.assertFalse(fails.exists())

            # Probe 2: stamp aged past the 600s grace -> strike 1/2, stamp KEPT.
            stale = int(time.time()) - 601
            loading.write_text(str(stale) + "\n", encoding="utf-8")
            self.assertEqual(run_watchdog(), "")
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "1")
            self.assertTrue(loading.exists(), "grace-expired strike must keep the stamp (no grace re-arm)")
            self.assertEqual(
                loading.read_text(encoding="utf-8").strip(),
                str(stale),
                "grace-expired strike must keep the stamp (no grace re-arm)",
            )

            # Probe 3: next beat, still loading -> strike 2/2 -> heal.
            self.assertEqual(run_watchdog(), "heal")
            self.assertEqual(fails.read_text(encoding="utf-8").strip(), "2")
            self.assertEqual(loading.read_text(encoding="utf-8").strip(), str(stale))

            # Contrast: a healthy 200 clears both files without healing.
            fails.unlink()
            loading.write_text(str(stale) + "\n", encoding="utf-8")
            state["main"] = (200, b'{"loaded": true}')
            self.assertEqual(run_watchdog(), "")
            self.assertFalse(fails.exists())
            self.assertFalse(loading.exists())


class KeepaliveOnlySlotProfileTest(unittest.TestCase):
    """keepalive_only 新槽位不得被活动模型 profile 污染（写入 / 脚本 / 展示三层）。"""

    @staticmethod
    def _model_a_fixture() -> dict:
        cfg = _build_two_account_fixture()
        cfg["default"] = "model-a"
        cfg["profiles"] = {
            "model-a": {
                "name": "Model A (L4 · Pro)",
                "short_name": "ModelA",
                "gpu": "L4",
                "shape": "SHAPE_STANDARD",
                "local_port": 18090,
                "deploy_script": "examples/post_boot_hook.py",
                "compatible_specs": ["l4", "g4", "a100", "a100-hm", "h100"],
                "desc": "Model A sample",
            },
        }
        return cfg

    @staticmethod
    def _snap(slot_states, accounts=None):
        return {
            "health_ok": True, "health_info": "ok", "sniper_state": "inactive", "ka_state": "active",
            "rt_ok": True, "runtimes": [], "rt_err": "", "rts_by_acct": {}, "slot_states": slot_states,
            "cu_by_acct": {}, "catalog": {}, "accounts": accounts or {},
        }

    def test_launch_keepalive_only_writes_keepalive_only_task(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p_path = os.path.join(tmpdir, "profiles.json")
            pathlib.Path(p_path).write_text(
                json.dumps(self._model_a_fixture(), ensure_ascii=False, indent=2), encoding="utf-8"
            )
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)

            def fake_run_cmd(cmd: list[str], env=None, timeout: int = 30) -> tuple[int, str]:
                _ = (env, timeout)
                if "is-active" in cmd or "is-enabled" in cmd:
                    return 3, "inactive"
                return 0, ""

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "run_cmd", side_effect=fake_run_cmd),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
            ):
                _, prof, _ = tg_bot.get_active_profile()
                self.assertEqual(str(prof.get("id") or ""), "model-a")
                res = tg_bot.launch_slot_task("primary_pro", "l4", "keepalive_only", profile=prof)
                self.assertTrue(res.get("ok"), res)
                self.assertEqual(res.get("deploy_mode"), "keepalive_only")
                self.assertEqual(res.get("port"), 0)
                slot = str(res.get("slot") or "")
                self.assertTrue(slot)
                task_path = os.path.join(tmpdir, "state", "tasks", f"{slot}.json")
                self.assertTrue(os.path.isfile(task_path))
                task = json.loads(pathlib.Path(task_path).read_text(encoding="utf-8"))
                self.assertEqual(task.get("profile_id"), "keepalive-only")
                self.assertIsNone(task.get("profile_snapshot"))
                self.assertEqual(task.get("deploy_script"), "")
                self.assertEqual(task.get("local_port"), 0)
                self.assertEqual(task.get("supports_deploy"), False)
                self.assertEqual(task.get("deploy_mode"), "keepalive_only")
                self.assertEqual(task.get("spec_id"), "l4")
                log_path = os.path.join(tmpdir, "logs", f"sniper_{slot}.log")
                self.assertTrue(os.path.isfile(log_path))
                log_text = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace")
                self.assertIn("profile=keepalive-only", log_text)
                self.assertNotIn("profile=model-a", log_text)

    def test_snipe_print_config_keepalive_only_without_profile_entry(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmpdir:
            pathlib.Path(os.path.join(tmpdir, "profiles.json")).write_text(
                json.dumps(self._model_a_fixture(), ensure_ascii=False, indent=2), encoding="utf-8"
            )
            os.makedirs(os.path.join(tmpdir, "state", "tasks"), exist_ok=True)
            pathlib.Path(os.path.join(tmpdir, "state", "tg_bot_profile")).write_text("model-a", encoding="utf-8")
            task = {
                "slot": "pro-slot-01", "account": "primary_pro", "tier": "Pro",
                "profile_id": "keepalive-only", "profile_snapshot": None,
                "spec_id": "l4", "spec_label": "L4", "variant": "VARIANT_GPU",
                "accelerator": "L4", "shape": "SHAPE_STANDARD",
                "supports_deploy": False, "deploy_mode": "keepalive_only",
                "local_port": 0, "deploy_script": "", "status": "sniping",
            }
            pathlib.Path(os.path.join(tmpdir, "state", "tasks", "pro-slot-01.json")).write_text(
                json.dumps(task), encoding="utf-8"
            )
            env = dict(
                os.environ, KA_DIR=tmpdir, KESTREL_HOME=tmpdir,
                COLAB_PROFILE="", COLAB_ACCOUNT="", COLAB_SPEC="", COLAB_LOCAL_PORT="", COLAB_SLOT="",
            )
            result = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "scripts", "snipe.sh"), "--slot", "pro-slot-01", "--print-config"],
                env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            config = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
            self.assertEqual(config.get("PROFILE_ID"), "keepalive-only")
            self.assertEqual(config.get("DEPLOY_MODE"), "keepalive_only")
            self.assertEqual(config.get("LOCAL_PORT"), "0")
            self.assertEqual(config.get("SUPPORTS_DEPLOY"), "0")
            self.assertEqual(config.get("DEPLOY_PY"), "")
            self.assertEqual(config.get("SPEC_ID"), "l4")

    def test_panel_keepalive_only_shows_pure_keepalive_not_active_model(self) -> None:
        profile = {
            "id": "model-a", "name": "Model A", "short_name": "ModelA",
            "gpu": "L4", "tier": "Pro", "account": "acct_x",
        }
        ka_sniping = {
            "slot": "pro-slot-01", "tier": "Pro", "spec_short": "L4", "local_port": 0,
            "state": "sniping", "deploy_mode": "keepalive_only", "profile_id": "keepalive-only",
            "profile_short": "ModelA", "running_short": "ModelA", "account": "acct_x",
        }
        text = tg_bot.render_panel_text(
            profile, self._snap([ka_sniping], accounts={"acct_x": {"tier": "Pro"}}), now_str="12:00"
        )
        self.assertIn("仅保活", text)
        self.assertNotIn("ModelA", text)

        ka_online = dict(ka_sniping, state="online", runtime="runtimes/r-demo0001")
        text = tg_bot.render_panel_text(
            profile, self._snap([ka_online], accounts={"acct_x": {"tier": "Pro"}}), now_str="12:00"
        )
        self.assertIn("仅保活", text)
        self.assertNotIn("ModelA", text)

        deploy_online = {
            "slot": "pro-slot-02", "tier": "Pro", "spec_short": "L4", "local_port": 18090,
            "state": "online", "deploy_mode": "deploy", "profile_id": "model-a",
            "profile_short": "ModelA", "running_short": "ModelA",
            "runtime": "runtimes/r-demo0002", "exec_alert": None, "account": "acct_x",
        }
        mixed = tg_bot.render_panel_text(
            profile,
            self._snap([ka_online, deploy_online], accounts={"acct_x": {"tier": "Pro"}}),
            now_str="12:00",
        )
        self.assertIn("• 🟢 仅保活（Pro · <b>L4</b>）", mixed)
        self.assertIn("• 🟢 ModelA（Pro · <b>L4</b>）", mixed)

        redeploy = tg_bot.build_redeploy_slots_text([
            {
                "slot": "pro-slot-01", "tier": "Pro", "spec_short": "L4", "state": "online",
                "deploy_mode": "keepalive_only", "profile_id": "keepalive-only",
                "display_badge": "ModelA", "profile_short": "ModelA",
            },
        ])
        self.assertIn("仅保活", redeploy)
        self.assertNotIn("ModelA", redeploy)

    def test_swap_profile_status_header_keepalive_only_shows_pure_keepalive(self) -> None:
        sinfo = {
            "slot": "pro-slot-01", "profile_id": "keepalive-only", "deploy_mode": "keepalive_only",
            "profile_short": "", "running_profile_id": "", "running_short": "",
        }
        result = tg_bot._format_swap_profile_status_header(sinfo)
        self.assertEqual(result, "当前负载：<b>仅保活</b>\n")
        self.assertNotIn("keepalive-only", result)
        swap_sinfo = dict(sinfo, is_llama_swap=True, running_profile_id="model-a", running_short="ModelA")
        result_swap = tg_bot._format_swap_profile_status_header(swap_sinfo)
        self.assertEqual(result_swap, "当前负载：<b>仅保活</b>\n")
        self.assertNotIn("keepalive-only", result_swap)

    def test_resolve_redeploy_profile_id_keepalive_only_returns_empty(self) -> None:
        sinfo = {
            "slot": "pro-slot-01", "profile_id": "keepalive-only", "deploy_mode": "keepalive_only",
            "spec_id": "l4",
        }
        active = {
            "id": "model-a", "name": "Model A", "deploy_script": "examples/post_boot_hook.py",
            "compatible_specs": ["h100"],
        }
        # 兼容模型数为 0：活动 profile 不兼容 l4。
        self.assertEqual(
            tg_bot._resolve_redeploy_profile_id(sinfo, active, {"model-a": active}),
            "",
        )
        # 兼容模型数 >=2：存在两个 l4 兼容部署模型，但无唯一可部署目标。
        compat_b = {
            "id": "model-b", "name": "Model B", "deploy_script": "examples/post_boot_hook.py",
            "compatible_specs": ["l4"],
        }
        compat_c = {
            "id": "model-c", "name": "Model C", "deploy_script": "examples/post_boot_hook.py",
            "compatible_specs": ["l4"],
        }
        self.assertEqual(
            tg_bot._resolve_redeploy_profile_id(
                sinfo, active, {"model-a": active, "model-b": compat_b, "model-c": compat_c}
            ),
            "",
        )

class ProfileSpecSyncTest(unittest.TestCase):
    """切换模型须同步默认卡型；一键开机遇到模型与卡型不兼容时须拦截，而非静默降级为纯保活。"""

    @staticmethod
    def _fixture() -> dict:
        cfg = _build_two_account_fixture()
        cfg["profiles"]["model-g4"] = {
            "name": "Model G4 Max", "short_name": "ModelG4", "default_account": "secondary_ultra",
            "gpu": "G4", "shape": "SHAPE_STANDARD", "local_port": 18090,
            "deploy_script": "examples/post_boot_hook.py", "compatible_specs": ["g4"],
        }
        cfg["profiles"]["model-h100"] = {
            "name": "Model H100", "short_name": "ModelH100",
            "gpu": "H100", "shape": "SHAPE_STANDARD", "local_port": 18090,
            "deploy_script": "examples/post_boot_hook.py", "compatible_specs": ["h100"],
        }
        return cfg

    def _run(self, spec: str, account: str, profile_id: str, body) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p_path = os.path.join(tmpdir, "profiles.json")
            pathlib.Path(p_path).write_text(json.dumps(self._fixture(), ensure_ascii=False), encoding="utf-8")
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            st = pathlib.Path(tmpdir, "state")
            (st / "tg_bot_spec").write_text(spec, encoding="utf-8")
            (st / "tg_bot_account").write_text(account, encoding="utf-8")
            (st / "tg_bot_profile").write_text(profile_id, encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "")),
            ):
                body(st)

    def test_switch_profile_resyncs_incompatible_default_spec(self) -> None:
        def body(st: pathlib.Path) -> None:
            np = tg_bot.set_active_profile("model-g4")
            self.assertEqual(np["spec_id"], "g4")
            self.assertTrue(np["supports_deploy"])
            self.assertIn("G4", str(np.get("spec_sync_note") or ""))
            self.assertEqual((st / "tg_bot_spec").read_text(encoding="utf-8").strip(), "g4")
            self.assertIsNone(tg_bot.check_profile_spec_mismatch(np, tg_bot._profile_launch_spec(np)))
        self._run("l4", "secondary_ultra", "hooked-l4", body)

    def test_switch_profile_keeps_compatible_spec_and_keepalive_only(self) -> None:
        def body(st: pathlib.Path) -> None:
            np = tg_bot.set_active_profile("hooked-l4")
            self.assertEqual(np["spec_id"], "a100")
            self.assertNotIn("spec_sync_note", np)
            np = tg_bot.set_active_profile("keepalive-only")
            self.assertEqual(np["spec_id"], "a100")
            self.assertNotIn("spec_sync_note", np)
            self.assertEqual((st / "tg_bot_spec").read_text(encoding="utf-8").strip(), "a100")
        self._run("a100", "secondary_ultra", "hooked-l4", body)

    def test_one_click_up_blocks_incompatible_spec_instead_of_keepalive(self) -> None:
        def body(st: pathlib.Path) -> None:
            _, prof, _ = tg_bot.get_active_profile()
            self.assertEqual((prof["id"], prof["spec_id"], prof["supports_deploy"]), ("model-g4", "l4", False))
            with mock.patch.object(tg_bot, "launch_slot_task", side_effect=AssertionError("must not launch")):
                msg, toast = tg_bot.start_sniper_for_profile(prof, "", "")
            self.assertIn("已拦截启动", msg)
            self.assertIn("/spec g4", msg)
            self.assertIn("已拦截", toast)
            mm = tg_bot.check_profile_spec_mismatch(prof, "l4")
            self.assertEqual(mm["markup"]["inline_keyboard"][0][0]["callback_data"], "spec:g4")
            self.assertEqual((st / "tg_bot_spec").read_text(encoding="utf-8").strip(), "l4")
        self._run("l4", "secondary_ultra", "model-g4", body)

    def test_switch_profile_without_eligible_spec_warns_and_blocks(self) -> None:
        def body(st: pathlib.Path) -> None:
            np = tg_bot.set_active_profile("model-h100")
            self.assertEqual(np["spec_id"], "l4")
            self.assertIn("无权", str(np.get("spec_sync_note") or ""))
            self.assertEqual((st / "tg_bot_spec").read_text(encoding="utf-8").strip(), "l4")
            mm = tg_bot.check_profile_spec_mismatch(np, "l4")
            self.assertIsNotNone(mm)
            self.assertIsNone(mm["markup"])
        self._run("l4", "primary_pro", "hooked-l4", body)


class PrepullFileAndSnipeSpillTest(unittest.TestCase):
    """prepull_cmd_file 支持与安全边界；snipe.sh 大 compat profiles 落盘避免 E2BIG。"""

    def test_resolve_prepull_cmd_inline_and_file_and_traversal_reject(self) -> None:
        sys.path.insert(0, os.path.join(_REPO_ROOT, "examples"))
        import _hook_common  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmpdir:
            sub = os.path.join(tmpdir, "scripts", "prepull")
            os.makedirs(sub, exist_ok=True)
            f = os.path.join(sub, "m1.sh")
            pathlib.Path(f).write_text("echo ok\n", encoding="utf-8")
            self.assertEqual(
                _hook_common.resolve_prepull_cmd("echo inline", "scripts/prepull/m1.sh", tmpdir, _REPO_ROOT),
                "echo inline",
            )
            self.assertEqual(
                _hook_common.resolve_prepull_cmd("", "scripts/prepull/m1.sh", tmpdir, _REPO_ROOT),
                "echo ok",
            )
            with self.assertRaises(RuntimeError):
                _hook_common.resolve_prepull_cmd("", "../etc/passwd", tmpdir, _REPO_ROOT)

    def test_snipe_sh_spills_large_compat_profiles_to_file(self) -> None:
        src = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
        self.assertIn("KESTREL_COMPATIBLE_PROFILES_FILE", src)
        self.assertIn('-gt 100000', src)
        self.assertIn('KESTREL_COMPATIBLE_PROFILES_JSON=""', src)


class DownConfirmDynamicSlotTest(unittest.TestCase):
    """确认停止页按真实活跃实例渲染；0 实例走无实例文案与清理全账号残留实例按钮。"""

    _DEFAULT_PROFILE = {
        "id": "glimmer15-g4-max", "short_name": "Glimmer15-G4-Max", "gpu": "G4",
        "tier": "Ultra", "account": "primary_ultra",
    }

    def test_confirm_text_lists_real_active_slots_not_default_profile(self) -> None:
        slots = [
            {
                "slot": "pro-slot-01", "account": "primary_pro", "tier": "Pro", "spec_short": "L4",
                "state": "online", "local_port": 18090, "profile_id": "qwen4-l4", "profile_short": "Qwen4",
                "display_badge": "Qwen4", "deploy_mode": "tunnel",
            },
            {
                "slot": "ultra-slot-04", "account": "secondary_ultra", "tier": "Ultra", "spec_short": "A100-80G",
                "state": "sniping", "local_port": 0, "profile_id": "qwen4-l4-m2", "profile_short": "Qwen4-M2",
                "display_badge": "Qwen4 Abliterated", "deploy_mode": "keepalive_only",
            },
        ]
        text = tg_bot.build_down_confirm_text(self._DEFAULT_PROFILE, slots)
        for expected in (
            "活跃 2 个实例", "Pro · L4", "模型 Qwen4", "运行中",
            "Ultra · A100-80G", "模型 仅保活", "启动中",
            "立即停止计费（CU）", "当前在线服务连接将断开",
        ):
            self.assertIn(expected, text)
        # 方案 B：日常确认页不得泄露端口、内部 slot 代号与裸英文状态枚举
        for banned in ("pro-slot-01", "ultra-slot-04", "18090", "online", "sniping"):
            self.assertNotIn(banned, text)
        self.assertNotIn("Glimmer15", text)
        self.assertNotIn("G4", text)
        markup = tg_bot.build_down_confirm_markup(slots)
        self.assertEqual(
            [b["callback_data"] for row in markup["inline_keyboard"] for b in row],
            ["down_confirm", "refresh"],
        )
        self.assertIn("确认停止全部实例", markup["inline_keyboard"][0][0]["text"])

    def test_zero_slot_confirm_text_has_no_model_and_fallback_markup(self) -> None:
        text = tg_bot.build_down_confirm_text(self._DEFAULT_PROFILE, [])
        self.assertIn("当前无活跃实例", text)
        self.assertIn("清理全账号残留实例", text)
        for banned in ("Glimmer15", "G4", "Ultra", "L4", "18090", "pro-slot-01"):
            self.assertNotIn(banned, text)
        markup = tg_bot.build_down_confirm_markup([])
        btn = markup["inline_keyboard"][0][0]
        self.assertEqual(btn["callback_data"], "down_confirm")
        self.assertIn("清理全账号残留实例", btn["text"])
        self.assertEqual(markup["inline_keyboard"][0][1], {"text": "↩️ 取消", "callback_data": "refresh"})


class ProductCopySlotDisplayTest(unittest.TestCase):
    """方案 B 展示规范：隐藏端口与内部 slot 代号；同账号单实例无序号，多实例并发带 #1/#2。"""

    @staticmethod
    def _slot(slot: str, acct: str, tier: str, spec: str, **kw: object) -> dict:
        base: dict = {
            "slot": slot, "account": acct, "tier": tier, "spec_short": spec, "state": "online",
            "local_port": 18090, "deploy_mode": "deploy",
            "display_badge": "Qwen4", "profile_short": "Qwen4",
        }
        base.update(kw)
        return base

    def test_slot_display_map_and_user_surfaces_never_leak_ports_or_slot_codes(self) -> None:
        single = [self._slot("pro-slot-01", "primary_pro", "Pro", "L4")]
        multi = [
            self._slot("ultra-slot-01", "secondary_ultra", "Ultra", "G4", display_badge="Glimmer15-G4-Max"),
            self._slot(
                "ultra-slot-02", "secondary_ultra", "Ultra", "L4", state="sniping", local_port=18091,
                deploy_mode="keepalive_only", profile_id="keepalive-only", display_badge="", profile_short="",
            ),
        ]
        hw_stats = {
            "ok": True, "sampled_at": "12:00:00",
            "slots": [dict(s, stats={"ok": True, "gpu": [], "mem": {}, "disk": {}, "cpu": {}}) for s in multi],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            for sub in ("want", "bound", "dead", "logs", "state/tasks"):
                os.makedirs(os.path.join(tmpdir, sub), exist_ok=True)
            with mock.patch.object(tg_bot, "KA_DIR", tmpdir):
                self.assertEqual(tg_bot._build_slot_display_map(single), {"pro-slot-01": "Pro · L4"})
                self.assertEqual(
                    tg_bot._build_slot_display_map(multi),
                    {"ultra-slot-01": "Ultra #1 · G4", "ultra-slot-02": "Ultra #2 · L4"},
                )
                slot_confirm_markup = tg_bot.build_slot_down_confirm_markup("ultra-slot-01", multi)
                surfaces = {
                    "hw": tg_bot.build_hw_text({"name": "Glimmer15-G4-Max"}, hw_stats),
                    "down_menu": tg_bot.build_down_menu_text(multi),
                    "down_confirm": tg_bot.build_down_confirm_text(
                        {"id": "glimmer15-g4-max", "short_name": "Glimmer15-G4-Max", "gpu": "G4"}, multi
                    ),
                    "swap": tg_bot.build_swap_slots_text(multi),
                    "redeploy": tg_bot.build_redeploy_slots_text(multi),
                    "slot_down_confirm": tg_bot.build_slot_down_confirm_text("ultra-slot-01", multi[0], multi),
                    "slot_down_confirm_markup": slot_confirm_markup["inline_keyboard"][0][0]["text"],
                }
                for name, txt in surfaces.items():
                    for banned in (":18090", ":18091", "18090", "18091", "ultra-slot-01", "ultra-slot-02", "pro-slot-01"):
                        self.assertNotIn(banned, txt, f"{name} leaked {banned}")
                    # 菜单与单实例确认页共用同一套 slot_states 口径，编号必须一致
                    self.assertIn("Ultra #1 · G4", txt, name)
                self.assertIn("Ultra #2 · L4", surfaces["down_menu"])
                self.assertIn("Ultra #2 · L4", surfaces["down_confirm"])
                self.assertIn("仅保活", surfaces["down_confirm"])
                self.assertIn("仅保活", surfaces["hw"])
                # 已移除账号的历史 slot 不得被错归到当前默认账号 tier
                gone = [self._slot("gone-slot-01", "removed_acct", "Pro", "L4")]
                self.assertEqual(tg_bot._build_slot_display_map(gone), {"gone-slot-01": "未识别实例 · L4"})

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
                mock.patch.object(tg_bot, "run_cmd", return_value=(0, "")),
            ):
                prof = tg_bot.get_active_profile()[1]
                r1 = tg_bot.launch_slot_task("primary_pro", "g4", "deploy", profile=prof)
                self.assertTrue(r1["ok"], r1)
                self.assertIn("正在启动实例", r1["msg"])
                self.assertIn("Pro · G4", r1["msg"])
                self.assertIn("正在启动 G4", r1["toast"])
                r2 = tg_bot.launch_slot_task("primary_pro", "l4", "keepalive_only", profile=prof)
                self.assertTrue(r2["ok"], r2)
                self.assertIn("Pro #2 · L4", r2["msg"])
                self.assertIn("仅保活", r2["msg"])
                self.assertIn("仅保活", r2["toast"])
                for res in (r1, r2):
                    for banned in (":18090", ":18091", "pro-slot-01", "pro-slot-02"):
                        self.assertNotIn(banned, res["msg"])
                        self.assertNotIn(banned, res["toast"])

    def test_redeploy_matches_healthy_slot_and_keeps_degraded_numbering(self) -> None:
        healthy = self._slot(
            "pro-slot-01", "primary_pro", "Pro", "L4", state="online",
            runtime="runtimes/rt-ok-1", profile_id="hooked-l4",
        )
        degraded = self._slot(
            "pro-slot-02", "primary_pro", "Pro", "L4", state="deploy_failed", local_port=18091,
            runtime="runtimes/rt-deg-2", profile_id="hooked-l4",
        )
        bound = [healthy, degraded]
        with tempfile.TemporaryDirectory() as tmpdir:
            _write_two_account_fixture(os.path.join(tmpdir, "profiles.json"))
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "get_swappable_bound_slots", return_value=bound),
                mock.patch.object(
                    tg_bot, "dispatch_slot_hot_swap", return_value={"ok": True, "msg": "", "toast": ""}
                ) as m_swap,
                mock.patch.object(tg_bot, "send_message") as m_send,
            ):
                prof = tg_bot.get_active_profile()[1]
                tg_bot._handle_redeploy_command("pro-slot-01", prof, "tok", "123")
                m_swap.assert_called_once_with(
                    "pro-slot-01", "hooked-l4", profile=prof, token="tok", chat_id="123", force=True
                )
                msg = str(m_send.call_args[0][2])
                self.assertIn("Pro #1 · L4", msg)
                self.assertNotIn("当前不在线或未绑定实例", msg)

            with (
                mock.patch.object(tg_bot, "KA_DIR", tmpdir),
                mock.patch.object(tg_bot, "get_swappable_bound_slots", return_value=bound),
                mock.patch.object(tg_bot, "answer_callback_query"),
                mock.patch.object(tg_bot, "_edit_or_send") as m_edit,
            ):
                tg_bot._handle_redeploy_callback("rd_menu", 11, "cb1", "tok", "123")
                menu_txt = str(m_edit.call_args[0][3])
                menu_mk = m_edit.call_args[0][4]
                self.assertIn("Pro #2 · L4", menu_txt)
                self.assertNotIn("Pro · L4", menu_txt)
                self.assertEqual(
                    [b["callback_data"] for r in menu_mk["inline_keyboard"] for b in r],
                    ["rd_slot:pro-slot-02", "refresh"],
                )
                self.assertIn("Pro #2 · L4", menu_mk["inline_keyboard"][0][0]["text"])

    def test_service_state_labels_cover_unknown_and_masked(self) -> None:
        self.assertEqual(tg_bot._service_state_label_zh("unknown"), "状态未知")
        self.assertEqual(tg_bot._service_state_label_zh("masked"), "已禁用")
        self.assertEqual(tg_bot._service_state_label_zh(""), "状态未知")
        # 未知注入字符仍原样返回，由调用方做 HTML 转义
        self.assertEqual(tg_bot._service_state_label_zh("<b>x</b>"), "<b>x</b>")

    def test_bottom_keyboard_labels_match_handler_and_poller(self) -> None:
        labels = [btn["text"] for row in tg_bot.BOTTOM_KEYBOARD["keyboard"] for btn in row]
        self.assertEqual(labels, ["🎛️ 控制台", "🔄 查状态", "🚀 启动实例", "🛑 停止实例"])

        sent: list[str] = []
        with (
            mock.patch.object(tg_bot, "send_panel_card", side_effect=lambda *a, **k: sent.append("panel")),
            mock.patch.object(tg_bot, "send_message", side_effect=lambda *a, **k: sent.append(str(a[2]))),
            mock.patch.object(tg_bot, "_send_up_result", side_effect=lambda *a, **k: sent.append("up")),
            mock.patch.object(tg_bot, "discover_slot_states", return_value=[]),
        ):
            for lbl in labels:
                self.assertTrue(tg_bot._handle_bottom_keyboard_button(lbl, {"id": "p"}, "tok", "1"), lbl)
        self.assertEqual(sent[0], "panel")
        self.assertIn("up", sent)
        self.assertIn("停止实例管理", sent[-1])
        self.assertFalse(tg_bot._handle_bottom_keyboard_button("🚀 一键开机", {"id": "p"}, "tok", "1"))
        self.assertFalse(tg_bot._handle_bottom_keyboard_button("🛑 一键关机", {"id": "p"}, "tok", "1"))

        started: list[tuple[object, tuple]] = []

        class _FakeThread:
            def __init__(self, target=None, args=(), **_kw):
                started.append((target, tuple(args)))

            def start(self) -> None:
                return None

        class _FakeLock:
            def acquire(self, blocking: bool = False) -> bool:
                return True

            def release(self) -> None:
                return None

        def _dispatch(text: str) -> list[tuple[object, tuple]]:
            started.clear()
            tg_bot._dispatch_polled_update(
                {"message": {"chat": {"id": "1"}, "from": {"id": "1"}, "text": text}},
                _FakeLock(), "cb_worker", "text_worker", "tok", "1",
            )
            return list(started)

        with (
            mock.patch.object(tg_bot.threading, "Thread", _FakeThread),
            mock.patch.object(tg_bot, "_READONLY_WORKER_SEM", _FakeLock()),
        ):
            for lbl in labels:
                self.assertTrue(_dispatch(lbl), f"poller dropped bottom keyboard label {lbl}")
            self.assertIn(("text_worker", ("🛑 停止实例", True)), _dispatch("🛑 停止实例"))
            self.assertEqual(_dispatch("🚀 一键开机"), [])
            self.assertEqual(_dispatch("🛑 一键关机"), [])


class IdleRuntimeGuardTest(unittest.TestCase):
    """1 小时闲置 TG 预警（续期 / 立即关机按钮）与 5 分钟无调用自动安全关机测试。"""

    def test_idle_sampler_log_filter_state_machine_and_tg_callbacks(self) -> None:
        import time
        import kestrel_common  # noqa: PLC0415

        ns: dict[str, object] = {}
        sampler_defs = kestrel_common.REMOTE_IDLE_SAMPLER_CODE.split("\nif __name__", 1)[0]
        exec(sampler_defs, ns)  # noqa: S102
        with tempfile.TemporaryDirectory() as tmp:
            fake_log = os.path.join(tmp, "llama-server.log")
            pathlib.Path(fake_log).write_text("boot\n", encoding="utf-8")
            ns["LOG_PATHS"] = (fake_log,)
            offsets: dict = {}
            logs_fn = ns["_logs_had_inference"]
            self.assertFalse(logs_fn(offsets))
            with open(fake_log, "a", encoding="utf-8") as wf:
                wf.write("GET /v1/models 200\nGET /health 200\nGET /running 200\nDUAL_HEALTH_OK model1\n")
            self.assertFalse(logs_fn(offsets))
            with open(fake_log, "a", encoding="utf-8") as wf:
                wf.write("POST /v1/chat/completions 200\n")
            self.assertTrue(logs_fn(offsets))

            for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-idle-1", encoding="utf-8")
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps({"slot": "pro-slot-01", "account": "primary_pro", "status": "online", "spec_label": "L4"}),
                encoding="utf-8",
            )

            t0 = 1_700_000_000
            r0 = kestrel_common.evaluate_slot_idle_guard(tmp, "pro-slot-01", "runtimes/rt-idle-1", t0, 3600, 300, 0, False)
            self.assertEqual((r0["action"], r0["state"]), ("none", "active"))
            r1 = kestrel_common.evaluate_slot_idle_guard(tmp, "pro-slot-01", "runtimes/rt-idle-1", t0 + 3600, 3600, 300, 0, False)
            self.assertEqual((r1["action"], r1["state"]), ("warn", "warned"))
            self.assertTrue(kestrel_common.set_slot_idle_warn_message_id(tmp, "pro-slot-01", "runtimes/rt-idle-1", 777))

            # New inference call inside the 5-minute grace window cancels auto-shutdown
            r2 = kestrel_common.evaluate_slot_idle_guard(
                tmp, "pro-slot-01", "runtimes/rt-idle-1", t0 + 3720, 3600, 300, t0 + 3660, False
            )
            self.assertEqual((r2["action"], r2["state"], r2["warn_message_id"]), ("resumed", "active", 777))

            # Re-enter warned state and test Telegram interactive callbacks (idle_ext / idle_off)
            r3 = kestrel_common.evaluate_slot_idle_guard(
                tmp, "pro-slot-01", "runtimes/rt-idle-1", t0 + 7300, 3600, 300, 0, False
            )
            self.assertEqual(r3["action"], "warn")
            mk = tg_bot.build_idle_warn_markup("s" * 29 + "-01")
            for btn in mk["inline_keyboard"][0]:
                self.assertLessEqual(len(("cb:" + btn["callback_data"]).encode("utf-8")), 64)

            edits: list[str] = []
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", os.path.join(tmp, "profiles.json")),
                mock.patch.object(tg_bot, "answer_callback_query"),
                mock.patch.object(tg_bot, "_edit_or_send", side_effect=lambda _m, _t, _c, txt, _mk=None: edits.append(txt)),
                mock.patch.object(tg_bot, "execute_slot_down", return_value=("⏹ 已关停 pro-slot-01", "rt-idle-1", [])) as m_down,
            ):
                slot_rec = tg_bot.discover_slot_states()[0]
                self.assertIsNotNone(slot_rec["idle_warn"])
                tg_bot.handle_callback_action(
                    {"id": "cb1", "data": "idle_ext:pro-slot-01", "message": {"message_id": 88}}, "tok", "123"
                )
                self.assertTrue(any("已续期 1 小时" in e for e in edits))
                after_ext = kestrel_common.read_slot_idle_guard(tmp, "pro-slot-01", "runtimes/rt-idle-1")
                self.assertEqual(after_ext["state"], "active")
                self.assertGreater(after_ext["snooze_until"], int(time.time()))

                tg_bot.handle_callback_action(
                    {"id": "cb2", "data": "idle_off:pro-slot-01", "message": {"message_id": 88}}, "tok", "123"
                )
                m_down.assert_called_once()

    def test_keepalive_idle_warn_free_tier_exemption_and_protective_shutdown(self) -> None:
        import subprocess as sp
        import time

        ka_sh = os.path.join(_REPO_ROOT, "keepalive.sh")
        with tempfile.TemporaryDirectory() as tmp:
            for d in (
                "want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "state/free-slot-01",
                "accounts/primary_pro/.config/colab-cli", "accounts/free_acct/.config/colab-cli",
            ):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            for aid in ("primary_pro", "free_acct"):
                pathlib.Path(tmp, f"accounts/{aid}/.config/colab-cli/token.json").write_text('{"access_token":"x"}', encoding="utf-8")
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps({
                    "default": "keepalive-only",
                    "default_account": "primary_pro",
                    "accounts": {
                        "primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"},
                        "free_acct": {"tier": "Free", "slot_prefix": "free-slot", "slot": "free-slot-01", "quota_project": "proj"},
                    },
                }),
                encoding="utf-8",
            )
            for sl, aid, rt in (("pro-slot-01", "primary_pro", "runtimes/rt-pro-1"), ("free-slot-01", "free_acct", "runtimes/rt-free-1")):
                pathlib.Path(tmp, "want", sl).write_text("", encoding="utf-8")
                pathlib.Path(tmp, "bound", sl).write_text(rt + "\n", encoding="utf-8")
                pathlib.Path(tmp, "state", sl, "mcp_session").write_text(f"{rt}/sessions/{sl}\n", encoding="utf-8")
                pathlib.Path(tmp, "state", "tasks", f"{sl}.json").write_text(
                    json.dumps({"slot": sl, "account": aid, "status": "online", "runtime_name": rt}),
                    encoding="utf-8",
                )
            fake_mcp = os.path.join(tmp, "fake_mcp.py")
            pathlib.Path(fake_mcp).write_text(
                "import json, sys\n"
                "tool = sys.argv[2] if len(sys.argv) > 2 else ''\n"
                "if tool == 'list_runtimes':\n"
                "    print(json.dumps({'runtimes': [{'name': 'runtimes/rt-pro-1'}, {'name': 'runtimes/rt-free-1'}]}))\n"
                "elif tool == 'execute_code':\n"
                "    print(json.dumps({'stdout': 'ka 12345.0 act=0\\n'}))\n"
                "else:\n"
                "    print('{}')\n",
                encoding="utf-8",
            )
            fake_colab = os.path.join(tmp, "fake_colab.sh")
            pathlib.Path(fake_colab).write_text(
                "#!/bin/bash\n"
                "printf 'Subscription tier: Pro\\nCurrent balance: 88.0\\nUsage rate: 2.10/hr\\nActive assignments: 1\\n'\n",
                encoding="utf-8",
            )
            os.chmod(fake_colab, 0o755)
            notify_log = os.path.join(tmp, "notify.log")
            fake_notify = os.path.join(tmp, "fake_notify.sh")
            pathlib.Path(fake_notify).write_text(
                f"#!/bin/bash\nprintf '%s\\n' \"$*\" >> {notify_log!r}\n",
                encoding="utf-8",
            )
            os.chmod(fake_notify, 0o755)
            stopped_log = os.path.join(tmp, "stopped.log")
            env = {
                k: v for k, v in os.environ.items()
                if not k.startswith(("TG_", "KESTREL_IDLE_"))
            }
            env.update({
                "KESTREL_HOME": tmp,
                "KA_DIR": tmp,
                "MCP_PY": sys.executable,
                "MCP_BIN": fake_mcp,
                "KESTREL_COLAB_BIN": fake_colab,
                "KA_TG_NOTIFY": fake_notify,
                "KA_STOP_CMD": f'echo "$M" >> {stopped_log!r}',
                "KESTREL_IDLE_WARN_SEC": "3600",
                "KESTREL_IDLE_SHUTDOWN_GRACE_SEC": "300",
            })

            # Pass 1: initializes idle_guard.json
            r1 = sp.run(["bash", ka_sh, "--once"], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            ig_pro_p = pathlib.Path(tmp, "state", "pro-slot-01", "idle_guard.json")
            self.assertTrue(ig_pro_p.is_file())

            # Backdate pro-slot-01 by 3610s -> Pass 2 sends idle warning, keeps VM alive during 5m grace
            now_i = int(time.time())
            ig_data = json.loads(ig_pro_p.read_text(encoding="utf-8"))
            ig_data["last_active_ts"] = now_i - 3610
            ig_pro_p.write_text(json.dumps(ig_data), encoding="utf-8")
            ig_free_p = pathlib.Path(tmp, "state", "free-slot-01", "idle_guard.json")
            ig_free = json.loads(ig_free_p.read_text(encoding="utf-8"))
            ig_free["last_active_ts"] = now_i - 9999
            ig_free_p.write_text(json.dumps(ig_free), encoding="utf-8")

            r2 = sp.run(["bash", ka_sh, "--once"], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(json.loads(ig_pro_p.read_text(encoding="utf-8"))["state"], "warned")
            self.assertEqual(json.loads(ig_free_p.read_text(encoding="utf-8"))["state"], "active")
            self.assertTrue(os.path.isfile(os.path.join(tmp, "want", "pro-slot-01")))
            self.assertFalse(os.path.exists(stopped_log))
            self.assertIn("闲置预警", pathlib.Path(notify_log).read_text(encoding="utf-8"))

            # Expire 5m grace -> Pass 3 shuts down pro-slot-01 safely; free-slot-01 remains untouched
            ig_warned = json.loads(ig_pro_p.read_text(encoding="utf-8"))
            ig_warned["warned_at"] = now_i - 310
            ig_warned["shutdown_at"] = now_i - 10
            ig_pro_p.write_text(json.dumps(ig_warned), encoding="utf-8")

            r3 = sp.run(["bash", ka_sh, "--once"], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertEqual(pathlib.Path(stopped_log).read_text(encoding="utf-8").split(), ["pro-slot-01"])
            self.assertFalse(os.path.exists(os.path.join(tmp, "want", "pro-slot-01")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "bound", "pro-slot-01")))
            self.assertTrue(os.path.isfile(os.path.join(tmp, "want", "free-slot-01")))
            t_pro = json.loads(pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual((t_pro["status"], t_pro["last_error"]), ("stopped", "protective_stop_idle_timeout"))

    def test_gate_c_lock_inode_retry_deferral_clock_skew_long_slot_and_self_heal(self) -> None:
        import fcntl
        import subprocess as sp
        import time
        from types import SimpleNamespace
        import kestrel_common  # noqa: PLC0415
        import hot_swap  # noqa: PLC0415

        ka_sh = os.path.join(_REPO_ROOT, "keepalive.sh")
        with tempfile.TemporaryDirectory() as tmp:
            long_slot = "s" * 57 + "-01"
            for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", f"state/{long_slot}", "state/quota-backoff"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            _write_two_account_fixture(os.path.join(tmp, "profiles.json"))

            # 1) Lock inode must survive transient state cleanup (never unlinked while held)
            lk_p = os.path.join(tmp, "state", "pro-slot-01", "idle_guard.lock")
            ig_p = os.path.join(tmp, "state", "pro-slot-01", "idle_guard.json")
            pathlib.Path(ig_p).write_text("{}", encoding="utf-8")
            with open(lk_p, "a+", encoding="utf-8") as lf1:
                fcntl.flock(lf1.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                with mock.patch.object(tg_bot, "KA_DIR", tmp):
                    tg_bot._clear_slot_transient_state("pro-slot-01")
                self.assertFalse(os.path.exists(ig_p))
                self.assertTrue(os.path.isfile(lk_p))
                with open(lk_p, "a+", encoding="utf-8") as lf2:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(lf2.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

            # 2) Warned-state probe failure / 429 backoff defers NEXT_IDLE_EPOCH (no 1s retry storm)
            now_s = int(time.time())
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(ig_p).write_text('{"state": "warned"}\n', encoding="utf-8")
            pathlib.Path(tmp, "state", "quota-backoff", "primary_pro.json").write_text(
                json.dumps({"until": now_s + 50}), encoding="utf-8"
            )
            ka_src = pathlib.Path(ka_sh).read_text(encoding="utf-8")
            idle_fns = "slot_idle_warned_on_disk(){" + ka_src.split("slot_idle_warned_on_disk(){", 1)[1].split("\nslot_idle_loading_or_deploying(){", 1)[0]
            bash_out = sp.check_output(
                [
                    "bash", "-c",
                    f"KA={tmp!r}; ONCE_MODE=0; INT=240; IDLE_WARN_SEC=3600; IDLE_POLL_SEC=30; "
                    f"declare -A LAST_PROBE_EPOCH NEXT_IDLE_EPOCH; LAST_PROBE_EPOCH[pro-slot-01]={now_s}; NEXT_IDLE_EPOCH[pro-slot-01]={now_s - 5}; "
                    + idle_fns
                    + f"\ndefer_slot_idle_retry pro-slot-01 primary_pro; echo \"${{NEXT_IDLE_EPOCH[pro-slot-01]}}\"; "
                    f"IDLE_WARN_SEC=0; slot_probe_is_due pro-slot-01 {now_s + 5} && echo DUE || echo NOT_DUE",
                ],
                text=True,
            ).strip().splitlines()
            self.assertGreaterEqual(int(bash_out[0]) - now_s, 45)
            self.assertEqual(bash_out[1], "NOT_DUE")

            # 3) Positive & negative remote container clock skew safety
            t0 = 1_700_000_000
            kestrel_common.evaluate_slot_idle_guard(
                tmp, "pro-slot-01", "runtimes/rt-skew", t0, 3600, 300, t0 + 5000, False, remote_now_ts=t0 + 7200
            )
            r_pos = kestrel_common.evaluate_slot_idle_guard(
                tmp, "pro-slot-01", "runtimes/rt-skew", t0 + 3600, 3600, 300, t0 + 5000, False, remote_now_ts=t0 + 10800
            )
            self.assertEqual(r_pos["action"], "warn")
            r_neg = kestrel_common.evaluate_slot_idle_guard(
                tmp, "pro-slot-01", "runtimes/rt-skew", t0 + 3660, 3600, 300, t0 - 3545, False, remote_now_ts=t0 - 3540
            )
            self.assertEqual(r_neg["action"], "resumed")

            # 4) 60-char slot ID stays within 64-byte callback_data budget via digest & resolves on tap
            pathlib.Path(tmp, "want", long_slot).write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", long_slot).write_text("runtimes/rt-long-1", encoding="utf-8")
            kestrel_common.evaluate_slot_idle_guard(tmp, long_slot, "runtimes/rt-long-1", t0, 3600, 300, 0, False)
            kestrel_common.evaluate_slot_idle_guard(tmp, long_slot, "runtimes/rt-long-1", t0 + 3600, 3600, 300, 0, False)
            mk_long = tg_bot.build_idle_warn_markup(long_slot)
            ext_cb = mk_long["inline_keyboard"][0][0]["callback_data"]
            self.assertTrue(ext_cb.startswith("idle_ext_h:"))
            self.assertLessEqual(len(("cb:" + ext_cb).encode("utf-8")), 64)
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", os.path.join(tmp, "profiles.json")),
                mock.patch.object(tg_bot, "answer_callback_query"),
                mock.patch.object(tg_bot, "_edit_or_send"),
            ):
                tg_bot.handle_callback_action({"id": "cbl", "data": ext_cb, "message": {"message_id": 91}}, "tok", "123")
                self.assertEqual(kestrel_common.read_slot_idle_guard(tmp, long_slot, "runtimes/rt-long-1")["state"], "active")

            # 5) Background tunnel self-heal preserves idle_guard.json while user hot-swap resets it
            pathlib.Path(ig_p).write_text('{"state": "warned"}\n', encoding="utf-8")
            plan_stub = SimpleNamespace(
                ka_dir=tmp, slot="pro-slot-01", target_profile_id="hooked-l4", target_profile={},
                target_raw_script="examples/post_boot_hook.py", runtime="runtimes/rt-1", prev_profile_id="hooked-l4",
            )
            with (
                mock.patch.object(hot_swap, "_update_task_locked", return_value=True),
                mock.patch.object(hot_swap, "_append_slot_log"),
                mock.patch.object(hot_swap, "_notify_telegram"),
            ):
                with mock.patch.dict(os.environ, {"KESTREL_TUNNEL_SELF_HEAL": "1"}):
                    hot_swap._commit_cutover_success(plan_stub, 18090, "Old", "New")
                self.assertTrue(os.path.isfile(ig_p))
                with mock.patch.dict(os.environ, {"KESTREL_TUNNEL_SELF_HEAL": ""}):
                    hot_swap._commit_cutover_success(plan_stub, 18090, "Old", "New")
                self.assertFalse(os.path.exists(ig_p))


class V043HardeningRegressionTest(unittest.TestCase):
    """v0.4.3 安全 / 计费 / 并发加固回归（fd 9 不泄露、陈旧部署自愈、双模端口、hook 超时、最长前缀、鉴权、预存实例保护与对账）。"""

    def test_v044_r2_empty_extras_and_deploy_snapshot_refresh(self) -> None:
        import http.server
        import socket
        import subprocess as sp
        import threading
        import kestrel_common as common
        import hot_swap
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"loaded":true}')
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        unused = self.enterContext(socket.socket())
        unused.bind(("127.0.0.1", 0))  # Bound but not listening: the removed extra cannot be healthy.
        removed = unused.getsockname()[1]
        port = server.server_address[1]
        tasks = pathlib.Path(tmp, "state", "tasks")
        tasks.mkdir(parents=True)
        state = pathlib.Path(tmp, "state", "pro-slot-01")
        state.mkdir()
        snapshot = {"extra_local_ports": [removed]}
        task = {"profile_id": "image", "status": "online", "deploy_mode": "deploy",
                "local_port": port, "extra_local_ports": [], "profile_snapshot": snapshot}
        task_path = tasks / "pro-slot-01.json"
        task_path.write_text(json.dumps(task), encoding="utf-8")
        pathlib.Path(tmp, "profiles.json").write_text(json.dumps({"profiles": {"image": snapshot}}), encoding="utf-8")
        for extras, expected in (([], []), ((), []), (["12345", "12345", 0], [12345]), (None, [removed])):
            with self.subTest(check="common-authority", extras=extras):
                self.assertEqual(common.task_extra_local_ports(dict(task, extra_local_ports=extras), profiles={"image": snapshot}), expected)
        with self.subTest(check="legacy-missing-key"):
            self.assertEqual(common.task_extra_local_ports({k: v for k, v in task.items() if k != "extra_local_ports"}), [removed])
        split_dir = pathlib.Path(tmp, "split")
        split_tasks = split_dir / "state" / "tasks"
        split_tasks.mkdir(parents=True)
        split_snapshot = {"extra_local_ports": [18091], "llama_server": {"extra_local_ports": [18093]},
                          "krea2": {"extra_local_ports": [18095]}}
        with (
            mock.patch.object(tg_bot, "KA_DIR", str(split_dir)),
            mock.patch.object(tg_bot, "PROFILES_FILE", str(split_dir / "profiles.json")),
            mock.patch.object(tg_bot, "is_slot_occupied", return_value=True),
            mock.patch.object(tg_bot, "_read_slot_liveness_flags", return_value=("", False, False, True, False)),
            mock.patch.object(tg_bot, "load_pool_settings", return_value=(1, [18091, 18093, 18095])),
            mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
            mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
        ):
            for changes, snap, tg_extras, swap_extras in (
                ({"status": "online", "extra_local_ports": []}, split_snapshot, [], set()),
                ({"status": "deploying", "extra_local_ports": []}, split_snapshot, [18091, 18093, 18095], {18091, 18093, 18095}),
                ({"status": "online", "extra_local_ports": [18093]}, {"extra_local_ports": [18091]}, [18093], {18091, 18093}),
                ({"status": "online"}, split_snapshot, [18091, 18093, 18095], {18091, 18093, 18095}),
                ({"status": "online", "extra_local_ports": None}, split_snapshot, [18091, 18093, 18095], {18091, 18093, 18095}),
            ):
                td = dict(changes, local_port=18090, deploy_mode="deploy", profile_snapshot=snap)
                (split_tasks / "pro-slot-01.json").write_text(json.dumps(td), encoding="utf-8")
                with self.subTest(check="split-task-ports", changes=changes):
                    self.assertEqual(tg_bot._collect_task_all_ports(td, 18090), [18090, *tg_extras])
                with self.subTest(check="split-task-claimed", changes=changes):
                    self.assertEqual(tg_bot._collect_claimed_ports(), {18090, *tg_extras})
                with self.subTest(check="split-task-discovered", changes=changes):
                    slots = tg_bot.discover_slot_states(profile={}, all_accounts={}, catalog={})
                    self.assertEqual([(s["slot"], s["extra_local_ports"]) for s in slots], [("pro-slot-01", tg_extras)])
                with self.subTest(check="split-task-swap", changes=changes):
                    self.assertEqual(hot_swap._slot_existing_extra_ports(str(split_dir), "pro-slot-01"), swap_extras)
                if changes == {"status": "online", "extra_local_ports": []}:
                    with self.subTest(check="split-task-allocate"):
                        self.assertEqual(tg_bot.allocate_local_port(deploy_mode="deploy", profile={}), 18091)
                    with self.subTest(check="split-task-prev-profile"):
                        self.assertEqual(hot_swap._slot_existing_extra_ports(
                            str(split_dir), "pro-slot-01", prev_profile={"extra_local_ports": [18097]}), {18097})
        with (
            self.subTest(check="cleanup-empty"),
            mock.patch.object(tg_bot, "KA_DIR", tmp),
            mock.patch.object(tg_bot, "read_slot_task", return_value=task),
            mock.patch.object(tg_bot, "_safe_load_accounts", return_value={}),
            mock.patch.object(tg_bot, "_clean_unused_slot_port") as clean,
        ):
            tg_bot.cleanup_slot_all_ports("pro-slot-01", profile={})
            self.assertEqual(clean.call_args_list, [mock.call("pro-slot-01", port, {}, {})])
        source = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        fns = "resolve_slot_tunnel_target(){" + source.split("resolve_slot_tunnel_target(){", 1)[1].split("\nprobe_exec(){", 1)[0]
        (state / "tunnel-fails").write_text("1\n", encoding="utf-8")
        script = fns + '\n_slot_swap_active(){ return 1; }; _clear_stale_swap_markers(){ :; }; log(){ :; }; trigger_slot_tunnel_self_heal(){ echo heal; }; KA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; check_slot_tunnel_watchdog\n'
        r = sp.run(["bash", "-c", script, "watchdog", tmp], env=dict(os.environ, MCP_PY=sys.executable, KA_BIN_DIR=os.path.join(_REPO_ROOT, "bin"), KESTREL_TUNNEL_FAIL_THRESHOLD="2"), capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stderr)
        with self.subTest(check="watchdog-no-removed-probe"):
            self.assertEqual(r.stdout.strip(), "")
            self.assertFalse((state / "tunnel-fails").exists())
        source = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
        alloc = re.search(r"allocate_or_confirm_deploy_port\(\).*?<<'PY'\n(.*?)\nPY", source, re.S).group(1)
        update = re.search(r"update_task_json\(\).*?<<'PY'.*?\n(.*?)\nPY", source, re.S).group(1)
        for extras in ([], [18093]):
            live = {"deploy_script": "noop.py", "extra_local_ports": extras}
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps({"port_pool": [18090, 18092], "profiles": {"image": live}}), encoding="utf-8")
            # Explicit-empty sibling must not claim the primary via its obsolete snapshot.
            (tasks / "pro-slot-02.json").write_text(json.dumps({"status": "online", "local_port": 18094,
                "extra_local_ports": [], "profile_snapshot": {"extra_local_ports": [18090]}}), encoding="utf-8")
            for action in ("allocate", "update"):
                old = dict(task, local_port=18090, profile_snapshot={"extra_local_ports": [18091, 18093]})
                task_path.write_text(json.dumps(old), encoding="utf-8")
                csv = ",".join(map(str, extras))
                argv = [tmp, "pro-slot-01", "18090", "", "image", "primary_pro", "Pro", "l4", "L4", "VARIANT_GPU", "L4", "SHAPE_STANDARD", "deploy", "", "test.log", "1", "noop.py", csv]
                if action == "update":
                    argv = [tmp, "pro-slot-01", "online", "runtime", "", "image", "primary_pro", "Pro", "l4", "L4", "VARIANT_GPU", "L4", "SHAPE_STANDARD", "deploy", "18090", "", "", "test.log", "pro-slot-01", "1", "noop.py", csv]
                for present in (True, False):
                    with self.subTest(action=action, extras=extras, live_present=present):
                        if not present:
                            pathlib.Path(tmp, "profiles.json").unlink()
                        r = sp.run([sys.executable, "-c", alloc if action == "allocate" else update, *argv], capture_output=True, text=True, timeout=10)
                        self.assertEqual(r.returncode, 0, r.stderr)
                        actual = json.loads(task_path.read_text(encoding="utf-8"))
                        with self.subTest(check="snapshot-refresh"):
                            self.assertEqual(actual["profile_snapshot"], live if present else old["profile_snapshot"])
                        self.assertEqual(actual["extra_local_ports"], extras)
                        self.assertEqual(actual["local_port"], 18090)
                    task_path.write_text(json.dumps(old), encoding="utf-8")
                pathlib.Path(tmp, "profiles.json").write_text(json.dumps({"profiles": {"image": live}}), encoding="utf-8")

    def test_v044_r2_host_and_swap_probe_path_precedence(self) -> None:
        import subprocess as sp
        import hot_swap
        import kestrel_common as common
        source = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        resolver = "resolve_slot_tunnel_probe_path(){" + source.split("resolve_slot_tunnel_probe_path(){", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        with tempfile.TemporaryDirectory() as tmp:
            p_path = _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
            raw = json.loads(pathlib.Path(p_path).read_text(encoding="utf-8"))
            env = {k: v for k, v in os.environ.items() if not k.startswith(("COLAB_", "KESTREL_"))}
            env.update(KESTREL_HOME=tmp, KA_DIR=tmp, VENV_PY=sys.executable, MCP_PY=sys.executable)
            base = dict(raw["profiles"]["hooked-l4"], deploy_script="examples/post_boot_hook.py")
            for changes, expected, swap_expected in (
                ({"llama_swap": {"health_path": "/swap-ready"}}, "/health", "/swap-ready"),
                ({"deploy_script": "examples/llama_swap_hook.py", "llama_swap": {"health_path": "/swap-ready"}}, "/swap-ready", "/swap-ready"),
                ({"llama_server": {}, "krea2": {"check_endpoint": "/readyz"}, "llama_swap": {"health_path": "/stale"}}, "/readyz", "/readyz"),
                ({"llama_server": {}, "krea2": {}, "llama_swap": {"health_path": "/stale"}}, "/health", "/health"),
                ({"health_path": "top", "llama_server": {"health_path": "llama"}, "krea2": {"check_endpoint": "image"}}, "/top", "/top"),
                ({"llama_server": {"check_endpoint": "llama"}, "krea2": {"health_path": "image"}}, "/llama", "/llama"),
                ({"deploy_script": "examples/llama_swap_hook.py", "llama_swap": {"model_id": "model"}}, "/health", "/upstream/model/health"),
                ({"deploy_script": "phase_hook.py", "llama_swap": {"model_id": "custom-model"}}, "/health", "/upstream/custom-model/health"),
            ):
                prof = dict(base)
                prof.update(changes)
                raw["profiles"]["hooked-l4"] = prof
                pathlib.Path(p_path).write_text(json.dumps(raw), encoding="utf-8")
                for name, resolve in (("common", common._profile_health_path), ("telegram", tg_bot._resolve_profile_health_path), ("hot-swap", hot_swap._resolve_health_probe_path)):
                    with self.subTest(probe=name, changes=changes):
                        self.assertEqual(resolve(prof) or "/health", swap_expected if name == "hot-swap" else expected)
                with self.subTest(probe="sniper", changes=changes):
                    r = sp.run(["bash", os.path.join(_REPO_ROOT, "scripts/snipe.sh"), "--profile", "hooked-l4", "--slot", "pro-slot-01", "--print-config"], env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    cfg = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
                    self.assertEqual(cfg["HEALTH_PATH"], expected)
                with self.subTest(probe="keepalive", changes=changes):
                    r = sp.run(["bash", "-c", resolver + '\nKA="$1"; M=pro-slot-01; resolve_slot_tunnel_probe_path hooked-l4', "resolver", tmp], env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(r.stdout.strip(), expected)

    def test_v044_m1_combo_fixed_extras_rejected_but_race_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_path = _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
            raw = json.loads(pathlib.Path(p_path).read_text(encoding="utf-8"))
            prof = dict(raw["profiles"]["hooked-l4"], id="hooked-l4", extra_local_ports=[18091])
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
                mock.patch.object(tg_bot, "launch_slot_task", return_value={"ok": True}) as launch,
                mock.patch.object(tg_bot, "append_profile_log"),
            ):
                res = tg_bot.start_dual_l4_combo(profile=prof, spec_id="l4")
                self.assertFalse(res["ok"], res)
                launch.assert_not_called()
                self.assertIn("固定副端口", res["msg"])
                self.assertIn("竞速", res["msg"])
                self.assertIsNone(tg_bot.allocate_local_port("deploy", reserved_ports={18091}, profile=prof))
                res = tg_bot.start_race_task(spec_id="l4", profile=prof)
                self.assertEqual(res["status"], "ok", res)
                self.assertEqual(launch.call_count, 2)
                tasks = [tg_bot.read_slot_task(slot) for slot in res["slots"]]
                self.assertEqual([t["local_port"] for t in tasks], [res["port"]] * 2)
                self.assertEqual([t["extra_local_ports"] for t in tasks], [[18091]] * 2)
                self.assertEqual(len({t["race_id"] for t in tasks}), 1)

    def test_v044_m2_stopped_own_ports_do_not_exempt_sibling_or_listener(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_path = _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
            tasks = pathlib.Path(tmp, "state", "tasks")
            tasks.mkdir(parents=True)
            own = {"slot": "pro-slot-01", "status": "stopped", "local_port": 18090,
                   "extra_local_ports": [18091]}
            sibling = dict(own, slot="pro-slot-02", status="online", local_port=18092, extra_local_ports=[18091])
            for td in (own, sibling):
                (tasks / (td["slot"] + ".json")).write_text(json.dumps(td), encoding="utf-8")
            pathlib.Path(tmp, "want").mkdir()
            (pathlib.Path(tmp, "want") / "pro-slot-02").write_text("", encoding="utf-8")
            prof = {"extra_local_ports": [18091]}
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value={18091}),
            ):
                self.assertTrue(tg_bot._profile_extra_ports_busy(
                    prof, exclude_slots={"pro-slot-01"}, own_ports={18090, 18091}))
                self.assertIsNone(tg_bot._resolve_launch_port_locked(
                    slot="pro-slot-01", dmode="deploy", prof=prof, forced_port=18090,
                    race_id="", race_peers=None))
                (tasks / "pro-slot-02.json").unlink()
                # A stopped slot cannot exempt even a foreign listener on its historical port.
                self.assertIsNone(tg_bot._resolve_launch_port_locked(
                    slot="pro-slot-01", dmode="deploy", prof=prof, forced_port=None,
                    race_id="", race_peers=None))
                pathlib.Path(tmp, "bound").mkdir()
                pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/owned", encoding="utf-8")
                pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
                self.assertEqual(tg_bot._resolve_launch_port_locked(
                    slot="pro-slot-01", dmode="deploy", prof=prof, forced_port=18090,
                    race_id="", race_peers=None), 18090)
                self.assertIsNone(tg_bot._resolve_launch_port_locked(
                    slot="pro-slot-01", dmode="deploy", prof=prof, forced_port=18091,
                    race_id="", race_peers=None))

    def test_v044_m3_s3_s5_live_config_authority_and_health_budget(self) -> None:
        import subprocess as sp
        source = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
        config_py = re.search(r"CFG_OUT=.*?<<'PY'\n(.*?)\nPY", source, re.S).group(1)
        alloc = re.search(r"allocate_or_confirm_deploy_port\(\).*?<<'PY'\n(.*?)\nPY", source, re.S).group(1)
        with tempfile.TemporaryDirectory() as tmp:
            p_path = _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
            raw = json.loads(pathlib.Path(p_path).read_text(encoding="utf-8"))
            tasks = pathlib.Path(tmp, "state", "tasks")
            tasks.mkdir(parents=True)
            task_path = tasks / "pro-slot-01.json"
            task = {"slot": "pro-slot-01", "profile_id": "hooked-l4", "account": "primary_pro",
                    "status": "stopped", "local_port": 18090, "extra_local_ports": [18091],
                    "profile_snapshot": {"extra_local_ports": [18091], "krea2": {"deferred_health": True}}}
            env = {k: v for k, v in os.environ.items() if not k.startswith(("COLAB_", "KESTREL_"))}
            env.update(KESTREL_HOME=tmp, KA_DIR=tmp, VENV_PY=sys.executable)
            for ls, expected_defer, expected_wait in (
                ({"deferred_health": False}, "0", "20"),
                ({"deferred_health": True}, "1", "1200"),
                ({"deferred_health": True, "health_timeout_sec": 1300, "startup_timeout_sec": 1500}, "1", "1500"),
            ):
                with self.subTest(llama_server=ls):
                    raw["profiles"]["hooked-l4"]["llama_server"] = ls
                    pathlib.Path(p_path).write_text(json.dumps(raw), encoding="utf-8")
                    task_path.write_text(json.dumps(task), encoding="utf-8")
                    r = sp.run(["bash", os.path.join(_REPO_ROOT, "scripts", "snipe.sh"), "--slot", "pro-slot-01", "--print-config"],
                               env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    cfg = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
                    with self.subTest(check="extra-authority"):
                        self.assertEqual(cfg["EXTRA_LOCAL_PORTS"], "")
                    resolved = sp.run([sys.executable, "-c", config_py, tmp, "pro-slot-01", _REPO_ROOT],
                                      env=dict(env, KESTREL_BIN_DIR=os.path.join(_REPO_ROOT, "bin")),
                                      capture_output=True, text=True, timeout=10)
                    self.assertEqual(resolved.returncode, 0, resolved.stderr)
                    with self.subTest(check="deferred-authority"):
                        self.assertEqual(resolved.stdout.splitlines()[17], expected_defer)
                    with self.subTest(check="health-budget"):
                        self.assertEqual(cfg.get("DEFERRED_HEALTH_WAIT_SEC"), expected_wait)
                    self.assertEqual(json.loads(task_path.read_text(encoding="utf-8")), task)
            # Real allocation heredoc: legacy 17 args shrink old extras; explicit input wins.
            argv = [tmp, "pro-slot-01", "18090", "", "hooked-l4", "primary_pro", "Pro", "l4", "L4",
                    "VARIANT_GPU", "L4", "SHAPE_STANDARD", "deploy", "", "test.log", "1", "noop.py"]
            for extra, expected in (([], []), (["18095"], [18095])):
                with self.subTest(extra=extra):
                    r = sp.run([sys.executable, "-c", alloc, *argv, *extra], capture_output=True, text=True, timeout=10)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(json.loads(task_path.read_text(encoding="utf-8"))["extra_local_ports"], expected)
            wait_block = source.split('if [ -n "${KESTREL_SNIPE_HEALTH_WAIT_SEC:-}" ]; then', 1)[1].split("  _hw_dead_ms=", 1)[0]
            for override, expected in (("", "1500"), ("7", "7")):
                r = sp.run(["bash", "-c", 'if [ -n "${KESTREL_SNIPE_HEALTH_WAIT_SEC:-}" ]; then' + wait_block + '\nprintf "%s" "$_hw_sec"'],
                           env=dict(env, DEFERRED_HEALTH="1", DEFERRED_HEALTH_WAIT_SEC="1500", KESTREL_SNIPE_HEALTH_WAIT_SEC=override),
                           capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout, expected)

    def test_v044_m4_krea2_auth_resolution_and_fail_fast(self) -> None:
        import contextlib
        import io
        import image_server_hook as image
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(image._llama, "KA_DIR", tmp):
            # main must fail before upload/start, emitting only a configuration error.
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(image._llama, "_resolve_active_profile", return_value=("image", {})),
                mock.patch.object(image._llama, "_validate_cli_inputs", return_value=""),
                mock.patch.object(image, "extract_krea2_spec", return_value={"env": {}, "model_id": "model", "work_dir": "/content/image"}),
                mock.patch.object(image._llama, "resolve_account_credentials", return_value=("unused", "", "Pro")),
                mock.patch.object(image._llama, "_load_colab_mcp_client"),
                mock.patch.object(image._llama, "ensure_hook_session", return_value="session") as ensure,
                mock.patch.object(image._llama, "run_remote_prepull") as prepull,
                mock.patch.object(image._llama, "_host_hf_token", return_value=""),
                mock.patch.object(image._llama, "_emit_log") as log,
                mock.patch.object(image._llama, "_safe_cleanup_hook_mcp") as cleanup,
                mock.patch.object(image, "_upload_server_code") as upload,
                mock.patch.object(image._llama, "_mcp_exec_checked", return_value="ready") as execute,
            ):
                for phase in ("cutover", "full"):
                    for action in (ensure, prepull, execute, cleanup):
                        action.reset_mock()
                    with self.subTest(phase=phase):
                        self.assertEqual(image.main(["runtime", "--phase", phase, "--account", "primary_pro"]), 2)
                        prepull.assert_not_called()
                        ensure.assert_not_called()
                        upload.assert_not_called()
                        execute.assert_not_called()
                        cleanup.assert_not_called()  # No client/session was opened.
                        self.assertIn("krea2 requires KREA2_MCP_TOKEN", str(log.call_args_list))
                for phase in ("prepull", "rollback"):
                    for action in (ensure, prepull, execute, cleanup):
                        action.reset_mock()
                    with self.subTest(phase=phase):
                        self.assertEqual(image.main(["runtime", "--phase", phase, "--account", "primary_pro"]), 0)
                        self.assertEqual(ensure.call_count, 1)
                        self.assertEqual(prepull.call_count, int(phase == "prepull"))
                        self.assertEqual(execute.call_count, int(phase == "rollback"))
                        upload.assert_not_called()
                        cleanup.assert_called_once()
                        for action in (ensure, prepull, execute, cleanup):
                            action.reset_mock()
            for raw, expected in (
                ("sec#ret", "sec#ret"), ("sec#ret # note", "sec#ret"),
                ('"sec#ret" # comment', "sec#ret"), ('"file tok"', "file tok"),
                ("'sq tok'", "sq tok"), ("0#1", "0#1"), ("$(id)", "$(id)"),
                ("good;rm", ""), ("# comment", ""), ("", ""),
            ):
                for prefix in ("", "export ", "export\t"):
                    with self.subTest(raw=raw, prefix=prefix), mock.patch.dict(os.environ, {}, clear=True):
                        pathlib.Path(tmp, ".env").write_text(prefix + "KREA2_MCP_TOKEN=" + raw + "\n", encoding="utf-8")
                        captured = io.StringIO()
                        with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
                            value = image._host_env_value("KREA2_MCP_TOKEN")
                        self.assertEqual(value, expected)
                        self.assertEqual(captured.getvalue(), "")
            for host, dotenv, profile_env, expected in (
                ({"KREA2_MCP_TOKEN": "host-test-value"}, "", {}, {"KREA2_MCP_TOKEN": "host-test-value"}),
                ({}, 'export KREA2_MCP_TOKEN="file-test-value"\n', {}, {"KREA2_MCP_TOKEN": "file-test-value"}),
                ({"KREA2_ALLOW_NO_AUTH": "1"}, "", {}, {"KREA2_ALLOW_NO_AUTH": "1"}),
                ({}, "KREA2_ALLOW_NO_AUTH=1\n", {}, {"KREA2_ALLOW_NO_AUTH": "1"}),
                ({"KREA2_MCP_TOKEN": "host-test-value"}, "", {"KREA2_MCP_TOKEN": "profile-test-value"}, {"KREA2_MCP_TOKEN": "profile-test-value"}),
                ({}, "", {}, {}),
                ({}, "", {"KREA2_ALLOW_NO_AUTH": "true"}, {"KREA2_ALLOW_NO_AUTH": "true"}),
            ):
                with self.subTest(host_keys=list(host), profile_keys=list(profile_env)), mock.patch.dict(os.environ, host, clear=True):
                    pathlib.Path(tmp, ".env").write_text(dotenv, encoding="utf-8")
                    spec = {"env": dict(profile_env)}
                    captured = io.StringIO()
                    with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
                        ok, err = image.resolve_krea2_auth_env(spec)
                    self.assertEqual(spec["env"], expected)
                    self.assertEqual(ok, bool(expected.get("KREA2_MCP_TOKEN") or expected.get("KREA2_ALLOW_NO_AUTH") == "1"))
                    self.assertEqual(bool(err), not ok)
                    self.assertEqual(captured.getvalue(), "")

    def test_v044_s1_same_hook_cleanup_and_deploying_port_union(self) -> None:
        from types import SimpleNamespace
        import hot_swap
        with tempfile.TemporaryDirectory() as tmp:
            plan = SimpleNamespace(ka_dir=tmp, slot="pro-slot-01")
            dual = {"llama_server": {}, "extra_local_ports": [18091]}
            single = {"llama_server": {}}
            with mock.patch.object(hot_swap, "_cleanup_host_relay_port") as clean:
                hot_swap._cleanup_cross_hook_transition(plan, dual, "examples/llama_server_hook.py", 18090,
                                                        single, "examples/llama_server_hook.py", 18090)
                with self.subTest(check="same-hook"):
                    self.assertEqual(clean.call_args_list, [mock.call(tmp, "pro-slot-01", 18091)])
            task = {"local_port": 18090, "extra_local_ports": [18093], "profile_snapshot": dual}
            for status, ports in (("deploying", [18090, 18093, 18091]), ("online", [18090, 18093])):
                with (
                    self.subTest(status=status),
                    mock.patch.object(tg_bot, "read_slot_task", return_value=dict(task, status=status)),
                    mock.patch.object(tg_bot, "_safe_load_accounts", return_value={}),
                    mock.patch.object(tg_bot, "_clean_unused_slot_port") as clean,
                ):
                    tg_bot.cleanup_slot_all_ports("pro-slot-01", profile=single)
                    self.assertEqual([call.args[1] for call in clean.call_args_list], ports)

    def test_v044_s2_docs_reject_release_badge_version_drift(self) -> None:
        import check_docs
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(check_docs, "REPO_ROOT", pathlib.Path(tmp)):
            version = pathlib.Path(_REPO_ROOT, "VERSION").read_text(encoding="utf-8").strip()
            bad_ver = "0.4.3" if version != "0.4.3" else "0.4.2"
            pathlib.Path(tmp, "VERSION").write_text(f"{version}\n", encoding="utf-8")
            for filename in ("README.md", "README.zh-CN.md"):
                text = pathlib.Path(_REPO_ROOT, filename).read_text(encoding="utf-8")
                for bad in (None, "alt", "src"):
                    with self.subTest(filename=filename, bad=bad):
                        changed = text
                        if bad == "alt":
                            changed = changed.replace(f"Release: v{version}", f"Release: v{bad_ver}")
                            self.assertNotEqual(changed, text, f"{filename} missing Release: v{version}")
                        elif bad == "src":
                            changed = changed.replace(f"Release-v{version}-", f"Release-v{bad_ver}-")
                            self.assertNotEqual(changed, text, f"{filename} missing Release-v{version}-")
                        pathlib.Path(tmp, filename).write_text(changed, encoding="utf-8")
                        errors = []
                        check_docs.check_readme(filename, is_zh=(filename == "README.zh-CN.md"), errors=errors)
                        self.assertEqual(bool(errors), bad is not None, errors)
                        if bad:
                            self.assertTrue(any("Release badge" in err for err in errors), errors)

    def test_v044_s4_load_error_is_hard_failure_and_krea2_probe_path(self) -> None:
        import http.server
        import subprocess as sp
        import threading
        import kestrel_common
        state = {"code": 200, "body": {"loaded": True}, "paths": []}
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_GET(self):
                state["paths"].append(self.path)
                body = state["body"].encode() if isinstance(state["body"], str) else json.dumps(state["body"]).encode()
                self.send_response(state["code"])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        source = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        fns = "resolve_slot_tunnel_target(){" + source.split("resolve_slot_tunnel_target(){", 1)[1].split("\nprobe_exec(){", 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = pathlib.Path(tmp, "state", "pro-slot-01")
            state_dir.mkdir(parents=True)
            pathlib.Path(tmp, "state", "tasks").mkdir()
            prof = {"krea2": {"check_endpoint": "ready"}}
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps({"profiles": {"image": prof}}), encoding="utf-8")
            pathlib.Path(tmp, "state/tasks/pro-slot-01.json").write_text(json.dumps({
                "profile_id": "image", "status": "online", "deploy_mode": "deploy", "local_port": port}), encoding="utf-8")
            with self.subTest(check="krea2-path"):
                self.assertEqual(kestrel_common._profile_health_path(prof), "/ready")
            script = fns + '\n_slot_swap_active(){ return 1; }; _clear_stale_swap_markers(){ :; }; log(){ :; }; trigger_slot_tunnel_self_heal(){ echo heal; }; KA="$1"; M=pro-slot-01; M_STATE="$KA/state/$M"; check_slot_tunnel_watchdog\n'
            for code, body, ready, verdict in (
                (503, {"loaded": False, "load_error": "failed"}, False, "B"),
                (200, {"loaded": True, "load_error": "failed"}, False, "B"),
                (503, {"loaded": False}, False, "L"),
                (200, {"loaded": False}, False, "L"),
                (200, {"loaded": None}, False, "L"),
                (200, {"loaded": True}, True, "H"),
                (200, {"status": "ready"}, True, "H"),
                (200, {"loaded": True, "load_error": " "}, True, "H"),
                (200, "ready", True, "H"),
                (200, "", True, "H"),
            ):
                with self.subTest(code=code, body=body):
                    state.update(code=code, body=body, paths=[])
                    with self.subTest(check="telegram-readiness"):
                        ok, info = tg_bot.check_health(port, timeout=1, path="/ready")
                        self.assertEqual(ok, ready, info)
                        if code == 200 and not ready:
                            self.assertTrue(info.startswith("load_error:" if body.get("load_error") else "loading:"), info)
                    state["paths"].clear()
                    with self.subTest(check="common-readiness"):
                        self.assertEqual(kestrel_common._http_probe_ready(port, "/ready", 1), ready)
                    (state_dir / "tunnel-fails").write_text("1\n", encoding="utf-8")
                    (state_dir / "tunnel-loading-since").unlink(missing_ok=True)
                    r = sp.run(["bash", "-c", script, "watchdog", tmp], capture_output=True, text=True, timeout=10,
                               env=dict(os.environ, MCP_PY=sys.executable, KESTREL_TUNNEL_LOADING_GRACE_SEC="600", KESTREL_TUNNEL_FAIL_THRESHOLD="2"))
                    self.assertEqual(r.returncode, 0, r.stderr)
                    with self.subTest(check="watchdog-verdict"):
                        self.assertEqual(r.stdout.strip(), "heal" if verdict == "B" else "")
                    with self.subTest(check="watchdog-path"):
                        self.assertEqual(state["paths"], ["/ready", "/ready"])
                    with self.subTest(check="watchdog-grace"):
                        self.assertEqual((state_dir / "tunnel-loading-since").exists(), verdict == "L")
                    fails = state_dir / "tunnel-fails"
                    self.assertEqual(fails.read_text().strip() if fails.exists() else "", {"B": "2", "L": "1", "H": ""}[verdict])

    def test_v044_concurrent_stale_task_and_inflight_cas(self) -> None:
        import concurrent.futures
        import threading
        import kestrel_common as common
        with tempfile.TemporaryDirectory() as tmp:
            task_dir = pathlib.Path(tmp, "state", "tasks")
            task_dir.mkdir(parents=True)
            state_dir = pathlib.Path(tmp, "state", "pro-slot-01")
            state_dir.mkdir()
            task_path = task_dir / "pro-slot-01.json"
            marker = state_dir / "create-inflight"
            item = {"path": str(marker), "raw": "old-round", "slot": "pro-slot-01"}
            for round_no in range(3):
                with self.subTest(round=round_no), concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    task_path.write_text(json.dumps({"status": "sniping", "updated_at": 1}), encoding="utf-8")
                    barrier = threading.Barrier(8, timeout=10)
                    def evaluate(*args):
                        barrier.wait()
                        return {"kind": "stale", "new_status": "stopped"}
                    with mock.patch.object(common, "evaluate_stale_slot_task", side_effect=evaluate), mock.patch.object(common, "atomic_write_text", wraps=common.atomic_write_text) as write:
                        results = list(pool.map(lambda _: common.advance_stale_slot_task(tmp, "pro-slot-01", now=1000), range(8)))
                        self.assertEqual(write.call_count, 1)
                        self.assertEqual(sum(r["new_status"] == "stopped" for r in results), 1)
                        self.assertEqual(json.loads(task_path.read_text())["status"], "stopped")
                    marker.write_text("old-round", encoding="utf-8")
                    barrier = threading.Barrier(8, timeout=10)
                    def sniper_alive(*args):
                        barrier.wait()
                        return False
                    with mock.patch.object(common, "slot_sniper_alive", side_effect=sniper_alive), mock.patch.object(common, "_mark_slot_task_stopped") as stop:
                        consumed = list(pool.map(lambda _: common._consume_inflight_marker(tmp, item, 1000), range(8)))
                        self.assertEqual(sum(consumed), 1)
                        stop.assert_called_once_with(tmp, "pro-slot-01", 1000)
                        self.assertFalse(marker.exists())
            # Refresh during the unlocked probe must defeat both stale CAS operations.
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                for target in ("task", "marker"):
                    with self.subTest(refresh=target):
                        task_path.write_text(json.dumps({"status": "sniping", "updated_at": 1}), encoding="utf-8")
                        marker.write_text("old-round", encoding="utf-8")
                        entered, release = threading.Event(), threading.Event()
                        def probe(*args):
                            entered.set()
                            if not release.wait(10):
                                raise AssertionError("refresh fixture timed out")
                            return {"kind": "stale", "new_status": "stopped"} if target == "task" else False
                        fn = "evaluate_stale_slot_task" if target == "task" else "slot_sniper_alive"
                        with mock.patch.object(common, fn, side_effect=probe), mock.patch.object(common, "_mark_slot_task_stopped") as stop:
                            future = pool.submit(common.advance_stale_slot_task, tmp, "pro-slot-01", 1000) if target == "task" else pool.submit(common._consume_inflight_marker, tmp, item, 1000)
                            try:
                                self.assertTrue(entered.wait(10))
                                task_path.write_text(json.dumps({"status": "online", "updated_at": 2000}), encoding="utf-8")
                                marker.write_text("new-round", encoding="utf-8")
                            finally:
                                release.set()
                            result = future.result(timeout=10)
                            self.assertEqual(result["kind"] if target == "task" else result, "busy" if target == "task" else False)
                            stop.assert_not_called()
                            self.assertEqual(marker.read_text(), "new-round")
                            self.assertEqual(json.loads(task_path.read_text()), {"status": "online", "updated_at": 2000})

    def test_keepalive_fd9_closed_for_mcp_children_and_lock_busy_log(self) -> None:
        import fcntl
        import subprocess as sp

        ka_sh = os.path.join(_REPO_ROOT, "keepalive.sh")
        with tempfile.TemporaryDirectory() as tmp:
            for d in (
                "want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01",
                "accounts/primary_pro/.config/colab-cli",
            ):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text("{}", encoding="utf-8")
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps({
                "default": "keepalive-only",
                "default_account": "primary_pro",
                "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
            }), encoding="utf-8")
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-fd9-1\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "mcp_session").write_text(
                "runtimes/rt-fd9-1/sessions/pro-slot-01\n", encoding="utf-8"
            )
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "online", "runtime_name": "runtimes/rt-fd9-1",
            }), encoding="utf-8")
            fd_log = os.path.join(tmp, "fd9.log")
            fake_mcp = os.path.join(tmp, "fake_mcp.py")
            pathlib.Path(fake_mcp).write_text(
                "import json, os, sys\n"
                "tool = sys.argv[2] if len(sys.argv) > 2 else ''\n"
                f"with open({fd_log!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(f'{tool} fd9={os.path.exists(\"/proc/self/fd/9\")}\\n')\n"
                "if tool == 'list_runtimes':\n"
                "    print(json.dumps({'runtimes': [{'name': 'runtimes/rt-fd9-1'}]}))\n"
                "elif tool == 'execute_code':\n"
                "    print(json.dumps({'stdout': 'ka 12345.0 act=0\\n'}))\n"
                "else:\n"
                "    print('{}')\n",
                encoding="utf-8",
            )
            fake_colab = os.path.join(tmp, "fake_colab.sh")
            pathlib.Path(fake_colab).write_text(
                "#!/bin/bash\n"
                "printf 'Subscription tier: Free\\nCurrent balance: 0.00 compute units\\nUsage rate: 0.00/hr\\nActive assignments: 0\\n'\n",
                encoding="utf-8",
            )
            os.chmod(fake_colab, 0o755)
            env = {k: v for k, v in os.environ.items() if not k.startswith(("TG_", "KESTREL_IDLE_", "KESTREL_RECONCILE_"))}
            env.update({
                "KESTREL_HOME": tmp,
                "KA_DIR": tmp,
                "MCP_PY": sys.executable,
                "MCP_BIN": fake_mcp,
                "KESTREL_COLAB_BIN": fake_colab,
                "KA_TG_NOTIFY": "/bin/true",
                "KESTREL_IDLE_WARN_SEC": "0",
                "KESTREL_RECONCILE_INTERVAL_SEC": "0",
            })
            r1 = sp.run(["bash", ka_sh, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r1.returncode, 0, r1.stderr or r1.stdout)
            lines = pathlib.Path(fd_log).read_text(encoding="utf-8").splitlines()
            self.assertTrue(any(ln.startswith("list_runtimes ") for ln in lines), lines)
            self.assertTrue(any(ln.startswith("execute_code ") for ln in lines), lines)
            self.assertEqual([ln for ln in lines if "fd9=True" in ln], [], "MCP children must not inherit keepalive fd 9")

            # flock busy: an overlapping tick logs a timestamped line and exits 0
            lock_p = os.path.join(tmp, "state", "keepalive.lock")
            with open(lock_p, "a+", encoding="utf-8") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                r2 = sp.run(["bash", ka_sh, "--once"], env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r2.returncode, 0, r2.stderr or r2.stdout)
            log_txt = pathlib.Path(tmp, "logs", "keepalive.log").read_text(encoding="utf-8")
            self.assertRegex(log_txt, r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} keepalive lock busy; skipping overlapping tick")

    def test_stale_deploy_state_self_heals_idle_guard_panel_and_swap(self) -> None:
        import subprocess as sp
        import time as time_mod

        import hot_swap  # noqa: PLC0415
        import kestrel_common  # noqa: PLC0415

        ka_sh = os.path.join(_REPO_ROOT, "keepalive.sh")
        with tempfile.TemporaryDirectory() as tmp:
            for d in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            p_path = _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-stale-1\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "mcp_session").write_text(
                "runtimes/rt-stale-1/sessions/pro-slot-01\n", encoding="utf-8"
            )
            t_path = os.path.join(tmp, "state", "tasks", "pro-slot-01.json")
            base_task = {
                "slot": "pro-slot-01", "account": "primary_pro", "tier": "Pro", "status": "deploying",
                "deploy_mode": "deploy", "supports_deploy": True, "local_port": 18090,
                "spec_id": "l4", "spec_label": "L4", "profile_id": "hooked-l4",
                "runtime_name": "runtimes/rt-stale-1", "updated_at": time_mod.time(),
            }
            pathlib.Path(t_path).write_text(json.dumps(base_task), encoding="utf-8")
            notify_log = os.path.join(tmp, "notify.log")
            fake_notify = os.path.join(tmp, "fake_notify.sh")
            pathlib.Path(fake_notify).write_text(f"#!/bin/bash\nprintf '%s\\n' \"$*\" >> {notify_log!r}\n", encoding="utf-8")
            os.chmod(fake_notify, 0o755)
            fake_mcp = os.path.join(tmp, "fake_mcp.py")
            pathlib.Path(fake_mcp).write_text(
                "import json, sys\n"
                "tool = sys.argv[2] if len(sys.argv) > 2 else ''\n"
                "if tool == 'list_runtimes':\n"
                "    print(json.dumps({'runtimes': [{'name': 'runtimes/rt-stale-1'}]}))\n"
                "elif tool == 'execute_code':\n"
                "    print(json.dumps({'stdout': 'ka 12345.0 act=0\\n'}))\n"
                "else:\n"
                "    print('{}')\n",
                encoding="utf-8",
            )
            fake_colab = os.path.join(tmp, "fake_colab.sh")
            pathlib.Path(fake_colab).write_text(
                "#!/bin/bash\n"
                "printf 'Subscription tier: Free\\nCurrent balance: 0.00 compute units\\nUsage rate: 0.00/hr\\nActive assignments: 0\\n'\n",
                encoding="utf-8",
            )
            os.chmod(fake_colab, 0o755)
            env = {
                k: v for k, v in os.environ.items()
                if not k.startswith(("TG_", "KESTREL_IDLE_", "KESTREL_STATE_STALE_", "KESTREL_RECONCILE_"))
            }
            env.update({
                "KESTREL_HOME": tmp,
                "KA_DIR": tmp,
                "MCP_PY": sys.executable,
                "MCP_BIN": fake_mcp,
                "KESTREL_COLAB_BIN": fake_colab,
                "KA_TG_NOTIFY": fake_notify,
                "KESTREL_IDLE_WARN_SEC": "3600",
                "KESTREL_RECONCILE_INTERVAL_SEC": "0",
            })
            ig_p = os.path.join(tmp, "state", "pro-slot-01", "idle_guard.json")

            # Fresh deploying task: still exempt, idle evaluation is skipped entirely
            r_fresh = sp.run(["bash", ka_sh, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r_fresh.returncode, 0, r_fresh.stderr or r_fresh.stdout)
            self.assertFalse(os.path.exists(ig_p), "fresh deploying task must keep skipping idle evaluation")
            self.assertEqual(json.loads(pathlib.Path(t_path).read_text(encoding="utf-8"))["status"], "deploying")

            # Stale deploying task with no live sniper/swap: self-heal + idle evaluation resumes
            pathlib.Path(t_path).write_text(
                json.dumps(dict(base_task, updated_at=time_mod.time() - 4000)), encoding="utf-8"
            )
            r_stale = sp.run(["bash", ka_sh, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r_stale.returncode, 0, r_stale.stderr or r_stale.stdout)
            self.assertTrue(os.path.isfile(ig_p), "stale deploying state must release the idle guard")
            healed = json.loads(pathlib.Path(t_path).read_text(encoding="utf-8"))
            self.assertEqual((healed["status"], healed["last_error"]), ("deploy_failed", "stale_deploy_timeout"))
            self.assertIn("部署状态超时", pathlib.Path(notify_log).read_text(encoding="utf-8"))

            # Shared helpers: disabled threshold or a live sniper keeps the state authoritative
            pathlib.Path(t_path).write_text(
                json.dumps(dict(base_task, updated_at=time_mod.time() - 4000)), encoding="utf-8"
            )
            self.assertEqual(kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01", stale_sec=0)["kind"], "busy")
            sleeper = sp.Popen(["sleep", "30"])
            sniper_pid_f = os.path.join(tmp, "state", "pro-slot-01", "sniper.pid")
            try:
                pathlib.Path(sniper_pid_f).write_text(f"{sleeper.pid}\n", encoding="utf-8")
                self.assertEqual(kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01")["kind"], "busy")
            finally:
                sleeper.terminate()
                sleeper.wait(timeout=5)
                os.unlink(sniper_pid_f)
            self.assertEqual(kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01")["kind"], "stale")

            # Reviewer-R2: the probe runs outside state/tasks.lock and the locked write
            # re-checks status + updated_at, so a concurrent refresh is never clobbered
            orig_eval = kestrel_common.evaluate_stale_slot_task

            def _eval_then_refresh(ka_dir, slot, now=None, stale_sec=None):
                res = orig_eval(ka_dir, slot, now=now, stale_sec=stale_sec)
                pathlib.Path(t_path).write_text(
                    json.dumps(dict(base_task, status="online", updated_at=time_mod.time())), encoding="utf-8"
                )
                return res

            with mock.patch.object(
                kestrel_common, "evaluate_stale_slot_task", side_effect=_eval_then_refresh
            ):
                res_race = kestrel_common.advance_stale_slot_task(tmp, "pro-slot-01")
            self.assertEqual(res_race["kind"], "busy")
            self.assertEqual(json.loads(pathlib.Path(t_path).read_text(encoding="utf-8"))["status"], "online")
            pathlib.Path(t_path).write_text(
                json.dumps(dict(base_task, updated_at=time_mod.time() - 4000)), encoding="utf-8"
            )

            # Panel + /switch: a stale deploying bound slot is deploy_failed and swappable again
            def _slot_state(prof: dict) -> tuple[str, list[str]]:
                recs = [s for s in tg_bot.discover_slot_states(prof) if s["slot"] == "pro-slot-01"]
                return recs[0]["state"], [s["slot"] for s in tg_bot.get_swappable_bound_slots(prof)]

            panel_mocks = (
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "unreachable")),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "get_cu_usage", return_value={"ok": True, "balance": 90.0}),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, [{"name": "runtimes/rt-stale-1"}], "")),
            )
            for cm in panel_mocks:
                cm.start()
            try:
                _, prof, _ = tg_bot.get_active_profile()
                self.assertEqual(_slot_state(prof), ("deploy_failed", ["pro-slot-01"]))
                plan, err = hot_swap.build_swap_plan(tmp, "pro-slot-01", "hooked-l4")
                self.assertIsNotNone(plan, err)

                # Negative control: a fresh deploying task still blocks /switch
                pathlib.Path(t_path).write_text(json.dumps(dict(base_task, updated_at=time_mod.time())), encoding="utf-8")
                self.assertEqual(_slot_state(prof), ("deploying", []))
                plan_fresh, err_fresh = hot_swap.build_swap_plan(tmp, "pro-slot-01", "hooked-l4")
                self.assertIsNone(plan_fresh)
                self.assertIn("currently deploying", err_fresh)
            finally:
                for cm in reversed(panel_mocks):
                    cm.stop()

    def test_extra_local_ports_claimed_and_protected_across_chain(self) -> None:
        import signal
        import subprocess as sp
        import time
        from types import SimpleNamespace

        import hot_swap  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01", "state/pro-slot-02"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            p_path = _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
            raw = json.loads(pathlib.Path(p_path).read_text(encoding="utf-8"))
            raw["port_pool"] = [18090, 18091, 18092]
            raw["profiles"]["hooked-l4"]["extra_local_ports"] = [18091]
            pathlib.Path(p_path).write_text(json.dumps(raw), encoding="utf-8")
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-extra-1\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "online",
                "deploy_mode": "deploy", "local_port": 18090, "extra_local_ports": [18091],
                "runtime_name": "runtimes/rt-extra-1",
            }), encoding="utf-8")

            prof = raw["profiles"]["hooked-l4"]
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value=set()),
            ):
                self.assertEqual(tg_bot._collect_claimed_ports(exclude_slots={"pro-slot-02"}), {18090, 18091})
                self.assertIsNone(tg_bot.allocate_local_port("deploy", exclude_slots={"pro-slot-02"}, profile=prof))
                self.assertEqual(
                    tg_bot.allocate_local_port("deploy", exclude_slots={"pro-slot-01", "pro-slot-02"}, profile=prof),
                    18090,
                )
                with mock.patch.object(tg_bot, "cleanup_relay_port") as m_clean:
                    tg_bot._clean_unused_slot_port("pro-slot-02", 18091, prof, tg_bot._safe_load_accounts(prof))
                    m_clean.assert_not_called()
                    tg_bot._clean_unused_slot_port("pro-slot-02", 18092, prof, tg_bot._safe_load_accounts(prof))
                    m_clean.assert_called_once_with(18092)

            self.assertEqual(hot_swap._collect_claimed_task_ports(tmp, "pro-slot-02"), {18090, 18091})
            with mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value=set()):
                self.assertEqual(hot_swap._cleanup_host_relay_port(tmp, "pro-slot-02", 18091), [])
                plan_conflict = SimpleNamespace(
                    ka_dir=tmp, slot="pro-slot-02", target_profile=prof, port_pool=[18090, 18091, 18092]
                )
                self.assertEqual(hot_swap._allocate_port_locked(plan_conflict), 0)
                plan_free = SimpleNamespace(
                    ka_dir=tmp, slot="pro-slot-02", target_profile={"local_port": 18090}, port_pool=[18090, 18091, 18092]
                )
                self.assertEqual(hot_swap._allocate_port_locked(plan_free), 18092)

            # S5: a foreign local listener on a target extra port is a conflict, while the
            # slot's own extras/local_port are not; the abort reason names the extras
            plan_other = SimpleNamespace(ka_dir=tmp, slot="pro-slot-02", target_profile=prof, prev_local_port=0)
            self.assertTrue(hot_swap._target_extra_ports_conflict(plan_other, set(), {18091}))
            plan_self = SimpleNamespace(ka_dir=tmp, slot="pro-slot-01", target_profile=prof, prev_local_port=18090)
            self.assertFalse(hot_swap._target_extra_ports_conflict(plan_self, set(), {18091}))

            # M3: a v0.4.2 legacy task (no extra_local_ports key) still owns its profile
            # extras, so /redeploy and a forced /switch of an upgraded dual-mode slot
            # never abort on its own listening secondary tunnel
            legacy_task = {
                "slot": "pro-slot-01", "account": "primary_pro", "status": "online",
                "deploy_mode": "deploy", "local_port": 18090, "profile_id": "hooked-l4",
                "runtime_name": "runtimes/rt-extra-1",
            }
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps(legacy_task), encoding="utf-8"
            )
            # Oracle-R3 Finding 2: the same v0.4.2 sibling still protects its profile's
            # secondary tunnel in hot_swap port allocation / host-relay cleanup.
            self.assertEqual(hot_swap._collect_claimed_task_ports(tmp, "pro-slot-02"), {18090, 18091})
            self.assertEqual(hot_swap._slot_existing_extra_ports(tmp, "pro-slot-01"), set())
            self.assertEqual(hot_swap._slot_existing_extra_ports(tmp, "pro-slot-01", prof), {18091})
            plan_legacy = SimpleNamespace(
                ka_dir=tmp, slot="pro-slot-01", target_profile=prof, prev_local_port=18090, prev_profile=prof
            )
            self.assertFalse(hot_swap._target_extra_ports_conflict(plan_legacy, set(), {18091}))
            plan_legacy_res = SimpleNamespace(
                ka_dir=tmp, slot="pro-slot-01", runtime="runtimes/rt-extra-1",
                target_profile=prof, prev_profile=prof, prev_local_port=18090,
                port_pool=[18090, 18091, 18092], log_file=os.path.join(tmp, "logs", "swap.log"),
            )
            with mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value={18091}):
                self.assertEqual(hot_swap._reserve_cutover_slot_and_port(plan_legacy_res), (0, 18090, ""))
            # profile_snapshot alone (without plan.prev_profile) is enough too
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps(dict(legacy_task, profile_snapshot=prof)), encoding="utf-8"
            )
            plan_legacy_snap = SimpleNamespace(
                ka_dir=tmp, slot="pro-slot-01", target_profile=prof, prev_local_port=18090
            )
            self.assertFalse(hot_swap._target_extra_ports_conflict(plan_legacy_snap, set(), {18091}))

            # R6: failed deploy rollback restores old extras; SIGKILL after reserve
            # must not hide an old listening secondary behind the target extras.
            r6_task_path = pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json")
            plan_failed = SimpleNamespace(**dict(
                vars(plan_legacy_res), target_profile_id="target-extra",
                target_profile=dict(prof, extra_local_ports=[18093]), target_raw_script="noop_hook.py",
                prev_profile_id="hooked-l4", prev_deploy_mode="deploy",
                prev_script_path="noop_hook.py", prev_raw_script="noop_hook.py", force=True, notify_tg=False,
            ))
            with (
                self.subTest(probe="R6", path="rollback-failed"),
                mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value={18090, 18091}),
                mock.patch.object(hot_swap, "_invoke_hook_phase", return_value=7) as failed_hook,
                mock.patch.object(hot_swap, "_cleanup_host_relay_port") as clean_relay,
            ):
                r6_task_path.write_text(
                    json.dumps(dict(legacy_task, extra_local_ports=[18091], profile_snapshot=prof)), encoding="utf-8"
                )
                self.assertEqual(hot_swap._reserve_cutover_slot_and_port(plan_failed), (0, 18090, ""))
                self.assertEqual(json.loads(r6_task_path.read_text(encoding="utf-8"))["extra_local_ports"], [18093])
                rb_rc = hot_swap._execute_rollback(plan_failed, 0.0, target_port=18090)
                failed_hook.assert_called_once_with(
                    plan_failed, "noop_hook.py", "hooked-l4", prof, "rollback", 18090, force_hook=True
                )
                clean_relay.assert_has_calls(
                    [mock.call(tmp, "pro-slot-01", 18093), mock.call(tmp, "pro-slot-01", 18090)],
                    any_order=False,
                )
                self.assertEqual(
                    [call.args[2] for call in clean_relay.call_args_list], [18093, 18090]
                )
                self.assertEqual(rb_rc, hot_swap.EXIT_CUTOVER_FAILED)
                failed_task = json.loads(r6_task_path.read_text(encoding="utf-8"))
                self.assertEqual(failed_task["status"], "deploy_failed")
                self.assertEqual(failed_task["local_port"], 18090)
                self.assertEqual(failed_task["extra_local_ports"], [18091])
                self.assertFalse(hot_swap._target_extra_ports_conflict(plan_legacy_snap, set(), {18091}))
            with self.subTest(probe="R6", path="sigkill-residue"):
                r6_task_path.write_text(
                    json.dumps(dict(legacy_task, extra_local_ports=[18093], profile_snapshot=prof)), encoding="utf-8"
                )
                self.assertEqual(hot_swap._slot_existing_extra_ports(tmp, "pro-slot-01"), {18091, 18093})
                self.assertEqual(
                    hot_swap._slot_existing_extra_ports(tmp, "pro-slot-01", {"extra_local_ports": [18094]}),
                    {18091, 18093, 18094},
                )
                self.assertFalse(hot_swap._target_extra_ports_conflict(plan_legacy_snap, set(), {18091}))

            # M3 (tg_bot): the same legacy task falls back to its profile extras in
            # _collect_claimed_ports / _clean_unused_slot_port / _resolve_launch_port_locked
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps(legacy_task), encoding="utf-8"
            )
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value={18091}),
            ):
                self.assertEqual(tg_bot._collect_claimed_ports(exclude_slots={"pro-slot-02"}), {18090, 18091})
                with mock.patch.object(tg_bot, "cleanup_relay_port") as m_clean:
                    tg_bot._clean_unused_slot_port("pro-slot-02", 18091, prof, tg_bot._safe_load_accounts(prof))
                    m_clean.assert_not_called()
                self.assertEqual(
                    tg_bot._resolve_launch_port_locked("pro-slot-01", "deploy", prof, 18092, "", None), 18092
                )
                pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                    json.dumps(dict(legacy_task, profile_id="", profile_snapshot=prof)), encoding="utf-8"
                )
                self.assertEqual(tg_bot._collect_claimed_ports(exclude_slots={"pro-slot-02"}), {18090, 18091})
            # restore the modern task shape for the snipe.sh scenarios below
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "online",
                "deploy_mode": "deploy", "local_port": 18090, "extra_local_ports": [18091],
                "runtime_name": "runtimes/rt-extra-1",
            }), encoding="utf-8")
            plan_res = SimpleNamespace(
                ka_dir=tmp, slot="pro-slot-02", runtime="runtimes/rt-extra-2",
                target_profile=prof, prev_local_port=0, port_pool=[18090, 18091, 18092],
                log_file=os.path.join(tmp, "logs", "swap.log"),
            )
            pathlib.Path(tmp, "bound", "pro-slot-02").write_text("runtimes/rt-extra-2\n", encoding="utf-8")
            pathlib.Path(tmp, "want", "pro-slot-02").write_text("", encoding="utf-8")
            try:
                with mock.patch.object(hot_swap, "_get_listening_tcp_ports", return_value=set()):
                    code, port, reason = hot_swap._reserve_cutover_slot_and_port(plan_res)
                self.assertEqual((code, port, reason), (hot_swap.EXIT_VALIDATION, 0, "extra_ports_conflict"))
                self.assertIn("extra_local_ports conflict", pathlib.Path(plan_res.log_file).read_text(encoding="utf-8"))
            finally:
                os.unlink(os.path.join(tmp, "bound", "pro-slot-02"))
                os.unlink(os.path.join(tmp, "want", "pro-slot-02"))

            # snipe.sh allocate_or_confirm_deploy_port treats a sibling's extra tunnel as claimed
            hook_py = os.path.join(tmp, "noop_hook.py")
            pathlib.Path(hook_py).write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
            os.chmod(hook_py, 0o755)
            raw["profiles"]["hooked-l4"]["deploy_script"] = "noop_hook.py"
            pathlib.Path(p_path).write_text(json.dumps(raw), encoding="utf-8")
            fake_mcp = os.path.join(tmp, "fake_mcp_acct.sh")
            pathlib.Path(fake_mcp).write_text(
                "#!/bin/bash\n"
                "if [ \"$2\" = \"list_runtimes\" ]; then echo '{\"runtimes\":[]}'; exit 0; fi\n"
                "if [ \"$2\" = \"create_runtime\" ]; then sleep 20; exit 1; fi\n"
                "echo '{}'\n",
                encoding="utf-8",
            )
            os.chmod(fake_mcp, 0o755)
            s_env = dict(
                os.environ, KESTREL_HOME=tmp, MCP_ACCT_BIN=fake_mcp, KA_TG_NOTIFY="/bin/true",
                SNIPE_INTERVAL="1", DISABLE_SYSTEMD_STOP="1", DISABLE_SYSTEMD_RUN="1",
            )
            snipe_sh = os.path.join(_REPO_ROOT, "scripts", "snipe.sh")
            t2_path = os.path.join(tmp, "state", "tasks", "pro-slot-02.json")

            # S4 + M3: a sibling's extra tunnel blocks the standalone snipe.sh allocation,
            # even when that sibling is a v0.4.2 task without an extra_local_ports key
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "online",
                "deploy_mode": "deploy", "local_port": 18090, "profile_id": "hooked-l4",
                "runtime_name": "runtimes/rt-extra-1",
            }), encoding="utf-8")
            proc = sp.Popen(["bash", snipe_sh, "--slot", "pro-slot-02"], env=s_env, stdout=sp.PIPE, stderr=sp.PIPE, text=True)
            try:
                _out_c, _err_c = proc.communicate(timeout=40)
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                    proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 2, _out_c + _err_c)
            self.assertIn("extra_local_ports conflict", _err_c)
            self.assertNotIn("port pool exhausted", _err_c)
            self.assertFalse(os.path.isfile(t2_path), "conflicting extras must abort before the task is written")

            # Once the sibling releases the port, snipe.sh allocates and records extra_local_ports
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "stopped",
                "deploy_mode": "deploy", "local_port": 18090, "extra_local_ports": [18091],
            }), encoding="utf-8")
            os.unlink(os.path.join(tmp, "want", "pro-slot-01"))
            os.unlink(os.path.join(tmp, "bound", "pro-slot-01"))
            proc2 = sp.Popen(["bash", snipe_sh, "--slot", "pro-slot-02"], env=s_env, stdout=sp.PIPE, stderr=sp.PIPE, text=True)
            try:
                for _ in range(120):
                    if os.path.isfile(t2_path) and os.path.getsize(t2_path) > 0:
                        break
                    time.sleep(0.1)
                self.assertTrue(os.path.isfile(t2_path), "snipe never allocated a deploy port")
                t2 = json.loads(pathlib.Path(t2_path).read_text(encoding="utf-8"))
                self.assertEqual(t2["local_port"], 18090)
                self.assertEqual(t2["extra_local_ports"], [18091])
            finally:
                proc2.send_signal(signal.SIGTERM)
                proc2.communicate(timeout=15)

            # M3 (snipe.sh): the slot's own v0.4.2 legacy task keeps its listening
            # secondary tunnel exempt while bound, so a redeploy in place does not conflict
            snipe_src = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
            alloc_py = (
                snipe_src.split("allocate_or_confirm_deploy_port() {", 1)[1]
                .split("<<'PY'\n", 1)[1]
                .split("\nPY\n", 1)[0]
            )
            fake_bin = os.path.join(tmp, "fakebin")
            os.makedirs(fake_bin, exist_ok=True)
            fake_ss = os.path.join(fake_bin, "ss")
            pathlib.Path(fake_ss).write_text(
                "#!/bin/bash\n"
                "echo 'State  Recv-Q Send-Q Local Address:Port Peer Address:Port'\n"
                "echo 'LISTEN 0 4096 127.0.0.1:18091 0.0.0.0:*'\n",
                encoding="utf-8",
            )
            os.chmod(fake_ss, 0o755)
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "stopped",
                "deploy_mode": "deploy", "local_port": 18090, "profile_id": "hooked-l4",
            }), encoding="utf-8")
            pathlib.Path(tmp, "state", "tasks", "pro-slot-02.json").write_text(json.dumps({
                "slot": "pro-slot-02", "account": "primary_pro", "status": "online",
                "deploy_mode": "deploy", "local_port": 18090, "profile_id": "hooked-l4",
            }), encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-02").write_text("runtimes/rt-legacy-2\n", encoding="utf-8")
            r_own = sp.run(
                [
                    sys.executable, "-", tmp, "pro-slot-02", "18090", "", "hooked-l4", "primary_pro",
                    "Pro", "l4", "L4", "VARIANT_GPU", "L4", "SHAPE_STANDARD", "deploy", "",
                    os.path.join(tmp, "logs", "snipe.log"), "1", "noop_hook.py",
                ],
                input=alloc_py, capture_output=True, text=True, timeout=30,
                env=dict(os.environ, PATH=fake_bin + os.pathsep + os.environ.get("PATH", "")),
            )
            self.assertEqual(r_own.returncode, 0, r_own.stderr)
            self.assertEqual(r_own.stdout.strip(), "18090")
            t2_legacy = json.loads(pathlib.Path(tmp, "state", "tasks", "pro-slot-02.json").read_text(encoding="utf-8"))
            self.assertEqual(t2_legacy["extra_local_ports"], [18091])

            # Oracle-R4 A-1: a single-port sibling owns the preferred primary;
            # the target's own secondary must not become its primary instead.
            raw["profiles"]["single"] = {"local_port": 18090}
            pathlib.Path(p_path).write_text(json.dumps(raw), encoding="utf-8")
            single_task = dict(legacy_task, profile_id="single")
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps(single_task), encoding="utf-8")
            pathlib.Path(tmp, "want", "pro-slot-01").touch()
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-extra-1\n", encoding="utf-8")
            pathlib.Path(t2_path).write_text(json.dumps({"status": "sniping", "local_port": 0}), encoding="utf-8")
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "check_health", return_value=(False, "down")),
                mock.patch.object(tg_bot, "_get_listening_ports", return_value={18090}),
            ):
                with self.subTest(probe="A-1", path="pool"):
                    launch_port = tg_bot._resolve_launch_port_locked("pro-slot-02", "deploy", prof, None, "", None)
                    self.assertEqual(launch_port, 18092)
                    payload = tg_bot._build_sniping_task_payload(
                        slot="pro-slot-02", prof=prof, acct="primary_pro", tier="Pro", sid="l4",
                        scfg={}, sup_dep=True, dmode="deploy", port=launch_port, d_script="noop_hook.py",
                    )
                    self.assertNotIn(payload["local_port"], payload["extra_local_ports"])
                for race_id in ("", "race-self-collision"):
                    with self.subTest(probe="A-1", forced_port=18091, race_id=race_id):
                        self.assertIsNone(tg_bot._resolve_launch_port_locked(
                            "pro-slot-02", "deploy", prof, 18091, race_id, None
                        ))

            # A-2: allocation also excludes extras without a listener; cutover
            # must reallocate a now-conflicting old primary, or fail without writing.
            pathlib.Path(tmp, "want", "pro-slot-02").touch()
            self.assertTrue(hot_swap.is_slot_still_owned(tmp, "pro-slot-02", "runtimes/rt-legacy-2"))
            plan_collision = SimpleNamespace(
                ka_dir=tmp, slot="pro-slot-02", runtime="runtimes/rt-legacy-2", target_profile=prof,
                prev_profile={"local_port": 18091}, prev_local_port=18091,
                port_pool=[18090, 18091, 18092], log_file=os.path.join(tmp, "logs", "swap.log"),
            )
            with self.subTest(probe="A-2", path="allocate"), mock.patch.object(
                hot_swap, "_get_listening_tcp_ports", return_value=set()
            ):
                self.assertEqual(hot_swap._allocate_port_locked(plan_collision), 18092)
            for pool, expected in (
                ([18090, 18091, 18092], (0, 18092, "")),
                ([18090, 18091], (hot_swap.EXIT_VALIDATION, 0, "port_pool_exhausted")),
            ):
                with self.subTest(probe="A-2", pool=pool), mock.patch.object(
                    hot_swap, "_get_listening_tcp_ports", return_value={18091}
                ):
                    pathlib.Path(t2_path).write_text(json.dumps(dict(single_task, local_port=18091)), encoding="utf-8")
                    plan_collision.port_pool = pool
                    self.assertFalse(hot_swap._target_extra_ports_conflict(plan_collision, {18090}, {18091}))
                    self.assertEqual(hot_swap._reserve_cutover_slot_and_port(plan_collision), expected)
                    reserved = json.loads(pathlib.Path(t2_path).read_text(encoding="utf-8"))
                    self.assertEqual(reserved["local_port"], 18092 if expected[0] == 0 else 18091)
                    if expected[0] == 0:
                        self.assertEqual(reserved["extra_local_ports"], [18091])

            # A-3: execute the actual snipe heredoc, including cur_p and pre_port reuse.
            pathlib.Path(fake_ss).write_text(
                "#!/bin/bash\necho 'LISTEN 0 4096 127.0.0.1:18090 0.0.0.0:*'\n", encoding="utf-8"
            )
            os.unlink(os.path.join(tmp, "bound", "pro-slot-02"))
            for pre_port, cur_port in ((0, 0), (0, 18091), (18091, 18091)):
                with self.subTest(probe="A-3", pre_port=pre_port, cur_port=cur_port):
                    pathlib.Path(t2_path).write_text(json.dumps({
                        "status": "sniping", "deploy_mode": "deploy", "local_port": pre_port, "profile_id": "hooked-l4",
                    }), encoding="utf-8")
                    allocated = sp.run(
                        [sys.executable, "-", tmp, "pro-slot-02", str(cur_port), "", "hooked-l4", "primary_pro",
                         "Pro", "l4", "L4", "VARIANT_GPU", "L4", "SHAPE_STANDARD", "deploy", "",
                         os.path.join(tmp, "logs", "snipe.log"), "1", "noop_hook.py"],
                        input=alloc_py, capture_output=True, text=True, timeout=30,
                        env=dict(os.environ, PATH=fake_bin + os.pathsep + os.environ.get("PATH", "")),
                    )
                    self.assertEqual(allocated.returncode, 0, allocated.stderr)
                    self.assertEqual(allocated.stdout.strip(), "18092")
                    allocated_task = json.loads(pathlib.Path(t2_path).read_text(encoding="utf-8"))
                    self.assertEqual(allocated_task["local_port"], 18092)
                    self.assertEqual(allocated_task["extra_local_ports"], [18091])

            # B-1 / B-2: task -> snapshot -> current profile, plus keepalive's
            # explicit-key compatibility fallback when the shared module is absent.
            ka_src = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
            resolve_fn = "resolve_slot_tunnel_target(){" + ka_src.split(
                "resolve_slot_tunnel_target(){", 1
            )[1].split("\ntrigger_slot_tunnel_self_heal(){", 1)[0]
            fallback_cases = (
                ({"extra_local_ports": [18093], "profile_snapshot": {"extra_local_ports": [18092]}}, 18093),
                ({"profile_snapshot": {"extra_local_ports": [18092]}}, 18092),
                ({}, 18091),
            )
            for fields, extra in fallback_cases:
                pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                    json.dumps(dict(legacy_task, **fields)), encoding="utf-8"
                )
                with self.subTest(probe="B-1", fields=fields):
                    resolved = sp.run(
                        ["bash", "-c", "_slot_swap_active(){ return 1; }\n_clear_stale_swap_markers(){ :; }\n"
                         + resolve_fn + "\nexec 9>/dev/null\nresolve_slot_tunnel_target\n"],
                        env=dict(os.environ, KA=tmp, M="pro-slot-01", MCP_PY=sys.executable,
                                 KA_BIN_DIR=os.path.join(_REPO_ROOT, "bin")),
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(resolved.returncode, 0, resolved.stderr)
                    self.assertEqual(resolved.stdout.strip(), f"18090 hooked-l4 {extra}")
                with (
                    self.subTest(probe="B-2", fields=fields),
                    mock.patch.object(tg_bot, "KA_DIR", tmp),
                    mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                    mock.patch.object(tg_bot, "_clean_unused_slot_port") as clean_ports,
                ):
                    accounts = tg_bot._safe_load_accounts(prof)
                    tg_bot.cleanup_slot_all_ports("pro-slot-01", prof)
                    self.assertEqual(clean_ports.call_args_list, [
                        mock.call("pro-slot-01", 18090, prof, accounts),
                        mock.call("pro-slot-01", extra, prof, accounts),
                    ])
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(
                json.dumps(dict(legacy_task, extra_local_ports=[18093])), encoding="utf-8"
            )
            with self.subTest(probe="B-1", path="import-fallback"):
                resolved = sp.run(
                    ["bash", "-c", "_slot_swap_active(){ return 1; }\n_clear_stale_swap_markers(){ :; }\n"
                     + resolve_fn + "\nresolve_slot_tunnel_target\n"],
                    env=dict(os.environ, KA=tmp, M="pro-slot-01", MCP_PY=sys.executable, KA_BIN_DIR=fake_bin),
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(resolved.returncode, 0, resolved.stderr)
                self.assertEqual(resolved.stdout.strip(), "18090 hooked-l4 18093")

            # R5: cutover reserve persists target extras, and interrupt restore /
            # keepalive-only rollback symmetrically clear or restore them.
            pathlib.Path(tmp, "bound", "pro-slot-02").write_text("runtimes/rt-restore\n", encoding="utf-8")
            pathlib.Path(tmp, "want", "pro-slot-02").touch()
            restore_task = {
                "slot": "pro-slot-02", "account": "primary_pro", "status": "deploying",
                "deploy_mode": "deploy", "local_port": 18092, "extra_local_ports": [18091],
                "runtime_name": "runtimes/rt-restore",
            }
            pathlib.Path(t2_path).write_text(json.dumps(restore_task), encoding="utf-8")
            restore_base = dict(
                ka_dir=tmp, slot="pro-slot-02", runtime="runtimes/rt-restore",
                target_profile_id="hooked-l4", target_profile=prof,
                log_file=os.path.join(tmp, "logs", "swap.log"), notify_tg=False,
            )
            restore_deploy = SimpleNamespace(
                **restore_base, prev_deploy_mode="deploy", prev_profile_id="hooked-l4",
                prev_profile={"extra_local_ports": [18092]}, prev_supports_deploy=True,
                prev_raw_script="noop_hook.py", prev_local_port=18090, prev_status="online",
            )
            with (
                mock.patch.object(hot_swap, "_cleanup_remote_keepalive_rollback"),
                mock.patch.object(hot_swap, "_cleanup_host_relay_port"),
            ):
                hot_swap._restore_interrupted_cutover(restore_deploy, 0)
            restored = json.loads(pathlib.Path(t2_path).read_text(encoding="utf-8"))
            self.assertEqual(restored["extra_local_ports"], [18092])

            pathlib.Path(t2_path).write_text(json.dumps(restore_task), encoding="utf-8")
            restore_keep = SimpleNamespace(
                **restore_base, prev_deploy_mode="keepalive_only", prev_profile_id="keepalive-only",
                prev_profile={"extra_local_ports": [18092]}, prev_supports_deploy=False,
                prev_raw_script="", prev_local_port=0, prev_status="online",
            )
            with (
                mock.patch.object(hot_swap, "_cleanup_remote_keepalive_rollback"),
                mock.patch.object(hot_swap, "_cleanup_host_relay_port"),
            ):
                hot_swap._restore_interrupted_cutover(restore_keep, 18091)
            restored_keep = json.loads(pathlib.Path(t2_path).read_text(encoding="utf-8"))
            self.assertEqual(restored_keep["extra_local_ports"], [])

            pathlib.Path(t2_path).write_text(json.dumps(restore_task), encoding="utf-8")
            rollback_plan = SimpleNamespace(
                **restore_base, prev_deploy_mode="keepalive_only", prev_profile_id="keepalive-only",
                prev_profile={}, prev_script_path="",
            )
            with (
                mock.patch.object(hot_swap, "_cleanup_remote_keepalive_rollback"),
                mock.patch.object(hot_swap, "_cleanup_host_relay_port"),
            ):
                rb_rc = hot_swap._execute_rollback(rollback_plan, 0.0, target_port=18091)
            self.assertEqual(rb_rc, hot_swap.EXIT_CUTOVER_FAILED)
            rolled = json.loads(pathlib.Path(t2_path).read_text(encoding="utf-8"))
            self.assertEqual(rolled["extra_local_ports"], [])

            # R5: snipe.sh is_port_claimed_by_other_slot resolves a v0.4.2 legacy
            # sibling (no extra_local_ports key) through the shared three-level fallback.
            claimed_fn = "is_port_claimed_by_other_slot() {" + snipe_src.split(
                "is_port_claimed_by_other_slot() {", 1
            )[1].split("\n}\n", 1)[0] + "\n}"
            legacy_sibling = os.path.join(tmp, "state", "tasks", "pro-slot-03.json")
            pathlib.Path(legacy_sibling).write_text(json.dumps({
                "slot": "pro-slot-03", "account": "primary_pro", "status": "online",
                "deploy_mode": "deploy", "local_port": 18090, "profile_id": "hooked-l4",
            }), encoding="utf-8")
            claimed_env = dict(
                os.environ, KA=tmp, SLOT="pro-slot-02", VENV_PY=sys.executable, RACE_ID="",
                KESTREL_BIN_DIR=os.path.join(_REPO_ROOT, "bin"),
            )
            claimed = sp.run(
                ["bash", "-c", claimed_fn + "\nis_port_claimed_by_other_slot 18091\n"],
                env=claimed_env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(claimed.returncode, 0, claimed.stderr)
            unclaimed = sp.run(
                ["bash", "-c", claimed_fn + "\nis_port_claimed_by_other_slot 18092\n"],
                env=claimed_env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(unclaimed.returncode, 1, unclaimed.stderr)
            fallback_legacy = sp.run(
                ["bash", "-c", claimed_fn + "\nis_port_claimed_by_other_slot 18091\n"],
                env=dict(claimed_env, KESTREL_BIN_DIR=fake_bin), capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(fallback_legacy.returncode, 1, fallback_legacy.stderr)
            pathlib.Path(legacy_sibling).write_text(json.dumps({
                "slot": "pro-slot-03", "account": "primary_pro", "status": "online",
                "deploy_mode": "deploy", "local_port": 18090, "profile_id": "hooked-l4",
                "extra_local_ports": [18091],
            }), encoding="utf-8")
            fallback_explicit = sp.run(
                ["bash", "-c", claimed_fn + "\nis_port_claimed_by_other_slot 18091\n"],
                env=dict(claimed_env, KESTREL_BIN_DIR=fake_bin), capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(fallback_explicit.returncode, 0, fallback_explicit.stderr)

    def test_hot_swap_hook_phase_timeout_and_longest_prefix_match(self) -> None:
        import time

        import hot_swap  # noqa: PLC0415
        import kestrel_common  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("state/pro-slot-01", "logs"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            child_pid_f = os.path.join(tmp, "child.pid")
            hanging_hook = os.path.join(tmp, "hang_hook.py")
            pathlib.Path(hanging_hook).write_text(
                "#!/usr/bin/env python3\n"
                "import subprocess, sys, time\n"
                "print('KESTREL_SUPPORTS_DEPLOY_PHASES', flush=True)\n"
                "if '--phase' in sys.argv and sys.argv[sys.argv.index('--phase') + 1] == 'prepull':\n"
                "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
                f"    open({child_pid_f!r}, 'w', encoding='utf-8').write(str(child.pid))\n"
                "    time.sleep(120)\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            plan = hot_swap.SwapPlan(
                ka_dir=tmp, slot="pro-slot-01", runtime="runtimes/rt-hang", account="primary_pro",
                tier="Pro", acct_cfg={}, spec_id="l4", spec_label="L4",
                log_file=os.path.join(tmp, "logs", "sniper_pro-slot-01.log"),
                swap_session_id="swap-pro-slot-01", prev_profile_id="hooked-l4", prev_profile={},
                prev_deploy_mode="deploy", prev_supports_deploy=True, prev_status="online",
                prev_raw_script="", prev_script_path="", prev_local_port=18090,
                target_profile_id="hooked-l4", target_profile={}, target_raw_script="",
                target_script_path="", compat_profiles={}, port_pool=[18090], notify_tg=False, force=False,
            )
            with mock.patch.dict(os.environ, {"KESTREL_HOOK_PHASE_TIMEOUT_SEC": "1"}):
                t0 = time.time()
                rc = hot_swap._invoke_hook_phase(plan, hanging_hook, "hooked-l4", {}, "prepull", 18090)
                self.assertEqual(rc, 124)
                self.assertLess(time.time() - t0, 30.0)
            self.assertIn("timed out after", plan.last_hook_stderr)
            self.assertIn("prepull", plan.last_hook_stderr)
            child_pid = int(pathlib.Path(child_pid_f).read_text(encoding="utf-8").strip())
            deadline = time.time() + 5.0
            while time.time() < deadline and kestrel_common.pid_alive(child_pid):
                time.sleep(0.05)
            self.assertFalse(kestrel_common.pid_alive(child_pid), "hook child process group must be terminated")

            with mock.patch.dict(os.environ, {"KESTREL_HOOK_PHASE_TIMEOUT_SEC": ""}):
                self.assertEqual(hot_swap._resolve_hook_phase_timeout({}, "prepull"), 1800.0)
                self.assertEqual(hot_swap._resolve_hook_phase_timeout({}, "cutover"), 900.0)
                self.assertEqual(hot_swap._resolve_hook_phase_timeout({}, "rollback"), 300.0)
                self.assertEqual(hot_swap._resolve_hook_phase_timeout({"prepull_timeout_sec": 42}, "prepull"), 42.0)
                self.assertEqual(
                    hot_swap._resolve_hook_phase_timeout({"llama_server": {"hook_phase_timeout_sec": 7}}, "cutover"), 7.0
                )
            with mock.patch.dict(os.environ, {"KESTREL_HOOK_PHASE_TIMEOUT_SEC": "5"}):
                self.assertEqual(hot_swap._resolve_hook_phase_timeout({"prepull_timeout_sec": 42}, "prepull"), 5.0)

            # P1-7: longest prefix wins over a shorter overlapping one; exact slot still wins
            accts = {
                "acct_short": {"tier": "Pro", "slot_prefix": "pro-slot"},
                "acct_long": {"tier": "Pro", "slot_prefix": "pro-slot-2"},
            }
            self.assertEqual(hot_swap._match_slot_prefix_account("pro-slot-2-01", accts), "acct_long")
            self.assertEqual(hot_swap._match_slot_prefix_account("pro-slot-2-02", accts), "acct_long")
            self.assertEqual(hot_swap._match_slot_prefix_account("pro-slot-01", accts), "acct_short")
            accts_exact = dict(accts, acct_short={"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-2-01"})
            self.assertEqual(hot_swap._match_slot_prefix_account("pro-slot-2-01", accts_exact), "acct_short")

    def test_krea2_server_fail_closed_auth_and_constant_time_compare(self) -> None:
        import importlib.util
        import types

        srv_path = os.path.join(_REPO_ROOT, "examples", "remote", "krea2_server.py")

        class _StubApp:
            def __init__(self, *a, **kw) -> None:
                pass

            def middleware(self, *_a, **_kw):
                return lambda fn: fn

            def get(self, *_a, **_kw):
                return lambda fn: fn

            def post(self, *_a, **_kw):
                return lambda fn: fn

        stub_fastapi = types.ModuleType("fastapi")
        stub_fastapi.FastAPI = _StubApp
        stub_fastapi.Request = object
        stub_responses = types.ModuleType("fastapi.responses")
        stub_responses.JSONResponse = lambda *a, **kw: (a, kw)
        stub_pil = types.ModuleType("PIL")
        stub_pil_image = types.ModuleType("PIL.Image")
        stub_pil.Image = stub_pil_image
        stub_pil_image.Image = object
        stubs = {
            "fastapi": stub_fastapi,
            "fastapi.responses": stub_responses,
            "PIL": stub_pil,
            "PIL.Image": stub_pil_image,
        }
        saved = {k: sys.modules.get(k) for k in stubs}
        sys.modules.update(stubs)
        try:
            spec = importlib.util.spec_from_file_location("krea2_server_v043_test", srv_path)
            krea2 = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
            spec.loader.exec_module(krea2)  # type: ignore[union-attr]
        finally:
            for key, prev in saved.items():
                if prev is None:
                    sys.modules.pop(key, None)
                else:
                    sys.modules[key] = prev

        self.assertIsNone(krea2._auth_rejection("", "/health", "s3cret", False))
        for path in ("/docs", "/openapi.json", "/mcp", "/generate"):
            self.assertEqual(krea2._auth_rejection("", path, "s3cret", False), (401, "unauthorized"))
            self.assertEqual(krea2._auth_rejection("Bearer wrong", path, "s3cret", False), (401, "unauthorized"))
        self.assertIsNone(krea2._auth_rejection("Bearer s3cret", "/generate", "s3cret", False))

        # empty token: fail closed (503) unless KREA2_ALLOW_NO_AUTH=1 is explicit
        self.assertEqual(krea2._auth_rejection("", "/generate", "", False), (503, "server auth token not configured"))
        self.assertIsNone(krea2._auth_rejection("", "/generate", "", True))
        self.assertIsNone(krea2._auth_rejection("", "/health", "", False))
        with mock.patch.dict(os.environ, {"KREA2_ALLOW_NO_AUTH": "1"}):
            self.assertTrue(krea2._allow_unauthenticated())
        with mock.patch.dict(os.environ, {"KREA2_ALLOW_NO_AUTH": "0"}):
            self.assertFalse(krea2._allow_unauthenticated())

        # constant-time comparison, never a plain == on the bearer header
        src = pathlib.Path(srv_path).read_text(encoding="utf-8")
        self.assertIn("hmac.compare_digest", src)
        self.assertNotIn('auth != f"Bearer {token}"', src)
        with mock.patch.object(krea2.hmac, "compare_digest", return_value=False) as m_cd:
            self.assertEqual(krea2._auth_rejection("Bearer s3cret", "/mcp", "s3cret", False), (401, "unauthorized"))
            m_cd.assert_called_once()

    def test_create_inflight_pre_field_protects_preexisting_runtimes(self) -> None:
        import signal
        import subprocess as sp
        import time

        import kestrel_common  # noqa: PLC0415

        legacy = kestrel_common.parse_inflight_record("1700000000 primary_pro req-1")
        self.assertEqual((legacy["account"], legacy["variant"], legacy["gpu"], legacy["pre"]), ("primary_pro", "", "", set()))
        modern = kestrel_common.parse_inflight_record(
            "1700000000 primary_pro req-2 VARIANT_GPU L4 pre=runtimes/rt-a,runtimes/rt-b"
        )
        self.assertEqual(modern["pre"], {"runtimes/rt-a", "runtimes/rt-b"})
        self.assertEqual(modern["rt"], "")
        modern_rt = kestrel_common.parse_inflight_record(
            "1700000000 primary_pro req-3 VARIANT_GPU L4 pre=- rt=runtimes/rt-new"
        )
        self.assertEqual(
            (modern_rt["has_pre"], modern_rt["pre"], modern_rt["rt"]), (True, set(), "runtimes/rt-new")
        )
        legacy_rt = kestrel_common.parse_inflight_record("1700000000 primary_pro req-4")
        self.assertEqual((legacy_rt["has_pre"], legacy_rt["rt"]), (False, ""))
        # M2: the tg_bot inflight reaper prefers an exact rt= match over spec matching
        both_rt = [
            {"name": "runtimes/rt-orphan", "variant": "VARIANT_GPU", "accelerator": "L4"},
            {"name": "runtimes/rt-manual-after", "variant": "VARIANT_GPU", "accelerator": "L4"},
        ]
        picked_rt = tg_bot._filter_reapable_runtimes(
            both_rt, set(),
            kestrel_common.parse_inflight_record(
                "1700000000 primary_pro req-5 VARIANT_GPU L4 pre=- rt=runtimes/rt-orphan"
            ),
        )
        self.assertEqual([r["name"] for r in picked_rt], ["runtimes/rt-orphan"])

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            p_path = _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
            inf_p = os.path.join(tmp, "state", "pro-slot-01", "create-inflight")
            snap = f"{int(time.time())} primary_pro req-pre VARIANT_GPU L4 pre=runtimes/rt-manual"
            pathlib.Path(inf_p).write_text(snap + "\n", encoding="utf-8")
            deletes: list[str] = []

            def fake_cmd(cmd, env=None, timeout=30):
                if "delete_runtime" in cmd:
                    deletes.append(json.loads(cmd[3])["name"])
                return 0, "{}"

            runtimes = [
                {"name": "runtimes/rt-manual", "variant": "VARIANT_GPU", "accelerator": "L4"},
                {"name": "runtimes/rt-other-spec", "variant": "VARIANT_GPU", "accelerator": "T4"},
                {"name": "runtimes/rt-orphan", "variant": "VARIANT_GPU", "accelerator": "L4"},
            ]
            with (
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
                mock.patch.object(tg_bot, "list_account_runtimes", return_value=(True, runtimes, "")),
                mock.patch.object(tg_bot, "run_cmd", side_effect=fake_cmd),
            ):
                _, prof, _ = tg_bot.get_active_profile()
                outcome = tg_bot._run_inflight_reaper_once("primary_pro", "pro-slot-01", prof, expected_inflight=snap)
            self.assertEqual(outcome, "done")
            self.assertEqual(deletes, ["runtimes/rt-orphan"])
            self.assertFalse(os.path.exists(inf_p))

            # snipe.sh writes the account's pre-existing runtimes into create-inflight
            hook_py = os.path.join(tmp, "noop_hook.py")
            pathlib.Path(hook_py).write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
            os.chmod(hook_py, 0o755)
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps({
                "default": "p1", "default_account": "primary_pro", "port_pool": [39190],
                "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "quota_project": "p1"}},
                "profiles": {"p1": {
                    "name": "P1", "gpu": "L4", "local_port": 39190,
                    "deploy_script": "noop_hook.py", "compatible_specs": ["l4"],
                }},
            }), encoding="utf-8")
            fake_mcp = os.path.join(tmp, "fake_mcp_acct.sh")
            pathlib.Path(fake_mcp).write_text(
                "#!/bin/bash\n"
                "if [ \"$2\" = \"list_runtimes\" ]; then\n"
                "  echo '{\"runtimes\":[{\"name\":\"runtimes/rt-user-manual\",\"runtimeSpec\":{\"variant\":\"VARIANT_GPU\",\"accelerator\":\"T4\",\"shape\":\"SHAPE_STANDARD\"}}]}'\n"
                "  exit 0\n"
                "fi\n"
                "if [ \"$2\" = \"create_runtime\" ]; then sleep 20; exit 1; fi\n"
                "echo '{}'\n",
                encoding="utf-8",
            )
            os.chmod(fake_mcp, 0o755)
            snipe_sh = os.path.join(_REPO_ROOT, "scripts", "snipe.sh")
            s_env = dict(
                os.environ, KESTREL_HOME=tmp, MCP_ACCT_BIN=fake_mcp, KA_TG_NOTIFY="/bin/true",
                SNIPE_INTERVAL="1", DISABLE_SYSTEMD_STOP="1", DISABLE_SYSTEMD_RUN="1",
            )
            inf_p2 = os.path.join(tmp, "state", "pro-slot-02", "create-inflight")
            os.makedirs(os.path.join(tmp, "state", "pro-slot-02"), exist_ok=True)
            proc = sp.Popen(["bash", snipe_sh, "--slot", "pro-slot-02"], env=s_env, stdout=sp.PIPE, stderr=sp.PIPE, text=True)
            try:
                for _ in range(80):
                    if os.path.isfile(inf_p2):
                        break
                    time.sleep(0.1)
                self.assertTrue(os.path.isfile(inf_p2), "snipe never wrote create-inflight")
                inf_txt = pathlib.Path(inf_p2).read_text(encoding="utf-8").strip()
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.communicate(timeout=15)
            self.assertIn("pre=runtimes/rt-user-manual", inf_txt)
            self.assertEqual(kestrel_common.parse_inflight_record(inf_txt)["pre"], {"runtimes/rt-user-manual"})

            # M2: snipe.sh appends the exact created runtime as `rt=` atomically and idempotently
            snipe_src = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
            append_fn = (
                "append_inflight_field() {"
                + snipe_src.split("append_inflight_field() {", 1)[1].split("\n}\n", 1)[0]
                + "\n}\n"
            )
            inf_helper = os.path.join(tmp, "state", "pro-slot-02", "create-inflight")
            os.makedirs(os.path.dirname(inf_helper), exist_ok=True)
            base_rec = "1800000000 primary_pro req-rt VARIANT_GPU L4 pre=runtimes/rt-user-manual"
            pathlib.Path(inf_helper).write_text(base_rec + "\n", encoding="utf-8")
            for _ in range(2):
                rh = sp.run(
                    [
                        "bash", "-c",
                        f"INFLIGHT_FILE={inf_helper!r}; INFLIGHT_TMP=''\n" + append_fn
                        + "append_inflight_field rt runtimes/rt-created\n",
                    ],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(rh.returncode, 0, rh.stderr)
            self.assertEqual(
                pathlib.Path(inf_helper).read_text(encoding="utf-8").strip(),
                base_rec + " rt=runtimes/rt-created",
            )
            self.assertEqual(
                kestrel_common.parse_inflight_record(pathlib.Path(inf_helper).read_text(encoding="utf-8"))["rt"],
                "runtimes/rt-created",
            )

    def test_peer_late_reaper_and_keepalive_reconciler_orphan_handling(self) -> None:
        import subprocess as sp
        import time

        import kestrel_common  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/ultra-slot-02"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            _write_two_account_fixture(os.path.join(tmp, "profiles.json"))

            # 1) snipe.sh peer late reaper honours pre= and skips spec-mismatched runtimes
            snipe_src = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
            reaper_fn = (
                "spawn_peer_late_reaper() {"
                + snipe_src.split("spawn_peer_late_reaper() {", 1)[1].split("\nPREV_TASK_STATUS=", 1)[0]
            )
            pathlib.Path(tmp, "state", "ultra-slot-02", "account").write_text("secondary_ultra\n", encoding="utf-8")
            exp_inf = f"{int(time.time())} secondary_ultra req-peer VARIANT_GPU L4 pre=runtimes/rt-manual"
            inf_p = os.path.join(tmp, "state", "ultra-slot-02", "create-inflight")
            pathlib.Path(inf_p).write_text(exp_inf + "\n", encoding="utf-8")
            del_log = os.path.join(tmp, "peer_del.log")
            fake_mcp = os.path.join(tmp, "fake_mcp_acct.sh")
            pathlib.Path(fake_mcp).write_text(
                "#!/bin/bash\n"
                "if [ \"$2\" = \"list_runtimes\" ]; then\n"
                "  echo '{\"runtimes\":["
                "{\"name\":\"runtimes/rt-manual\",\"runtimeSpec\":{\"variant\":\"VARIANT_GPU\",\"accelerator\":\"L4\"}},"
                "{\"name\":\"runtimes/rt-other-spec\",\"runtimeSpec\":{\"variant\":\"VARIANT_GPU\",\"accelerator\":\"T4\"}},"
                "{\"name\":\"runtimes/rt-orphan\",\"runtimeSpec\":{\"variant\":\"VARIANT_GPU\",\"accelerator\":\"L4\"}}]}'\n"
                "  exit 0\n"
                "fi\n"
                "if [ \"$2\" = \"delete_runtime\" ]; then\n"
                f"  printf '%s\\n' \"$3\" >> {del_log!r}\n"
                "  echo '{}'\n"
                "  exit 0\n"
                "fi\n"
                "echo '{}'\n",
                encoding="utf-8",
            )
            os.chmod(fake_mcp, 0o755)
            reaper_cmd = (
                f"KA={tmp!r}; VENV_PY={sys.executable!r}; MCP_ACCT={fake_mcp!r}; "
                "RACE_REAPER_DELAYS='0'; SYSTEMD_SCOPE=system; DISABLE_SYSTEMD_STOP=1; "
                "DISABLE_SYSTEMD_RUN=1; SNIPE_RUN_REAPER_SYNC=1; KESTREL_RESOLVED_SYSTEMD_SCOPE=system\n"
                + reaper_fn
                + f"\nspawn_peer_late_reaper ultra-slot-02 \"{exp_inf}\"\n"
            )
            r = sp.run(["bash", "-c", reaper_cmd], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
            deleted = [
                json.loads(ln)["name"]
                for ln in pathlib.Path(del_log).read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            self.assertEqual(deleted, ["runtimes/rt-orphan"])
            self.assertFalse(os.path.exists(inf_p))

            # M2: an exact rt= credential beats spec matching in the peer reaper too
            exp_inf_rt = (
                f"{int(time.time())} secondary_ultra req-peer-rt VARIANT_GPU L4 pre=- rt=runtimes/rt-other-spec"
            )
            pathlib.Path(inf_p).write_text(exp_inf_rt + "\n", encoding="utf-8")
            pathlib.Path(del_log).write_text("", encoding="utf-8")
            reaper_cmd_rt = (
                f"KA={tmp!r}; VENV_PY={sys.executable!r}; MCP_ACCT={fake_mcp!r}; "
                "RACE_REAPER_DELAYS='0'; SYSTEMD_SCOPE=system; DISABLE_SYSTEMD_STOP=1; "
                "DISABLE_SYSTEMD_RUN=1; SNIPE_RUN_REAPER_SYNC=1; KESTREL_RESOLVED_SYSTEMD_SCOPE=system\n"
                + reaper_fn
                + f"\nspawn_peer_late_reaper ultra-slot-02 \"{exp_inf_rt}\"\n"
            )
            r_rt = sp.run(["bash", "-c", reaper_cmd_rt], capture_output=True, text=True, timeout=60)
            self.assertEqual(r_rt.returncode, 0, r_rt.stderr or r_rt.stdout)
            deleted_rt = [
                json.loads(ln)["name"]
                for ln in pathlib.Path(del_log).read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            self.assertEqual(deleted_rt, ["runtimes/rt-other-spec"])
            self.assertFalse(os.path.exists(inf_p))

            # 2) reconciler: reap crash-leftover orphan named by rt=, honour pre=, mark sniping task stopped
            os.makedirs(os.path.join(tmp, "state", "pro-slot-01"), exist_ok=True)
            now = 1_800_000_000.0
            pathlib.Path(tmp, "state", "pro-slot-01", "create-inflight").write_text(
                f"{int(now) - 900} primary_pro req-crash VARIANT_GPU L4 pre=runtimes/rt-manual rt=runtimes/rt-orphan\n",
                encoding="utf-8",
            )
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "sniping", "updated_at": now - 900,
            }), encoding="utf-8")
            listed = {
                "primary_pro": [
                    {"name": "runtimes/rt-manual", "variant": "VARIANT_GPU", "accelerator": "L4"},
                    {"name": "runtimes/rt-orphan", "variant": "VARIANT_GPU", "accelerator": "L4"},
                ],
                "secondary_ultra": [
                    {"name": "runtimes/rt-unmanaged", "variant": "VARIANT_GPU", "accelerator": "L4"},
                ],
            }
            deleted2: list[tuple[str, str]] = []

            def list_fn(acct: str):
                return listed.get(acct, [])

            def del_fn(acct: str, name: str) -> bool:
                deleted2.append((acct, name))
                return True

            msgs = kestrel_common.reconcile_slot_state(
                tmp, list_fn, del_fn, accounts=["secondary_ultra"], now=now, auto_reap=True
            )
            self.assertEqual(deleted2, [("primary_pro", "runtimes/rt-orphan")])
            self.assertFalse(os.path.exists(os.path.join(tmp, "state", "pro-slot-01", "create-inflight")))
            task_after = json.loads(pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task_after["status"], "stopped")
            notifies = [m[1] for m in msgs if m[0] == "NOTIFY"]
            self.assertTrue(any("自动回收" in n for n in notifies), msgs)
            self.assertTrue(any("未纳管" in n for n in notifies), msgs)
            orphan_p = os.path.join(tmp, "state", "orphans", "secondary_ultra.json")
            self.assertEqual(json.loads(pathlib.Path(orphan_p).read_text(encoding="utf-8"))["instances"], ["runtimes/rt-unmanaged"])

            # duplicate alert inside the window is suppressed; a changed set alerts again
            msgs2 = kestrel_common.reconcile_slot_state(tmp, list_fn, del_fn, accounts=["secondary_ultra"], now=now + 60)
            self.assertFalse(any(m[0] == "NOTIFY" for m in msgs2), msgs2)
            msgs3 = kestrel_common.reconcile_slot_state(tmp, list_fn, del_fn, accounts=["secondary_ultra"], now=now + 3601)
            self.assertTrue(any(m[0] == "NOTIFY" for m in msgs3), msgs3)
            listed["secondary_ultra"] = []
            msgs4 = kestrel_common.reconcile_slot_state(tmp, list_fn, del_fn, accounts=["secondary_ultra"], now=now + 3700)
            self.assertFalse(any(m[0] == "NOTIFY" for m in msgs4), msgs4)
            self.assertFalse(os.path.exists(orphan_p))

            # 3) keepalive --once drives the reconciler CLI and forwards the alert
            notify_log = os.path.join(tmp, "ka_notify.log")
            fake_notify = os.path.join(tmp, "ka_notify.sh")
            pathlib.Path(fake_notify).write_text(f"#!/bin/bash\nprintf '%s\\n' \"$*\" >> {notify_log!r}\n", encoding="utf-8")
            os.chmod(fake_notify, 0o755)
            listed["secondary_ultra"] = [
                {"name": "runtimes/rt-unmanaged", "variant": "VARIANT_GPU", "accelerator": "L4"}
            ]
            fake_acct_bin = os.path.join(tmp, "fake_mcp_acct_bin.sh")
            pathlib.Path(fake_acct_bin).write_text(
                "#!/bin/bash\n"
                "if [ \"$2\" = \"list_runtimes\" ]; then\n"
                "  if [ \"$1\" = \"secondary_ultra\" ]; then\n"
                "    echo '{\"runtimes\":[{\"name\":\"runtimes/rt-unmanaged\",\"runtimeSpec\":{\"variant\":\"VARIANT_GPU\",\"accelerator\":\"L4\"}}]}'\n"
                "  else\n"
                "    echo '{\"runtimes\":[]}'\n"
                "  fi\n"
                "  exit 0\n"
                "fi\n"
                "echo '{}'\n",
                encoding="utf-8",
            )
            os.chmod(fake_acct_bin, 0o755)
            fake_colab = os.path.join(tmp, "fake_colab.sh")
            pathlib.Path(fake_colab).write_text(
                "#!/bin/bash\n"
                "printf 'Subscription tier: Free\\nCurrent balance: 0.00 compute units\\nUsage rate: 0.00/hr\\nActive assignments: 0\\n'\n",
                encoding="utf-8",
            )
            os.chmod(fake_colab, 0o755)
            env = {k: v for k, v in os.environ.items() if not k.startswith(("TG_", "KESTREL_IDLE_", "KESTREL_ORPHAN_"))}
            env.update({
                "KESTREL_HOME": tmp,
                "KA_DIR": tmp,
                "MCP_PY": sys.executable,
                "KESTREL_MCP_ACCT_BIN": fake_acct_bin,
                "KESTREL_COLAB_BIN": fake_colab,
                "KA_TG_NOTIFY": fake_notify,
                "KESTREL_IDLE_WARN_SEC": "0",
                "KESTREL_RECONCILE_INTERVAL_SEC": "300",
            })
            rk = sp.run(["bash", os.path.join(_REPO_ROOT, "keepalive.sh"), "--once"],
                        env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(rk.returncode, 0, rk.stderr or rk.stdout)
            self.assertIn("未纳管", pathlib.Path(notify_log).read_text(encoding="utf-8"))
    def test_reconcile_default_mode_alerts_instead_of_reaping_manual_instances(self) -> None:
        import kestrel_common  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
            now = 1_800_000_000.0
            inf_p = os.path.join(tmp, "state", "pro-slot-01", "create-inflight")
            # crash leftover: modern record, nothing pre-existing at crash time
            pathlib.Path(inf_p).write_text(
                f"{int(now) - 900} primary_pro req-crash VARIANT_GPU L4 pre=-\n", encoding="utf-8"
            )
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "sniping", "updated_at": now - 900,
            }), encoding="utf-8")
            # the user opens a same-spec Colab by hand after the crash; list_runtimes cannot
            # tell it apart from the crash orphan, so the default pass must not delete anything
            runtimes = [{"name": "runtimes/rt-user-manual", "variant": "VARIANT_GPU", "accelerator": "L4"}]
            deletes: list[tuple[str, str]] = []

            def del_fn(acct: str, name: str) -> bool:
                deletes.append((acct, name))
                return True

            with mock.patch.dict(os.environ, {"KESTREL_RECONCILE_AUTO_REAP": ""}, clear=False):
                msgs = kestrel_common.reconcile_slot_state(
                    tmp, lambda acct: runtimes, del_fn, accounts=["primary_pro"], now=now
                )
            self.assertEqual(deletes, [], "default mode must never delete a cloud runtime")
            self.assertFalse(os.path.exists(inf_p), "the stale local marker must be cleared")
            task_after = json.loads(pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task_after["status"], "stopped")
            notifies = [m[1] for m in msgs if m[0] == "NOTIFY"]
            self.assertTrue(any("未纳管" in n for n in notifies), msgs)
            self.assertFalse(any("自动回收" in n for n in notifies), msgs)
            orphan_p = os.path.join(tmp, "state", "orphans", "primary_pro.json")
            self.assertEqual(
                json.loads(pathlib.Path(orphan_p).read_text(encoding="utf-8"))["instances"],
                ["runtimes/rt-user-manual"],
            )
            # only an explicit "1" turns cloud auto-reap on
            self.assertTrue(kestrel_common.reconcile_auto_reap_enabled("1"))
            self.assertFalse(kestrel_common.reconcile_auto_reap_enabled("true"))
            self.assertFalse(kestrel_common.reconcile_auto_reap_enabled(""))

    def test_reconcile_auto_reap_gates_sibling_legacy_ambiguity_and_delete_failure(self) -> None:
        import kestrel_common  # noqa: PLC0415

        now = 1_800_000_000.0

        def _seed(tmp: str, inflight_txt: str, task_updated_at: float | None = None) -> None:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            pathlib.Path(tmp, "state", "pro-slot-01", "create-inflight").write_text(inflight_txt, encoding="utf-8")
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "sniping",
                "updated_at": now - 900 if task_updated_at is None else task_updated_at,
            }), encoding="utf-8")

        def _one_l4() -> list[dict]:
            return [{"name": "runtimes/rt-orphan", "variant": "VARIANT_GPU", "accelerator": "L4"}]

        # (a) R1: a sibling slot of the same account is mid-create -> whole account defers
        with tempfile.TemporaryDirectory() as tmp:
            _seed(tmp, f"{int(now) - 900} primary_pro req-crash VARIANT_GPU L4 pre=-\n")
            os.makedirs(os.path.join(tmp, "state", "pro-slot-02"), exist_ok=True)
            pathlib.Path(tmp, "state", "pro-slot-02", "create-inflight").write_text(
                f"{int(now) - 60} primary_pro req-sib VARIANT_GPU L4 pre=-\n", encoding="utf-8"
            )
            deletes: list[tuple[str, str]] = []
            msgs = kestrel_common.reconcile_slot_state(
                tmp, lambda acct: _one_l4(), lambda a, n: deletes.append((a, n)) or True,
                accounts=["primary_pro"], now=now, auto_reap=True,
            )
            self.assertEqual(deletes, [], "a fresh sibling create must defer the whole account")
            self.assertTrue(os.path.isfile(os.path.join(tmp, "state", "pro-slot-01", "create-inflight")))
            self.assertTrue(any("deferring" in m[1] for m in msgs if m[0] == "LOG"), msgs)

        # (b) R3: a legacy 5-field record without pre= is never auto-reaped
        with tempfile.TemporaryDirectory() as tmp:
            _seed(tmp, f"{int(now) - 900} primary_pro req-legacy VARIANT_GPU L4\n")
            deletes = []
            msgs = kestrel_common.reconcile_slot_state(
                tmp, lambda acct: _one_l4(), lambda a, n: deletes.append((a, n)) or True,
                accounts=["primary_pro"], now=now, auto_reap=True,
            )
            self.assertEqual(deletes, [])
            self.assertFalse(os.path.isfile(os.path.join(tmp, "state", "pro-slot-01", "create-inflight")))
            self.assertTrue(any("未纳管" in m[1] for m in msgs if m[0] == "NOTIFY"), msgs)

        # (c) M2: no rt= credential (crash before create_runtime returned) -> never guess
        # by spec; the same-spec instance the user opened afterwards stays untouched
        with tempfile.TemporaryDirectory() as tmp:
            _seed(tmp, f"{int(now) - 900} primary_pro req-crash VARIANT_GPU L4 pre=-\n")
            deletes = []
            manual = [{"name": "runtimes/rt-manual-after", "variant": "VARIANT_GPU", "accelerator": "L4"}]
            msgs = kestrel_common.reconcile_slot_state(
                tmp, lambda acct: manual, lambda a, n: deletes.append((a, n)) or True,
                accounts=["primary_pro"], now=now, auto_reap=True,
            )
            self.assertEqual(deletes, [], "a marker without rt= must never delete by spec guess")
            self.assertFalse(os.path.isfile(os.path.join(tmp, "state", "pro-slot-01", "create-inflight")))
            task_after = json.loads(pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task_after["status"], "stopped")
            self.assertTrue(any("no rt=" in m[1] for m in msgs if m[0] == "LOG"), msgs)
            self.assertTrue(any("未纳管" in m[1] for m in msgs if m[0] == "NOTIFY"), msgs)
            self.assertFalse(any("自动回收" in m[1] for m in msgs if m[0] == "NOTIFY"), msgs)

        # (d) M2: an exact rt= credential deletes only that runtime, leaving a
        # same-spec instance opened by hand completely untouched
        with tempfile.TemporaryDirectory() as tmp:
            _seed(tmp, f"{int(now) - 900} primary_pro req-crash VARIANT_GPU L4 pre=- rt=runtimes/rt-orphan\n")
            deletes = []
            both = [
                {"name": "runtimes/rt-orphan", "variant": "VARIANT_GPU", "accelerator": "L4"},
                {"name": "runtimes/rt-manual-after", "variant": "VARIANT_GPU", "accelerator": "L4"},
            ]
            msgs = kestrel_common.reconcile_slot_state(
                tmp, lambda acct: both, lambda a, n: deletes.append((a, n)) or True,
                accounts=["primary_pro"], now=now, auto_reap=True,
            )
            self.assertEqual(deletes, [("primary_pro", "runtimes/rt-orphan")])
            self.assertFalse(os.path.isfile(os.path.join(tmp, "state", "pro-slot-01", "create-inflight")))
            self.assertTrue(any("自动回收" in m[1] for m in msgs if m[0] == "NOTIFY"), msgs)
            self.assertTrue(any("未纳管" in m[1] for m in msgs if m[0] == "NOTIFY"), msgs)
            orphan_p = os.path.join(tmp, "state", "orphans", "primary_pro.json")
            self.assertEqual(
                json.loads(pathlib.Path(orphan_p).read_text(encoding="utf-8"))["instances"],
                ["runtimes/rt-manual-after"],
            )

        # (e) a failed delete keeps the marker for the next pass
        with tempfile.TemporaryDirectory() as tmp:
            _seed(tmp, f"{int(now) - 900} primary_pro req-crash VARIANT_GPU L4 pre=- rt=runtimes/rt-orphan\n")
            msgs = kestrel_common.reconcile_slot_state(
                tmp, lambda acct: _one_l4(), lambda a, n: False,
                accounts=["primary_pro"], now=now, auto_reap=True,
            )
            self.assertTrue(os.path.isfile(os.path.join(tmp, "state", "pro-slot-01", "create-inflight")))
            self.assertTrue(any("auto-reap failed" in m[1] for m in msgs if m[0] == "LOG"), msgs)
            self.assertFalse(any(m[0] == "NOTIFY" for m in msgs), msgs)

        # (f) S-1 CAS: a fresh snipe round rewrites the marker while this pass is
        # running -> the new marker and its new task must both survive
        with tempfile.TemporaryDirectory() as tmp:
            _seed(tmp, f"{int(now) - 900} primary_pro req-crash VARIANT_GPU L4 pre=- rt=runtimes/rt-orphan\n")
            inf_p = os.path.join(tmp, "state", "pro-slot-01", "create-inflight")
            new_snap = f"{int(now)} primary_pro req-new VARIANT_GPU L4 pre=- rt=runtimes/rt-new"

            def _del_and_rewrite(acct: str, name: str) -> bool:
                pathlib.Path(inf_p).write_text(new_snap + "\n", encoding="utf-8")
                return True

            msgs = kestrel_common.reconcile_slot_state(
                tmp, lambda acct: _one_l4(), _del_and_rewrite,
                accounts=["primary_pro"], now=now, auto_reap=True,
            )
            self.assertEqual(pathlib.Path(inf_p).read_text(encoding="utf-8").strip(), new_snap)
            task_after = json.loads(pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task_after["status"], "sniping", "a rewritten round must keep its task")
            self.assertTrue(any("changed during reconcile" in m[1] for m in msgs if m[0] == "LOG"), msgs)

        # (g) S-1 CAS: a task refreshed after the scan start is not stopped
        with tempfile.TemporaryDirectory() as tmp:
            _seed(
                tmp,
                f"{int(now) - 900} primary_pro req-crash VARIANT_GPU L4 pre=- rt=runtimes/rt-orphan\n",
                task_updated_at=now + 10,
            )
            kestrel_common.reconcile_slot_state(
                tmp, lambda acct: _one_l4(), lambda a, n: True,
                accounts=["primary_pro"], now=now, auto_reap=True,
            )
            task_after = json.loads(pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").read_text(encoding="utf-8"))
            self.assertEqual(task_after["status"], "sniping", "a refreshed task must not be stopped")

    def test_systemd_unit_busy_user_scope_and_stale_deploy_health_self_heal(self) -> None:
        import http.server  # noqa: PLC0415
        import threading  # noqa: PLC0415
        import time as time_mod  # noqa: PLC0415

        import kestrel_common  # noqa: PLC0415

        # S2: a `--user` unit is visible when the scope is user, and when it is auto
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = os.path.join(tmp, "bin")
            os.makedirs(fake_bin, exist_ok=True)
            fake_sys = os.path.join(fake_bin, "systemctl")
            pathlib.Path(fake_sys).write_text(
                "#!/bin/bash\n"
                "if [ \"$1\" = \"--user\" ]; then echo active; exit 0; fi\n"
                "echo inactive\n"
                "exit 3\n",
                encoding="utf-8",
            )
            os.chmod(fake_sys, 0o755)
            unit = "kestrel-sniper@pro-slot-01.service"
            base_env = {
                k: v for k, v in os.environ.items()
                if k not in ("KESTREL_SYSTEMD_SCOPE", "KESTREL_RESOLVED_SYSTEMD_SCOPE")
            }
            base_env["PATH"] = fake_bin + os.pathsep + base_env.get("PATH", "")
            with mock.patch.dict(os.environ, base_env, clear=True):
                self.assertTrue(kestrel_common.systemd_unit_busy(unit), "auto scope must probe --user too")
            with mock.patch.dict(os.environ, dict(base_env, KESTREL_SYSTEMD_SCOPE="user"), clear=True):
                self.assertTrue(kestrel_common.systemd_unit_busy(unit))
            with mock.patch.dict(os.environ, dict(base_env, KESTREL_RESOLVED_SYSTEMD_SCOPE="system"), clear=True):
                self.assertFalse(kestrel_common.systemd_unit_busy(unit))
            with mock.patch.dict(
                os.environ,
                dict(base_env, KESTREL_SYSTEMD_SCOPE="user", KESTREL_RESOLVED_SYSTEMD_SCOPE="system"),
                clear=True,
            ):
                self.assertFalse(kestrel_common.systemd_unit_busy(unit), "RESOLVED scope must win")

        # S1 / M1: a stale `deploying` task is online only when the primary and every
        # extra port answer HTTP 200 with `loaded: true` (a 503 or `{"loaded": false}`
        # means the tunnel is still loading and must never advance to online).
        resp_state = [
            {"code": 200, "body": b"ok"},
            {"code": 200, "body": b"ok"},
        ]

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                cfg = resp_state[int(self.server.port_idx)]
                body = cfg["body"]
                self.send_response(int(cfg["code"]))
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                return

        servers: list = []
        threads: list = []
        try:
            for idx in range(2):
                srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
                srv.port_idx = idx  # type: ignore[attr-defined]
                servers.append(srv)
                th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                threads.append(th)
                th.start()
            port = int(servers[0].server_address[1])
            extra_port = int(servers[1].server_address[1])
            with tempfile.TemporaryDirectory() as tmp:
                for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/pro-slot-01"):
                    os.makedirs(os.path.join(tmp, sub), exist_ok=True)
                _write_two_account_fixture(os.path.join(tmp, "profiles.json"))
                raw = json.loads(pathlib.Path(tmp, "profiles.json").read_text(encoding="utf-8"))
                raw["profiles"]["dual"] = dict(
                    raw["profiles"]["hooked-l4"], id="dual", extra_local_ports=[extra_port]
                )
                pathlib.Path(tmp, "profiles.json").write_text(json.dumps(raw), encoding="utf-8")
                pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
                pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-ok\n", encoding="utf-8")
                t_path = os.path.join(tmp, "state", "tasks", "pro-slot-01.json")
                base_task = {
                    "slot": "pro-slot-01", "account": "primary_pro", "status": "deploying",
                    "deploy_mode": "deploy", "local_port": port, "extra_local_ports": [extra_port],
                    "profile_id": "hooked-l4", "runtime_name": "runtimes/rt-ok",
                    "updated_at": time_mod.time() - 4000,
                }

                def _seed_stale() -> None:
                    pathlib.Path(t_path).write_text(
                        json.dumps(dict(base_task, updated_at=time_mod.time() - 4000)), encoding="utf-8"
                    )

                cases = [
                    ((200, b"ok"), (200, b"ok"), "online", ""),
                    ((200, b'{"loaded": true}'), (200, b'{"loaded": true}'), "online", ""),
                    ((200, b'{"loaded": false}'), (200, b'{"loaded": true}'), "deploy_failed", "stale_deploy_timeout"),
                    ((200, b'{"loaded": true}'), (503, b'{"loaded": false}'), "deploy_failed", "stale_deploy_timeout"),
                    ((200, b'{"loaded": true}'), (200, b'{"loaded": false}'), "deploy_failed", "stale_deploy_timeout"),
                ]
                for (p_code, p_body), (e_code, e_body), want_st, want_err in cases:
                    resp_state[0].update(code=p_code, body=p_body)
                    resp_state[1].update(code=e_code, body=e_body)
                    _seed_stale()
                    ev = kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01")
                    self.assertEqual(
                        (ev["kind"], ev["new_status"]), ("stale", want_st),
                        f"primary={p_code}/{p_body!r} extra={e_code}/{e_body!r}",
                    )
                    kestrel_common.advance_stale_slot_task(tmp, "pro-slot-01")
                    healed = json.loads(pathlib.Path(t_path).read_text(encoding="utf-8"))
                    self.assertEqual((healed["status"], healed["last_error"]), (want_st, want_err))

                # Oracle-R3 Finding 1: a v0.4.2 legacy dual-mode task carries neither
                # `extra_local_ports` nor `profile_snapshot` — its secondary tunnel is
                # resolved through `profiles.json[profile_id]`, so a still-loading
                # secondary port (200 {"loaded": false}) must stay deploy_failed while
                # a fully ready pair still advances to online.
                legacy_task = {
                    "slot": "pro-slot-01", "account": "primary_pro", "status": "deploying",
                    "deploy_mode": "deploy", "local_port": port, "profile_id": "dual",
                    "runtime_name": "runtimes/rt-ok", "updated_at": time_mod.time() - 4000,
                }
                resp_state[0].update(code=200, body=b'{"loaded": true}')
                resp_state[1].update(code=200, body=b'{"loaded": false}')
                pathlib.Path(t_path).write_text(json.dumps(legacy_task), encoding="utf-8")
                ev_legacy = kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01")
                self.assertEqual(
                    (ev_legacy["kind"], ev_legacy["new_status"]), ("stale", "deploy_failed"), ev_legacy
                )
                resp_state[1].update(code=200, body=b'{"loaded": true}')
                ev_legacy_ok = kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01")
                self.assertEqual(
                    (ev_legacy_ok["kind"], ev_legacy_ok["new_status"]), ("stale", "online"), ev_legacy_ok
                )

                # Oracle-R3 Observation 1: a sniper killed after writing bound/<slot>
                # but before advancing the task to `deploying` leaves a stale `sniping`
                # task — a fully ready local service advances to online, an unready
                # one still stays deploy_failed.
                pathlib.Path(t_path).write_text(
                    json.dumps(dict(legacy_task, status="sniping")), encoding="utf-8"
                )
                ev_sniping_ok = kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01")
                self.assertEqual(
                    (ev_sniping_ok["kind"], ev_sniping_ok["new_status"]), ("stale", "online"), ev_sniping_ok
                )
                resp_state[1].update(code=200, body=b'{"loaded": false}')
                ev_sniping_bad = kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01")
                self.assertEqual(
                    (ev_sniping_bad["kind"], ev_sniping_bad["new_status"]),
                    ("stale", "deploy_failed"),
                    ev_sniping_bad,
                )

                # Oracle-R4 A-4: a healthy primary cannot hide a conflicting extra.
                with self.subTest(probe="A-4"):
                    collision_task = dict(base_task, extra_local_ports=[port])
                    self.assertFalse(kestrel_common._stale_deploy_locally_healthy(tmp, collision_task))
                    pathlib.Path(t_path).write_text(json.dumps(collision_task), encoding="utf-8")
                    collision_verdict = kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01")
                    self.assertEqual(collision_verdict["new_status"], "deploy_failed")

                # negative control: once nothing listens locally it is a real deploy failure
                for srv in servers:
                    srv.shutdown()
                    srv.server_close()
                for th in threads:
                    th.join(timeout=5)
                _seed_stale()
                ev2 = kestrel_common.evaluate_stale_slot_task(tmp, "pro-slot-01")
                self.assertEqual((ev2["kind"], ev2["new_status"]), ("stale", "deploy_failed"), ev2)
                kestrel_common.advance_stale_slot_task(tmp, "pro-slot-01")
                healed2 = json.loads(pathlib.Path(t_path).read_text(encoding="utf-8"))
                self.assertEqual((healed2["status"], healed2["last_error"]), ("deploy_failed", "stale_deploy_timeout"))
        finally:
            for srv in servers:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
            for th in threads:
                th.join(timeout=5)

    def test_keepalive_reconcile_timeout_and_stale_eval_fail_safe(self) -> None:
        import subprocess as sp  # noqa: PLC0415
        import time as time_mod  # noqa: PLC0415

        ka_src = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        rec_fn = (
            "reconcile_slot_orphans(){"
            + ka_src.split("reconcile_slot_orphans(){", 1)[1].split("\ndispatch_idle_tg_warn(){", 1)[0]
        )
        st_fn = (
            "slot_idle_loading_or_deploying(){"
            + ka_src.split("slot_idle_loading_or_deploying(){", 1)[1].split("\nreconcile_slot_orphans(){", 1)[0]
        )
        with tempfile.TemporaryDirectory() as tmp:
            logf = os.path.join(tmp, "ka.log")
            fake_common = os.path.join(tmp, "kestrel_common.py")
            for sub in ("state/tasks", "state/pro-slot-01"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            preamble = (
                f"KA={tmp!r}\n"
                f"KA_BIN_DIR={tmp!r}\n"
                f"MCP_PY={sys.executable!r}\n"
                "MCP_ACCT_BIN=/bin/true\n"
                "M=pro-slot-01\n"
                "M_ACCT=primary_pro\n"
                f"M_STATE={tmp!r}/state/pro-slot-01\n"
                f"log(){{ printf 'LOG %s\\n' \"$*\" >> {logf!r}; }}\n"
                f"notify_tg(){{ printf 'TG %s\\n' \"$*\" >> {logf!r}; }}\n"
                "_slot_swap_active(){ return 1; }\n"
            )

            # S2: a hung reconcile is bounded and never stalls the heartbeat loop
            pathlib.Path(fake_common).write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
            script = (
                preamble
                + rec_fn
                + "\nRECONCILE_INTERVAL_SEC=300; LAST_RECONCILE_EPOCH=0; KESTREL_RECONCILE_TIMEOUT_SEC=1\n"
                + "reconcile_slot_orphans\necho RC=$?\n"
            )
            t0 = time_mod.time()
            r = sp.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)
            self.assertLess(time_mod.time() - t0, 25.0, "the reconcile pass must be time-bounded")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("WARN: orphan reconcile timed out", pathlib.Path(logf).read_text(encoding="utf-8"))

            # an invalid timeout value falls back to the 120s default instead of breaking the pass
            pathlib.Path(fake_common).write_text("print('LOG reconcile: pass ok')\n", encoding="utf-8")
            script_bad = (
                preamble
                + rec_fn
                + "\nRECONCILE_INTERVAL_SEC=300; LAST_RECONCILE_EPOCH=0; KESTREL_RECONCILE_TIMEOUT_SEC=abc\n"
                + "reconcile_slot_orphans\necho RC=$?\n"
            )
            r_bad = sp.run(["bash", "-c", script_bad], capture_output=True, text=True, timeout=60)
            self.assertEqual(r_bad.returncode, 0, r_bad.stderr)
            self.assertIn("reconcile: pass ok", pathlib.Path(logf).read_text(encoding="utf-8"))

            # S3: a failing stale-task-eval CLI must not fail-open on a sniping/deploying task
            pathlib.Path(fake_common).write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
            t_path = os.path.join(tmp, "state", "tasks", "pro-slot-01.json")
            script_s3 = (
                preamble
                + st_fn
                + "\nif slot_idle_loading_or_deploying; then echo IDLE_EXEMPT_YES; else echo IDLE_EXEMPT_NO; fi\n"
            )
            pathlib.Path(t_path).write_text(
                json.dumps({"slot": "pro-slot-01", "status": "deploying"}), encoding="utf-8"
            )
            r_s3 = sp.run(["bash", "-c", script_s3], capture_output=True, text=True, timeout=30)
            self.assertIn("IDLE_EXEMPT_YES", r_s3.stdout, r_s3.stderr)
            pathlib.Path(t_path).write_text(
                json.dumps({"slot": "pro-slot-01", "status": "online"}), encoding="utf-8"
            )
            r_s3b = sp.run(["bash", "-c", script_s3], capture_output=True, text=True, timeout=30)
            self.assertIn("IDLE_EXEMPT_NO", r_s3b.stdout, r_s3b.stderr)


class Stage3AuditHardeningRegressionTest(unittest.TestCase):
    """Regression coverage for Stage 3 audit fixes (#4, #5, #6, #7, #8)."""

    def test_issue4_install_upgrade_managed_files_cover_release_check_and_chmod(self) -> None:
        install_txt = pathlib.Path(_REPO_ROOT, "install.sh").read_text(encoding="utf-8")
        rel_txt = pathlib.Path(_REPO_ROOT, "scripts/release-check.sh").read_text(encoding="utf-8")

        m_req = re.search(r"REQ_FILES=\((.*?)\)", rel_txt, re.S)
        m_exec = re.search(r"EXEC_FILES=\((.*?)\)", rel_txt, re.S)
        m_up = re.search(r"UPGRADE_MANAGED_FILES=\((.*?)\)", install_txt, re.S)
        m_ch = re.search(r"for _exec_rel in ([^;]+); do", install_txt)
        self.assertIsNotNone(m_req)
        self.assertIsNotNone(m_exec)
        self.assertIsNotNone(m_up)
        self.assertIsNotNone(m_ch)

        req_files = set(m_req.group(1).split())
        exec_files = set(m_exec.group(1).split())
        managed_files = set(m_up.group(1).split())
        chmod_files = set(m_ch.group(1).split())

        missing_req = req_files - managed_files
        self.assertEqual(missing_req, set(), f"UPGRADE_MANAGED_FILES missing REQ_FILES: {missing_req}")
        missing_exec = exec_files - chmod_files
        self.assertEqual(missing_exec, set(), f"install.sh chmod 755 loop missing EXEC_FILES: {missing_exec}")

        expected_new = {
            "bin/snipe_probe_round.py",
            "examples/image_server_hook.py",
            "examples/remote/krea2_server.py",
            "scripts/bootstrap_qwen4_g4_basalt_dual.py",
            "scripts/prepull/krea2-nsfw-l4.sh",
        }
        self.assertTrue(expected_new.issubset(managed_files), f"missing in UPGRADE_MANAGED_FILES: {expected_new - managed_files}")
        self.assertTrue(expected_new.issubset(chmod_files), f"missing in chmod loop: {expected_new - chmod_files}")
        for rel in expected_new:
            self.assertTrue(pathlib.Path(_REPO_ROOT, rel).is_file(), f"managed file missing on disk: {rel}")

    def test_issue5_hot_swap_image_server_cross_hook_and_remote_krea2_cleanup(self) -> None:
        from types import SimpleNamespace
        import hot_swap
        # 1) _REMOTE_KEEPALIVE_CLEANUP_CODE cleans /content/krea2 and matches uvicorn + krea2/server.py
        cleanup_src = hot_swap._REMOTE_KEEPALIVE_CLEANUP_CODE
        self.assertIn("/content/krea2", cleanup_src)
        ns: dict = {}
        # Extract _matches_rollback_target from _REMOTE_KEEPALIVE_CLEANUP_CODE
        fn_start = cleanup_src.index("def _matches_rollback_target")
        fn_end = cleanup_src.index("for entry in", fn_start)
        exec("import os\n" + cleanup_src[fn_start:fn_end], ns)
        matcher = ns["_matches_rollback_target"]
        self.assertTrue(matcher(b"/content/krea2/.venv/bin/uvicorn\x00server:app\x00--port\x0018080"))
        self.assertTrue(matcher(b"/content/krea2/.venv/bin/python\x00-m\x00uvicorn\x00server:app"))
        self.assertTrue(matcher(b"/content/krea2/.venv/bin/python\x00/content/krea2/server.py\x00--port\x0018080"))
        self.assertFalse(matcher(b"/usr/bin/python3\x00/tmp/unrelated.py"))

        # 2) Cross-hook transition from image_server_hook.py -> llama_server_hook.py triggers rollback cleanup
        plan = SimpleNamespace(ka_dir="/tmp/fake", slot="pro-slot-01")
        krea_prof = {"deploy_script": "examples/image_server_hook.py", "krea2": {"listen_port": 18080}}
        llm_prof = {"deploy_script": "examples/llama_server_hook.py", "llama_server": {"listen_port": 18080}}
        with (
            mock.patch.object(hot_swap, "_cleanup_remote_keepalive_rollback") as m_rb,
            mock.patch.object(hot_swap, "_cleanup_host_relay_port") as m_port,
        ):
            hot_swap._cleanup_cross_hook_transition(
                plan, krea_prof, "examples/image_server_hook.py", 18095,
                llm_prof, "examples/llama_server_hook.py", 18090,
            )
            self.assertEqual(m_rb.call_count, 1)
            m_port.assert_called_once_with("/tmp/fake", "pro-slot-01", 18095)

        # Transition from llama_server -> image_server also triggers remote cleanup
        with (
            mock.patch.object(hot_swap, "_cleanup_remote_keepalive_rollback") as m_rb,
            mock.patch.object(hot_swap, "_cleanup_host_relay_port"),
        ):
            hot_swap._cleanup_cross_hook_transition(
                plan, llm_prof, "examples/llama_server_hook.py", 18090,
                krea_prof, "examples/image_server_hook.py", 18095,
            )
            self.assertEqual(m_rb.call_count, 1)

        # Same image_server -> image_server does NOT wipe remote via keepalive rollback
        with (
            mock.patch.object(hot_swap, "_cleanup_remote_keepalive_rollback") as m_rb,
            mock.patch.object(hot_swap, "_cleanup_host_relay_port"),
        ):
            hot_swap._cleanup_cross_hook_transition(
                plan, krea_prof, "examples/image_server_hook.py", 18095,
                krea_prof, "examples/image_server_hook.py", 18095,
            )
            self.assertEqual(m_rb.call_count, 0)

    def test_issue6_extra_local_ports_persisted_claimed_protected_and_cleaned(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "state/races"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            dual_prof = {
                "id": "dual-g4",
                "name": "Dual G4",
                "deploy_script": "examples/llama_server_hook.py",
                "local_port": 18090,
                "extra_local_ports": [18091],
                "llama_server": {"listen_port": 18080, "extra_listen_ports": [18081], "extra_local_ports": [18091]},
            }
            scfg = {"short_label": "G4", "variant": "VARIANT_GPU", "accelerator": "G4", "shape": "SHAPE_STANDARD"}

            with mock.patch.object(tg_bot, "KA_DIR", tmp):
                # 1) Cold-start task payload persists extra_local_ports
                payload = tg_bot._build_sniping_task_payload(
                    "pro-slot-01", dual_prof, "pro", "Pro", "g4", scfg, True, "deploy", 18090, "examples/llama_server_hook.py", "", []
                )
                self.assertEqual(payload["local_port"], 18090)
                self.assertEqual(payload["extra_local_ports"], [18091])

                # Persist slot-01 task as active and slot-02 task stopped
                pathlib.Path(tmp, "want", "pro-slot-01").write_text("1\n", encoding="utf-8")
                pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-1\n", encoding="utf-8")
                payload["status"] = "online"
                pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps(payload), encoding="utf-8")

                # 2) _collect_claimed_ports includes both primary and extra_local_ports
                claimed = tg_bot._collect_claimed_ports()
                self.assertIn(18090, claimed)
                self.assertIn(18091, claimed)

                # 3) _clean_unused_slot_port protects active extra_local_ports from being killed by another slot
                all_accts = {
                    "pro": {"id": "pro", "tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "token_file": "", "quota_project": ""},
                    "other": {"id": "other", "tier": "Pro", "slot_prefix": "other-slot", "slot": "other-slot-01", "token_file": "", "quota_project": ""},
                }
                with mock.patch.object(tg_bot, "cleanup_relay_port") as m_clean, mock.patch.object(tg_bot, "check_health", return_value=(True, 200)):
                    tg_bot._clean_unused_slot_port("other-slot-01", 18091, dual_prof, all_accts)
                    m_clean.assert_not_called()

                # 4) _collect_owned_ports_for_accounts collects both primary & extra_local_ports and respects foreign extra_local_ports
                owned_pro = tg_bot._collect_owned_ports_for_accounts(["pro"], {"pro": ["pro-slot-01"]}, dual_prof, all_accts)
                self.assertEqual(set(owned_pro), {18090, 18091})
                owned_other = tg_bot._collect_owned_ports_for_accounts(["other"], {"other": ["other-slot-01"]}, dual_prof, all_accts)
                self.assertNotIn(18091, owned_other)

                # 5) _finalize_bound_slot_down calls cleanup_slot_all_ports (cleaning both 18090 and 18091)
                with (
                    mock.patch.object(tg_bot, "collect_protected_runtimes", return_value=(True, set())),
                    mock.patch.object(tg_bot, "_release_bound_slot_runtime", return_value=(["rt-1"], [])),
                    mock.patch.object(tg_bot, "cleanup_relay_port") as m_clean,
                ):
                    pathlib.Path(tmp, "want", "pro-slot-01").unlink()
                    tg_bot._finalize_bound_slot_down("pro", "pro-slot-01", "runtimes/rt-1", 18090, dual_prof, all_accts, "/bin/true", "", "")
                    cleaned_ports = {call.args[0] for call in m_clean.call_args_list}
                    self.assertEqual(cleaned_ports, {18090, 18091})

            # 6) snipe.sh --print-config extracts EXTRA_LOCAL_PORTS and allocate_or_confirm_deploy_port avoids claimed extra ports
            prof_cfg = {
                "active_profile": "dual-g4",
                "active_account": "pro",
                "accounts": {"pro": {"tier": "Pro", "slot": "pro-slot-01"}},
                "profiles": {"dual-g4": dual_prof},
            }
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps(prof_cfg), encoding="utf-8")
            env = dict(os.environ, KESTREL_HOME=tmp, KA_DIR=tmp, KESTREL_VENV_PY=sys.executable, KESTREL_BIN_DIR=os.path.join(_REPO_ROOT, "bin"))
            res = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "scripts/snipe.sh"), "--slot", "pro-slot-01", "--print-config"],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("EXTRA_LOCAL_PORTS=18091", res.stdout)

            # 7) snipe.sh allocate_or_confirm_deploy_port skips another slot's extra_local_ports and persists own extra_local_ports
            pathlib.Path(tmp, "want", "slot-a").write_text("1\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "tasks", "slot-a.json").write_text(
                json.dumps({"slot": "slot-a", "status": "online", "local_port": 18090, "extra_local_ports": [18091]}),
                encoding="utf-8",
            )
            snipe_src = pathlib.Path(_REPO_ROOT, "scripts/snipe.sh").read_text(encoding="utf-8")
            m_alloc = re.search(r"allocate_or_confirm_deploy_port\(\) \{.*?\n\}", snipe_src, re.S)
            self.assertIsNotNone(m_alloc)
            alloc_script = (
                f'KA="{tmp}"; VENV_PY="{sys.executable}"; DEPLOY_MODE="deploy"; SLOT="slot-b"; '
                f'LOCAL_PORT=18091; RACE_ID=""; PROFILE_ID="dual-g4"; ACCT="pro"; TIER="Pro"; '
                f'SPEC_ID="g4"; SPEC_LABEL="G4"; VARIANT="VARIANT_GPU"; GPU="G4"; SHAPE="SHAPE_STANDARD"; '
                f'RACE_PEERS=""; LOG="{tmp}/logs/slot-b.log"; SUPPORTS_DEPLOY=1; '
                f'DEPLOY_PY="examples/llama_server_hook.py"; EXTRA_LOCAL_PORTS="18095"; '
                + m_alloc.group(0)
                + '\nallocate_or_confirm_deploy_port\necho "CHOSEN=$LOCAL_PORT"\n'
            )
            res_alloc = sp.run(["bash", "-c", alloc_script], capture_output=True, text=True, timeout=15)
            self.assertEqual(res_alloc.returncode, 0, res_alloc.stdout + res_alloc.stderr)
            self.assertNotIn("CHOSEN=18090", res_alloc.stdout)
            self.assertNotIn("CHOSEN=18091", res_alloc.stdout)
            slot_b_td = json.loads(pathlib.Path(tmp, "state", "tasks", "slot-b.json").read_text(encoding="utf-8"))
            self.assertEqual(slot_b_td.get("extra_local_ports"), [18095])

    def test_issue7_llama_hook_and_snipe_reject_loaded_false_and_check_extra_ports(self) -> None:
        import http.server
        import socketserver
        import subprocess as sp
        import threading

        # 1) llama_server_hook non-deferred loop uses probe_http_200 and iterates extra_listen_ports
        hook_src = pathlib.Path(_REPO_ROOT, "examples/llama_server_hook.py").read_text(encoding="utf-8")
        self.assertIn('check_ports = [listen_port] + [p for p in _norm_spec_listen_ports(spec.get("extra_listen_ports"))', hook_src)
        self.assertNotIn("if int(resp.status) == 200:\n                        ready = True", hook_src)

        # 2) snipe.sh probe_local_http_health rejects {"loaded": false}, checks extra port, and fail-fasts on 503 load_error (rc=42)
        state = {"p1": (200, '{"loaded": false}'), "p2": (200, '{"loaded": true}')}

        def make_handler(key: str):
            class _H(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    code, body = state[key]
                    data = body.encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                def log_message(self, *args):
                    pass
            return _H

        class _ReuseTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        s1 = _ReuseTCPServer(("127.0.0.1", 0), make_handler("p1"))
        s2 = _ReuseTCPServer(("127.0.0.1", 0), make_handler("p2"))
        t1 = threading.Thread(target=s1.serve_forever, daemon=True)
        t2 = threading.Thread(target=s2.serve_forever, daemon=True)
        t1.start(); t2.start()
        try:
            p1, p2 = s1.server_address[1], s2.server_address[1]
            snipe_src = pathlib.Path(_REPO_ROOT, "scripts/snipe.sh").read_text(encoding="utf-8")
            m_fn = re.search(r"probe_local_http_health\(\) \{.*?\n\}", snipe_src, re.S)
            self.assertIsNotNone(m_fn)
            fn_code = m_fn.group(0)

            def run_probe(extra_arg: str) -> sp.CompletedProcess:
                script = f'VENV_PY="{sys.executable}"\n{fn_code}\nprobe_local_http_health "{p1}" 3 "/health" "{extra_arg}"\n'
                return sp.run(["bash", "-c", script], capture_output=True, text=True, timeout=15)

            # Primary loaded:false -> rejected (rc != 0)
            self.assertNotEqual(run_probe(str(p2)).returncode, 0)
            # Primary loaded:true, extra loaded:false -> rejected
            state["p1"] = (200, '{"loaded": true}')
            state["p2"] = (200, '{"loaded": false}')
            self.assertNotEqual(run_probe(str(p2)).returncode, 0)
            # Both loaded:true -> rc == 0
            state["p2"] = (200, '{"loaded": true}')
            self.assertEqual(run_probe(str(p2)).returncode, 0)
            # 503 with load_error -> fail-fast rc == 42
            state["p1"] = (503, '{"loaded": false, "load_error": "CUDA OOM while loading weights"}')
            r_fatal = run_probe("")
            self.assertEqual(r_fatal.returncode, 42, r_fatal.stdout + r_fatal.stderr)
            self.assertIn("CUDA OOM", r_fatal.stderr)
        finally:
            s1.shutdown(); s2.shutdown()
            s1.server_close(); s2.server_close()

    def test_issue8_image_hook_fail_fast_deferred_health_and_krea2_job_eviction(self) -> None:
        import hot_swap
        import http.server
        import importlib.util
        import socketserver
        import threading
        import time

        # 1) image_server_hook spec defaults deferred_health=True, honors explicit False, and _probe_krea2_health detects 503 load_error
        img_mod_spec = importlib.util.spec_from_file_location("kestrel_image_server_hook", os.path.join(_REPO_ROOT, "examples/image_server_hook.py"))
        img_mod = importlib.util.module_from_spec(img_mod_spec)
        img_mod_spec.loader.exec_module(img_mod)
        k2_prof = {"krea2": {"cmd": "python server.py", "listen_port": 18080}}
        spec_def = img_mod.extract_krea2_spec("krea2-l4", k2_prof)
        self.assertTrue(spec_def["deferred_health"])
        spec_sync = img_mod.extract_krea2_spec("krea2-l4", {"krea2": {"cmd": "python server.py", "deferred_health": False}})
        self.assertFalse(spec_sync["deferred_health"])
        self.assertTrue(hot_swap._profile_defers_health(k2_prof))
        self.assertFalse(hot_swap._profile_defers_health({"krea2": {"deferred_health": False}}))

        # Test _probe_krea2_health inside _REMOTE_CUTOVER_BODY against a real local 503 load_error HTTP server
        body_src = img_mod._REMOTE_CUTOVER_BODY
        fn_start = body_src.index("def _probe_krea2_health")
        fn_end = body_src.index("if same_server:", fn_start)
        pns: dict = {}
        exec("import json, urllib.error, urllib.request\n" + body_src[fn_start:fn_end], pns)
        probe_fn = pns["_probe_krea2_health"]

        class _ErrH(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                data = b'{"loaded": false, "load_error": "missing safetensors weight"}'
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            def log_message(self, *args):
                pass

        class _ReuseTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        srv = _ReuseTCPServer(("127.0.0.1", 0), _ErrH)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/health"
            ok, err = probe_fn(url, timeout=2.0)
            self.assertFalse(ok)
            self.assertIn("missing safetensors weight", err)
            # hot_swap._wait_local_health also fail-fasts immediately without waiting full timeout
            t0 = time.monotonic()
            res_wait = hot_swap._wait_local_health(
                srv.server_address[1], {"krea2": {"deferred_health": True, "startup_timeout_sec": 1200}}
            )
            self.assertFalse(res_wait)
            self.assertLess(time.monotonic() - t0, 3.0)
        finally:
            srv.shutdown()
            srv.server_close()

        # 2) krea2_server.py clears _params in _run_job finally and enforces bounded MAX_JOB_HISTORY eviction
        krea_src = pathlib.Path(_REPO_ROOT, "examples/remote/krea2_server.py").read_text(encoding="utf-8")
        self.assertIn('record.pop("_params", None)', krea_src)
        self.assertIn("MAX_JOB_HISTORY = 200", krea_src)
        # Execute _prune_jobs_locked logic directly (krea2_server imports optional torch/fastapi at top level)
        p_start = krea_src.index("MAX_JOB_HISTORY = 200")
        p_end = krea_src.index("_job_queue:", p_start)
        kns: dict = {}
        exec("import threading\nfrom typing import Any\n" + krea_src[p_start:p_end], kns)
        jobs = kns["_jobs"]
        prune = kns["_prune_jobs_locked"]
        for i in range(215):
            jobs[f"done-{i}"] = {"job_id": f"done-{i}", "status": "done"}
        jobs["active-1"] = {"job_id": "active-1", "status": "running"}
        jobs["active-2"] = {"job_id": "active-2", "status": "queued"}
        prune()
        self.assertEqual(len(jobs), 200)
        self.assertIn("active-1", jobs)
        self.assertIn("active-2", jobs)
        self.assertNotIn("done-0", jobs)
        self.assertIn("done-214", jobs)

class RedteamHardeningRegressionTest(unittest.TestCase):
    """Regression suite for KESTREL-01..07 and OBS-01 red-team findings."""

    def test_kestrel01_mcp_exec_uses_args_file_large_payload_and_hides_cmdline(self) -> None:
        import stat as _stat
        import subprocess as sp

        import colab_mcp

        with tempfile.TemporaryDirectory() as tmp:
            stub_bin = os.path.join(tmp, "stub_mcp.py")
            rec_file = os.path.join(tmp, "rec.jsonl")
            pathlib.Path(stub_bin).write_text(
                "import json, os, stat, sys\n"
                "cmdline = open('/proc/self/cmdline', 'rb').read().decode('utf-8', 'replace')\n"
                "argv = sys.argv[1:]\n"
                "args_mode = None\n"
                "payload = {}\n"
                "if '--args-file' in argv:\n"
                "    af = argv[argv.index('--args-file') + 1]\n"
                "    args_mode = stat.S_IMODE(os.stat(af).st_mode)\n"
                "    payload = json.loads(open(af, encoding='utf-8').read())\n"
                "elif len(argv) >= 3:\n"
                "    payload = json.loads(argv[2])\n"
                f"with open({rec_file!r}, 'a', encoding='utf-8') as rf:\n"
                "    rf.write(json.dumps({\n"
                "        'argv': argv,\n"
                "        'cmdline_has_secret': 'FAKE_SECRET_12345' in cmdline,\n"
                "        'args_mode': args_mode,\n"
                "        'code_len': len(payload.get('code', '')),\n"
                "        'code_has_secret': 'FAKE_SECRET_12345' in payload.get('code', ''),\n"
                "    }) + '\\n')\n"
                "print(json.dumps({'stdout': 'OK_EXEC\\n'}))\n",
                encoding="utf-8",
            )
            mcp_lib = os.path.join(_REPO_ROOT, "bin", "mcp_lib.sh")
            small_code = "# TOKEN_PROBE=FAKE_SECRET_12345\n" + ("# x\n" * 200)
            large_code = "# TOKEN_PROBE=FAKE_SECRET_12345\n" + ("# " + "A" * 100 + "\n") * 1400
            self.assertGreater(len(large_code.encode("utf-8")), 140 * 1024)

            for label, code in (("small", small_code), ("large", large_code)):
                r = sp.run(
                    [
                        "bash",
                        "-c",
                        f'D={tmp!r}; MCP_PY={sys.executable!r}; MCP_BIN={stub_bin!r}; '
                        f'. {mcp_lib!r}; mcp_exec "runtimes/rt-1/sessions/s-1"',
                    ],
                    input=code,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(r.returncode, 0, f"{label} failed: rc={r.returncode} stderr={r.stderr}")
                self.assertIn("OK_EXEC", r.stdout)

            recs = [json.loads(ln) for ln in pathlib.Path(rec_file).read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(recs), 2)
            for idx, (rec, expected_len) in enumerate(zip(recs, (len(small_code), len(large_code)))):
                self.assertFalse(rec["cmdline_has_secret"], f"case {idx}: secret leaked in /proc/self/cmdline")
                self.assertIn("--args-file", rec["argv"], f"case {idx}: mcp_exec must pass --args-file")
                self.assertEqual(rec["args_mode"], 0o600, f"case {idx}: args_file must be 0600")
                self.assertTrue(rec["code_has_secret"], f"case {idx}: payload did not arrive intact")
                self.assertEqual(rec["code_len"], expected_len)

            # Direct colab_mcp CLI modes: --args-file, --args-stdin, and backward-compatible positional JSON
            calls: list[tuple[str, dict]] = []

            class _FakeMCP:
                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    return None

                def call(self, tool, args):
                    calls.append((tool, args))
                    return {"ok": True}

            args_p = os.path.join(tmp, "direct_args.json")
            pathlib.Path(args_p).write_text(json.dumps({"k": "from_file"}), encoding="utf-8")
            with mock.patch.object(colab_mcp, "ColabMCP", _FakeMCP):
                with mock.patch.object(sys, "argv", ["colab_mcp.py", "call", "t1", "--args-file", args_p]):
                    self.assertEqual(colab_mcp.main(), 0)
                with mock.patch.object(sys, "argv", ["colab_mcp.py", "call", "t2", "--args-stdin"]):
                    import io as _io
                    with mock.patch.object(sys, "stdin", _io.StringIO('{"k": "from_stdin"}')):
                        self.assertEqual(colab_mcp.main(), 0)
                with mock.patch.object(sys, "argv", ["colab_mcp.py", "call", "t3", '{"k": "from_pos"}']):
                    self.assertEqual(colab_mcp.main(), 0)
            self.assertEqual(
                calls,
                [("t1", {"k": "from_file"}), ("t2", {"k": "from_stdin"}), ("t3", {"k": "from_pos"})],
            )
            self.assertTrue(_stat.S_ISREG(os.stat(args_p).st_mode))

    def test_kestrel02_snipe_race_winner_refuses_foreign_pid_and_same_pgid(self) -> None:
        import signal as _signal
        import subprocess as sp
        import time as _time

        snipe_src = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
        # Extract real helper definitions (if present) + the real RACE_WINNER sniper.pid stop block
        helper_chunks: list[str] = []
        for fn in ("_proc_pgid", "_is_verified_sniper_pid"):
            m = re.search(rf"^{fn}\(\)\s*\{{.*?^\}}", snipe_src, re.MULTILINE | re.DOTALL)
            if m:
                helper_chunks.append(m.group(0))
        m_sync = re.search(r"^_sync_own_sniper_pid\(\)\s*\{.*?^\}", snipe_src, re.MULTILINE | re.DOTALL)
        m_clean = re.search(r"^_cleanup_sniper_ephemeral\(\)\s*\{.*?^\}", snipe_src, re.MULTILINE | re.DOTALL)
        m_stop = re.search(
            r'if \[ -f "\$KA/state/\$PEER/sniper\.pid" \]; then.*?rm -f "\$KA/state/\$PEER/sniper\.pid"\s+fi',
            snipe_src,
            re.DOTALL,
        )
        self.assertIsNotNone(m_sync)
        self.assertIsNotNone(m_clean)
        self.assertIsNotNone(m_stop)
        helpers_sh = "\n".join(helper_chunks)
        stop_block = m_stop.group(0)

        def _cleanup_pg(proc: sp.Popen) -> None:
            try:
                if proc.poll() is None:
                    os.killpg(proc.pid, _signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass

        with tempfile.TemporaryDirectory() as tmp:
            peer = "peer-slot-01"
            peer_dir = os.path.join(tmp, "state", peer)
            os.makedirs(peer_dir, exist_ok=True)
            pid_file = os.path.join(peer_dir, "sniper.pid")

            # 1) Foreign unrelated setsid process must NOT be killed
            foreign = sp.Popen(["sleep", "30"], start_new_session=True)
            self.addCleanup(_cleanup_pg, foreign)
            pathlib.Path(pid_file).write_text(f"{foreign.pid}\n", encoding="utf-8")

            r_foreign = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n{stop_block}\n"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_foreign.returncode, 0, r_foreign.stderr)
            _time.sleep(0.2)
            self.assertIsNone(foreign.poll(), "foreign process group must NOT be killed on PID reuse")
            self.assertFalse(os.path.exists(pid_file), "stale sniper.pid should be cleaned up")

            # 2) Verified peer snipe.sh --slot peer-slot-01 process MUST be signaled and exit
            fake_snipe = os.path.join(tmp, "snipe.sh")
            pathlib.Path(fake_snipe).write_text(
                "#!/bin/bash\ntrap 'kill \"$sp\" 2>/dev/null || true; exit 143' TERM\nsleep 30 &\nsp=$!\nwait \"$sp\"\n",
                encoding="utf-8",
            )
            os.chmod(fake_snipe, 0o755)
            verified_peer = sp.Popen(["bash", fake_snipe, "--slot", peer], start_new_session=True)
            self.addCleanup(_cleanup_pg, verified_peer)
            _time.sleep(0.1)
            pathlib.Path(pid_file).write_text(f"{verified_peer.pid}\n", encoding="utf-8")

            r_peer = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n{stop_block}\n"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_peer.returncode, 0, r_peer.stderr)
            try:
                rc_peer = verified_peer.wait(timeout=3)
            except sp.TimeoutExpired:
                self.fail("verified peer snipe.sh process was not terminated")
            self.assertNotEqual(rc_peer, 0)

            # 3) _sync_own_sniper_pid overwrites foreign PID, and _cleanup_sniper_ephemeral removes foreign PID
            pathlib.Path(pid_file).write_text(f"{foreign.pid}\n", encoding="utf-8")
            r_sync = sp.run(
                [
                    "bash",
                    "-c",
                    f"KA={tmp!r}; SLOT={peer!r}\n{helpers_sh}\n{m_sync.group(0)}\n_sync_own_sniper_pid\ncat {pid_file!r}\n",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_sync.returncode, 0, r_sync.stderr)
            self.assertNotEqual(r_sync.stdout.strip(), str(foreign.pid), "_sync_own_sniper_pid must replace foreign PID")
            self.assertTrue(r_sync.stdout.strip().isdigit())

            pathlib.Path(pid_file).write_text(f"{foreign.pid}\n", encoding="utf-8")
            r_cln = sp.run(
                [
                    "bash",
                    "-c",
                    f"KA={tmp!r}; SLOT={peer!r}\n{helpers_sh}\n{m_clean.group(0)}\n_cleanup_sniper_ephemeral\n",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_cln.returncode, 0, r_cln.stderr)
            self.assertFalse(os.path.exists(pid_file), "_cleanup_sniper_ephemeral must remove foreign reused PID")

    def test_kestrel03_keepalive_fd9_closed_for_notify_cu_idle_and_reconcile(self) -> None:
        import subprocess as sp

        ka_sh = os.path.join(_REPO_ROOT, "keepalive.sh")
        with tempfile.TemporaryDirectory() as tmp:
            for d in (
                "want", "bound", "dead", "logs", "bin", "scripts", "state/tasks", "state/pro-slot-01",
                "accounts/primary_pro/.config/colab-cli",
            ):
                os.makedirs(os.path.join(tmp, d), exist_ok=True)
            pathlib.Path(tmp, "accounts/primary_pro/.config/colab-cli/token.json").write_text("{}", encoding="utf-8")
            pathlib.Path(tmp, "profiles.json").write_text(json.dumps({
                "default": "keepalive-only",
                "default_account": "primary_pro",
                "accounts": {"primary_pro": {"tier": "Pro", "slot_prefix": "pro-slot", "slot": "pro-slot-01", "quota_project": "proj"}},
            }), encoding="utf-8")
            pathlib.Path(tmp, "want", "pro-slot-01").write_text("", encoding="utf-8")
            pathlib.Path(tmp, "bound", "pro-slot-01").write_text("runtimes/rt-fd9-2\n", encoding="utf-8")
            pathlib.Path(tmp, "state", "pro-slot-01", "mcp_session").write_text(
                "runtimes/rt-fd9-2/sessions/pro-slot-01\n", encoding="utf-8"
            )
            pathlib.Path(tmp, "state", "tasks", "pro-slot-01.json").write_text(json.dumps({
                "slot": "pro-slot-01", "account": "primary_pro", "status": "online", "runtime_name": "runtimes/rt-fd9-2",
            }), encoding="utf-8")
            # Wrap real bin/colab_keyring.py into tmp/bin so cu_balance exercises keyring path AND records fd9 directly
            fd_log = os.path.join(tmp, "fd9_children.log")
            real_kr = pathlib.Path(_REPO_ROOT, "bin", "colab_keyring.py").read_text(encoding="utf-8")
            marker = "from __future__ import annotations\n"
            self.assertIn(marker, real_kr)
            pathlib.Path(tmp, "bin", "colab_keyring.py").write_text(
                real_kr.replace(
                    marker,
                    marker
                    + "import os as _os_fd9\n"
                    + "if __name__ == '__main__':\n"
                    + f"    with open({fd_log!r}, 'a', encoding='utf-8') as _f_fd9:\n"
                    + "        _f_fd9.write(f'colab_keyring fd9={_os_fd9.path.exists(\"/proc/self/fd/9\")}\\n')\n",
                    1,
                ),
                encoding="utf-8",
            )
            pathlib.Path(tmp, "bin", "mcp_acct.sh").write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
            os.chmod(os.path.join(tmp, "bin", "mcp_acct.sh"), 0o755)
            # Stub kestrel_common.py to probe fd 9 on idle-eval and emit warn to trigger tg_bot + notify_tg
            pathlib.Path(tmp, "bin", "kestrel_common.py").write_text(
                "import os, sys\n"
                "def normalize_full_slot_stem(s, p='s-'): return s\n"
                "def normalize_slot_id(s, p='s-'): return s\n"
                "def disambiguate_slot_prefix(p, m): m[p]=m.get(p,0)+1; return p\n"
                "def task_extra_local_ports(d, ka_dir=None): return []\n"
                "if __name__ == '__main__':\n"
                "    cmd = sys.argv[1] if len(sys.argv) > 1 else ''\n"
                f"    with open({fd_log!r}, 'a', encoding='utf-8') as f:\n"
                "        f.write(f'kestrel_common:{cmd} fd9={os.path.exists(\"/proc/self/fd/9\")}\\n')\n"
                "    if cmd == 'probe-code':\n"
                "        print('import time\\nprint(\"ka\", time.time(), \"act=1\", \"now=1000\")')\n"
                "    elif cmd == 'idle-eval':\n"
                "        print('warn warned 4000 10 0')\n",
                encoding="utf-8",
            )
            # Stub tg_bot.py to probe fd 9 on --idle-warn and exit 1 to trigger notify_tg fallback
            pathlib.Path(tmp, "scripts", "tg_bot.py").write_text(
                "import os, sys\n"
                f"with open({fd_log!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(f'tg_bot:{sys.argv[1] if len(sys.argv)>1 else \"\"} fd9={os.path.exists(\"/proc/self/fd/9\")}\\n')\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            fake_tg = os.path.join(tmp, "fake_tg.sh")
            pathlib.Path(fake_tg).write_text(
                f"#!{sys.executable}\nimport os\n"
                f"with open({fd_log!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(f'tg_notify fd9={os.path.exists(\"/proc/self/fd/9\")}\\n')\n",
                encoding="utf-8",
            )
            os.chmod(fake_tg, 0o755)
            fake_colab = os.path.join(tmp, "fake_colab.sh")
            pathlib.Path(fake_colab).write_text(
                f"#!{sys.executable}\nimport os\n"
                f"with open({fd_log!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(f'colab_usage fd9={os.path.exists(\"/proc/self/fd/9\")}\\n')\n"
                "print('Subscription tier: Pro\\nCurrent balance: 50.00 compute units\\nUsage rate: 1.00/hr\\nActive assignments: 1')\n",
                encoding="utf-8",
            )
            os.chmod(fake_colab, 0o755)
            fake_mcp = os.path.join(tmp, "fake_mcp.py")
            pathlib.Path(fake_mcp).write_text(
                "import json, sys\n"
                "tool = sys.argv[2] if len(sys.argv) > 2 else ''\n"
                "if tool == 'list_runtimes':\n"
                "    print(json.dumps({'runtimes': [{'name': 'runtimes/rt-fd9-2'}]}))\n"
                "elif tool == 'execute_code':\n"
                "    print(json.dumps({'stdout': 'ka 1000.0 act=1 now=1000\\n'}))\n"
                "else:\n"
                "    print('{}')\n",
                encoding="utf-8",
            )
            env = {k: v for k, v in os.environ.items() if not k.startswith(("TG_", "KESTREL_IDLE_", "KESTREL_RECONCILE_"))}
            env.update({
                "KESTREL_HOME": tmp,
                "KA_DIR": tmp,
                "MCP_PY": sys.executable,
                "MCP_BIN": fake_mcp,
                "KESTREL_COLAB_BIN": fake_colab,
                "KA_TG_NOTIFY": fake_tg,
                "KESTREL_IDLE_WARN_SEC": "60",
                "KESTREL_IDLE_SHUTDOWN_GRACE_SEC": "300",
                "KESTREL_RECONCILE_INTERVAL_SEC": "0",
            })
            r = sp.run(["bash", ka_sh, "--once"], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
            lines = pathlib.Path(fd_log).read_text(encoding="utf-8").splitlines()
            for expected in ("colab_keyring ", "colab_usage ", "kestrel_common:idle-eval ", "tg_bot:--idle-warn ", "tg_notify "):
                self.assertTrue(any(ln.startswith(expected) for ln in lines), f"missing {expected} in {lines}")
            leaked = [ln for ln in lines if "fd9=True" in ln]
            self.assertEqual(leaked, [], f"subprocesses inherited keepalive lock fd 9: {leaked}")

    def test_kestrel04_mcp_and_snipe_terminate_tree_and_abort_on_sig(self) -> None:
        import signal as _signal
        import subprocess as sp
        import time as _time

        mcp_lib = os.path.join(_REPO_ROOT, "bin", "mcp_lib.sh")
        snipe_src = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
        snipe_helpers = []
        for fn in ("_proc_pgid", "_snipe_pid_alive", "_snipe_collect_desc", "_snipe_terminate_tree"):
            m = re.search(rf"^{fn}\(\)\s*\{{.*?^\}}", snipe_src, re.MULTILINE | re.DOTALL)
            if m:
                snipe_helpers.append(m.group(0))
        snipe_helpers_sh = "\n".join(snipe_helpers)

        def _pid_alive(p: int) -> bool:
            try:
                raw = pathlib.Path(f"/proc/{p}/stat").read_text(encoding="utf-8")
                st = raw[raw.rfind(")") + 2 :].split()[0]
                return st not in ("Z", "X")
            except OSError:
                return False

        def _cleanup_pid_file(pf: str) -> None:
            try:
                p = int(pathlib.Path(pf).read_text(encoding="utf-8").strip())
                if _pid_alive(p):
                    os.kill(p, _signal.SIGKILL)
            except Exception:
                pass

        with tempfile.TemporaryDirectory() as tmp:
            # 1) _mcp_terminate_tree catches a grandchild spawned AFTER initial TERM snapshot
            gc_py = os.path.join(tmp, "gc_ignore_term.py")
            pathlib.Path(gc_py).write_text(
                "import signal, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            gc1_f = os.path.join(tmp, "gc1.pid")
            ready1_f = os.path.join(tmp, "ready1")
            spawn1_py = os.path.join(tmp, "spawn1.py")
            pathlib.Path(spawn1_py).write_text(
                "import pathlib, signal, subprocess, sys, time\n"
                f"gc_f, ready_f, gc_py = {gc1_f!r}, {ready1_f!r}, {gc_py!r}\n"
                "def _on_term(_sig, _frm):\n"
                "    p = subprocess.Popen([sys.executable, gc_py], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                "    pathlib.Path(gc_f).write_text(str(p.pid), encoding='utf-8')\n"
                "    time.sleep(0.25)\n"
                "    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, _on_term)\n"
                "pathlib.Path(ready_f).write_text('1', encoding='utf-8')\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            self.addCleanup(_cleanup_pid_file, gc1_f)
            r1 = sp.run(
                [
                    "bash",
                    "-c",
                    f'D={tmp!r}; . {mcp_lib!r}\n'
                    f'{sys.executable!r} {spawn1_py!r} &\n'
                    'mid=$!\n'
                    f'for _ in $(seq 1 40); do [ -f {ready1_f!r} ] && break; sleep 0.05; done\n'
                    '_mcp_terminate_tree "$mid" 1\n'
                    'wait "$mid" 2>/dev/null || true\n',
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            _time.sleep(0.15)
            gc1 = int(pathlib.Path(gc1_f).read_text(encoding="utf-8").strip())
            self.assertFalse(_pid_alive(gc1), "_mcp_terminate_tree leaked delayed TERM-ignoring grandchild")

            # 2) _mcp_abort_on_sig waits and escalates to SIGKILL for TERM-ignoring grandchild
            gc2_f = os.path.join(tmp, "gc2.pid")
            ready2_f = os.path.join(tmp, "ready2")
            spawn2_py = os.path.join(tmp, "spawn2.py")
            pathlib.Path(spawn2_py).write_text(
                "import pathlib, signal, subprocess, sys, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                f"p = subprocess.Popen([sys.executable, {gc_py!r}], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                f"pathlib.Path({gc2_f!r}).write_text(str(p.pid), encoding='utf-8')\n"
                f"pathlib.Path({ready2_f!r}).write_text('1', encoding='utf-8')\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            self.addCleanup(_cleanup_pid_file, gc2_f)
            p2 = sp.Popen(
                [
                    "bash",
                    "-c",
                    f'D={tmp!r}; . {mcp_lib!r}\n'
                    '_MCP_CHILD_PID=""\n'
                    "trap '_mcp_abort_on_sig TERM 143' TERM\n"
                    f'_mcp_run_child {sys.executable!r} {spawn2_py!r}\n',
                ],
                env=dict(os.environ, MCP_ABORT_GRACE_SEC="1"),
            )
            deadline = _time.monotonic() + 5.0
            while not os.path.exists(ready2_f) and _time.monotonic() < deadline:
                _time.sleep(0.05)
            self.assertTrue(os.path.exists(ready2_f))
            p2.send_signal(_signal.SIGTERM)
            rc2 = p2.wait(timeout=8)
            self.assertEqual(rc2, 143)
            _time.sleep(0.15)
            gc2 = int(pathlib.Path(gc2_f).read_text(encoding="utf-8").strip())
            self.assertFalse(_pid_alive(gc2), "_mcp_abort_on_sig leaked TERM-ignoring grandchild")

            # 3) _snipe_terminate_tree catches a grandchild spawned AFTER initial TERM snapshot
            gc3_f = os.path.join(tmp, "gc3.pid")
            ready3_f = os.path.join(tmp, "ready3")
            spawn3_py = os.path.join(tmp, "spawn3.py")
            pathlib.Path(spawn3_py).write_text(
                "import pathlib, signal, subprocess, sys, time\n"
                f"gc_f, ready_f, gc_py = {gc3_f!r}, {ready3_f!r}, {gc_py!r}\n"
                "def _on_term(_sig, _frm):\n"
                "    p = subprocess.Popen([sys.executable, gc_py], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                "    pathlib.Path(gc_f).write_text(str(p.pid), encoding='utf-8')\n"
                "    time.sleep(0.25)\n"
                "    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, _on_term)\n"
                "pathlib.Path(ready_f).write_text('1', encoding='utf-8')\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            self.addCleanup(_cleanup_pid_file, gc3_f)
            r3 = sp.run(
                [
                    "bash",
                    "-c",
                    f'{snipe_helpers_sh}\n'
                    f'{sys.executable!r} {spawn3_py!r} &\n'
                    'mid=$!\n'
                    f'for _ in $(seq 1 40); do [ -f {ready3_f!r} ] && break; sleep 0.05; done\n'
                    '_snipe_terminate_tree "$mid" 1\n'
                    'wait "$mid" 2>/dev/null || true\n',
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)
            _time.sleep(0.15)
            gc3 = int(pathlib.Path(gc3_f).read_text(encoding="utf-8").strip())
            self.assertFalse(_pid_alive(gc3), "_snipe_terminate_tree leaked delayed TERM-ignoring grandchild")

    def test_kestrel05_hot_swap_compat_fd_single_close_and_bounded_stderr_read(self) -> None:
        import hot_swap

        with tempfile.TemporaryDirectory() as tmp:
            hook = os.path.join(tmp, "hook.py")
            pathlib.Path(hook).write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "sys.stderr.write('E' * 200000 + 'TAIL_END_MARKER')\n",
                encoding="utf-8",
            )
            os.chmod(hook, 0o755)
            big_compat = [{"id": f"p{i}", "pad": "x" * 1000} for i in range(130)]
            plan = hot_swap.SwapPlan(
                ka_dir=tmp,
                slot="pro-slot-01",
                runtime="runtimes/rt-1",
                account="primary_pro",
                tier="Pro",
                acct_cfg={},
                spec_id="l4",
                spec_label="L4",
                log_file=os.path.join(tmp, "slot.log"),
                swap_session_id="runtimes/rt-1/sessions/s1",
                prev_profile_id="keepalive-only",
                prev_profile={},
                prev_deploy_mode="keepalive_only",
                prev_supports_deploy=False,
                prev_status="online",
                prev_raw_script="",
                prev_script_path="",
                prev_local_port=0,
                target_profile_id="p-big",
                target_profile={"deploy_script": hook, "local_port": 0},
                target_raw_script=hook,
                target_script_path=hook,
                compat_profiles=big_compat,
                port_pool=[18090],
                notify_tg=False,
                force=False,
            )

            # 1) compat_fd must be closed exactly once even when cf.write raises OSError
            real_fdopen = os.fdopen
            real_close = os.close
            closed_counts: dict[int, int] = {}
            target_fds: list[int] = []

            class _FailWriteWrapper:
                def __init__(self, inner, fd):
                    self._inner = inner
                    self._fd = fd

                def write(self, data):
                    raise OSError("simulated disk full")

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    self._inner.close()
                    closed_counts[self._fd] = closed_counts.get(self._fd, 0) + 1
                    return False

            def _tracked_fdopen(fd, *args, **kwargs):
                target_fds.append(fd)
                return _FailWriteWrapper(real_fdopen(fd, *args, **kwargs), fd)

            def _tracked_close(fd):
                closed_counts[fd] = closed_counts.get(fd, 0) + 1
                return real_close(fd)

            with (
                mock.patch.object(os, "fdopen", _tracked_fdopen),
                mock.patch.object(os, "close", _tracked_close),
            ):
                with self.assertRaises(OSError):
                    hot_swap._invoke_hook_phase(plan, hook, "p-big", plan.target_profile, "full", 0, False)

            self.assertEqual(len(target_fds), 1)
            self.assertEqual(closed_counts.get(target_fds[0], 0), 1, "compat_fd must not be double-closed")
            self.assertEqual(list(pathlib.Path(tmp, "state", "pro-slot-01").glob("*compat-profiles*.json")), [])

            # 2) stderr tail read must seek to the tail window and pass a bounded size to read()
            plan.compat_profiles = []
            read_sizes: list[object] = []
            seek_calls: list[tuple[int, int]] = []
            real_temp = tempfile.TemporaryFile

            class _TrackedTemp:
                def __init__(self, fp):
                    self._fp = fp

                def seek(self, offset, whence=0):
                    seek_calls.append((offset, whence))
                    return self._fp.seek(offset, whence)

                def tell(self):
                    return self._fp.tell()

                def read(self, size=-1):
                    read_sizes.append(size)
                    return self._fp.read(size)

                def close(self):
                    return self._fp.close()

                def fileno(self):
                    return self._fp.fileno()

            import contextlib as _ctxlib
            import io as _io

            with (
                mock.patch.object(tempfile, "TemporaryFile", lambda *a, **kw: _TrackedTemp(real_temp(*a, **kw))),
                _ctxlib.redirect_stderr(_io.StringIO()),
            ):
                rc = hot_swap._invoke_hook_phase(plan, hook, "p-big", plan.target_profile, "full", 0, False)

            self.assertEqual(rc, 0)
            self.assertTrue(plan.last_hook_stderr.endswith("TAIL_END_MARKER"))
            self.assertLessEqual(len(plan.last_hook_stderr.encode("utf-8")), hot_swap._HOOK_STDERR_TAIL_BYTES)
            self.assertTrue(
                all(isinstance(sz, int) and 0 < sz <= hot_swap._HOOK_STDERR_TAIL_BYTES for sz in read_sizes),
                f"unbounded err_fp.read detected: {read_sizes}",
            )
            self.assertIn((0, os.SEEK_END), seek_calls)

    def test_kestrel06_colab_keyring_cleans_stale_cli_homes_and_skips_symlinks(self) -> None:
        import colab_keyring

        with tempfile.TemporaryDirectory() as tmp:
            acct_home = pathlib.Path(tmp) / "accounts" / "acct1"
            stale_dir = acct_home / ".cli-home-1000-stale1"
            stale_dir.mkdir(parents=True, mode=0o700)
            (stale_dir / "token.json").write_text('{"token":"stale"}', encoding="utf-8")

            outside = pathlib.Path(tmp) / "outside_target"
            outside.mkdir(mode=0o700)
            sentinel = outside / "keep.txt"
            sentinel.write_text("must-survive", encoding="utf-8")
            sym_entry = acct_home / ".cli-home-1000-sym"
            os.symlink(str(outside), str(sym_entry))

            _env, ctx = colab_keyring.prepare_colab_cli_env(tmp, "acct1")
            try:
                self.assertFalse(stale_dir.exists(), "stale .cli-home-* dir must be swept under account lock")
                self.assertTrue(ctx.cli_home.is_dir(), "active scratch home must not be swept")
                self.assertTrue(sentinel.is_file(), "symlinked .cli-home-* target must never be deleted")
                self.assertTrue(sym_entry.is_symlink(), "symlink entry itself must not be followed/removed")
            finally:
                colab_keyring.finalize_colab_cli_sync(ctx)
            self.assertFalse(ctx.cli_home.exists())

    def test_kestrel07_colab_mcp_backoff_nofollow_and_atomic_replace(self) -> None:
        import colab_mcp

        with tempfile.TemporaryDirectory() as tmp:
            victim = os.path.join(tmp, "victim.txt")
            pathlib.Path(victim).write_text("DO_NOT_TOUCH", encoding="utf-8")
            os.chmod(victim, 0o644)

            sym_lock = os.path.join(tmp, "sym.lock")
            os.symlink(victim, sym_lock)
            with self.assertRaises(OSError):
                fd = colab_mcp._open_backoff_lock(sym_lock)
                os.close(fd)
            self.assertEqual(pathlib.Path(victim).read_text(encoding="utf-8"), "DO_NOT_TOUCH")
            self.assertEqual(os.stat(victim).st_mode & 0o777, 0o644)

            sym_data = os.path.join(tmp, "backoff-sym.json")
            os.symlink(victim, sym_data)
            colab_mcp._record_shared_backoff(sym_data, 30.0)
            self.assertEqual(pathlib.Path(victim).read_text(encoding="utf-8"), "DO_NOT_TOUCH")
            self.assertEqual(colab_mcp._read_shared_backoff(sym_data), (0.0, 0))

            # Separate .lock file + atomic os.replace (inode changes on update, failure preserves old JSON)
            bf = os.path.join(tmp, "backoff.json")
            colab_mcp._record_shared_backoff(bf, 30.0)
            self.assertTrue(os.path.isfile(bf + ".lock"), "separate .lock file must be used")
            self.assertEqual(os.stat(bf + ".lock").st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(bf).st_mode & 0o777, 0o600)
            ino1 = os.stat(bf).st_ino
            d1 = json.loads(pathlib.Path(bf).read_text(encoding="utf-8"))
            self.assertEqual(d1["hits"], 1)

            colab_mcp._record_shared_backoff(bf, 60.0)
            ino2 = os.stat(bf).st_ino
            self.assertNotEqual(ino1, ino2, "backoff JSON update must use atomic temp + os.replace")
            d2 = json.loads(pathlib.Path(bf).read_text(encoding="utf-8"))
            self.assertEqual(d2["hits"], 2)

            with mock.patch.object(os, "replace", side_effect=OSError("simulated replace crash")):
                colab_mcp._record_shared_backoff(bf, 90.0)
            self.assertEqual(json.loads(pathlib.Path(bf).read_text(encoding="utf-8")), d2)

    def test_obs01_tg_notify_curl_fallback_uses_proxy_and_hides_text_from_argv(self) -> None:
        import subprocess as sp

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = os.path.join(tmp, "bin")
            os.makedirs(fake_bin, exist_ok=True)
            dump = os.path.join(tmp, "curl.json")
            fake_curl = os.path.join(fake_bin, "curl")
            pathlib.Path(fake_curl).write_text(
                f"#!{sys.executable}\n"
                "import json, pathlib, sys\n"
                "argv = sys.argv[1:]\n"
                "cfg = ''\n"
                "if '-K' in argv:\n"
                "    kp = argv[argv.index('-K') + 1]\n"
                "    if kp != '-':\n"
                "        cfg = pathlib.Path(kp).read_text(encoding='utf-8')\n"
                f"pathlib.Path({dump!r}).write_text(json.dumps({{'argv': argv, 'stdin': sys.stdin.read(), 'cfg': cfg}}), encoding='utf-8')\n",
                encoding="utf-8",
            )
            os.chmod(fake_curl, 0o755)
            env = {k: v for k, v in os.environ.items() if not k.startswith(("TG_", "POSTBOX_"))}
            env.update({
                "KESTREL_HOME": tmp,
                "KESTREL_USE_POSTBOX": "0",
                "TG_BOT_TOKEN": "123456:SYNTH_TEST_BOT_TOKEN_ABCDEFGHIJKLMNOP",
                "TG_CHAT_ID": "99999",
                "TG_PROXY": "http://127.0.0.1:7890",
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            })
            body = "ALERT SECRET_MSG_BODY_XYZ line2"
            r = sp.run(
                ["bash", os.path.join(_REPO_ROOT, "bin", "tg_notify.sh"), body],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            rec = json.loads(pathlib.Path(dump).read_text(encoding="utf-8"))
            argv = rec["argv"]
            self.assertIn("--proxy", argv)
            self.assertEqual(argv[argv.index("--proxy") + 1], "http://127.0.0.1:7890")
            self.assertFalse(any("SECRET_MSG_BODY_XYZ" in a for a in argv), f"message leaked in argv: {argv}")
            self.assertFalse(any("SYNTH_TEST_BOT_TOKEN" in a for a in argv), f"token leaked in argv: {argv}")
            self.assertIn("--data-urlencode", argv)
            self.assertEqual(argv[argv.index("--data-urlencode") + 1], "text@-")
            self.assertEqual(rec["stdin"], body)
            self.assertIn("api.telegram.org/bot", rec["cfg"])

    def _extract_snipe_race_stop_fixture(self) -> tuple[str, str]:
        snipe_src = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
        helper_chunks: list[str] = []
        for fn in ("_proc_pgid", "_is_verified_sniper_pid"):
            m = re.search(rf"^{fn}\(\)\s*\{{.*?^\}}", snipe_src, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(m, f"missing {fn} in scripts/snipe.sh")
            helper_chunks.append(m.group(0))
        m_stop = re.search(
            r'if \[ -f "\$KA/state/\$PEER/sniper\.pid" \]; then.*?rm -f "\$KA/state/\$PEER/sniper\.pid"\s+fi',
            snipe_src,
            re.DOTALL,
        )
        self.assertIsNotNone(m_stop, "missing RACE_WINNER sniper.pid stop block")
        return "\n".join(helper_chunks), m_stop.group(0)

    @staticmethod
    def _proc_is_alive_non_zombie(pid: int) -> bool:
        try:
            raw = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            st = raw[raw.rfind(")") + 2 :].split()[0]
            return st not in ("Z", "X")
        except OSError:
            return False

    def _cleanup_pg_proc(self, proc) -> None:
        import signal as _signal

        try:
            if proc.poll() is None:
                os.killpg(proc.pid, _signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            pass

    def _cleanup_pid_file_proc(self, pf: str) -> None:
        import signal as _signal

        try:
            p = int(pathlib.Path(pf).read_text(encoding="utf-8").strip())
            if self._proc_is_alive_non_zombie(p):
                os.kill(p, _signal.SIGKILL)
        except Exception:
            pass

    def test_r2_m1_race_winner_requires_pgid_leader_and_exact_slot(self) -> None:
        import subprocess as sp
        import time as _time

        helpers_sh, stop_block = self._extract_snipe_race_stop_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            peer = "peer-slot-01"
            other_slot = "other-slot-02"
            peer_dir = os.path.join(tmp, "state", peer)
            os.makedirs(peer_dir, exist_ok=True)
            pid_file = os.path.join(peer_dir, "sniper.pid")
            fake_snipe = os.path.join(tmp, "snipe.sh")
            pathlib.Path(fake_snipe).write_text(
                "#!/bin/bash\ntrap 'kill \"$sp\" 2>/dev/null || true; exit 143' TERM\nsleep 30 &\nsp=$!\nwait \"$sp\"\n",
                encoding="utf-8",
            )
            os.chmod(fake_snipe, 0o755)

            # (a) Non-leader peer sharing PGID with an unrelated sibling (PGID != peer PID, PGID != killer PGID)
            grp_info = os.path.join(tmp, "grp.txt")
            grp = sp.Popen(
                [
                    "bash",
                    "-c",
                    f"sleep 30 &\nsib=$!\nbash {fake_snipe!r} --slot {peer!r} &\npeer=$!\n"
                    f"printf '%s %s %s\\n' \"$$\" \"$sib\" \"$peer\" > {grp_info!r}\nwait\n",
                ],
                start_new_session=True,
            )
            self.addCleanup(self._cleanup_pg_proc, grp)
            for _ in range(40):
                if os.path.exists(grp_info):
                    break
                _time.sleep(0.05)
            leader_pid, sib_pid, peer_pid = (int(x) for x in pathlib.Path(grp_info).read_text(encoding="utf-8").split())
            self.assertNotEqual(peer_pid, leader_pid)
            self.assertEqual(os.getpgid(peer_pid), leader_pid)
            self.assertEqual(os.getpgid(sib_pid), leader_pid)
            pathlib.Path(pid_file).write_text(f"{peer_pid}\n", encoding="utf-8")

            r_nonleader = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n{stop_block}\n"],
                start_new_session=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_nonleader.returncode, 0, r_nonleader.stderr)
            _time.sleep(0.25)
            self.assertFalse(self._proc_is_alive_non_zombie(peer_pid), "verified non-leader peer PID should be stopped")
            self.assertTrue(
                self._proc_is_alive_non_zombie(sib_pid),
                "unrelated sibling in shared non-leader PGID must NOT be group-killed",
            )
            self.assertFalse(os.path.exists(pid_file))

            # (b) Verified snipe.sh for a DIFFERENT slot written into $PEER/sniper.pid must NOT be killed
            other_peer = sp.Popen(["bash", fake_snipe, "--slot", other_slot], start_new_session=True)
            self.addCleanup(self._cleanup_pg_proc, other_peer)
            _time.sleep(0.1)
            pathlib.Path(pid_file).write_text(f"{other_peer.pid}\n", encoding="utf-8")
            r_other = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n{stop_block}\n"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_other.returncode, 0, r_other.stderr)
            _time.sleep(0.2)
            self.assertIsNone(other_peer.poll(), "snipe.sh belonging to a different slot must NOT be killed")
            self.assertFalse(os.path.exists(pid_file), "mismatched sniper.pid must be cleaned up")

            # (c) Same-PGID peer (start_new_session=False inside wrapper PGID): only peer PID dies, wrapper+sibling survive
            same_out = os.path.join(tmp, "same.txt")
            same_wrap = sp.run(
                [
                    "bash",
                    "-c",
                    f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n"
                    f"sleep 30 &\nsib=$!\nbash {fake_snipe!r} --slot {peer!r} &\npp=$!\n"
                    f"sleep 0.1\nprintf '%s\\n' \"$pp\" > {pid_file!r}\n"
                    f"{stop_block}\nsleep 0.25\n"
                    "kill -0 \"$sib\" 2>/dev/null && s_ok=1 || s_ok=0\n"
                    "kill -0 \"$pp\" 2>/dev/null && p_ok=1 || p_ok=0\n"
                    "kill -KILL \"$sib\" 2>/dev/null || true; wait \"$sib\" \"$pp\" 2>/dev/null || true\n"
                    f"printf 'sib=%s peer=%s\\n' \"$s_ok\" \"$p_ok\" > {same_out!r}\n",
                ],
                start_new_session=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(same_wrap.returncode, 0, same_wrap.stderr)
            self.assertEqual(pathlib.Path(same_out).read_text(encoding="utf-8").strip(), "sib=1 peer=0")
            self.assertFalse(os.path.exists(pid_file))

    def test_r2_m2_mcp_exec_monitor_mode_and_sigterm_tree(self) -> None:
        import signal as _signal
        import subprocess as sp
        import time as _time

        mcp_lib = os.path.join(_REPO_ROOT, "bin", "mcp_lib.sh")
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Under bash set -m (monitor mode), _mcp_run_child must wait for child stdout and preserve exit code
            stub_ok = os.path.join(tmp, "stub_ok.py")
            pathlib.Path(stub_ok).write_text(
                "import sys, time\n"
                "time.sleep(0.3)\n"
                "sys.stdout.write('MONITOR_MODE_OK\\n')\n"
                "sys.stdout.flush()\n",
                encoding="utf-8",
            )
            t0 = _time.monotonic()
            r_ok = sp.run(
                [
                    "bash",
                    "-c",
                    f'set -m; D={tmp!r}; . {mcp_lib!r}; _mcp_run_child env {sys.executable!r} {stub_ok!r}',
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            elapsed = _time.monotonic() - t0
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertGreaterEqual(elapsed, 0.25, f"_mcp_run_child returned early under set -m ({elapsed:.3f}s)")
            self.assertEqual(r_ok.stdout, "MONITOR_MODE_OK\n", f"expected stdout under set -m, got {r_ok.stdout!r}")

            stub_fail = os.path.join(tmp, "stub_fail.py")
            pathlib.Path(stub_fail).write_text("import sys\nsys.stderr.write('BOOM\\n')\nsys.exit(7)\n", encoding="utf-8")
            r_fail = sp.run(
                [
                    "bash",
                    "-c",
                    f'set -m; D={tmp!r}; . {mcp_lib!r}; _mcp_run_child env {sys.executable!r} {stub_fail!r}',
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_fail.returncode, 7, f"expected rc=7 under set -m, got {r_fail.returncode}")

            # 2) Under set -m, SIGTERM invokes _mcp_abort_on_sig and kills the setsid -w child AND its TERM-ignoring grandchild
            c_pid_f = os.path.join(tmp, "child.pid")
            gc_pid_f = os.path.join(tmp, "gc.pid")
            ready_f = os.path.join(tmp, "ready")
            stub_hang = os.path.join(tmp, "stub_hang.py")
            pathlib.Path(stub_hang).write_text(
                "import os, pathlib, signal, subprocess, sys, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)'],"
                " stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                f"pathlib.Path({c_pid_f!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
                f"pathlib.Path({gc_pid_f!r}).write_text(str(gc.pid), encoding='utf-8')\n"
                f"pathlib.Path({ready_f!r}).write_text('1', encoding='utf-8')\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            self.addCleanup(self._cleanup_pid_file_proc, gc_pid_f)
            self.addCleanup(self._cleanup_pid_file_proc, c_pid_f)
            p_sig = sp.Popen(
                [
                    "bash",
                    "-c",
                    f'set -m; D={tmp!r}; . {mcp_lib!r}\n'
                    '_MCP_CHILD_PID=""\n'
                    "trap '_mcp_abort_on_sig TERM 143' TERM\n"
                    f'_mcp_run_child env {sys.executable!r} {stub_hang!r}\n',
                ],
                stdout=sp.PIPE,
                stderr=sp.PIPE,
                text=True,
                env=dict(os.environ, MCP_ABORT_GRACE_SEC="1"),
            )
            assert p_sig.stdout is not None and p_sig.stderr is not None
            self.addCleanup(p_sig.stdout.close)
            self.addCleanup(p_sig.stderr.close)
            deadline = _time.monotonic() + 5.0
            while not os.path.exists(ready_f) and _time.monotonic() < deadline:
                _time.sleep(0.05)
            self.assertTrue(os.path.exists(ready_f), "hang stub did not start in set -m")
            p_sig.send_signal(_signal.SIGTERM)
            rc_sig = p_sig.wait(timeout=10)
            self.assertEqual(rc_sig, 143)
            _time.sleep(0.2)
            c_pid = int(pathlib.Path(c_pid_f).read_text(encoding="utf-8").strip())
            gc_pid = int(pathlib.Path(gc_pid_f).read_text(encoding="utf-8").strip())
            self.assertFalse(self._proc_is_alive_non_zombie(c_pid), "setsid child leaked after SIGTERM under set -m")
            self.assertFalse(self._proc_is_alive_non_zombie(gc_pid), "grandchild leaked after SIGTERM under set -m")

    def test_r2_m3_non_numeric_kgrace_and_keepalive_terminate_tree(self) -> None:
        import subprocess as sp
        import time as _time

        mcp_lib = os.path.join(_REPO_ROOT, "bin", "mcp_lib.sh")
        snipe_src = pathlib.Path(_REPO_ROOT, "scripts", "snipe.sh").read_text(encoding="utf-8")
        ka_src = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")

        snipe_helpers = []
        for fn in ("_proc_pgid", "_snipe_pid_alive", "_snipe_collect_desc", "_snipe_terminate_tree"):
            m = re.search(rf"^{fn}\(\)\s*\{{.*?^\}}", snipe_src, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(m, f"missing {fn} in scripts/snipe.sh")
            snipe_helpers.append(m.group(0))
        ka_helpers = []
        for fn in ("_ka_collect_descendants", "_ka_pid_alive", "_ka_proc_pgid", "_ka_terminate_tree"):
            m = re.search(rf"^{fn}\(\)\s*\{{.*?^\}}", ka_src, re.MULTILINE | re.DOTALL)
            if m:
                ka_helpers.append(m.group(0))
        self.assertTrue(any("_ka_terminate_tree" in h for h in ka_helpers))

        with tempfile.TemporaryDirectory() as tmp:
            # 1) Non-numeric & leading-zero grace values must not crash under set -euo pipefail
            for label, prelude, call in (
                ("mcp_2s", f"D={tmp!r}; . {mcp_lib!r}", '_mcp_terminate_tree "$p" "2s"'),
                ("mcp_05", f"D={tmp!r}; . {mcp_lib!r}", '_mcp_terminate_tree "$p" "0.5"'),
                ("mcp_08", f"D={tmp!r}; . {mcp_lib!r}", '_mcp_terminate_tree "$p" "08"'),
                ("snipe_2s", "\n".join(snipe_helpers), '_snipe_terminate_tree "$p" "2s"'),
                ("ka_2s", "\n".join(ka_helpers), '_ka_terminate_tree "$p" "2s"'),
            ):
                r = sp.run(
                    ["bash", "-euo", "pipefail", "-c", f"{prelude}\nsleep 30 &\np=$!\n{call}\nwait \"$p\" 2>/dev/null || true\n"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(r.returncode, 0, f"{label} crashed: rc={r.returncode} stderr={r.stderr}")
                self.assertEqual(r.stderr.strip(), "", f"{label} emitted unexpected stderr: {r.stderr!r}")

            # 2) keepalive _ka_terminate_tree catches delayed TERM-ignoring grandchild
            gc_py = os.path.join(tmp, "gc_ka.py")
            pathlib.Path(gc_py).write_text("import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(30)\n", encoding="utf-8")
            gc_f = os.path.join(tmp, "gc_ka.pid")
            ready_f = os.path.join(tmp, "ready_ka")
            spawn_py = os.path.join(tmp, "spawn_ka.py")
            pathlib.Path(spawn_py).write_text(
                "import pathlib, signal, subprocess, sys, time\n"
                f"gc_f, ready_f, gc_py = {gc_f!r}, {ready_f!r}, {gc_py!r}\n"
                "def _on_term(_s, _f):\n"
                "    p = subprocess.Popen([sys.executable, gc_py], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                "    pathlib.Path(gc_f).write_text(str(p.pid), encoding='utf-8')\n"
                "    time.sleep(0.25)\n"
                "    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, _on_term)\n"
                "pathlib.Path(ready_f).write_text('1', encoding='utf-8')\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            self.addCleanup(self._cleanup_pid_file_proc, gc_f)
            r_ka = sp.run(
                [
                    "bash",
                    "-c",
                    "\n".join(ka_helpers)
                    + f"\n{sys.executable!r} {spawn_py!r} &\nmid=$!\n"
                    f"for _ in $(seq 1 40); do [ -f {ready_f!r} ] && break; sleep 0.05; done\n"
                    '_ka_terminate_tree "$mid" 1\nwait "$mid" 2>/dev/null || true\n',
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r_ka.returncode, 0, r_ka.stderr)
            _time.sleep(0.15)
            gc_pid = int(pathlib.Path(gc_f).read_text(encoding="utf-8").strip())
            self.assertFalse(self._proc_is_alive_non_zombie(gc_pid), "_ka_terminate_tree leaked delayed TERM-ignoring grandchild")

    def test_r2_m4_colab_keyring_per_dir_active_lock(self) -> None:
        import colab_keyring

        with tempfile.TemporaryDirectory() as tmp:
            tok_a = pathlib.Path(tmp) / "tokA.json"
            tok_b = pathlib.Path(tmp) / "tokB.json"
            tok_a.write_text('{"access_token":"TOK_A"}', encoding="utf-8")
            tok_b.write_text('{"access_token":"TOK_B"}', encoding="utf-8")
            acct_home = pathlib.Path(tmp) / "accounts" / "acct1"
            stale = acct_home / ".cli-home-1000-stale-unlocked"
            stale.mkdir(parents=True, mode=0o700)
            (stale / "old.txt").write_text("stale", encoding="utf-8")

            _env_a, ctx_a = colab_keyring.prepare_colab_cli_env(tmp, "acct1", token_file=str(tok_a))
            try:
                # Re-create unlocked stale dir while A is active to verify B still sweeps unlocked stale dirs
                stale.mkdir(parents=True, mode=0o700, exist_ok=True)
                _env_b, ctx_b = colab_keyring.prepare_colab_cli_env(tmp, "acct1", token_file=str(tok_b))
                try:
                    self.assertNotEqual(ctx_a.cli_home, ctx_b.cli_home)
                    self.assertTrue(ctx_a.cli_home.is_dir(), "concurrent tokenB call deleted active tokenA cli_home")
                    self.assertTrue(ctx_a.scratch_token.is_file(), "concurrent tokenB call deleted active tokenA scratch token")
                    self.assertEqual(ctx_a.scratch_token.read_text(encoding="utf-8"), '{"access_token":"TOK_A"}')
                    self.assertFalse(stale.exists(), "unlocked stale .cli-home-* dir must still be swept")
                finally:
                    colab_keyring.finalize_colab_cli_sync(ctx_b)
                self.assertTrue(ctx_a.cli_home.is_dir(), "finalizing B must not affect active A")
            finally:
                colab_keyring.finalize_colab_cli_sync(ctx_a)
            self.assertEqual(list(acct_home.glob(".cli-home-*")), [])

    def test_r2_s1_colab_mcp_args_file_hardening(self) -> None:
        import subprocess as sp

        import colab_mcp

        with tempfile.TemporaryDirectory() as tmp:
            fifo_p = os.path.join(tmp, "args.fifo")
            os.mkfifo(fifo_p)
            valid_p = os.path.join(tmp, "valid.json")
            pathlib.Path(valid_p).write_text('{"a": 1}', encoding="utf-8")
            sym_p = os.path.join(tmp, "sym.json")
            os.symlink(valid_p, sym_p)
            nondict_p = os.path.join(tmp, "nondict.json")
            pathlib.Path(nondict_p).write_text("123", encoding="utf-8")
            big_p = os.path.join(tmp, "big.json")
            pathlib.Path(big_p).write_text('{"pad": "' + ("x" * 128) + '"}', encoding="utf-8")

            # Run /dev/zero and FIFO checks in bounded subprocess with RLIMIT_AS to avoid hanging/OOM on unpatched code
            probe_code = (
                "import resource, sys\n"
                f"sys.path.insert(0, {os.path.join(_REPO_ROOT, 'bin')!r})\n"
                "resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))\n"
                "import colab_mcp\n"
                "sys.argv = ['colab_mcp.py', 'call', 't1', '--args-file', sys.argv[1]]\n"
                "sys.exit(colab_mcp.main())\n"
            )
            for label, target in (("dev_zero", "/dev/zero"), ("fifo", fifo_p), ("symlink", sym_p), ("nondict", nondict_p)):
                try:
                    r = sp.run([sys.executable, "-c", probe_code, target], capture_output=True, text=True, timeout=3)
                except sp.TimeoutExpired:
                    self.fail(f"--args-file {label} hung instead of failing fast with rc=2")
                self.assertEqual(r.returncode, 2, f"--args-file {label} expected rc=2, got {r.returncode} stderr={r.stderr}")

            # Non-dict JSON via stdin and positional arg must raise ValueError (not TypeError traceback)
            with self.assertRaisesRegex(ValueError, "JSON object"):
                colab_mcp._parse_call_cli_args(["t1", "123"])
            import io as _io

            with mock.patch.object(sys, "stdin", _io.StringIO("123")):
                with self.assertRaisesRegex(ValueError, "JSON object"):
                    colab_mcp._parse_call_cli_args(["t1", "--args-stdin"])

            # Size cap enforced
            with mock.patch.object(colab_mcp, "_MAX_ARGS_FILE_BYTES", 64):
                with self.assertRaisesRegex(ValueError, "maximum size"):
                    colab_mcp._parse_call_cli_args(["t1", "--args-file", big_p])

            # Extra arg error must not echo raw token payload
            with self.assertRaises(ValueError) as ctx_extra:
                colab_mcp._parse_call_cli_args(["t1", "{}", "FAKE_SECRET_EXTRA_TOK"])
            self.assertNotIn("FAKE_SECRET_EXTRA_TOK", str(ctx_extra.exception))

            # No redundant os.chmod after os.replace in _write_backoff_json_atomic
            bf = os.path.join(tmp, "backoff.json")
            with mock.patch.object(os, "chmod") as m_chmod:
                colab_mcp._write_backoff_json_atomic(bf, {"until": 0, "hits": 0})
            m_chmod.assert_not_called()

    def test_r2_s2_mcp_exec_aborts_when_args_writer_fails(self) -> None:
        import subprocess as sp

        mcp_lib = os.path.join(_REPO_ROOT, "bin", "mcp_lib.sh")
        with tempfile.TemporaryDirectory() as tmp:
            called_marker = os.path.join(tmp, "mcp_bin_called")
            fake_py = os.path.join(tmp, "fake_py.py")
            pathlib.Path(fake_py).write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "if sys.argv[1:2] == ['-']:\n"
                "    sys.exit(1)\n"
                f"os.execv({sys.executable!r}, [{sys.executable!r}, *sys.argv[1:]])\n",
                encoding="utf-8",
            )
            os.chmod(fake_py, 0o755)
            fake_bin = os.path.join(tmp, "fake_bin.py")
            pathlib.Path(fake_bin).write_text(
                f"import pathlib\npathlib.Path({called_marker!r}).write_text('CALLED', encoding='utf-8')\n",
                encoding="utf-8",
            )
            r = sp.run(
                [
                    "bash",
                    "-c",
                    f'D={tmp!r}; MCP_PY={fake_py!r}; MCP_BIN={fake_bin!r}; . {mcp_lib!r}; mcp_exec "runtimes/rt-1/sessions/s-1"',
                ],
                input="print(1)\n",
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(r.returncode, 0, "mcp_exec must fail when args_file writer exits non-zero")
            self.assertFalse(os.path.exists(called_marker), "MCP_BIN must NOT be called when args_file serialization failed")

    def test_r2_s3_snipe_verified_pid_accepts_colab_slot_env_and_norm(self) -> None:
        import subprocess as sp
        import time as _time

        helpers_sh, stop_block = self._extract_snipe_race_stop_fixture()
        with tempfile.TemporaryDirectory() as tmp:
            peer = "peer-slot-01"
            peer_dir = os.path.join(tmp, "state", peer)
            os.makedirs(peer_dir, exist_ok=True)
            pid_file = os.path.join(peer_dir, "sniper.pid")
            fake_snipe = os.path.join(tmp, "snipe.sh")
            pathlib.Path(fake_snipe).write_text(
                "#!/bin/bash\ntrap 'kill \"$sp\" 2>/dev/null || true; exit 143' TERM\nsleep 30 &\nsp=$!\nwait \"$sp\"\n",
                encoding="utf-8",
            )
            os.chmod(fake_snipe, 0o755)

            # Launched via COLAB_SLOT env with mixed case & whitespace, no --slot arg
            env_peer = sp.Popen(
                ["bash", fake_snipe],
                env=dict(os.environ, COLAB_SLOT="  PEER-SLOT-01  "),
                start_new_session=True,
            )
            self.addCleanup(self._cleanup_pg_proc, env_peer)
            _time.sleep(0.1)
            pathlib.Path(pid_file).write_text(f"{env_peer.pid}\n", encoding="utf-8")
            r_env = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n{stop_block}\n"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_env.returncode, 0, r_env.stderr)
            try:
                rc = env_peer.wait(timeout=3)
            except sp.TimeoutExpired:
                self.fail("peer started with COLAB_SLOT env was not recognized and terminated")
            self.assertNotEqual(rc, 0)
            self.assertFalse(os.path.exists(pid_file))

            # Explicit CLI --slot other-slot overrides COLAB_SLOT env -> must NOT be killed
            mismatch_peer = sp.Popen(
                ["bash", fake_snipe, "--slot", "other-slot"],
                env=dict(os.environ, COLAB_SLOT=peer),
                start_new_session=True,
            )
            self.addCleanup(self._cleanup_pg_proc, mismatch_peer)
            _time.sleep(0.1)
            pathlib.Path(pid_file).write_text(f"{mismatch_peer.pid}\n", encoding="utf-8")
            r_mm = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n{stop_block}\n"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_mm.returncode, 0, r_mm.stderr)
            _time.sleep(0.2)
            self.assertIsNone(mismatch_peer.poll(), "explicit --slot mismatch must not fall back to COLAB_SLOT env")

            # Multiple --slot args: last occurrence wins (matching snipe.sh CLI parsing)
            multi_peer = sp.Popen(
                ["bash", fake_snipe, "--slot", peer, "--slot", "other-slot"],
                env=dict(os.environ, COLAB_SLOT=peer),
                start_new_session=True,
            )
            self.addCleanup(self._cleanup_pg_proc, multi_peer)
            _time.sleep(0.1)
            pathlib.Path(pid_file).write_text(f"{multi_peer.pid}\n", encoding="utf-8")
            r_multi_old = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n{stop_block}\n"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_multi_old.returncode, 0, r_multi_old.stderr)
            _time.sleep(0.2)
            self.assertIsNone(multi_peer.poll(), "overridden earlier --slot must not match")
            r_multi_new = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER='other-slot'\n{helpers_sh}\n_is_verified_sniper_pid {multi_peer.pid} other-slot\n"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_multi_new.returncode, 0, "final --slot must match")

            # Value token after --slot is consumed (not mis-parsed as a new flag)
            dangling_val_peer = sp.Popen(
                ["bash", fake_snipe, "--slot", "--slot", peer],
                env=dict(os.environ, COLAB_SLOT=peer),
                start_new_session=True,
            )
            self.addCleanup(self._cleanup_pg_proc, dangling_val_peer)
            _time.sleep(0.1)
            r_dv = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n_is_verified_sniper_pid {dangling_val_peer.pid} {peer!r}\n"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(r_dv.returncode, 0, "--slot --slot <peer> must consume second --slot as value")

            # Trailing dangling --slot clears prior match and blocks COLAB_SLOT fallback
            trail_peer = sp.Popen(
                ["bash", fake_snipe, "--slot", peer, "--slot"],
                env=dict(os.environ, COLAB_SLOT=peer),
                start_new_session=True,
            )
            self.addCleanup(self._cleanup_pg_proc, trail_peer)
            _time.sleep(0.1)
            r_tr = sp.run(
                ["bash", "-c", f"KA={tmp!r}; PEER={peer!r}\n{helpers_sh}\n_is_verified_sniper_pid {trail_peer.pid} {peer!r}\n"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(r_tr.returncode, 0, "trailing dangling --slot must clear previous --slot")

    def test_r2_s4_hot_swap_compat_file_unique_nofollow_0600(self) -> None:
        import hot_swap

        with tempfile.TemporaryDirectory() as tmp:
            slot_dir = os.path.join(tmp, "state", "pro-slot-01")
            os.makedirs(slot_dir, exist_ok=True)
            victim = os.path.join(tmp, "victim.txt")
            pathlib.Path(victim).write_text("DO_NOT_OVERWRITE", encoding="utf-8")
            os.chmod(victim, 0o644)
            os.symlink(victim, os.path.join(slot_dir, "compat-profiles.json"))

            rec_f = os.path.join(tmp, "hook_rec.json")
            hook = os.path.join(tmp, "hook.py")
            pathlib.Path(hook).write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, stat\n"
                "cf = os.environ.get('KESTREL_COMPATIBLE_PROFILES_FILE', '')\n"
                "mode = oct(stat.S_IMODE(os.lstat(cf).st_mode)) if cf and os.path.lexists(cf) else ''\n"
                f"pathlib.Path({rec_f!r}).write_text(json.dumps({{'cf': cf, 'mode': mode, 'is_link': os.path.islink(cf) if cf else False}}), encoding='utf-8')\n",
                encoding="utf-8",
            )
            os.chmod(hook, 0o755)
            plan = hot_swap.SwapPlan(
                ka_dir=tmp,
                slot="pro-slot-01",
                runtime="runtimes/rt-1",
                account="primary_pro",
                tier="Pro",
                acct_cfg={},
                spec_id="l4",
                spec_label="L4",
                log_file=os.path.join(tmp, "slot.log"),
                swap_session_id="runtimes/rt-1/sessions/s1",
                prev_profile_id="keepalive-only",
                prev_profile={},
                prev_deploy_mode="keepalive_only",
                prev_supports_deploy=False,
                prev_status="online",
                prev_raw_script="",
                prev_script_path="",
                prev_local_port=0,
                target_profile_id="p-big",
                target_profile={"deploy_script": hook, "local_port": 0},
                target_raw_script=hook,
                target_script_path=hook,
                compat_profiles=[{"id": f"p{i}", "pad": "x" * 1000} for i in range(130)],
                port_pool=[18090],
                notify_tg=False,
                force=False,
            )
            rc = hot_swap._invoke_hook_phase(plan, hook, "p-big", plan.target_profile, "full", 0, False)
            self.assertEqual(rc, 0)
            self.assertEqual(pathlib.Path(victim).read_text(encoding="utf-8"), "DO_NOT_OVERWRITE")
            self.assertEqual(os.stat(victim).st_mode & 0o777, 0o644)
            rec = json.loads(pathlib.Path(rec_f).read_text(encoding="utf-8"))
            self.assertTrue(os.path.basename(rec["cf"]).startswith(".compat-profiles-"))
            self.assertTrue(rec["cf"].endswith(".json"))
            self.assertEqual(rec["mode"], "0o600")
            self.assertFalse(rec["is_link"])
            self.assertFalse(os.path.exists(rec["cf"]))

    def test_r2_keepalive_tier_of_closes_fd9(self) -> None:
        import subprocess as sp

        ka_src = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
        m_valid = re.search(r"^is_valid_acct_name\(\)\s*\{.*?^\}", ka_src, re.MULTILINE | re.DOTALL)
        m_tier = re.search(r"^tier_of\(\)\s*\{.*?^\}", ka_src, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(m_valid)
        self.assertIsNotNone(m_tier)
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, "profiles.json").write_text(
                json.dumps({"accounts": {"acct1": {"tier": "Pro"}}}), encoding="utf-8"
            )
            fd_log = os.path.join(tmp, "fd9.log")
            shim_dir = os.path.join(tmp, "shim")
            os.makedirs(shim_dir, exist_ok=True)
            py_shim = os.path.join(shim_dir, "python3")
            pathlib.Path(py_shim).write_text(
                f"#!{sys.executable}\n"
                "import os, subprocess, sys\n"
                f"with open({fd_log!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(f'fd9={os.path.exists(\"/proc/self/fd/9\")}\\n')\n"
                f"sys.exit(subprocess.call([{sys.executable!r}, *sys.argv[1:]]))\n",
                encoding="utf-8",
            )
            os.chmod(py_shim, 0o755)
            lock_f = os.path.join(tmp, "ka.lock")
            r = sp.run(
                [
                    "bash",
                    "-c",
                    f"KA={tmp!r}; PATH={shim_dir!r}:\"$PATH\"\n{m_valid.group(0)}\n{m_tier.group(0)}\n"
                    f"exec 9>{lock_f!r}\ntier_of acct1\n",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), "Pro")
            self.assertEqual(pathlib.Path(fd_log).read_text(encoding="utf-8").strip(), "fd9=False")

    def test_v045_tg_bot_verified_sniper_pid_parity(self) -> None:
        import io

        real_open = open
        pid = 424242

        def _check(
            slot: str,
            cmdline_parts: list[str],
            environ: bytes | Exception | None,
            *,
            expected: bool,
            case: str,
        ) -> None:
            cmd_raw = b"\0".join(p.encode("utf-8") for p in cmdline_parts) + b"\0"

            def _fake_open(path, mode="r", *args, **kwargs):
                if path == f"/proc/{pid}/cmdline":
                    return io.BytesIO(cmd_raw)
                if path == f"/proc/{pid}/environ":
                    if isinstance(environ, Exception):
                        raise environ
                    if environ is None:
                        raise FileNotFoundError(path)
                    return io.BytesIO(environ)
                return real_open(path, mode, *args, **kwargs)

            with (
                mock.patch.object(tg_bot, "_is_proc_non_zombie", return_value=True),
                mock.patch("builtins.open", side_effect=_fake_open),
            ):
                got = tg_bot._is_verified_sniper_pid(pid, slot)
            self.assertIs(got, expected, f"{case}: got={got!r}, expected={expected!r}")

        # Case/whitespace normalization for target slot and both --slot forms
        _check("  Pro-Slot-01 ", ["bash", "/opt/snipe.sh", "--slot", " pro-slot-01\t"], None, expected=True, case="cli-sep-norm")
        _check("PRO-SLOT-01", ["bash", "snipe.sh", "--slot=  pro-slot-01 "], None, expected=True, case="cli-eq-norm")
        _check("   ", ["bash", "snipe.sh", "--slot", ""], b"COLAB_SLOT=\0", expected=False, case="empty-target-slot")
        # Fallback to COLAB_SLOT env only when --slot is omitted
        _check("  Pro-Slot-01 ", ["bash", "/opt/snipe.sh"], b"FOO=1\0COLAB_SLOT=  PRO-SLOT-01  \0", expected=True, case="env-fallback-norm")
        _check("pro-slot-01", ["bash", "/opt/other.sh"], b"COLAB_SLOT=pro-slot-01\0", expected=False, case="env-requires-snipe")
        # Explicit CLI --slot mismatch must NOT fall back to matching COLAB_SLOT
        _check("pro-slot-01", ["bash", "snipe.sh", "--slot", "other-slot"], b"COLAB_SLOT=pro-slot-01\0", expected=False, case="cli-sep-overrides-env")
        _check("pro-slot-01", ["bash", "snipe.sh", "--slot=other-slot"], b"COLAB_SLOT=pro-slot-01\0", expected=False, case="cli-eq-overrides-env")
        _check("pro-slot-01", ["bash", "snipe.sh", "--slot"], b"COLAB_SLOT=pro-slot-01\0", expected=False, case="dangling-slot-overrides-env")
        # Multiple --slot args: last occurrence wins and value tokens are skipped
        _check("pro-slot-01", ["bash", "snipe.sh", "--slot", "pro-slot-01", "--slot", "other-slot"], b"COLAB_SLOT=pro-slot-01\0", expected=False, case="multi-slot-old-rejected")
        _check("other-slot", ["bash", "snipe.sh", "--slot", "pro-slot-01", "--slot", "other-slot"], b"COLAB_SLOT=pro-slot-01\0", expected=True, case="multi-slot-last-wins")
        _check("pro-slot-01", ["bash", "snipe.sh", "--slot=pro-slot-01", "--slot=other-slot"], b"COLAB_SLOT=pro-slot-01\0", expected=False, case="multi-slot-eq-old-rejected")
        _check("other-slot", ["bash", "snipe.sh", "--slot=pro-slot-01", "--slot", "  OTHER-SLOT "], None, expected=True, case="multi-slot-mixed-norm-wins")
        _check("pro-slot-01", ["bash", "snipe.sh", "--slot", "--slot", "pro-slot-01"], b"COLAB_SLOT=pro-slot-01\0", expected=False, case="slot-consumes-next-token")
        _check("pro-slot-01", ["bash", "snipe.sh", "--slot", "pro-slot-01", "--slot"], b"COLAB_SLOT=pro-slot-01\0", expected=False, case="trailing-dangling-clears-slot")
        # Missing or unreadable /proc/<pid>/environ returns False safely
        _check("pro-slot-01", ["bash", "snipe.sh"], None, expected=False, case="env-missing")
        _check("pro-slot-01", ["bash", "snipe.sh"], PermissionError("denied"), expected=False, case="env-oserror")
        _check("pro-slot-01", ["bash", "snipe.sh"], b"OTHER=pro-slot-01\0", expected=False, case="env-no-colab-slot")

    def test_v045_tg_bot_verified_slot_hot_swap_pid_parity(self) -> None:
        for bad_pid in (-5, 0, 1):
            with mock.patch.object(tg_bot, "_read_proc_cmdline_parts") as rcmd:
                self.assertFalse(tg_bot._is_verified_slot_hot_swap_pid(bad_pid, "pro-slot-01"), f"pid={bad_pid}")
                rcmd.assert_not_called()
        for bad_slot in ("", "   "):
            with mock.patch.object(tg_bot, "_read_proc_cmdline_parts") as rcmd:
                self.assertFalse(tg_bot._is_verified_slot_hot_swap_pid(424242, bad_slot), f"slot={bad_slot!r}")
                rcmd.assert_not_called()

        cases = [
            ("norm-sep", 424242, "  Pro-Slot-01 ", ["python3", "/opt/hot_swap.py", "--slot", " pro-slot-01\t"], True),
            ("norm-eq", 424242, "PRO-SLOT-01", ["python3", "/opt/hot_swap.py", "--slot=  pro-slot-01 "], True),
            ("multi-old-rejected", 424242, "pro-slot-01", ["python3", "/opt/hot_swap.py", "--slot", "pro-slot-01", "--slot", "other-slot"], False),
            ("multi-last-wins", 424242, "other-slot", ["python3", "/opt/hot_swap.py", "--slot", "pro-slot-01", "--slot", "other-slot"], True),
            ("slot-consumes-next-token", 424242, "pro-slot-01", ["python3", "/opt/hot_swap.py", "--slot", "--slot", "pro-slot-01"], False),
            ("trailing-dangling-clears", 424242, "pro-slot-01", ["python3", "/opt/hot_swap.py", "--slot", "pro-slot-01", "--slot"], False),
        ]
        for label, pid, slot, parts, expected in cases:
            with (
                self.subTest(case=label),
                mock.patch.object(tg_bot, "_read_proc_cmdline_parts", return_value=parts),
            ):
                self.assertIs(tg_bot._is_verified_slot_hot_swap_pid(pid, slot), expected)


class PerAccountProxyRoutingRegressionTest(unittest.TestCase):
    def _start_local_http_server(self, handler_cls: type) -> tuple[object, int]:
        import http.server
        import threading

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        srv.allow_reuse_address = True
        self.addCleanup(srv.server_close)
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        th.start()
        self.addCleanup(th.join, 3.0)
        self.addCleanup(srv.shutdown)
        return srv, int(srv.server_address[1])

    def test_validate_and_resolve_account_proxy_fail_closed(self) -> None:
        import subprocess as sp
        import kestrel_common

        self.assertEqual(kestrel_common.validate_account_proxy(None), "")
        self.assertEqual(kestrel_common.validate_account_proxy(""), "")
        self.assertEqual(kestrel_common.validate_account_proxy("   "), "")
        self.assertEqual(kestrel_common.validate_account_proxy("  http://127.0.0.1:13128  "), "http://127.0.0.1:13128")
        self.assertEqual(kestrel_common.validate_account_proxy("https://[::1]:8443"), "https://[::1]:8443")
        self.assertEqual(kestrel_common.validate_account_proxy("HTTP://proxy-local.internal:8080"), "http://proxy-local.internal:8080")

        bad_cases: list[tuple[str, object]] = [
            ("socks5", "socks5://127.0.0.1:13129"),
            ("socks5h", "socks5h://127.0.0.1:1080"),
            ("missing_scheme", "127.0.0.1:13128"),
            ("missing_port", "http://127.0.0.1"),
            ("port_zero", "http://127.0.0.1:0"),
            ("port_high", "http://127.0.0.1:65536"),
            ("newline", "http://127.0.0.1:13128\nX-Evil: 1"),
            ("path_present", "http://127.0.0.1:13128/pac"),
            ("bad_ipv4", "http://999.0.0.1:8080"),
            ("non_string", 13128),
        ]
        for label, raw_val in bad_cases:
            with self.subTest(case=label), self.assertRaises(ValueError):
                kestrel_common.validate_account_proxy(raw_val)

        with self.assertRaises(ValueError) as cred_ctx:
            kestrel_common.validate_account_proxy("http://acctuser:SuperSecretProxyPw99@127.0.0.1:13128")
        self.assertNotIn("SuperSecretProxyPw99", str(cred_ctx.exception))

        kc_cli = os.path.join(_REPO_ROOT, "bin", "kestrel_common.py")
        with tempfile.TemporaryDirectory() as tmp:
            custom_tf = os.path.join(tmp, "creds", "alpha_tok.json")
            os.makedirs(os.path.dirname(custom_tf), exist_ok=True)
            def_tf = os.path.join(tmp, "accounts", "beta_direct", ".config", "colab-cli", "token.json")
            os.makedirs(os.path.dirname(def_tf), exist_ok=True)
            p_path = os.path.join(tmp, "profiles.json")
            pathlib.Path(p_path).write_text(
                json.dumps(
                    {
                        "accounts": {
                            "alpha_routed": {
                                "tier": "Pro",
                                "quota_project": "proj-alpha",
                                "token_file": "creds/alpha_tok.json",
                                "proxy": "http://127.0.0.1:13128",
                            },
                            "beta_direct": {"tier": "Pro", "quota_project": "proj-beta"},
                            "delta_bad": {"tier": "Pro", "quota_project": "proj-delta", "proxy": "socks5://127.0.0.1:1080"},
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(kestrel_common.resolve_account_proxy(ka_dir=tmp, account="alpha_routed"), "http://127.0.0.1:13128")
            self.assertEqual(kestrel_common.resolve_account_proxy(token_file=custom_tf), "http://127.0.0.1:13128")
            self.assertEqual(kestrel_common.resolve_account_proxy(ka_dir=tmp, account="beta_direct"), "")
            self.assertEqual(kestrel_common.resolve_account_proxy(token_file=def_tf), "")
            with self.assertRaises(ValueError):
                kestrel_common.resolve_account_proxy(ka_dir=tmp, account="delta_bad")

            ok_cli = sp.run([sys.executable, kc_cli, "account-proxy", "--ka", tmp, "--account", "alpha_routed"], capture_output=True, text=True, timeout=10)
            self.assertEqual(ok_cli.returncode, 0, ok_cli.stderr)
            self.assertEqual(ok_cli.stdout.strip(), "http://127.0.0.1:13128")

            bad_cli = sp.run([sys.executable, kc_cli, "account-proxy", "--ka", tmp, "--account", "delta_bad"], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(bad_cli.returncode, 0)
            self.assertIn("ERROR:", bad_cli.stderr)

            pathlib.Path(p_path).write_text("{corrupted json", encoding="utf-8")
            with self.assertRaises(ValueError):
                kestrel_common.resolve_account_proxy(ka_dir=tmp, account="beta_direct")
            corrupt_cli = sp.run([sys.executable, kc_cli, "account-proxy", "--ka", tmp, "--account", "beta_direct"], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(corrupt_cli.returncode, 0)

    def test_egress_proxy_routing_fail_closed_and_multi_account_isolation(self) -> None:
        import datetime as dt
        import http.server
        import shutil
        import socket
        import stat
        import subprocess as sp
        import colab_keyring
        import colab_mcp
        import colab_token
        import google.oauth2.credentials

        direct_hits: list[tuple[str, str, str]] = []
        proxy_hits: list[tuple[str, str, str]] = []

        def _handle_rpc_or_token(handler: http.server.BaseHTTPRequestHandler, bucket: list[tuple[str, str, str]], tag: str) -> None:
            length = int(handler.headers.get("Content-Length", "0") or 0)
            raw_body = handler.rfile.read(length) if length > 0 else b""
            auth_h = str(handler.headers.get("Authorization") or "")
            proj_h = str(handler.headers.get("x-goog-user-project") or "")
            bucket.append((handler.path, auth_h, proj_h))
            if handler.path.endswith("/token"):
                payload = json.dumps({"access_token": f"tok-{tag}-fresh", "expires_in": 3600, "token_type": "Bearer"}).encode("utf-8")
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(payload)))
                handler.end_headers()
                handler.wfile.write(payload)
                return
            if auth_h == "Bearer tok-stale401":
                err_b = b'{"error":"expired"}'
                handler.send_response(401)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(err_b)))
                handler.end_headers()
                handler.wfile.write(err_b)
                return
            req = json.loads(raw_body.decode("utf-8") or "{}")
            hw_line = 'HWSTAT_JSON {"gpu":[],"mem":{},"disk":{},"cpu":{"cores":2,"load1":"0.10"},"has_tpu":false,"gpu_rc":1}\n'
            res_obj = {
                "jsonrpc": "2.0",
                "id": req.get("id", 1),
                "result": {
                    "structuredContent": {
                        "runtimes": [{"name": f"runtimes/rt-{tag}"}],
                        "sessions": [{"name": "runtimes/rt-alpha/sessions/alpha-slot-01"}, {"name": "runtimes/rt-beta/sessions/beta-slot-01"}],
                        "stdout": hw_line,
                    }
                },
            }
            out_b = json.dumps(res_obj).encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(out_b)))
            handler.end_headers()
            handler.wfile.write(out_b)

        class _DirectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a: object) -> None:
                pass

            def do_POST(self) -> None:
                _handle_rpc_or_token(self, direct_hits, "direct")

        class _ProxyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a: object) -> None:
                pass

            def do_POST(self) -> None:
                _handle_rpc_or_token(self, proxy_hits, "proxied")

        _, direct_port = self._start_local_http_server(_DirectHandler)
        _, proxy_port = self._start_local_http_server(_ProxyHandler)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_dead:
            s_dead.bind(("127.0.0.1", 0))
            dead_port = int(s_dead.getsockname()[1])

        proxy_url = f"http://127.0.0.1:{proxy_port}"
        dead_proxy_url = f"http://127.0.0.1:{dead_port}"
        token_uri = f"http://127.0.0.1:{direct_port}/token"
        mcp_url = f"http://127.0.0.1:{direct_port}/mcp"

        with tempfile.TemporaryDirectory() as tmp:
            for sub in ("want", "bound", "dead", "logs", "state/tasks", "bin"):
                os.makedirs(os.path.join(tmp, sub), exist_ok=True)
            for fn in ("kestrel_common.py", "colab_token.py", "colab_mcp.py", "colab_keyring.py", "mcp_acct.sh", "mcp_lib.sh", "snipe_probe_round.py"):
                dst = os.path.join(tmp, "bin", fn)
                shutil.copy2(os.path.join(_REPO_ROOT, "bin", fn), dst)

            def _write_tok(acct: str, tok: str, fresh: bool) -> str:
                tf = os.path.join(tmp, "accounts", acct, ".config", "colab-cli", "token.json")
                os.makedirs(os.path.dirname(tf), mode=0o700, exist_ok=True)
                delta = dt.timedelta(hours=1) if fresh else dt.timedelta(minutes=-30)
                exp_iso = (dt.datetime.now(dt.timezone.utc) + delta).isoformat().replace("+00:00", "Z")
                pathlib.Path(tf).write_text(
                    json.dumps(
                        {
                            "token": tok,
                            "refresh_token": f"rftok_{acct}",
                            "token_uri": token_uri,
                            "client_id": "cid-test",
                            "client_secret": "csec-test",
                            "scopes": [colab_token.SCOPE],
                            "expiry": exp_iso,
                        }
                    ),
                    encoding="utf-8",
                )
                os.chmod(tf, 0o600)
                return tf

            alpha_tf = _write_tok("alpha_routed", "tok-exp-alpha", fresh=False)
            beta_tf = _write_tok("beta_direct", "tok-fresh-beta", fresh=True)
            gamma_tf = _write_tok("gamma_dead", "tok-exp-gamma", fresh=False)
            gamma_fresh_tf = _write_tok("gamma_dead_mcp", "tok-fresh-gamma", fresh=True)

            ex_cat = json.loads(pathlib.Path(_REPO_ROOT, "profiles.example.json").read_text(encoding="utf-8"))["hardware_catalog"]
            profiles_obj = {
                "default": "keepalive-only",
                "default_account": "alpha_routed",
                "default_spec": "l4",
                "hardware_catalog": ex_cat,
                "accounts": {
                    "alpha_routed": {"tier": "Pro", "slot_prefix": "alpha-slot", "slot": "alpha-slot-01", "quota_project": "proj-alpha", "proxy": proxy_url},
                    "beta_direct": {"tier": "Ultra", "slot_prefix": "beta-slot", "slot": "beta-slot-01", "quota_project": "proj-beta"},
                    "gamma_dead": {"tier": "Pro", "slot_prefix": "gamma-slot", "slot": "gamma-slot-01", "quota_project": "proj-gamma", "proxy": dead_proxy_url},
                    "gamma_dead_mcp": {"tier": "Pro", "slot_prefix": "gammam-slot", "slot": "gammam-slot-01", "quota_project": "proj-gammam", "proxy": dead_proxy_url},
                },
                "profiles": {"keepalive-only": {"name": "KA", "gpu": "L4", "deploy_script": ""}},
            }
            p_path = os.path.join(tmp, "profiles.json")
            pathlib.Path(p_path).write_text(json.dumps(profiles_obj, indent=2), encoding="utf-8")

            clean_net_env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("KESTREL_ACCOUNT_PROXY", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy")
            }

            # 1) colab_token: proxied refresh ignores NO_PROXY=127.0.0.1 & ambient HTTP_PROXY via trust_env=False; dead proxy fails closed
            with (
                mock.patch.dict(
                    os.environ,
                    {**clean_net_env, "NO_PROXY": "127.0.0.1,localhost,::1", "HTTP_PROXY": dead_proxy_url},
                    clear=True,
                ),
                mock.patch.object(google.oauth2.credentials, "_GOOGLE_OAUTH2_TOKEN_ENDPOINT", token_uri),
            ):
                tok_a = colab_token.access_token(alpha_tf, force_refresh=True)
                self.assertEqual(tok_a, "tok-proxied-fresh")
                self.assertEqual(len(proxy_hits), 1)
                self.assertEqual(len(direct_hits), 0)

                with self.assertRaises(colab_token.ColabTokenError) as dead_tok_exc:
                    colab_token.access_token(gamma_tf, force_refresh=True)
                self.assertNotIn("rftok_gamma_dead", str(dead_tok_exc.exception))
                self.assertEqual(len(direct_hits), 0, "dead proxy during OAuth refresh must never fall back to direct")

            # 2) ColabMCP: proxied 401 -> _refresh_auth_headers + retry both use proxy; dead proxy raises non-reattachable ToolError; unproxied account goes direct
            _write_tok("alpha_routed", "tok-stale401", fresh=True)
            proxy_hits.clear()
            direct_hits.clear()
            with (
                mock.patch.dict(os.environ, {**clean_net_env, "NO_PROXY": "127.0.0.1,localhost,::1"}, clear=True),
                mock.patch.object(google.oauth2.credentials, "_GOOGLE_OAUTH2_TOKEN_ENDPOINT", token_uri),
                mock.patch.object(colab_mcp, "ENDPOINT", mcp_url),
            ):
                with colab_mcp.ColabMCP(timeout=5.0, token_file=alpha_tf, quota_project="proj-alpha", retry_base_delay=0.0) as mcp_a:
                    res_a = mcp_a.call("list_runtimes", {})
                self.assertEqual(res_a["runtimes"][0]["name"], "runtimes/rt-proxied")
                self.assertEqual(len(proxy_hits), 3, "expected 401 /mcp + /token refresh + 200 /mcp all via proxy")
                self.assertEqual(len(direct_hits), 0)

                with colab_mcp.ColabMCP(timeout=2.0, token_file=gamma_fresh_tf, quota_project="proj-gammam", retry_base_delay=0.0) as mcp_dead:
                    with self.assertRaises(colab_mcp.ToolError) as dead_mcp_exc:
                        mcp_dead.call("list_runtimes", {})
                self.assertFalse(dead_mcp_exc.exception.reattach)
                self.assertEqual(len(direct_hits), 0, "dead proxy on ColabMCP must never fall back to direct")

                with colab_mcp.ColabMCP(timeout=5.0, token_file=beta_tf, quota_project="proj-beta", retry_base_delay=0.0) as mcp_b:
                    res_b = mcp_b.call("list_runtimes", {})
                self.assertEqual(res_b["runtimes"][0]["name"], "runtimes/rt-direct")
                self.assertEqual(len(direct_hits), 1)
                self.assertEqual(len(proxy_hits), 3, "unproxied second account must not touch proxy")

            # 3) colab_keyring: injects upper+lower proxy + NO_PROXY + 0600 scratch settings.json; strips polluted env for unproxied account
            env_p, ctx_p = colab_keyring.prepare_colab_cli_env(tmp, "alpha_routed", base_env=clean_net_env)
            try:
                for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
                    self.assertEqual(env_p.get(k), proxy_url, k)
                self.assertEqual(env_p.get("NO_PROXY"), "127.0.0.1,localhost,::1")
                self.assertEqual(env_p.get("no_proxy"), "127.0.0.1,localhost,::1")
                scratch_settings = ctx_p.cli_home / ".config" / "colab-cli" / "settings.json"
                self.assertTrue(scratch_settings.is_file())
                self.assertEqual(stat.S_IMODE(scratch_settings.stat().st_mode), 0o600)
                self.assertEqual(json.loads(scratch_settings.read_text(encoding="utf-8")), {"enable_update_check": False})
                self.assertFalse((pathlib.Path(tmp, "accounts", "alpha_routed", ".config", "colab-cli", "settings.json")).exists())
            finally:
                colab_keyring.finalize_colab_cli_sync(ctx_p)

            polluted_env = {**clean_net_env, "KESTREL_ACCOUNT_PROXY": proxy_url, "HTTPS_PROXY": proxy_url, "http_proxy": proxy_url}
            env_d, ctx_d = colab_keyring.prepare_colab_cli_env(tmp, "beta_direct", base_env=polluted_env)
            try:
                for k in ("KESTREL_ACCOUNT_PROXY", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
                    self.assertNotIn(k, env_d, f"unproxied account leaked {k}")
            finally:
                colab_keyring.finalize_colab_cli_sync(ctx_d)

            # 4) Upper wrappers: mcp_acct.sh, snipe_probe_round.py, keepalive.sh, and concurrent tg_bot.py
            fake_colab = os.path.join(tmp, "fake_colab")
            usage_env_log = os.path.join(tmp, "usage_env.jsonl")
            pathlib.Path(fake_colab).write_text(
                f"#!{sys.executable}\nimport json, os\n"
                f"rec = {{k: os.environ.get(k, '') for k in ('COLAB_CLI_TOKEN', 'KESTREL_ACCOUNT_PROXY', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY')}}\n"
                f"with open({usage_env_log!r}, 'a', encoding='utf-8') as f: f.write(json.dumps(rec) + '\\n')\n"
                "print('Subscription tier: Pro\\nCurrent balance: 80.0\\nUsage rate: 1.5/hr\\nActive assignments: 1')\n",
                encoding="utf-8",
            )
            os.chmod(fake_colab, 0o755)

            proxy_hits.clear()
            direct_hits.clear()
            sub_env = {**clean_net_env, "KESTREL_HOME": tmp, "KA_DIR": tmp, "COLAB_MCP_URL": mcp_url}
            r_ma = sp.run(["bash", os.path.join(tmp, "bin", "mcp_acct.sh"), "alpha_routed", "list_runtimes"], env=sub_env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r_ma.returncode, 0, r_ma.stderr)
            self.assertEqual(len(proxy_hits), 1)
            self.assertEqual(len(direct_hits), 0)

            r_mb = sp.run(
                ["bash", os.path.join(tmp, "bin", "mcp_acct.sh"), "beta_direct", "list_runtimes"],
                env={**sub_env, "KESTREL_ACCOUNT_PROXY": dead_proxy_url},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_mb.returncode, 0, r_mb.stderr)
            self.assertEqual(len(direct_hits), 1)

            r_md = sp.run(["bash", os.path.join(tmp, "bin", "mcp_acct.sh"), "gamma_dead_mcp", "list_runtimes"], env=sub_env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r_md.returncode, 0)
            self.assertEqual(len(direct_hits), 1)

            r_sp_a = sp.run(
                [sys.executable, os.path.join(tmp, "bin", "snipe_probe_round.py"), "--ka", tmp, "--acct", "alpha_routed", "--colab-bin", fake_colab, "probe", "--with-usage"],
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_sp_a.returncode, 0, r_sp_a.stderr)
            r_sp_b = sp.run(
                [sys.executable, os.path.join(tmp, "bin", "snipe_probe_round.py"), "--ka", tmp, "--acct", "beta_direct", "--colab-bin", fake_colab, "probe", "--with-usage"],
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_sp_b.returncode, 0, r_sp_b.stderr)
            r_sp_dead = sp.run(
                [sys.executable, os.path.join(tmp, "bin", "snipe_probe_round.py"), "--ka", tmp, "--acct", "gamma_dead_mcp", "probe"],
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_sp_dead.returncode, 1)
            self.assertIn("ERROR:", r_sp_dead.stderr)
            usage_rows = [json.loads(ln) for ln in pathlib.Path(usage_env_log).read_text(encoding="utf-8").splitlines()]
            self.assertEqual(usage_rows[0]["HTTPS_PROXY"], proxy_url)
            self.assertEqual(usage_rows[1]["HTTPS_PROXY"], "")

            # keepalive.sh: setup_machine switches proxy -> unproxied cleanly, never sets global HTTP_PROXY/HTTPS_PROXY (protecting notify_tg), and cu_balance stays isolated
            ka_src = pathlib.Path(_REPO_ROOT, "keepalive.sh").read_text(encoding="utf-8")
            m_setup = re.search(r"^setup_machine\(\)\s*\{.*?^\}", ka_src, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(m_setup)
            tg_env_f = os.path.join(tmp, "tg_env.json")
            fake_tg = os.path.join(tmp, "fake_tg.sh")
            pathlib.Path(fake_tg).write_text(
                f"#!{sys.executable}\nimport json, os, pathlib\n"
                f"pathlib.Path({tg_env_f!r}).write_text(json.dumps({{k: os.environ.get(k, '') for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'KESTREL_ACCOUNT_PROXY')}}), encoding='utf-8')\n",
                encoding="utf-8",
            )
            os.chmod(fake_tg, 0o755)
            pathlib.Path(usage_env_log).unlink(missing_ok=True)
            ka_sh = os.path.join(_REPO_ROOT, "keepalive.sh")
            ka_script = (
                f"KA={tmp!r}; KA_BIN_DIR={os.path.join(tmp, 'bin')!r}; export KESTREL_BIN_DIR=\"$KA_BIN_DIR\"; CC={fake_colab!r}; TG_NOTIFY={fake_tg!r}\n"
                "log(){ :; }\n"
                "notify_tg(){ [ -x \"$TG_NOTIFY\" ] && \"$TG_NOTIFY\" \"$1\"; }\n"
                f"eval \"$(sed -n '/^load_base_machines()/,/^discover_machines$/p' {ka_sh!r} | sed '$d')\"\n"
                f"eval \"$(sed -n '/^cu_balance()/,/^}}/p' {ka_sh!r})\"\n"
                f"{m_setup.group(0)}\n"
                "setup_machine alpha-slot-01\n"
                "p1=\"${KESTREL_ACCOUNT_PROXY:-}\"\n"
                "hp1=\"${HTTP_PROXY:-}${HTTPS_PROXY:-}\"\n"
                "notify_tg ping\n"
                "cu_balance beta_direct raw >/dev/null\n"
                "setup_machine beta-slot-01\n"
                "p2=\"${KESTREL_ACCOUNT_PROXY:-}\"\n"
                "printf 'p1=%s|hp1=%s|p2=%s\\n' \"$p1\" \"$hp1\" \"$p2\"\n"
            )
            r_ka = sp.run(["bash", "-c", ka_script], env=sub_env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r_ka.returncode, 0, r_ka.stderr)
            self.assertEqual(r_ka.stdout.strip(), f"p1={proxy_url}|hp1=|p2=")
            tg_seen = json.loads(pathlib.Path(tg_env_f).read_text(encoding="utf-8"))
            self.assertEqual(tg_seen["HTTP_PROXY"], "")
            self.assertEqual(tg_seen["HTTPS_PROXY"], "")
            ka_cu_rows = [json.loads(ln) for ln in pathlib.Path(usage_env_log).read_text(encoding="utf-8").splitlines()]
            self.assertEqual(ka_cu_rows[0]["HTTPS_PROXY"], "", "cu_balance for beta_direct after proxied setup_machine must stay direct")

            # tg_bot.py: _build_account_entry preserves proxy & concurrent fetch_all_hw_stats routes alpha via proxy and beta direct without touching os.environ
            pathlib.Path(tmp, "want", "alpha-slot-01").write_text("1\n", encoding="utf-8")
            pathlib.Path(tmp, "bound", "alpha-slot-01").write_text("runtimes/rt-alpha\n", encoding="utf-8")
            pathlib.Path(tmp, "want", "beta-slot-01").write_text("1\n", encoding="utf-8")
            pathlib.Path(tmp, "bound", "beta-slot-01").write_text("runtimes/rt-beta\n", encoding="utf-8")
            proxy_hits.clear()
            direct_hits.clear()
            tg_bot.invalidate_read_cache()
            with (
                mock.patch.dict(os.environ, clean_net_env, clear=True),
                mock.patch.object(colab_mcp, "ENDPOINT", mcp_url),
                mock.patch.object(tg_bot, "KA_DIR", tmp),
                mock.patch.object(tg_bot, "PROFILES_FILE", p_path),
                mock.patch.object(tg_bot, "systemctl_is_active", return_value="inactive"),
            ):
                _, accts_loaded = tg_bot.load_accounts_config(p_path)
                self.assertEqual(accts_loaded["alpha_routed"]["proxy"], proxy_url)
                self.assertEqual(accts_loaded["beta_direct"]["proxy"], "")
                _, active_prof, _ = tg_bot.get_active_profile(profiles_path=p_path)
                hw_res = tg_bot.fetch_all_hw_stats(active_prof)
                self.assertNotIn("KESTREL_ACCOUNT_PROXY", os.environ)
                self.assertNotIn("HTTPS_PROXY", os.environ)
            self.assertTrue(hw_res["ok"], hw_res)
            by_slot = {s["slot"]: s for s in hw_res["slots"]}
            self.assertTrue(by_slot["alpha-slot-01"]["stats"]["ok"], by_slot["alpha-slot-01"])
            self.assertTrue(by_slot["beta-slot-01"]["stats"]["ok"], by_slot["beta-slot-01"])
            self.assertEqual({h[2] for h in proxy_hits}, {"proj-alpha"})
            self.assertEqual({h[2] for h in direct_hits}, {"proj-beta"})


if __name__ == "__main__":
    unittest.main()
