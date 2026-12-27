#!/usr/bin/env python3
"""Validate bilingual README hygiene, anti-jargon rules, SVG assets, 11-spec catalog parity, and command coverage."""

from __future__ import annotations

import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import tg_bot  # noqa: E402

ALLOWED_SPEC_KEYS = {"label", "short_label", "variant", "accelerator", "shape", "min_tier"}
HR_RE = re.compile(r"^\s*---\s*$")
BAD_DASH_RE = re.compile(r"[—–]|——")
CJK_LATIN_MISSING_SPACE_RE = re.compile(r"([\u4e00-\u9fff])([A-Za-z0-9])|([A-Za-z0-9])([\u4e00-\u9fff])")
FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})")
MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
MD_LINK_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")
INLINE_CODE_HTML_URL_RE = re.compile(r"`[^`]*`|<[^>]+>|https?://\S+")

BANNED_ZH_JARGON = (
    "门控",
    "门禁",
    "可插拔",
    "可拔插",
    "落盘",
    "幂等",
    "故障闭锁",
    "逃生舱",
    "入站",
    "出站",
    "控制平面",
    "飞行中",
    "内联卡片",
    "斜杠指令",
)

BANNED_EN_JARGON = (
    "pluggable",
    "fail-closed",
    "escape hatch",
    "seamlessly",
    "leverage",
    "utilize",
    "delve",
)

BANNED_INTERNAL_TRIVIA = (
    "GONE_NEED",
    "UNKNOWN_WINDOW",
    "sniper.pid",
)


def _strip_fenced_blocks(lines: list[str]) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    fence_char = ""
    fence_len = 0
    for idx, line in enumerate(lines, start=1):
        if not fence_char:
            m = FENCE_OPEN_RE.match(line)
            if m:
                tok = m.group(1)
                fence_char = tok[0]
                fence_len = len(tok)
                continue
            out.append((idx, line))
        else:
            stripped = line.strip()
            if len(stripped) >= fence_len and set(stripped) == {fence_char}:
                fence_char = ""
                fence_len = 0
    return out


def _strip_inline_non_prose(line: str) -> str:
    without_imgs = MD_IMAGE_RE.sub(" ", line)
    unwrapped_links = MD_LINK_RE.sub(r"\1", without_imgs)
    return INLINE_CODE_HTML_URL_RE.sub(" ", unwrapped_links)


def _has_bot_command_token(text: str, cmd_name: str) -> bool:
    clean = cmd_name.lstrip("/")
    pat = re.compile(r"(?<![A-Za-z0-9_/:.-])/" + re.escape(clean) + r"(?![A-Za-z0-9_./-])")
    return bool(pat.search(text))


def check_svg_assets(errors: list[str]) -> None:
    for name in ("hero-dark.svg", "hero-light.svg", "logo-dark.svg", "logo-light.svg"):
        p = REPO_ROOT / "assets" / name
        if not p.is_file():
            errors.append(f"missing SVG asset: assets/{name}")
            continue
        try:
            ET.parse(p)
        except ET.ParseError as exc:
            errors.append(f"invalid XML in assets/{name}: {exc}")


def check_profiles_example(errors: list[str]) -> dict:
    p = REPO_ROOT / "profiles.example.json"
    if not p.is_file():
        errors.append("missing profiles.example.json")
        return {}
    raw = json.loads(p.read_text(encoding="utf-8"))
    cat = raw.get("hardware_catalog")
    if not isinstance(cat, dict):
        errors.append("profiles.example.json missing hardware_catalog dict")
        return raw
    expected = tg_bot.DEFAULT_HARDWARE_CATALOG
    if list(cat.keys()) != list(expected.keys()):
        errors.append(f"hardware_catalog keys mismatch: {list(cat.keys())} vs {list(expected.keys())}")
    for sid, scfg in cat.items():
        if not isinstance(scfg, dict):
            errors.append(f"spec {sid} must be a dict")
            continue
        extra = set(scfg.keys()) - ALLOWED_SPEC_KEYS
        missing = ALLOWED_SPEC_KEYS - set(scfg.keys())
        if extra or missing:
            errors.append(f"spec {sid} schema drift: extra={sorted(extra)} missing={sorted(missing)}")
        exp_cfg = expected.get(sid) or {}
        for field in ("variant", "accelerator", "shape", "min_tier", "short_label"):
            if scfg.get(field) != exp_cfg.get(field):
                errors.append(f"spec {sid}.{field} mismatch: {scfg.get(field)!r} != {exp_cfg.get(field)!r}")
    return raw


def _check_readme_required_tokens(filename: str, text: str, is_zh: bool, errors: list[str]) -> None:
    other_doc = "README.md" if is_zh else "README.zh-CN.md"
    if other_doc not in text:
        errors.append(f"{filename}: missing language link to {other_doc}")

    for req_snippet in (
        "3.12",
        "colaboratory.googleapis.com",
        "kestrel-login",
        "keepalive.sh",
        "scripts/tg_bot.py",
        "scripts/snipe.sh",
    ):
        if req_snippet not in text:
            errors.append(f"{filename}: missing required reference {req_snippet!r}")

    for sid in tg_bot.DEFAULT_HARDWARE_CATALOG:
        if f"`{sid}`" not in text:
            errors.append(f"{filename}: missing hardware spec `{sid}` in documentation")

    for cmd_item in tg_bot.BOT_COMMANDS:
        cmd_name = cmd_item["command"]
        if not _has_bot_command_token(text, cmd_name):
            errors.append(f"{filename}: missing bot command /{cmd_name}")


def _check_readme_jargon(filename: str, prose_joined: str, is_zh: bool, errors: list[str]) -> None:
    for trivia in BANNED_INTERNAL_TRIVIA:
        if trivia in prose_joined:
            errors.append(f"{filename}: contains internal trivia token {trivia!r}")
    if is_zh:
        for term in BANNED_ZH_JARGON:
            if term in prose_joined:
                errors.append(f"{filename}: contains banned Chinese jargon/translationese {term!r}")
    else:
        for term in BANNED_EN_JARGON:
            pat = r"\b" + re.escape(term) + r"\b"
            if re.search(pat, prose_joined, re.IGNORECASE):
                errors.append(f"{filename}: contains banned English jargon/AI-slop {term!r}")


def _check_readme_prose_lines(filename: str, prose_lines: list[tuple[int, str]], is_zh: bool, errors: list[str]) -> None:
    for lineno, line in prose_lines:
        if HR_RE.match(line):
            errors.append(f"{filename}:{lineno}: horizontal rule '---' is forbidden")
        stripped = _strip_inline_non_prose(line)
        if BAD_DASH_RE.search(stripped):
            errors.append(f"{filename}:{lineno}: em/en dash is forbidden in README prose")
        if "！" in stripped or (is_zh and "!" in stripped):
            errors.append(f"{filename}:{lineno}: exclamation mark is forbidden in README prose")
        if is_zh and CJK_LATIN_MISSING_SPACE_RE.search(stripped):
            errors.append(f"{filename}:{lineno}: missing space between CJK and Latin/digit: {line.strip()!r}")


def check_release_badge(filename: str, text: str, errors: list[str]) -> None:
    version_path = REPO_ROOT / "VERSION"
    if not version_path.is_file():
        errors.append("missing VERSION")
        return
    version = version_path.read_text(encoding="utf-8").strip()
    if not version:
        errors.append("empty VERSION")
        return
    expected = (
        f'alt="Release: v{version}" src="https://img.shields.io/badge/Release-v{version}-10b981'
    )
    if text.count(expected) != 1:
        errors.append(f"{filename}: Release badge version must match VERSION v{version} (alt and badge URL)")


def check_readme(filename: str, is_zh: bool, errors: list[str]) -> None:
    p = REPO_ROOT / filename
    if not p.is_file():
        errors.append(f"missing {filename}")
        return
    text = p.read_text(encoding="utf-8")
    lines = text.splitlines()
    if not (150 <= len(lines) <= 235):
        errors.append(f"{filename}: line count {len(lines)} outside target range [150, 235]")
    if "<picture>" not in text or "assets/hero-dark.svg" not in text or "assets/hero-light.svg" not in text:
        errors.append(f"{filename}: missing <picture> dark/light hero banner")
    if 'src="assets/hero-light.svg" width="100%"' not in text:
        errors.append(f'{filename}: <picture> fallback <img> must use src="assets/hero-light.svg" width="100%"')
    if "style=flat-square&labelColor=18181b" not in text:
        errors.append(f"{filename}: badges must use Herdr dark flat-square style (style=flat-square&labelColor=18181b)")
    if "#gh-dark-mode-only" in text or "#gh-light-mode-only" in text:
        errors.append(f"{filename}: deprecated #gh-*-mode-only suffix found; use <picture> instead")

    check_release_badge(filename, text, errors)
    _check_readme_required_tokens(filename, text, is_zh, errors)
    prose_lines = _strip_fenced_blocks(lines)
    prose_joined = "\n".join(line for _, line in prose_lines)
    _check_readme_jargon(filename, prose_joined, is_zh, errors)
    _check_readme_prose_lines(filename, prose_lines, is_zh, errors)


def main() -> int:
    errors: list[str] = []
    check_svg_assets(errors)
    check_profiles_example(errors)
    check_readme("README.md", is_zh=False, errors=errors)
    check_readme("README.zh-CN.md", is_zh=True, errors=errors)
    if errors:
        for err in errors:
            print(f"[docs-check FAIL] {err}", file=sys.stderr)
        return 1
    print("docs-check OK: README.md, README.zh-CN.md, profiles.example.json, and SVG assets verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
