#!/usr/bin/env python3
"""Krea 2 Turbo image generation / edit server (Colab L4).

FastAPI + uvicorn on 127.0.0.1:18080 (hook renders --port). MCP Streamable
HTTP at /mcp (Bearer, KREA2_MCP_TOKEN). Single-GPU serial job queue.

Loads the vendored Krea2OstrisEdit pipeline from a local pipeline.py copy
(prepull fetches it), an FP8-quantized transformer + text encoder (prepull
quantizes the bf16 base and merges the SNOFS LoKr adapter into the
transformer before quantizing), a bf16 VAE, and runtime LoRA adapters:
MysticXXX (nsfw), krea2-identity-edit (identity/reference), and
krea2_general_edit (instruction edit). LoRA activation is per-job via
PEFT set_adapters with the requested strengths.

Generation is asynchronous: POST /generate and POST /edit enqueue and
return a job_id immediately; GET /job/{id} polls (blocking up to ~20s).
MCP generate_image / edit_image likewise return job_id immediately.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import io
import json
import os
import queue
import threading
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

if os.name == "posix":
    os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")

try:
    import torch
except Exception:  # pragma: no cover - torch is present on Colab
    torch = None  # type: ignore[assignment]

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from PIL import Image

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

DEFAULT_CACHE_DIR = "/content/krea2-cache"
DEFAULT_OUT_DIR = "/content/krea2-out"
DEFAULT_BASE_MODEL_ID = "CalamitousFelicitousness/Krea-2-Turbo-Diffusers"

def _env(name: str, default: str) -> str:
    v = os.environ.get(name, "").strip()
    return v if v else default


class Config:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.cache_dir = _env("KREA2_CACHE_DIR", DEFAULT_CACHE_DIR)
        self.fp8_dir = _env("KREA2_FP8_DIR", os.path.join(self.cache_dir, "fp8"))
        self.vae_dir = _env("KREA2_VAE_DIR", os.path.join(self.cache_dir, "vae"))
        self.tokenizer_dir = _env("KREA2_TOKENIZER_DIR", os.path.join(self.cache_dir, "tokenizer"))
        self.scheduler_dir = _env("KREA2_SCHEDULER_DIR", os.path.join(self.cache_dir, "scheduler"))
        self.vl_processor_dir = _env("KREA2_VL_PROCESSOR_DIR", os.path.join(self.cache_dir, "vl-processor"))
        self.pipeline_file = _env("KREA2_PIPELINE_FILE", os.path.join(self.cache_dir, "pipeline.py"))
        self.out_dir = _env("KREA2_OUT_DIR", DEFAULT_OUT_DIR)
        self.base_model_id = _env("KREA2_BASE_MODEL_ID", DEFAULT_BASE_MODEL_ID)
        self.lora_nsfw_path = _env(
            "KREA2_LORA_NSF" + "W_PATH",
            os.path.join(self.cache_dir, "loras", "MysticXXX_KREA2_v4.safetensors"),
        )
        self.lora_identity_path = _env(
            "KREA2_LORA_IDENTITY_PATH",
            os.path.join(self.cache_dir, "loras", "krea2_identity_edit_v2_r128.safetensors"),
        )
        self.lora_edit_path = _env(
            "KREA2_LORA_EDIT_PATH",
            os.path.join(self.cache_dir, "loras", "krea2_general_edit_v2_r128.safetensors"),
        )
        self.mcp_token = os.environ.get("KREA2_MCP_TOKEN", "").strip()


def _allow_unauthenticated() -> bool:
    """Explicit opt-in to serve without a token (never the default)."""
    return os.environ.get("KREA2_ALLOW_NO_AUTH", "").strip() == "1"


def _auth_rejection(auth_header: str, path: str, token: str, allow_no_auth: bool) -> tuple[int, str] | None:
    """Return (status_code, error) when the request must be rejected, else None.

    Only /health stays open. An empty token fails closed (503) unless
    KREA2_ALLOW_NO_AUTH=1 is explicitly set. Token comparison is constant time.
    """
    if path == "/health":
        return None
    if not token:
        return None if allow_no_auth else (503, "server auth token not configured")
    expected = f"Bearer {token}".encode("utf-8")
    got = str(auth_header or "").encode("utf-8", errors="replace")
    if not hmac.compare_digest(got, expected):
        return 401, "unauthorized"
    return None


CFG: Config | None = None

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

_pipe: Any = None
_loaded = False
_load_error = ""
_load_started = False
_loras_loaded: set[str] = set()
_loras_unavailable: set[str] = set()
_peak_vram_gib: float | None = None
_gen_seconds: list[float] = []
MAX_JOB_HISTORY = 200
_jobs: dict[str, dict[str, Any]] = {}
_jobs_lock = threading.Lock()


def _prune_jobs_locked() -> None:
    """Evict oldest terminal job records once _jobs exceeds MAX_JOB_HISTORY."""
    if len(_jobs) <= MAX_JOB_HISTORY:
        return
    evictable = [
        jid for jid, rec in _jobs.items()
        if rec.get("status") in ("done", "error")
    ]
    overflow = len(_jobs) - MAX_JOB_HISTORY
    for jid in evictable[:overflow]:
        _jobs.pop(jid, None)
_job_queue: "queue.Queue[dict[str, Any]]" = queue.Queue()
_worker_started = False


def _log(msg: str) -> None:
    print(f"[krea2] {datetime.now(timezone.utc).isoformat()} {msg}", flush=True)


def _vram_info() -> dict[str, Any]:
    if torch is None or not torch.cuda.is_available():
        return {"vram_used_gib": None, "vram_total_gib": None, "device": None}
    try:
        free, total = torch.cuda.mem_get_info()
        used = max(0, total - free)
        return {
            "vram_used_gib": round(used / (1024**3), 3),
            "vram_total_gib": round(total / (1024**3), 3),
            "device": str(torch.cuda.get_device_name(0)),
        }
    except Exception as exc:
        return {"vram_used_gib": None, "vram_total_gib": None, "device": None, "error": str(exc)[:200]}


def _record_peak_vram() -> None:
    global _peak_vram_gib
    if torch is not None and torch.cuda.is_available():
        try:
            peak = torch.cuda.max_memory_allocated()
            gib = peak / (1024**3)
            if _peak_vram_gib is None or gib > _peak_vram_gib:
                _peak_vram_gib = gib
            _log(f"cuda mem_get_info: {_vram_info()} peak_allocated_gib={gib:.3f}")
        except Exception as exc:
            _log(f"cuda mem probe failed: {exc}")


def _health_payload() -> dict[str, Any]:
    payload: dict[str, Any] = {
        "status": "ok" if _loaded else "loading",
        "model": "krea2-turbo",
        "loaded": _loaded,
        "loras": {
            "nsfw": "loaded" if "nsfw" in _loras_loaded else ("unavailable" if "nsfw" in _loras_unavailable else "not_loaded"),
            "identity": "loaded" if "identity" in _loras_loaded else ("unavailable" if "identity" in _loras_unavailable else "not_loaded"),
            "edit": "loaded" if "edit" in _loras_loaded else ("unavailable" if "edit" in _loras_unavailable else "not_loaded"),
        },
        "peak_vram_gib": _peak_vram_gib,
        "avg_seconds": (sum(_gen_seconds) / len(_gen_seconds)) if _gen_seconds else None,
    }
    payload.update(_vram_info())
    if _load_error:
        payload["load_error"] = _load_error[:500]
    return payload


# ---------------------------------------------------------------------------
# Pipeline loading
# ---------------------------------------------------------------------------

def _load_pipeline_module():
    import importlib.util

    path = CFG.pipeline_file  # type: ignore[union-attr]
    if not os.path.isfile(path):
        raise RuntimeError(f"pipeline.py not found at {path}")
    spec = importlib.util.spec_from_file_location("krea2_ostris_pipeline", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load pipeline module")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _torchao_state_dict(model_dir: str):
    """Load a torchao-flattened FP8 state dict (see prepull quantize script)."""
    fp8_file = os.path.join(model_dir, "torchao_fp8.safetensors")
    if not os.path.isfile(fp8_file):
        return None
    from safetensors import safe_open
    from torchao.prototype.safetensors.safetensors_support import unflatten_tensor_state_dict

    with safe_open(fp8_file, framework="pt", device="cpu") as sf:
        md = sf.metadata() or {}
        td = {k: sf.get_tensor(k) for k in sf.keys()}
    sd, leftover = unflatten_tensor_state_dict(td, md)
    if leftover:
        _log(f"torchao load leftover tensors: {len(leftover)}")
    return sd


def _load_transformer(cls, model_dir: str):
    sd = _torchao_state_dict(model_dir)
    if sd is None:
        return cls.from_pretrained(model_dir, torch_dtype=torch.bfloat16)
    cfg_path = os.path.join(model_dir, "config.json")
    if os.path.isfile(cfg_path):
        cfg = cls.load_config(model_dir)
        cfg_dict = {k: v for k, v in cfg.items() if not str(k).startswith("_")}
        with torch.device("meta"):
            model = cls(**cfg_dict)
    else:
        _log("transformer config.json missing; instantiating defaults")
        with torch.device("meta"):
            model = cls()
    res = model.load_state_dict(sd, strict=False, assign=True)
    if res.missing_keys:
        raise RuntimeError(f"transformer FP8 load missing keys: {res.missing_keys[:10]}")
    if res.unexpected_keys:
        _log(f"transformer FP8 load unexpected keys: {len(res.unexpected_keys)}")
    return model


def _load_text_encoder(model_dir: str):
    from transformers import Qwen3VLConfig, Qwen3VLModel

    sd = _torchao_state_dict(model_dir)
    if sd is None:
        return Qwen3VLModel.from_pretrained(model_dir, torch_dtype=torch.bfloat16)
    cfg = Qwen3VLConfig.from_pretrained(model_dir)
    old_dtype = torch.get_default_dtype()
    torch.set_default_dtype(torch.bfloat16)
    try:
        model = Qwen3VLModel(cfg)
    finally:
        torch.set_default_dtype(old_dtype)
    res = model.load_state_dict(sd, strict=False, assign=True)
    if res.missing_keys:
        raise RuntimeError(f"text_encoder FP8 load missing keys: {res.missing_keys[:10]}")
    return model


def _install_text_encoder_offload(pipe: Any) -> None:
    """Keep the FP8 text encoder on CPU; move it to GPU only while encode_prompt runs.

    Frees ~4.5 GiB during denoising so reference-image edits fit on a 22 GiB L4.
    """
    te = getattr(pipe, "text_encoder", None)
    orig = getattr(pipe, "encode_prompt", None)
    if te is None or not callable(orig):
        return

    def _wrapped(*args: Any, **kwargs: Any):
        if torch is not None and torch.cuda.is_available():
            te.to("cuda")
        try:
            return orig(*args, **kwargs)
        finally:
            if torch is not None and torch.cuda.is_available():
                te.to("cpu")
                try:
                    torch.cuda.empty_cache()
                except Exception:
                    pass

    pipe.encode_prompt = _wrapped
    if torch is not None and torch.cuda.is_available():
        te.to("cpu")
        try:
            torch.cuda.empty_cache()
        except Exception:
            pass
    _log("text_encoder offload installed (GPU only during encode_prompt)")


def _load_model() -> None:
    global _pipe, _loaded, _load_error, _load_started
    if _load_started:
        return
    _load_started = True
    try:
        if torch is None:
            raise RuntimeError("torch is not available")
        mod = _load_pipeline_module()
        transformer_cls = mod.Krea2Transformer2DModel
        pipeline_cls = mod.Krea2OstrisEditPipeline

        _log("loading FP8 transformer ...")
        transformer = _load_transformer(
            transformer_cls,
            os.path.join(CFG.fp8_dir, "transformer"),  # type: ignore[union-attr]
        )
        if torch.cuda.is_available():
            transformer = transformer.to("cuda")
        _record_peak_vram()

        _log("loading FP8 text encoder ...")
        text_encoder = _load_text_encoder(
            os.path.join(CFG.fp8_dir, "text_encoder"),  # type: ignore[union-attr]
        )
        if torch.cuda.is_available():
            text_encoder = text_encoder.to("cuda")
        _record_peak_vram()

        _log("loading VAE ...")
        from diffusers import AutoencoderKLQwenImage

        vae = AutoencoderKLQwenImage.from_pretrained(
            CFG.vae_dir,  # type: ignore[union-attr]
            torch_dtype=torch.bfloat16,
        )
        if torch.cuda.is_available():
            vae = vae.to("cuda")

        _log("loading tokenizer / scheduler ...")
        from transformers import AutoTokenizer
        from diffusers import FlowMatchEulerDiscreteScheduler

        try:
            tokenizer = AutoTokenizer.from_pretrained(CFG.tokenizer_dir)  # type: ignore[union-attr]
        except Exception:
            tokenizer = AutoTokenizer.from_pretrained(CFG.base_model_id)  # type: ignore[union-attr]
        try:
            scheduler = FlowMatchEulerDiscreteScheduler.from_pretrained(CFG.scheduler_dir)  # type: ignore[union-attr]
        except Exception:
            scheduler = FlowMatchEulerDiscreteScheduler.from_pretrained(CFG.base_model_id)  # type: ignore[union-attr]

        pipe = pipeline_cls(
            scheduler=scheduler,
            vae=vae,
            text_encoder=text_encoder,
            tokenizer=tokenizer,
            transformer=transformer,
            is_distilled=True,
        )
        if os.path.isdir(CFG.vl_processor_dir):  # type: ignore[union-attr]
            pipe.vl_processor_id = CFG.vl_processor_dir  # type: ignore[union-attr]
            _log("using local VL processor copy")
        _install_text_encoder_offload(pipe)
        _pipe = pipe
        _loaded = True
        _log("pipeline loaded; attempting NSFW LoRA ...")
        _ensure_adapter("nsfw", CFG.lora_nsfw_path)  # type: ignore[union-attr]
        _record_peak_vram()
        _log("model ready")
    except Exception as exc:
        _load_error = str(exc)
        _log(f"model load failed: {exc}")
        _pipe = None
        _loaded = False


def _ensure_adapter(name: str, path: str) -> bool:
    if name in _loras_loaded:
        return True
    if name in _loras_unavailable or _pipe is None:
        return False
    if not os.path.isfile(path):
        _loras_unavailable.add(name)
        _log(f"LoRA {name} unavailable: file missing ({path})")
        return False
    try:
        _pipe.load_lora_weights(path, adapter_name=name)
        _loras_loaded.add(name)
        _log(f"LoRA {name} loaded")
        return True
    except Exception as exc:
        _loras_unavailable.add(name)
        _log(f"LoRA {name} load failed: {exc}")
        return False


def _activate_adapters(job: dict[str, Any]) -> None:
    if _pipe is None:
        return
    adapters: list[str] = []
    weights: list[float] = []
    kind = job.get("kind")
    if kind == "edit" and float(job.get("edit_strength", 0) or 0) > 0:
        if _ensure_adapter("edit", CFG.lora_edit_path):  # type: ignore[union-attr]
            adapters.append("edit")
            weights.append(float(job["edit_strength"]))
    elif kind == "generate" and job.get("reference_images") and float(job.get("edit_strength", 0) or 0) > 0:
        if _ensure_adapter("identity", CFG.lora_identity_path):  # type: ignore[union-attr]
            adapters.append("identity")
            weights.append(float(job["edit_strength"]))
    if float(job.get("nsfw_strength", 0) or 0) > 0:
        if _ensure_adapter("nsfw", CFG.lora_nsfw_path):  # type: ignore[union-attr]
            adapters.append("nsfw")
            weights.append(float(job["nsfw_strength"]))
    if adapters:
        try:
            _pipe.set_adapters(adapters, weights)
            _log(f"adapters activated: {adapters} weights={weights}")
        except Exception as exc:
            _log(f"set_adapters failed: {exc}")
            _disable_adapters()
    else:
        _disable_adapters()


def _disable_adapters() -> None:
    if _pipe is None:
        return
    try:
        fn = getattr(_pipe.transformer, "disable_adapters", None)
        if callable(fn):
            fn()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Reference image resolution
# ---------------------------------------------------------------------------

_REF_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
_REF_IMAGE_MAX_BYTES = 20 * 1024 * 1024


def _reference_file_like(s: str) -> bool:
    """Return True when *s* looks like a filesystem reference, not base64.

    Base64 (standard alphabet) never contains ``.`` or ``\\`` and is never
    an absolute path or a ``..`` traversal.  Image-extension suffixes,
    absolute paths, backslashes, ``..`` components, and slash+dot
    combinations therefore indicate a file reference.  A bare ``/``
    without a dot may be legitimate base64 and is left to the decoder.
    """
    if s.lower().startswith("data:"):
        return False
    if Path(s).is_absolute():
        return True
    if "\\" in s:
        return True
    if ".." in s.replace("\\", "/").split("/"):
        return True
    if Path(s).suffix.lower() in _REF_IMAGE_EXTS:
        return True
    if "/" in s and "." in s:
        return True
    return False


def _decode_reference_image_b64(payload: str) -> str:
    if not payload:
        raise ValueError("reference_images entry is not valid base64")
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("reference_images entry is not valid base64")
    try:
        Image.open(io.BytesIO(raw)).verify()
    except Exception:
        raise ValueError("reference_images entry is not a valid image")
    return base64.b64encode(raw).decode("ascii")


def _resolve_reference_image_b64(item: str) -> str:
    """Normalize a reference_images entry to standard base64.

    Accepts base64, ``data:image/...;base64,`` URLs, a bare filename of
    a previously generated image, or an absolute path inside the
    configured output directory.  File references are confined to
    ``out_dir`` (no traversal, no symlinks, image types only, <=20 MiB)
    and are re-encoded as base64 so downstream consumers are unchanged.
    """
    if not isinstance(item, str):
        raise ValueError("reference_images entries must be base64 strings")
    s = item.strip()
    if not s:
        raise ValueError("reference_images entry is empty")
    if s.lower().startswith("data:"):
        if not s.lower().startswith("data:image/"):
            raise ValueError("reference_images entry is not valid base64")
        marker = ";base64,"
        idx = s.lower().find(marker)
        if idx == -1:
            raise ValueError("reference_images entry is not valid base64")
        return _decode_reference_image_b64(s[idx + len(marker):])
    if _reference_file_like(s):
        out_dir = (Path(CFG.out_dir) if CFG else Path(DEFAULT_OUT_DIR)).resolve()  # type: ignore[union-attr]
        if Path(s).is_absolute():
            if Path(s).parent.resolve() != out_dir:
                raise ValueError("reference_images file not found in output directory")
            cand = Path(s)
        elif (
            "/" in s
            or "\\" in s
            or ".." in s.replace("\\", "/").split("/")
            or Path(s).name != s
        ):
            raise ValueError("reference_images file not found in output directory")
        else:
            cand = out_dir / s
        if cand.is_symlink():
            raise ValueError("reference_images file not found in output directory")
        if cand.resolve().parent != out_dir:
            raise ValueError("reference_images file not found in output directory")
        if not cand.is_file():
            raise ValueError("reference_images file not found in output directory")
        if cand.suffix.lower() not in _REF_IMAGE_EXTS:
            raise ValueError("reference_images file type not allowed")
        if cand.stat().st_size > _REF_IMAGE_MAX_BYTES:
            raise ValueError("reference_images file too large")
        raw = cand.read_bytes()
        if len(raw) > _REF_IMAGE_MAX_BYTES:
            raise ValueError("reference_images file too large")
        try:
            Image.open(io.BytesIO(raw)).verify()
        except Exception:
            raise ValueError("reference_images entry is not a valid image")
        return base64.b64encode(raw).decode("ascii")
    return _decode_reference_image_b64(s)


# ---------------------------------------------------------------------------
# Job handling
# ---------------------------------------------------------------------------

def _validate_and_normalize(data: dict[str, Any], kind: str) -> dict[str, Any]:
    prompt = str(data.get("prompt") or "").strip()
    if not prompt:
        raise ValueError("prompt is required")
    if len(prompt) > 4000:
        raise ValueError("prompt too long")
    width = int(data.get("width", 1024) or 1024)
    height = int(data.get("height", 1024) or 1024)
    width = max(256, min(2048, width))
    height = max(256, min(2048, height))
    width = ((width + 15) // 16) * 16
    height = ((height + 15) // 16) * 16
    steps = int(data.get("steps", 8) or 8)
    steps = max(1, min(32, steps))
    guidance = float(data.get("guidance", 0.0) or 0.0)
    guidance = max(0.0, min(10.0, guidance))
    seed = data.get("seed")
    if seed is not None:
        try:
            seed = int(seed)
        except Exception:
            raise ValueError("seed must be an integer")
    nsfw_strength = float(data.get("nsfw_strength", 1.0) if data.get("nsfw_strength") is not None else 1.0)
    nsfw_strength = max(0.0, min(2.0, nsfw_strength))
    edit_strength = float(data.get("edit_strength", 1.0) if data.get("edit_strength") is not None else 1.0)
    edit_strength = max(0.0, min(2.0, edit_strength))
    ref_raw = data.get("reference_images") or []
    if not isinstance(ref_raw, list) or len(ref_raw) > 2:
        raise ValueError("reference_images must be a list of at most 2 items")
    if kind == "edit" and not ref_raw:
        raise ValueError("edit requires at least one reference image")
    normalized_refs: list[str] = []
    for item in ref_raw:
        if not isinstance(item, str):
            raise ValueError("reference_images entries must be base64 strings")
        normalized_refs.append(_resolve_reference_image_b64(item))
    ref_max = int(data.get("reference_max_pixels", 1024 * 1024) or 1024 * 1024)
    ref_max = max(256 * 256, min(1024 * 1024, ref_max))
    return {
        "kind": kind,
        "prompt": prompt,
        "width": width,
        "height": height,
        "steps": steps,
        "guidance": guidance,
        "seed": seed,
        "nsfw_strength": nsfw_strength,
        "edit_strength": edit_strength,
        "reference_images": normalized_refs,
        "reference_max_pixels": ref_max,
    }


def _create_job(data: dict[str, Any], kind: str) -> dict[str, Any]:
    job = _validate_and_normalize(data, kind)
    job_id = uuid.uuid4().hex
    record = {
        "job_id": job_id,
        "kind": kind,
        "status": "queued",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "error": None,
        "image_name": None,
        "result_path": None,
        "duration_sec": None,
        "_params": job,
    }
    with _jobs_lock:
        _jobs[job_id] = record
        _prune_jobs_locked()
    _job_queue.put(record)
    _ensure_worker()
    return {"job_id": job_id, "status": "queued"}


def _ensure_worker() -> None:
    global _worker_started
    if _worker_started:
        return
    _worker_started = True
    t = threading.Thread(target=_worker_loop, daemon=True, name="krea2-worker")
    t.start()


def _worker_loop() -> None:
    while True:
        record = _job_queue.get()
        try:
            _run_job(record)
        except Exception as exc:
            record["status"] = "error"
            record["error"] = str(exc)[:1000]
            _log(f"job {record['job_id']} failed: {exc}")
        finally:
            _job_queue.task_done()


def _run_job(record: dict[str, Any]) -> None:
    job = record["_params"]
    record["status"] = "running"
    record["started_at"] = datetime.now(timezone.utc).isoformat()
    t0 = time.monotonic()
    try:
        if not _loaded or _pipe is None:
            raise RuntimeError("model not loaded")
        ref_images = []
        for b64 in job.get("reference_images") or []:
            ref_images.append(Image.open(io.BytesIO(base64.b64decode(b64))).convert("RGB"))
        _activate_adapters(job)
        try:
            out = _generate_once(job, ref_images)
        except Exception as exc:
            if ref_images and _is_oom(exc):
                _log(f"OOM on job {record['job_id']}; retrying with reference_max_pixels=589824")
                if torch is not None and torch.cuda.is_available():
                    torch.cuda.empty_cache()
                job2 = dict(job)
                job2["reference_max_pixels"] = 768 * 768
                out = _generate_once(job2, ref_images)
            else:
                raise
        images = getattr(out, "images", None) or (out[0] if isinstance(out, tuple) else None)
        if not images:
            raise RuntimeError("pipeline returned no images")
        img = images[0]
        out_dir = Path(CFG.out_dir)  # type: ignore[union-attr]
        out_dir.mkdir(parents=True, exist_ok=True)
        name = f"{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}_{record['job_id'][:8]}.png"
        path = out_dir / name
        img.save(path, format="PNG")
        record["status"] = "done"
        record["image_name"] = name
        record["result_path"] = str(path)
        record["duration_sec"] = round(time.monotonic() - t0, 3)
        _gen_seconds.append(record["duration_sec"])
        _log(f"job {record['job_id']} done in {record['duration_sec']}s -> {name}")
        _record_peak_vram()
    except Exception as exc:
        record["status"] = "error"
        record["error"] = str(exc)[:1000]
        _log(f"job {record['job_id']} failed: {exc}")
    finally:
        record.pop("_params", None)
        _disable_adapters()
        if record["status"] in ("done", "error"):
            record["completed_at"] = datetime.now(timezone.utc).isoformat()
        with _jobs_lock:
            _prune_jobs_locked()
        if torch is not None and torch.cuda.is_available():
            try:
                torch.cuda.empty_cache()
            except Exception:
                pass


def _is_oom(exc: Exception) -> bool:
    return "out of memory" in str(exc).lower() or "cuda error" in str(exc).lower()


def _generate_once(job: dict[str, Any], ref_images: list[Image.Image]):
    kwargs: dict[str, Any] = {
        "prompt": job["prompt"],
        "height": job["height"],
        "width": job["width"],
        "num_inference_steps": job["steps"],
        "guidance_scale": job["guidance"],
        "output_type": "pil",
        "return_dict": True,
    }
    if ref_images:
        kwargs["image"] = ref_images
        kwargs["reference_max_pixels"] = job["reference_max_pixels"]
    if job.get("seed") is not None:
        gen = torch.Generator(device="cuda" if torch.cuda.is_available() else "cpu")
        gen.manual_seed(int(job["seed"]))
        kwargs["generator"] = gen
    return _pipe(**kwargs)


def _job_public(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "job_id": record["job_id"],
        "kind": record["kind"],
        "status": record["status"],
        "created_at": record.get("created_at"),
        "started_at": record.get("started_at"),
        "completed_at": record.get("completed_at"),
        "error": record.get("error"),
        "image_name": record.get("image_name"),
        "result_path": record.get("result_path"),
        "duration_sec": record.get("duration_sec"),
    }


def _wait_job(job_id: str, timeout_sec: float) -> dict[str, Any] | None:
    try:
        _timeout = float(timeout_sec)
    except (TypeError, ValueError):
        _timeout = 0.0
    deadline = time.monotonic() + max(0.0, min(_timeout, 110.0))
    while True:
        with _jobs_lock:
            rec = _jobs.get(job_id)
            if rec is None:
                return None
            if rec["status"] in ("done", "error"):
                return _job_public(rec)
        if time.monotonic() >= deadline:
            with _jobs_lock:
                rec = _jobs.get(job_id)
                return _job_public(rec) if rec else None
        time.sleep(0.5)


def _image_file_for_name(name: str) -> Path | None:
    if name in _jobs:
        rec = _jobs[name]
        if rec.get("result_path"):
            p = Path(rec["result_path"])
            return p if p.is_file() else None
        return None
    safe = Path(name).name
    if safe != name or not safe.lower().endswith(".png"):
        return None
    p = Path(CFG.out_dir) / safe  # type: ignore[union-attr]
    return p if p.is_file() else None


def _render_image_response(name: str, preview_max_side: int | None) -> dict[str, Any] | None:
    p = _image_file_for_name(name)
    if p is None:
        return None
    img = Image.open(p)
    w, h = img.size
    if preview_max_side and preview_max_side < max(w, h):
        img = img.copy()
        img.thumbnail((preview_max_side, preview_max_side))
    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="JPEG", quality=85)
    return {
        "image_base64": base64.b64encode(buf.getvalue()).decode("ascii"),
        "path": str(p),
        "width": w,
        "height": h,
        "preview_width": img.size[0],
        "preview_height": img.size[1],
    }


# ---------------------------------------------------------------------------
# HTTP API
# ---------------------------------------------------------------------------

_MCP_INSTANCE = None


@asynccontextmanager
async def _app_lifespan(_app: FastAPI):
    inst = _MCP_INSTANCE
    if inst is not None:
        async with inst.session_manager.run():
            yield
    else:
        yield


app = FastAPI(title="Krea 2 Turbo Image Server", lifespan=_app_lifespan)


@app.middleware("http")
async def _auth_middleware(request: Request, call_next):
    token = CFG.mcp_token if CFG is not None else ""
    rejected = _auth_rejection(
        request.headers.get("authorization", ""),
        request.url.path,
        token,
        _allow_unauthenticated(),
    )
    if rejected is not None:
        status, error = rejected
        return JSONResponse({"error": error}, status_code=status)
    return await call_next(request)


@app.get("/health")
async def health():
    payload = _health_payload()
    return JSONResponse(payload, status_code=200 if _loaded else 503)


@app.post("/generate")
async def generate(request: Request):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    try:
        return JSONResponse(_create_job(data, "generate"), status_code=202)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


@app.post("/edit")
async def edit(request: Request):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    try:
        return JSONResponse(_create_job(data, "edit"), status_code=202)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


@app.get("/job/{job_id}")
async def get_job(job_id: str):
    result = _wait_job(job_id, 20.0)
    if result is None:
        return JSONResponse({"error": "job not found"}, status_code=404)
    return JSONResponse(result)


@app.get("/jobs")
async def list_jobs(limit: int = 20):
    with _jobs_lock:
        items = [_job_public(r) for r in _jobs.values()]
    items.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return JSONResponse({"jobs": items[: max(1, min(50, limit))]})


@app.get("/images")
async def list_images(limit: int = 20):
    out_dir = Path(CFG.out_dir) if CFG else Path(DEFAULT_OUT_DIR)  # type: ignore[union-attr]
    files = []
    if out_dir.is_dir():
        for p in sorted(out_dir.glob("*.png"), key=lambda x: x.stat().st_mtime, reverse=True):
            files.append({"name": p.name, "path": str(p), "size": p.stat().st_size})
    return JSONResponse({"images": files[: max(1, min(50, limit))]})


@app.get("/image/{name}")
async def get_image(name: str, preview_max_side: int | None = None):
    if preview_max_side is not None and preview_max_side <= 0:
        return JSONResponse({"error": "invalid preview_max_side"}, status_code=400)
    result = _render_image_response(name, preview_max_side)
    if result is None:
        return JSONResponse({"error": "image not found"}, status_code=404)
    return JSONResponse(result)


# ---------------------------------------------------------------------------
# MCP
# ---------------------------------------------------------------------------

def _build_mcp():
    try:
        from mcp.server.fastmcp import FastMCP
    except Exception as exc:
        _log(f"MCP unavailable: {exc}")
        return None
    mcp = FastMCP("krea2")

    @mcp.tool()
    def generate_image(
        prompt: str,
        width: int = 1024,
        height: int = 1024,
        steps: int = 8,
        guidance: float = 0.0,
        seed: int | None = None,
        nsfw_strength: float = 1.0,
        edit_strength: float = 1.0,
        reference_images: list[str] | None = None,
        reference_max_pixels: int = 1024 * 1024,
        max_wait_seconds: float = 90.0,
    ):
        """Generate a realistic or NSFW image with Krea2 (default 1024x1024, ~30s). Waits up to max_wait_seconds (default 90) and returns the finished image directly; if status is still queued/running, poll get_job(job_id) until done then call get_image(name). reference_images may be base64 image strings, data:image/...;base64 URLs, or filenames / out_dir absolute paths of previously generated images (e.g. "20261222-133137_ca8fc405.png" from generate_image/list_images); file references are resolved only inside the output directory."""
        try:
            created = _create_job(
                {
                    "prompt": prompt,
                    "width": width,
                    "height": height,
                    "steps": steps,
                    "guidance": guidance,
                    "seed": seed,
                    "nsfw_strength": nsfw_strength,
                    "edit_strength": edit_strength,
                    "reference_images": reference_images or [],
                    "reference_max_pixels": reference_max_pixels,
                },
                "generate",
            )
        except ValueError as exc:
            return {"error": str(exc)}
        if max_wait_seconds is None:
            wait_s = 90.0
        else:
            try:
                wait_s = float(max_wait_seconds)
            except (TypeError, ValueError):
                wait_s = 90.0
            else:
                wait_s = max(0.0, min(wait_s, 110.0))
        if wait_s > 0 and created.get("job_id"):
            waited = _wait_job(created["job_id"], wait_s)
            if waited is not None:
                if waited.get("status") == "done" and waited.get("image_name"):
                    rendered = _render_image_response(waited["image_name"], preview_max_side=None)
                    if rendered is not None:
                        merged = dict(waited)
                        merged.update(rendered)
                        return merged
                return waited
        return created

    @mcp.tool()
    def edit_image(
        prompt: str,
        width: int = 1024,
        height: int = 1024,
        steps: int = 8,
        guidance: float = 0.0,
        seed: int | None = None,
        nsfw_strength: float = 1.0,
        edit_strength: float = 1.0,
        reference_images: list[str] | None = None,
        reference_max_pixels: int = 1024 * 1024,
        max_wait_seconds: float = 90.0,
    ):
        """Edit an image with Krea2 using reference_images (default 1024x1024). Waits up to max_wait_seconds (default 90) and returns the finished image directly; if still queued/running, poll get_job(job_id) until done then call get_image(name). reference_images may be base64 image strings, data:image/...;base64 URLs, or filenames / out_dir absolute paths of previously generated images (e.g. "20261222-133137_ca8fc405.png" from generate_image/list_images); file references are resolved only inside the output directory."""
        try:
            created = _create_job(
                {
                    "prompt": prompt,
                    "width": width,
                    "height": height,
                    "steps": steps,
                    "guidance": guidance,
                    "seed": seed,
                    "nsfw_strength": nsfw_strength,
                    "edit_strength": edit_strength,
                    "reference_images": reference_images or [],
                    "reference_max_pixels": reference_max_pixels,
                },
                "edit",
            )
        except ValueError as exc:
            return {"error": str(exc)}
        if max_wait_seconds is None:
            wait_s = 90.0
        else:
            try:
                wait_s = float(max_wait_seconds)
            except (TypeError, ValueError):
                wait_s = 90.0
            else:
                wait_s = max(0.0, min(wait_s, 110.0))
        if wait_s > 0 and created.get("job_id"):
            waited = _wait_job(created["job_id"], wait_s)
            if waited is not None:
                if waited.get("status") == "done" and waited.get("image_name"):
                    rendered = _render_image_response(waited["image_name"], preview_max_side=None)
                    if rendered is not None:
                        merged = dict(waited)
                        merged.update(rendered)
                        return merged
                return waited
        return created

    @mcp.tool()
    def get_job(job_id: str, max_wait_seconds: float = 60.0):
        """Wait for and check a Krea2 job status (default waits up to 60s). When status is done, call get_image(name=image_name) to fetch the image."""
        if max_wait_seconds is None:
            wait_s = 60.0
        else:
            try:
                wait_s = float(max_wait_seconds)
            except (TypeError, ValueError):
                wait_s = 60.0
            else:
                wait_s = max(0.0, min(wait_s, 110.0))
        result = _wait_job(job_id, wait_s)
        if result is None:
            return {"error": "job not found"}
        return result

    @mcp.tool()
    def list_jobs(limit: int = 20):
        """List recent Krea2 generation/edit jobs."""
        with _jobs_lock:
            items = [_job_public(r) for r in _jobs.values()]
        items.sort(key=lambda x: x.get("created_at") or "", reverse=True)
        return {"jobs": items[: max(1, min(50, limit))]}

    @mcp.tool()
    def list_images(limit: int = 20):
        """List generated Krea2 images (newest first)."""
        out_dir = Path(CFG.out_dir) if CFG else Path(DEFAULT_OUT_DIR)  # type: ignore[union-attr]
        files = []
        if out_dir.is_dir():
            for p in sorted(out_dir.glob("*.png"), key=lambda x: x.stat().st_mtime, reverse=True):
                files.append({"name": p.name, "path": str(p), "size": p.stat().st_size})
        return {"images": files[: max(1, min(50, limit))]}

    @mcp.tool()
    def get_image(name: str, preview_max_side: int | None = None):
        """Fetch a generated Krea2 image by filename (image_name) so it can be attached to the reply."""
        if preview_max_side is not None and preview_max_side <= 0:
            return {"error": "invalid preview_max_side"}
        result = _render_image_response(name, preview_max_side)
        if result is None:
            return {"error": "image not found"}
        return result

    @mcp.tool()
    def status():
        """Check Krea2 server health, loaded LoRAs, and GPU memory status."""
        return _health_payload()

    return mcp


def main() -> int:
    global CFG
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--cache-dir", default=None)
    parser.add_argument("--out-dir", default=None)
    args = parser.parse_args()
    CFG = Config(args.host, args.port)
    if args.cache_dir:
        CFG.cache_dir = args.cache_dir
        CFG.fp8_dir = os.path.join(args.cache_dir, "fp8")
        CFG.vae_dir = os.path.join(args.cache_dir, "vae")
        CFG.tokenizer_dir = os.path.join(args.cache_dir, "tokenizer")
        CFG.scheduler_dir = os.path.join(args.cache_dir, "scheduler")
        CFG.vl_processor_dir = os.path.join(args.cache_dir, "vl-processor")
        CFG.pipeline_file = os.path.join(args.cache_dir, "pipeline.py")
        CFG.lora_nsfw_path = os.path.join(args.cache_dir, "loras", "MysticXXX_KREA2_v4.safetensors")
        CFG.lora_identity_path = os.path.join(args.cache_dir, "loras", "krea2_identity_edit_v2_r128.safetensors")
        CFG.lora_edit_path = os.path.join(args.cache_dir, "loras", "krea2_general_edit_v2_r128.safetensors")
    if args.out_dir:
        CFG.out_dir = args.out_dir
    if CFG.mcp_token:
        _log("MCP token configured; /mcp and API require Bearer auth")
    elif _allow_unauthenticated():
        _log("WARNING: KREA2_MCP_TOKEN not set and KREA2_ALLOW_NO_AUTH=1; API is unauthenticated (localhost only)")
    else:
        _log("WARNING: KREA2_MCP_TOKEN not set; all endpoints except /health return 503 (set KREA2_ALLOW_NO_AUTH=1 to override)")
    Path(CFG.out_dir).mkdir(parents=True, exist_ok=True)
    threading.Thread(target=_load_model, daemon=True, name="krea2-load").start()
    global _MCP_INSTANCE
    mcp = _build_mcp()
    if mcp is not None:
        try:
            _MCP_INSTANCE = mcp
            app.mount("/", mcp.streamable_http_app())  # FastMCP serves its own /mcp route
            _log("MCP streamable HTTP mounted at /mcp")
        except Exception as exc:
            _log(f"failed to mount MCP: {exc}")
    import uvicorn

    uvicorn.run(app, host=CFG.host, port=CFG.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
