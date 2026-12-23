#!/bin/sh
# Krea 2 Turbo NSFW prepull: venv + deps, pipeline.py, LoRA/SNOFS handling,
# base-model FP8 quantization with SNOFS LoKr merged into the transformer.
# Executed remotely by the Kestrel prepull worker (shell=True). Weights that
# carry a known sha256 (SNOFS v1.3, MysticXXX) are normally fetched by the
# worker before this step; this script only fills gaps and does the
# transformation work. Idempotent: skips work whose marker already exists.
set -eu

CACHE=/content/krea2-cache
# no venv: system python is used (see deps block below)
FP8_DIR=$CACHE/fp8
BASE_DIR=$CACHE/base-bf16
FP8_ALT_DIR=$CACHE/fp8-alt-source
LORA_DIR=$CACHE/loras
MARKER=$FP8_DIR/.quantized_done

mkdir -p "$CACHE" "$LORA_DIR" "$FP8_DIR"

if [ -f "$MARKER" ]; then
  echo "krea2-prepull: FP8 cache already present, skipping"
  exit 0
fi

# Disk guard (only when real work remains).
python3 - <<'PY'
import shutil, sys
free = shutil.disk_usage("/content").free
if free < 50 * 1024**3:
    print(f"krea2-prepull: insufficient disk: {free/1024**3:.1f} GiB free < 50 GiB", file=sys.stderr)
    sys.exit(1)
PY

# --- deps (system python: Colab image already ships CUDA torch etc.;
# venv creation on this image yields a pip-less, non-system-site-packages
# venv, so do not create one) ---------------------------------------------
rm -rf /content/krea2-venv
python3 -m pip install --quiet diffusers "transformers>=4.57" torchao accelerate fastapi uvicorn "mcp<2" pillow safetensors huggingface_hub peft || true
python3 -m pip install --quiet -U "torchao>=0.15" || true
python3 -m pip install --quiet "mcp<2" || true
python3 -c "import torch, diffusers, transformers, torchao, accelerate, fastapi, uvicorn, mcp, peft, huggingface_hub, safetensors, PIL; import mcp.server.fastmcp; print('krea2-prepull: deps ok')" || { echo "krea2-prepull: required python deps unavailable" >&2; exit 1; }

# --- pipeline.py (vendored Krea2OstrisEdit) --------------------------------
if [ ! -s "$CACHE/pipeline.py" ]; then
  echo "krea2-prepull: downloading pipeline.py"
  if ! curl -L -f ${HF_TOKEN:+-H "Authorization: Bearer $HF_TOKEN"} -o "$CACHE/pipeline.py" "https://huggingface.co/ostris/Krea2OstrisEdit/raw/main/pipeline.py"; then
    echo "krea2-prepull: pipeline.py curl failed, trying hf_hub_download" >&2
    python3 -c "import os; from huggingface_hub import hf_hub_download; hf_hub_download('ostris/Krea2OstrisEdit', 'pipeline.py', local_dir='$CACHE', token=os.environ.get('HF_TOKEN') or None)" || { echo "krea2-prepull: pipeline.py download failed" >&2; exit 1; }
  fi
fi

# --- VL processor (Qwen3-VL-4B-Instruct, processor files only) -------------
if [ ! -d "$CACHE/vl-processor" ]; then
  echo "krea2-prepull: fetching VL processor (best effort)"
  python3 - <<'PY' || true
import os
from huggingface_hub import snapshot_download
try:
    snapshot_download(
        "Qwen/Qwen3-VL-4B-Instruct",
        local_dir="/content/krea2-cache/vl-processor",
        allow_patterns=["*tokenizer*", "*preprocessor*", "*processor*", "config.json", "generation_config.json"],
        token=os.environ.get("HF_TOKEN") or None,
    )
except Exception as e:
    print(f"VL processor fetch failed (continuing): {e}")
PY
fi

# --- identity / general-edit LoRAs (no known sha256: fetch, do not verify) -
for spec in "conradlocke/krea2-identity-edit krea2_identity_edit_v2_r128.safetensors" "conradlocke/krea2-identity-edit krea2_general_edit_v2_r128.safetensors"; do
  set -- $spec
  if [ ! -s "$LORA_DIR/$2" ]; then
    echo "krea2-prepull: downloading LoRA $2"
    python3 -c "
import os, sys
from huggingface_hub import hf_hub_download
try:
    hf_hub_download('$1', '$2', local_dir='$LORA_DIR', token=os.environ.get('HF_TOKEN') or None)
    print('downloaded $2')
except Exception as e:
    print(f'LoRA download failed $2: {e}', file=sys.stderr)
" || true
  fi
done

# --- SNOFS v1.6 gap-fill (HF Ashen3/SNOFS; worker normally fetches this) ---
if [ ! -s "$LORA_DIR/snofs_krea_v1_6.safetensors" ]; then
  echo "krea2-prepull: SNOFS v1.6 missing, attempting HF download"
  python3 -c "
import hashlib, os, shutil, sys
from huggingface_hub import hf_hub_download
want = 'fb6448cadf5293b33b02d650974f6d94280f48315b237198876f0b6a75674f08'
target = '$LORA_DIR/snofs_krea_v1_6.safetensors'
try:
    p = hf_hub_download('Ashen3/SNOFS', 'Krea2/snofs_krea_v1_6.safetensors', local_dir='$CACHE/.hf-gap', token=os.environ.get('HF_TOKEN') or None)
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    if h.hexdigest().lower() != want:
        print('SNOFS v1.6 sha256 mismatch, refusing', file=sys.stderr)
        sys.exit(1)
    shutil.move(p, target)
    print('downloaded snofs v1.6 -> ' + target)
except Exception as e:
    print(f'SNOFS v1.6 download failed: {e}', file=sys.stderr)
    sys.exit(1)
" || true
fi
if [ ! -s "$LORA_DIR/MysticXXX_KREA2_v4.safetensors" ]; then
  echo "krea2-prepull: MysticXXX missing, attempting download"
  python3 -c "
import os, sys
from huggingface_hub import hf_hub_download
try:
    hf_hub_download('alilwhitelie/MysticXXX_KREA2_v4', 'MysticXXX_KREA2_v4.safetensors', local_dir='$LORA_DIR', token=os.environ.get('HF_TOKEN') or None)
    print('downloaded MysticXXX')
except Exception as e:
    print(f'MysticXXX download failed: {e}', file=sys.stderr)
" || true
fi

# --- base model: bf16 primary, FP8 fallback --------------------------------
SOURCE=""
if [ ! -d "$BASE_DIR" ] || [ -z "$(ls -A "$BASE_DIR" 2>/dev/null)" ]; then
  echo "krea2-prepull: downloading Krea 2 Turbo bf16 base"
  if python3 -c "
import os
from huggingface_hub import snapshot_download
snapshot_download('CalamitousFelicitousness/Krea-2-Turbo-Diffusers', local_dir='$BASE_DIR', token=os.environ.get('HF_TOKEN') or None)
"; then
    SOURCE=bf16
  else
    echo "krea2-prepull: bf16 base download failed, trying FP8 fallback" >&2
    if python3 -c "
import os
from huggingface_hub import snapshot_download
snapshot_download('kavi-labs/Krea-2-Turbo-Diffusers-FP8', local_dir='$FP8_ALT_DIR', token=os.environ.get('HF_TOKEN') or None)
"; then
      SOURCE=fp8
    else
      echo "krea2-prepull: both base sources failed" >&2
      exit 1
    fi
  fi
else
  SOURCE=bf16
fi

# --- quantize / merge -------------------------------------------------------
cat > "$CACHE/quantize_krea2.py" <<'PYEOF'
import argparse, gc, hashlib, importlib.util, json, os, re, shutil, sys
from pathlib import Path

SNOFS_V16_SHA = "fb6448cadf5293b33b02d650974f6d94280f48315b237198876f0b6a75674f08"

def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def pick_snofs():
    p = Path("/content/krea2-cache/loras/snofs_krea_v1_6.safetensors")
    if p.is_file():
        if sha256_of(p).lower() == SNOFS_V16_SHA:
            return str(p)
        print("SNOFS v1.6 sha256 mismatch, refusing", file=sys.stderr)
    return None

# --- original-krea2 -> pipeline diffusers naming ---------------------------
ATTN_MAP = {"wq": "to_q", "wk": "to_k", "wv": "to_v", "wo": "to_out.0", "gate": "to_gate"}
FF_MAP = {"gate": "ff.gate", "up": "ff.up", "down": "ff.down"}

def convert_base_key(k):
    """Map original krea-ai/krea-2 checkpoint keys onto Krea2Transformer2DModel."""
    m = re.match(r"blocks\.(\d+)\.(.+)$", k)
    if m:
        idx, rest = m.groups()
        pre = f"transformer_blocks.{idx}."
        if rest == "mod.lin":
            return pre + "scale_shift_table"
        if rest == "prenorm.scale":
            return pre + "norm1.weight"
        if rest == "postnorm.scale":
            return pre + "norm2.weight"
        m2 = re.match(r"attn\.(wq|wk|wv|wo|gate)\.weight$", rest)
        if m2:
            return pre + "attn." + ATTN_MAP[m2.group(1)] + ".weight"
        if rest == "attn.qknorm.qnorm.scale":
            return pre + "attn.norm_q.weight"
        if rest == "attn.qknorm.knorm.scale":
            return pre + "attn.norm_k.weight"
        m2 = re.match(r"mlp\.(gate|up|down)\.weight$", rest)
        if m2:
            return pre + FF_MAP[m2.group(1)] + ".weight"
        return None
    m = re.match(r"txtfusion\.(layerwise_blocks|refiner_blocks)\.(\d+)\.(.+)$", k)
    if m:
        block, idx, rest = m.groups()
        pre = f"text_fusion.{block}.{idx}."
        if rest == "prenorm.scale":
            return pre + "norm1.weight"
        if rest == "postnorm.scale":
            return pre + "norm2.weight"
        m2 = re.match(r"attn\.(wq|wk|wv|wo|gate)\.weight$", rest)
        if m2:
            return pre + "attn." + ATTN_MAP[m2.group(1)] + ".weight"
        if rest == "attn.qknorm.qnorm.scale":
            return pre + "attn.norm_q.weight"
        if rest == "attn.qknorm.knorm.scale":
            return pre + "attn.norm_k.weight"
        m2 = re.match(r"mlp\.(gate|up|down)\.weight$", rest)
        if m2:
            return pre + FF_MAP[m2.group(1)] + ".weight"
        return None
    standalone = {
        "first.weight": "img_in.weight",
        "first.bias": "img_in.bias",
        "last.linear.weight": "final_layer.linear.weight",
        "last.linear.bias": "final_layer.linear.bias",
        "last.norm.scale": "final_layer.norm.weight",
        "last.modulation.lin": "final_layer.scale_shift_table",
        "tmlp.0.weight": "time_embed.linear_1.weight",
        "tmlp.0.bias": "time_embed.linear_1.bias",
        "tmlp.2.weight": "time_embed.linear_2.weight",
        "tmlp.2.bias": "time_embed.linear_2.bias",
        "tproj.1.weight": "time_mod_proj.weight",
        "tproj.1.bias": "time_mod_proj.bias",
        "txtmlp.0.scale": "txt_in.norm.weight",
        "txtmlp.1.weight": "txt_in.linear_1.weight",
        "txtmlp.1.bias": "txt_in.linear_1.bias",
        "txtmlp.3.weight": "txt_in.linear_2.weight",
        "txtmlp.3.bias": "txt_in.linear_2.bias",
        "txtfusion.projector.weight": "text_fusion.projector.weight",
    }
    return standalone.get(k)

def convert_lokr_module(module):
    m = re.match(r"blocks\.(\d+)\.(attn|mlp)\.(\w+)$", module)
    if m:
        idx, kind, sub = m.groups()
        if kind == "attn" and sub in ATTN_MAP:
            return f"transformer_blocks.{idx}.attn.{ATTN_MAP[sub]}"
        if kind == "mlp" and sub in FF_MAP:
            return f"transformer_blocks.{idx}.{FF_MAP[sub]}"
        return None
    m = re.match(r"txtfusion\.(layerwise_blocks|refiner_blocks)\.(\d+)\.(attn|mlp)\.(\w+)$", module)
    if m:
        block, idx, kind, sub = m.groups()
        if kind == "attn" and sub in ATTN_MAP:
            return f"text_fusion.{block}.{idx}.attn.{ATTN_MAP[sub]}"
        if kind == "mlp" and sub in FF_MAP:
            return f"text_fusion.{block}.{idx}.{FF_MAP[sub]}"
        return None
    standalone = {
        "first": "img_in", "last.linear": "final_layer.linear",
        "tmlp.0": "time_embed.linear_1", "tmlp.2": "time_embed.linear_2",
        "tproj.1": "time_mod_proj", "txtmlp.1": "txt_in.linear_1",
        "txtmlp.3": "txt_in.linear_2", "txtfusion.projector": "text_fusion.projector",
    }
    return standalone.get(module)

def load_base_weights(model, src_root):
    import torch
    from safetensors import safe_open
    tdir = os.path.join(src_root, "transformer")
    idx_p = os.path.join(tdir, "diffusion_pytorch_model.safetensors.index.json")
    if os.path.isfile(idx_p):
        index = json.load(open(idx_p, encoding="utf-8"))
        shards = sorted(set(index["weight_map"].values()))
    else:
        shards = sorted(f for f in os.listdir(tdir) if f.endswith(".safetensors"))
    params = dict(model.named_parameters())
    missing = set(params.keys())
    loaded = 0
    skipped = 0
    for shard in shards:
        path = os.path.join(tdir, shard)
        with safe_open(path, framework="pt", device="cpu") as sf:
            for k in sf.keys():
                nk = convert_base_key(k)
                if nk is None or nk not in params:
                    skipped += 1
                    continue
                t = sf.get_tensor(k)
                p = params[nk]
                if tuple(t.shape) != tuple(p.shape):
                    if t.numel() == p.numel():
                        t = t.reshape(p.shape)
                    else:
                        print(f"WARN shape mismatch {k} {tuple(t.shape)} -> {nk} {tuple(p.shape)}", file=sys.stderr)
                        skipped += 1
                        continue
                with torch.no_grad():
                    p.copy_(t.to(p.dtype))
                loaded += 1
                missing.discard(nk)
        print(f"loaded shard {shard} (cumulative {loaded})", flush=True)
    print(f"base load: loaded={loaded} skipped={skipped} missing={len(missing)}", flush=True)
    if missing:
        print("missing sample: " + ", ".join(sorted(missing)[:20]), file=sys.stderr)
        raise RuntimeError(f"{len(missing)} transformer params not loaded from base checkpoint")
    return loaded

def _reconstruct_w2(group):
    import torch
    if "lokr_w2" in group:
        return group["lokr_w2"], True, None
    if "lokr_w2_a" in group and "lokr_w2_b" in group:
        a, b = group["lokr_w2_a"], group["lokr_w2_b"]
        if "lokr_t2" in group:
            t = group["lokr_t2"]
            return torch.einsum("i j k l, i p, j r -> p r k l", t, a, b), False, a.shape[1]
        if b.dim() > 2:
            w = a @ b.reshape(b.shape[0], -1)
            return w.reshape(a.shape[0], *b.shape[1:]), False, a.shape[1]
        return a @ b, False, a.shape[1]
    return None, False, None

def merge_lokr_into_model(model, lokr_sd):
    import torch
    groups = {}
    for k, v in lokr_sd.items():
        key = k
        for prefix in ("base_model.model.", "diffusion_model."):
            if key.startswith(prefix):
                key = key[len(prefix):]
        if key.startswith("transformer."):
            key = key[len("transformer."):]
        for suffix in ("lokr_w1", "lokr_w2", "lokr_w1_a", "lokr_w1_b", "lokr_w2_a", "lokr_w2_b", "lokr_t2", "alpha"):
            if key.endswith("." + suffix):
                base = key[: -(len(suffix) + 1)]
                groups.setdefault(base, {})[suffix] = v
                break
    params = dict(model.named_parameters())
    merged = 0
    skipped = 0
    for base, group in groups.items():
        target = convert_lokr_module(base)
        if target is None:
            skipped += 1
            continue
        target_key = target if target.endswith(".weight") else target + ".weight"
        if target_key not in params:
            skipped += 1
            continue
        if "lokr_w1" in group:
            w1, full_w1, rank_w1 = group["lokr_w1"], True, None
        elif "lokr_w1_a" in group and "lokr_w1_b" in group:
            w1 = group["lokr_w1_a"] @ group["lokr_w1_b"]
            full_w1, rank_w1 = False, group["lokr_w1_a"].shape[1]
        else:
            skipped += 1
            continue
        w2, full_w2, rank_w2 = _reconstruct_w2(group)
        if w2 is None:
            skipped += 1
            continue
        if full_w1 and full_w2:
            # LyCORIS/ai-toolkit full-Kronecker: scale is 1.0; stored alpha is a placeholder.
            scale = 1.0
        else:
            rank = rank_w1 or rank_w2
            if "alpha" in group:
                try:
                    alpha = float(group["alpha"])
                except Exception:
                    alpha = float(rank) if rank else 1.0
            else:
                alpha = float(rank) if rank else 1.0
            scale = alpha / rank if rank and rank > 0 else 1.0
        delta = torch.kron(w1.float(), w2.float())
        p = params[target_key]
        if delta.shape != p.shape:
            try:
                delta = delta.reshape(p.shape)
            except Exception:
                skipped += 1
                continue
        with torch.no_grad():
            p.copy_((p.float() + scale * delta).to(p.dtype))
        merged += 1
    print(f"LoKr merge: merged={merged} skipped={skipped}", flush=True)
    if merged == 0:
        raise RuntimeError("SNOFS LoKr merge produced no merged weights")
    return merged

def save_torchao_model(model, out_dir):
    import torch
    from safetensors.torch import save_file
    from torchao.prototype.safetensors.safetensors_support import flatten_tensor_state_dict
    os.makedirs(out_dir, exist_ok=True)
    try:
        if hasattr(model, "save_config"):
            model.save_config(out_dir)
        elif hasattr(model.config, "save_pretrained"):
            model.config.save_pretrained(out_dir)
        if not os.path.isfile(os.path.join(out_dir, "config.json")):
            cfg = dict(model.config) if hasattr(model, "config") else {}
            cfg.setdefault("_class_name", model.__class__.__name__)
            Path(out_dir, "config.json").write_text(json.dumps(cfg, indent=2, default=str), encoding="utf-8")
    except Exception as exc:
        print(f"WARN config save failed for {out_dir}: {exc}", file=sys.stderr)
    tensors_data, metadata = flatten_tensor_state_dict(model.state_dict())
    md = {k: (v if isinstance(v, str) else json.dumps(v)) for k, v in metadata.items()}
    save_file(tensors_data, os.path.join(out_dir, "torchao_fp8.safetensors"), metadata=md)
    Path(out_dir, "torchao_format.txt").write_text("flattened torchao Float8Tensor state dict\n", encoding="utf-8")
    print(f"saved {out_dir}: {len(tensors_data)} tensors, {len(md)} metadata entries", flush=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["bf16", "fp8"], required=True)
    ap.add_argument("--base", default="/content/krea2-cache/base-bf16")
    ap.add_argument("--fp8-source", default="/content/krea2-cache/fp8-alt-source")
    args = ap.parse_args()
    snofs = pick_snofs()
    if not snofs:
        print("SNOFS v1.6 file missing or sha256 mismatch; refusing to quantize", file=sys.stderr)
        return 1
    src_root = args.base if args.source == "bf16" else args.fp8_source
    import torch
    from safetensors.torch import load_file
    spec = importlib.util.spec_from_file_location("krea2_ostris_pipeline", "/content/krea2-cache/pipeline.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    TransformerCls = mod.Krea2Transformer2DModel
    old_dtype = torch.get_default_dtype()
    torch.set_default_dtype(torch.bfloat16)
    try:
        model = TransformerCls()
    finally:
        torch.set_default_dtype(old_dtype)
    load_base_weights(model, src_root)
    lokr = load_file(snofs)
    merge_lokr_into_model(model, lokr)
    from torchao.quantization import quantize_, Float8DynamicActivationFloat8WeightConfig
    print("quantizing transformer on CPU ...", flush=True)
    quantize_(model, Float8DynamicActivationFloat8WeightConfig())
    print("saving transformer ...", flush=True)
    save_torchao_model(model, "/content/krea2-cache/fp8/transformer")
    del model
    gc.collect()
    from transformers import Qwen3VLModel
    print("loading text encoder ...", flush=True)
    te = Qwen3VLModel.from_pretrained(os.path.join(src_root, "text_encoder"), torch_dtype=torch.bfloat16)
    print("quantizing text encoder on CPU ...", flush=True)
    quantize_(te, Float8DynamicActivationFloat8WeightConfig())
    print("saving text encoder ...", flush=True)
    save_torchao_model(te, "/content/krea2-cache/fp8/text_encoder")
    del te
    gc.collect()
    for name in ("vae", "tokenizer", "scheduler"):
        dst = Path(f"/content/krea2-cache/{name}")
        srcp = Path(src_root) / name
        if srcp.is_dir() and not dst.exists():
            shutil.copytree(srcp, dst)
    Path("/content/krea2-cache/fp8/.quantized_done").write_text("quantized v1.6\n", encoding="utf-8")
    print("quantize done", flush=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

PYEOF

python3 "$CACHE/quantize_krea2.py" --source "$SOURCE" --base "$BASE_DIR" --fp8-source "$FP8_ALT_DIR"

# Clean bulky sources now that FP8 artifacts exist.
rm -rf "$BASE_DIR" "$FP8_ALT_DIR"
echo "krea2-prepull: done"
