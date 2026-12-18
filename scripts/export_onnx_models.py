"""Build-time ONNX export, INT8/UINT8 quantization, and SHA-256 pinning script.

Run this script on a build/dev host BEFORE baking ``MODEL_DIR`` into the
zero-egress ``doc-worker`` container image. The runtime worker NEVER downloads
models or imports PyTorch/HuggingFace Hub.

Security invariants:
- Rejects pickle-based PyTorch weights (.pkl, .pt, .pth, .ckpt, .bin).
- Requires safetensors weights and pinned commit revisions when exporting.
- Writes ``manifest.json`` with SHA-256 digests verified fail-closed at worker boot.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

FORBIDDEN_PICKLE_SUFFIXES: frozenset[str] = frozenset(
    {".pkl", ".pt", ".pth", ".ckpt", ".pickle", ".joblib", ".bin"}
)


@dataclass(frozen=True, slots=True)
class PinnedModelSpec:
    """Registry entry for a supported Indian/PII NER ONNX model."""

    key: str
    repo_id: str
    architecture: Literal["chitragupta_token_cls", "gliner_span"]
    default_opset: int
    default_max_seq_length: int
    default_stride: int
    default_id2label: dict[int, str]


PINNED_MODEL_REGISTRY: dict[str, PinnedModelSpec] = {
    "chitragupta": PinnedModelSpec(
        key="chitragupta",
        repo_id="ai4bharat/chitragupta-pii-ner",
        architecture="chitragupta_token_cls",
        default_opset=17,
        default_max_seq_length=384,
        default_stride=64,
        default_id2label={
            0: "O",
            1: "B-PERSON_NAME",
            2: "I-PERSON_NAME",
            3: "B-ORGANIZATION",
            4: "I-ORGANIZATION",
            5: "B-ADDRESS",
            6: "I-ADDRESS",
            7: "B-AADHAAR",
            8: "I-AADHAAR",
            9: "B-PAN",
            10: "I-PAN",
            11: "B-DATE_OF_BIRTH",
            12: "I-DATE_OF_BIRTH",
        },
    ),
    "gliner-pii-base": PinnedModelSpec(
        key="gliner-pii-base",
        repo_id="urchade/gliner_multi_pii-v1",
        architecture="gliner_span",
        default_opset=17,
        default_max_seq_length=384,
        default_stride=64,
        default_id2label={},
    ),
}


def compute_sha256(path: Path) -> str:
    """Compute hex SHA-256 of ``path``."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def assert_safetensors_only(directory: Path) -> list[Path]:
    """Ensure ``directory`` contains safetensors weights and zero pickle files."""
    if not directory.is_dir():
        raise FileNotFoundError(f"Source model directory does not exist: {directory}")

    safetensors_files: list[Path] = []
    for item in directory.iterdir():
        if not item.is_file():
            continue
        if item.suffix.lower() in FORBIDDEN_PICKLE_SUFFIXES:
            raise ValueError(
                f"Forbidden pickle/binary weight file '{item.name}' in {directory}. "
                "Convert or obtain safetensors-only weights before export."
            )
        if item.suffix.lower() == ".safetensors":
            safetensors_files.append(item)

    if not safetensors_files:
        raise FileNotFoundError(
            f"No .safetensors weight files found in {directory}; refusing export."
        )
    return safetensors_files


def validate_commit_sha(revision: str) -> str:
    """Require a 40-character hexadecimal git commit SHA for pinned reproducibility."""
    rev = revision.strip().lower()
    if len(rev) != 40 or any(ch not in "0123456789abcdef" for ch in rev):
        raise ValueError(
            f"Revision '{revision}' is not a 40-char pinned git commit SHA."
        )
    return rev


def build_manifest_payload(
    *,
    spec: PinnedModelSpec,
    quantization: Literal["int8", "uint8"],
    source_revision: str,
    artifact_paths: list[Path],
    id2label: dict[int, str] | None = None,
) -> dict[str, object]:
    """Build deterministic ``manifest.json`` payload with SHA-256 pins."""
    artifacts = [
        {"filename": p.name, "sha256": compute_sha256(p)}
        for p in sorted(artifact_paths, key=lambda x: x.name)
    ]
    labels = id2label if id2label is not None else spec.default_id2label
    return {
        "model_name": spec.key,
        "repo_id": spec.repo_id,
        "architecture": spec.architecture,
        "quantization": quantization,
        "opset_version": spec.default_opset,
        "source_revision": source_revision,
        "max_seq_length": spec.default_max_seq_length,
        "stride": spec.default_stride,
        "id2label": {str(k): v for k, v in sorted(labels.items())},
        "artifacts": artifacts,
    }


def write_manifest(
    output_dir: Path,
    *,
    spec: PinnedModelSpec,
    quantization: Literal["int8", "uint8"],
    source_revision: str,
    artifact_paths: list[Path],
    id2label: dict[int, str] | None = None,
) -> Path:
    """Write ``manifest.json`` into ``output_dir`` and return its path."""
    payload = build_manifest_payload(
        spec=spec,
        quantization=quantization,
        source_revision=source_revision,
        artifact_paths=artifact_paths,
        id2label=id2label,
    )
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest_path


def verify_exported_directory(model_dir: Path) -> dict[str, object]:
    """Verify an exported ONNX directory's ``manifest.json`` SHA-256 hashes."""
    if not model_dir.is_dir():
        raise FileNotFoundError(f"Model directory not found: {model_dir}")
    for item in model_dir.iterdir():
        if item.is_file() and item.suffix.lower() in FORBIDDEN_PICKLE_SUFFIXES:
            raise ValueError(f"Forbidden pickle file present in export dir: {item.name}")

    manifest_path = model_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing manifest.json in {model_dir}")

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    artifacts = data.get("artifacts", [])
    if not artifacts:
        raise ValueError("manifest.json has no artifacts")

    for entry in artifacts:
        fname = entry["filename"]
        expected = entry["sha256"].lower()
        target = (model_dir / fname).resolve()
        if model_dir.resolve() not in target.parents:
            raise ValueError(f"Invalid artifact path: {fname}")
        if not target.is_file():
            raise FileNotFoundError(f"Missing artifact {fname} in {model_dir}")
        actual = compute_sha256(target)
        if actual != expected:
            raise ValueError(
                f"SHA-256 mismatch for {fname}: expected {expected}, got {actual}"
            )
    return data


def export_from_local_safetensors(
    *,
    spec: PinnedModelSpec,
    source_dir: Path,
    output_dir: Path,
    quantization: Literal["int8", "uint8"],
    source_revision: str,
) -> Path:
    """Export local safetensors model to quantized INT8/UINT8 ONNX + manifest.json."""
    assert_safetensors_only(source_dir)
    rev = validate_commit_sha(source_revision)

    try:
        import torch  # type: ignore[import-not-found]
        from onnxruntime.quantization import (  # type: ignore[import-not-found]
            QuantType,
            quantize_dynamic,
        )
        from transformers import (  # type: ignore[import-not-found]
            AutoConfig,
            AutoModelForTokenClassification,
            AutoTokenizer,
        )
    except ImportError as exc:  # pragma: no cover - optional build-host deps
        raise RuntimeError(
            "Build-time export requires torch, transformers, and onnxruntime. "
            "Use --verify-only to validate existing ONNX artifacts offline."
        ) from exc

    output_dir.mkdir(parents=True, exist_ok=True)
    fp32_onnx = output_dir / f"{spec.key}_fp32.onnx"
    quant_onnx = output_dir / f"{spec.key}_{quantization}.onnx"

    config = AutoConfig.from_pretrained(str(source_dir), local_files_only=True)
    tokenizer = AutoTokenizer.from_pretrained(str(source_dir), local_files_only=True)
    model = AutoModelForTokenClassification.from_pretrained(
        str(source_dir),
        config=config,
        use_safetensors=True,
        local_files_only=True,
    )
    model.eval()

    dummy_ids = torch.ones((1, 16), dtype=torch.long)
    dummy_mask = torch.ones((1, 16), dtype=torch.long)
    torch.onnx.export(
        model,
        (dummy_ids, dummy_mask),
        str(fp32_onnx),
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch", 1: "sequence"},
            "attention_mask": {0: "batch", 1: "sequence"},
            "logits": {0: "batch", 1: "sequence"},
        },
        opset_version=spec.default_opset,
    )

    quant_type = QuantType.QInt8 if quantization == "int8" else QuantType.QUInt8
    quantize_dynamic(
        model_input=str(fp32_onnx),
        model_output=str(quant_onnx),
        weight_type=quant_type,
    )
    fp32_onnx.unlink(missing_ok=True)

    tokenizer.save_pretrained(str(output_dir))
    config.save_pretrained(str(output_dir))

    id2label = getattr(config, "id2label", None) or spec.default_id2label
    pinned_files = [quant_onnx]
    for extra_name in ("tokenizer.json", "config.json"):
        extra_path = output_dir / extra_name
        if extra_path.is_file():
            pinned_files.append(extra_path)

    return write_manifest(
        output_dir,
        spec=spec,
        quantization=quantization,
        source_revision=rev,
        artifact_paths=pinned_files,
        id2label={int(k): str(v) for k, v in id2label.items()},
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Export & SHA-pin offline INT8/UINT8 ONNX PII NER models."
    )
    parser.add_argument(
        "--model",
        choices=[*PINNED_MODEL_REGISTRY.keys(), "all"],
        default="chitragupta",
        help="Model key from pinned registry.",
    )
    parser.add_argument(
        "--quantization",
        choices=["int8", "uint8"],
        default="int8",
        help="Dynamic ONNX weight quantization mode.",
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        help="Local directory containing safetensors weights (no pickle files).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("models/onnx"),
        help="Destination directory for quantized ONNX + manifest.json.",
    )
    parser.add_argument(
        "--revision",
        default="0" * 40,
        help="40-char pinned git commit SHA of upstream weights.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify manifest.json SHA-256 hashes in --output-dir without exporting.",
    )
    parser.add_argument(
        "--list-models",
        action="store_true",
        help="Print pinned model registry metadata and exit.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.list_models:
        print(
            json.dumps(
                {
                    k: {
                        "repo_id": v.repo_id,
                        "architecture": v.architecture,
                        "opset": v.default_opset,
                    }
                    for k, v in PINNED_MODEL_REGISTRY.items()
                },
                indent=2,
            )
        )
        return 0

    if args.verify_only:
        model_keys = (
            list(PINNED_MODEL_REGISTRY.keys())
            if args.model == "all"
            else [args.model]
        )
        for key in model_keys:
            target = args.output_dir / key if (args.output_dir / key).is_dir() else args.output_dir
            verify_exported_directory(target)
        print("OK: verified ONNX model manifest(s)")
        return 0

    if args.source_dir is None:
        print(
            "Error: --source-dir is required for export (zero unpinned runtime downloads).",
            file=sys.stderr,
        )
        return 2

    specs = (
        list(PINNED_MODEL_REGISTRY.values())
        if args.model == "all"
        else [PINNED_MODEL_REGISTRY[args.model]]
    )
    for spec in specs:
        dest = args.output_dir / spec.key if args.model == "all" else args.output_dir
        manifest = export_from_local_safetensors(
            spec=spec,
            source_dir=args.source_dir,
            output_dir=dest,
            quantization=args.quantization,
            source_revision=args.revision,
        )
        print(f"Exported {spec.key} ({args.quantization}) -> {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
