"""Offline ONNX NER wrapper for Chitragupta and GLiNER-PII-base (INT8/UINT8).

Security invariants:
- Zero runtime network or HuggingFace downloads (enforces local MODEL_DIR only).
- Rejects pickle-based weight extensions (.pkl, .pt, .pth, .ckpt, .pickle).
- Verifies SHA-256 digests from ``manifest.json`` before creating an InferenceSession.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

import numpy as np

from app.detection.models import EntityType, RawDetectionMatch

FORBIDDEN_WEIGHT_EXTENSIONS: frozenset[str] = frozenset(
    {".pkl", ".pt", ".pth", ".ckpt", ".pickle", ".joblib", ".bin"}
)

DEFAULT_ONNX_LABELS: tuple[str, ...] = (
    EntityType.PERSON_NAME.value,
    EntityType.ORGANIZATION.value,
    EntityType.ADDRESS.value,
    EntityType.DATE_OF_BIRTH.value,
    EntityType.AADHAAR.value,
    EntityType.PAN.value,
    EntityType.GSTIN.value,
    EntityType.IFSC.value,
    EntityType.IN_MOBILE.value,
    EntityType.EMAIL.value,
)

# Canonical mapping from upstream Chitragupta / GLiNER labels to worker EntityType.
LABEL_NORMALIZATION_MAP: dict[str, str] = {
    "PER": EntityType.PERSON_NAME.value,
    "PERSON": EntityType.PERSON_NAME.value,
    "PERSON_NAME": EntityType.PERSON_NAME.value,
    "NAME": EntityType.PERSON_NAME.value,
    "ORG": EntityType.ORGANIZATION.value,
    "ORGANIZATION": EntityType.ORGANIZATION.value,
    "COMPANY": EntityType.ORGANIZATION.value,
    "LOC": EntityType.ADDRESS.value,
    "LOCATION": EntityType.ADDRESS.value,
    "ADDRESS": EntityType.ADDRESS.value,
    "STREET_ADDRESS": EntityType.ADDRESS.value,
    "DOB": EntityType.DATE_OF_BIRTH.value,
    "DATE_OF_BIRTH": EntityType.DATE_OF_BIRTH.value,
    "AADHAAR": EntityType.AADHAAR.value,
    "AADHAAR_NUMBER": EntityType.AADHAAR.value,
    "PAN": EntityType.PAN.value,
    "PAN_NUMBER": EntityType.PAN.value,
    "GSTIN": EntityType.GSTIN.value,
    "IFSC": EntityType.IFSC.value,
    "PHONE": EntityType.IN_MOBILE.value,
    "PHONE_NUMBER": EntityType.IN_MOBILE.value,
    "MOBILE": EntityType.IN_MOBILE.value,
    "EMAIL": EntityType.EMAIL.value,
    "EMAIL_ADDRESS": EntityType.EMAIL.value,
    "BANK_ACCOUNT": EntityType.BANK_ACCOUNT.value,
    "PASSPORT": EntityType.PASSPORT.value,
    "PASSPORT_NUMBER": EntityType.PASSPORT.value,
}


class ModelIntegrityError(RuntimeError):
    """Raised when local ONNX model SHA-256 verification fails."""


class ForbiddenModelFormatError(ValueError):
    """Raised when a disallowed pickle/PyTorch weight file is referenced."""


class ModelNotAvailableError(FileNotFoundError):
    """Raised when strict ONNX mode is enabled and local MODEL_DIR is missing."""


@dataclass(frozen=True, slots=True)
class NERPrediction:
    """Single NER prediction span emitted by an ONNXDetector implementation."""

    label: str
    char_start: int
    char_end: int
    confidence: float
    detector_source: str


@runtime_checkable
class ONNXDetector(Protocol):
    """Protocol implemented by all local CPU ONNX NER detectors."""

    def is_available(self) -> bool:
        """Return True if local ONNX weights are verified and ready."""

    def predict(
        self, text: str, labels: Sequence[str] | None = None
    ) -> list[NERPrediction]:
        """Predict NER spans in ``text`` with character offsets and confidences."""


@dataclass(frozen=True, slots=True)
class ModelArtifactEntry:
    """Pinned local artifact metadata in ``manifest.json``."""

    filename: str
    sha256: str


@dataclass(frozen=True, slots=True)
class ModelManifest:
    """Manifest describing a SHA-pinned offline ONNX NER model directory."""

    model_name: str
    architecture: Literal["chitragupta_token_cls", "gliner_span"]
    quantization: Literal["int8", "uint8"]
    opset_version: int
    source_revision: str
    artifacts: tuple[ModelArtifactEntry, ...]
    id2label: dict[int, str] = field(default_factory=dict)
    max_seq_length: int = 384
    stride: int = 64

    @classmethod
    def from_file(cls, manifest_path: Path) -> ModelManifest:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        artifacts = tuple(
            ModelArtifactEntry(filename=item["filename"], sha256=item["sha256"].lower())
            for item in raw.get("artifacts", [])
        )
        raw_id2label = raw.get("id2label", {})
        id2label = {int(k): str(v) for k, v in raw_id2label.items()}
        return cls(
            model_name=str(raw["model_name"]),
            architecture=raw["architecture"],
            quantization=raw["quantization"],
            opset_version=int(raw.get("opset_version", 17)),
            source_revision=str(raw.get("source_revision", "unpinned")),
            artifacts=artifacts,
            id2label=id2label,
            max_seq_length=int(raw.get("max_seq_length", 384)),
            stride=int(raw.get("stride", 64)),
        )


def compute_file_sha256(path: Path) -> str:
    """Compute hex SHA-256 of a local file in 1 MiB chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def assert_safe_model_path(path: Path) -> None:
    """Enforce zero-pickle rule: reject .pkl/.pt/.pth/.ckpt/.pickle/.bin files."""
    if path.suffix.lower() in FORBIDDEN_WEIGHT_EXTENSIONS:
        raise ForbiddenModelFormatError(
            f"Forbidden model weight format '{path.suffix}' for {path.name}; "
            "only SHA-pinned ONNX or safetensors artifacts are allowed."
        )


def verify_model_dir(model_dir: Path, *, manifest_name: str = "manifest.json") -> ModelManifest:
    """Verify all pinned artifacts inside ``model_dir`` exist and match SHA-256."""
    if not model_dir.exists() or not model_dir.is_dir():
        raise ModelNotAvailableError(f"Offline MODEL_DIR does not exist: {model_dir}")

    # Fail-closed check: reject any stray pickle/PyTorch weight files in MODEL_DIR.
    for entry in model_dir.iterdir():
        if entry.is_file():
            assert_safe_model_path(entry)

    manifest_path = model_dir / manifest_name
    if not manifest_path.is_file():
        raise ModelNotAvailableError(f"Missing model manifest: {manifest_path}")

    manifest = ModelManifest.from_file(manifest_path)
    if not manifest.artifacts:
        raise ModelIntegrityError(f"Manifest contains no pinned artifacts: {manifest_path}")

    resolved_root = model_dir.resolve()
    for artifact in manifest.artifacts:
        candidate = (model_dir / artifact.filename).resolve()
        if resolved_root not in candidate.parents and candidate != resolved_root:
            raise ModelIntegrityError(f"Path traversal detected in manifest: {artifact.filename}")
        assert_safe_model_path(candidate)
        if not candidate.is_file():
            raise ModelNotAvailableError(f"Missing pinned artifact: {candidate}")
        if len(artifact.sha256) != 64 or any(c not in "0123456789abcdef" for c in artifact.sha256):
            raise ModelIntegrityError(f"Invalid SHA-256 digest format for {artifact.filename}")
        actual = compute_file_sha256(candidate)
        if actual != artifact.sha256:
            raise ModelIntegrityError(
                f"SHA-256 mismatch for {artifact.filename}: "
                f"expected {artifact.sha256}, got {actual}"
            )
    return manifest


def normalize_ner_label(raw_label: str) -> str:
    """Strip BIO prefix (B-/I-) and map upstream label to canonical EntityType."""
    stripped = re.sub(r"^[BI]-", "", raw_label.strip().upper())
    return LABEL_NORMALIZATION_MAP.get(stripped, stripped)


def _softmax(logits: np.ndarray, axis: int = -1) -> np.ndarray:
    shifted = logits - np.max(logits, axis=axis, keepdims=True)
    exp = np.exp(shifted)
    return exp / np.sum(exp, axis=axis, keepdims=True)


def decode_bio_spans(
    logits: np.ndarray,
    offsets: Sequence[tuple[int, int]],
    id2label: dict[int, str],
    *,
    detector_source: str,
    score_threshold: float = 0.50,
) -> list[NERPrediction]:
    """Decode token-classification BIO logits into character-offset NERPrediction spans."""
    if logits.ndim == 3:
        logits = logits[0]
    probs = _softmax(logits, axis=-1)
    pred_ids = np.argmax(probs, axis=-1)
    max_probs = np.max(probs, axis=-1)

    predictions: list[NERPrediction] = []
    active_label: str | None = None
    active_start: int = -1
    active_end: int = -1
    active_scores: list[float] = []

    def _flush() -> None:
        nonlocal active_label, active_start, active_end, active_scores
        if active_label is not None and active_end > active_start and active_scores:
            mean_conf = float(sum(active_scores) / len(active_scores))
            if mean_conf >= score_threshold:
                predictions.append(
                    NERPrediction(
                        label=normalize_ner_label(active_label),
                        char_start=active_start,
                        char_end=active_end,
                        confidence=min(max(mean_conf, 0.0), 1.0),
                        detector_source=detector_source,
                    )
                )
        active_label = None
        active_start = -1
        active_end = -1
        active_scores = []

    for tok_idx, (c_start, c_end) in enumerate(offsets):
        if c_end <= c_start:
            # Special token ([CLS], [SEP], padding)
            _flush()
            continue

        tag = id2label.get(int(pred_ids[tok_idx]), "O")
        score = float(max_probs[tok_idx])

        if tag == "O":
            _flush()
            continue

        prefix, _, entity = tag.partition("-")
        if not entity:
            entity = prefix
            prefix = "B"

        canonical_entity = normalize_ner_label(entity)
        if prefix == "B" or active_label != canonical_entity:
            _flush()
            active_label = canonical_entity
            active_start = c_start
            active_end = c_end
            active_scores = [score]
        else:
            active_end = max(active_end, c_end)
            active_scores.append(score)

    _flush()
    return predictions


def decode_gliner_spans(
    span_logits: np.ndarray,
    word_offsets: Sequence[tuple[int, int]],
    labels: Sequence[str],
    *,
    detector_source: str,
    score_threshold: float = 0.50,
    max_span_width: int = 12,
) -> list[NERPrediction]:
    """Decode GLiNER span score tensor ``[num_words, max_width, num_labels]`` to spans."""
    if span_logits.ndim == 4:
        span_logits = span_logits[0]
    probs = 1.0 / (1.0 + np.exp(-np.clip(span_logits, -30.0, 30.0)))
    num_words = min(len(word_offsets), probs.shape[0])
    width_limit = min(max_span_width, probs.shape[1])
    num_labels = min(len(labels), probs.shape[2])

    predictions: list[NERPrediction] = []
    for start_w in range(num_words):
        for width_idx in range(width_limit):
            end_w = start_w + width_idx
            if end_w >= num_words:
                break
            label_idx = int(np.argmax(probs[start_w, width_idx, :num_labels]))
            score = float(probs[start_w, width_idx, label_idx])
            if score < score_threshold:
                continue
            char_start = word_offsets[start_w][0]
            char_end = word_offsets[end_w][1]
            if char_end <= char_start:
                continue
            predictions.append(
                NERPrediction(
                    label=normalize_ner_label(labels[label_idx]),
                    char_start=char_start,
                    char_end=char_end,
                    confidence=min(max(score, 0.0), 1.0),
                    detector_source=detector_source,
                )
            )
    return predictions


@dataclass(frozen=True, slots=True)
class TokenizedWindow:
    """Single tokenized window with character offsets for offline inference."""

    input_ids: np.ndarray
    attention_mask: np.ndarray
    offsets: list[tuple[int, int]]


class _SimpleWordpieceFallbackTokenizer:
    """Deterministic zero-dependency offline fallback tokenizer for tests/lightweight spans."""

    _WORD_RE = re.compile(r"\S+")

    def encode_windows(
        self, text: str, *, max_length: int, stride: int
    ) -> list[TokenizedWindow]:
        matches = list(self._WORD_RE.finditer(text))
        if not matches:
            return []
        payload_len = max(1, max_length - 2)
        step = max(1, payload_len - stride)
        windows: list[TokenizedWindow] = []
        for idx in range(0, len(matches), step):
            chunk = matches[idx : idx + payload_len]
            ids = [101] + [
                (abs(hash(m.group(0))) % 29000) + 1000 for m in chunk
            ] + [102]
            mask = [1] * len(ids)
            offsets = [(0, 0)] + [(m.start(), m.end()) for m in chunk] + [(0, 0)]
            windows.append(
                TokenizedWindow(
                    input_ids=np.array([ids], dtype=np.int64),
                    attention_mask=np.array([mask], dtype=np.int64),
                    offsets=offsets,
                )
            )
            if idx + payload_len >= len(matches):
                break
        return windows


class _HFJsonTokenizerAdapter:
    """Offline ``tokenizers.Tokenizer`` adapter loading strictly from local ``tokenizer.json``."""

    def __init__(self, tokenizer_json_path: Path) -> None:
        from tokenizers import Tokenizer  # type: ignore[import-not-found]

        self._tok = Tokenizer.from_file(str(tokenizer_json_path))

    def encode_windows(
        self, text: str, *, max_length: int, stride: int
    ) -> list[TokenizedWindow]:
        encoded = self._tok.encode(text)
        ids = encoded.ids
        offsets = encoded.offsets
        if not ids:
            return []
        payload_len = max(1, max_length - 2)
        step = max(1, payload_len - stride)
        windows: list[TokenizedWindow] = []
        for idx in range(0, len(ids), step):
            sub_ids = ids[idx : idx + payload_len]
            sub_offsets = offsets[idx : idx + payload_len]
            mask = [1] * len(sub_ids)
            windows.append(
                TokenizedWindow(
                    input_ids=np.array([sub_ids], dtype=np.int64),
                    attention_mask=np.array([mask], dtype=np.int64),
                    offsets=[(int(a), int(b)) for a, b in sub_offsets],
                )
            )
            if idx + payload_len >= len(ids):
                break
        return windows


class NullONNXDetector:
    """No-op detector used when local ONNX model weights are not mounted."""

    def is_available(self) -> bool:
        return False

    def predict(
        self, text: str, labels: Sequence[str] | None = None
    ) -> list[NERPrediction]:
        return []


class LocalONNXNERDetector:
    """Offline CPU ONNX Runtime wrapper for Chitragupta and GLiNER-PII-base."""

    def __init__(
        self,
        model_dir: Path | str | None = None,
        *,
        intra_op_threads: int = 2,
        inter_op_threads: int = 1,
        score_threshold: float = 0.55,
        strict: bool = False,
        session: Any | None = None,
        manifest: ModelManifest | None = None,
    ) -> None:
        # Enforce offline environment flags defensively inside worker process.
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

        self._model_dir = Path(model_dir) if model_dir is not None else self._env_model_dir()
        self._intra_op_threads = max(1, intra_op_threads)
        self._inter_op_threads = max(1, inter_op_threads)
        self._score_threshold = score_threshold
        self._strict = strict
        self._session = session
        self._manifest = manifest
        self._tokenizer: Any | None = None

        if self._session is None and self._model_dir is not None:
            self._load_local()
        elif self._session is not None and self._tokenizer is None:
            self._tokenizer = _SimpleWordpieceFallbackTokenizer()

    @staticmethod
    def _env_model_dir() -> Path | None:
        raw = os.environ.get("MODEL_DIR", "").strip()
        return Path(raw) if raw else None

    def _load_local(self) -> None:
        assert self._model_dir is not None
        if not self._model_dir.exists():
            if self._strict:
                raise ModelNotAvailableError(
                    f"Offline MODEL_DIR not found: {self._model_dir}"
                )
            return

        self._manifest = verify_model_dir(self._model_dir)
        onnx_entry = next(
            (a for a in self._manifest.artifacts if a.filename.endswith(".onnx")),
            None,
        )
        if onnx_entry is None:
            raise ModelIntegrityError("Manifest does not list an .onnx model file")

        onnx_path = (self._model_dir / onnx_entry.filename).resolve()
        tok_path = (self._model_dir / "tokenizer.json").resolve()
        if tok_path.is_file():
            try:
                self._tokenizer = _HFJsonTokenizerAdapter(tok_path)
            except ImportError:
                self._tokenizer = _SimpleWordpieceFallbackTokenizer()
        else:
            self._tokenizer = _SimpleWordpieceFallbackTokenizer()

        try:
            import onnxruntime as ort
        except ImportError as exc:
            if self._strict:
                raise RuntimeError(
                    "onnxruntime is required when strict=True and MODEL_DIR is present"
                ) from exc
            return

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = self._intra_op_threads
        opts.inter_op_num_threads = self._inter_op_threads
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self._session = ort.InferenceSession(
            str(onnx_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )

    @property
    def manifest(self) -> ModelManifest | None:
        return self._manifest

    def is_available(self) -> bool:
        return self._session is not None and self._manifest is not None

    def predict(
        self, text: str, labels: Sequence[str] | None = None
    ) -> list[NERPrediction]:
        if not text or not self.is_available():
            return []
        assert self._manifest is not None
        assert self._session is not None
        assert self._tokenizer is not None

        windows: list[TokenizedWindow] = self._tokenizer.encode_windows(
            text,
            max_length=self._manifest.max_seq_length,
            stride=self._manifest.stride,
        )
        if not windows:
            return []

        detector_source = (
            f"onnx_{self._manifest.model_name}_{self._manifest.quantization}"
        )
        input_names = {inp.name for inp in self._session.get_inputs()}
        all_preds: list[NERPrediction] = []
        active_labels = tuple(labels) if labels else DEFAULT_ONNX_LABELS

        for win in windows:
            feeds: dict[str, Any] = {}
            if "input_ids" in input_names:
                feeds["input_ids"] = win.input_ids
            if "attention_mask" in input_names:
                feeds["attention_mask"] = win.attention_mask
            if "token_type_ids" in input_names:
                feeds["token_type_ids"] = np.zeros_like(win.input_ids, dtype=np.int64)

            outputs = self._session.run(None, feeds)
            logits = np.asarray(outputs[0])

            if self._manifest.architecture == "gliner_span":
                all_preds.extend(
                    decode_gliner_spans(
                        logits,
                        win.offsets,
                        active_labels,
                        detector_source=detector_source,
                        score_threshold=self._score_threshold,
                    )
                )
            else:
                all_preds.extend(
                    decode_bio_spans(
                        logits,
                        win.offsets,
                        self._manifest.id2label,
                        detector_source=detector_source,
                        score_threshold=self._score_threshold,
                    )
                )

        return _dedupe_predictions(all_preds)


def _dedupe_predictions(predictions: Sequence[NERPrediction]) -> list[NERPrediction]:
    best: dict[tuple[str, int, int], NERPrediction] = {}
    for pred in predictions:
        key = (pred.label, pred.char_start, pred.char_end)
        existing = best.get(key)
        if existing is None or pred.confidence > existing.confidence:
            best[key] = pred
    return sorted(best.values(), key=lambda p: (p.char_start, p.char_end))


def predictions_to_raw_matches(
    predictions: Sequence[NERPrediction], text: str
) -> list[RawDetectionMatch]:
    """Convert ``NERPrediction`` spans to ephemeral ``RawDetectionMatch`` records."""
    matches: list[RawDetectionMatch] = []
    for pred in predictions:
        if pred.char_start < 0 or pred.char_end > len(text) or pred.char_end <= pred.char_start:
            continue
        raw_val = text[pred.char_start : pred.char_end]
        matches.append(
            RawDetectionMatch(
                entity_type=pred.label,
                detector_source=pred.detector_source,
                char_start=pred.char_start,
                char_end=pred.char_end,
                confidence=pred.confidence,
                raw_value=raw_val,
                canonical_value=raw_val.strip(),
                has_checksum=False,
                priority_tier=1,
            )
        )
    return matches
