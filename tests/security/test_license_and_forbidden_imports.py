"""Negative security tests for forbidden packages, license boundaries, unsafe weights, and boundary isolation."""

from __future__ import annotations

import ast
import json
import re
import tomllib
from pathlib import Path

from tests.security.conftest import API_ROOT, REPO_ROOT, WEB_ROOT, WORKER_ROOT

FORBIDDEN_MODULES: frozenset[str] = frozenset(
    {
        "fitz",
        "pymupdf",
        "litellm",
        "llm_guard",
    }
)

FORBIDDEN_DEPENDENCY_TOKENS: tuple[str, ...] = (
    "pymupdf",
    "fitz",
    "litellm",
    "llm-guard",
    "llm_guard",
)

# API control plane must never import C/C++ document parsers.
API_FORBIDDEN_PARSERS: frozenset[str] = frozenset(
    {
        "pikepdf",
        "pypdfium2",
        "pdfplumber",
        "pdfminer",
        "docx",
        "openpyxl",
        "lxml",
        "defusedxml",
        "rapidocr_onnxruntime",
        "pytesseract",
        "fitz",
        "pymupdf",
    }
)

# Worker sandbox must never import DB, KMS, or HTTP server control-plane packages.
WORKER_FORBIDDEN_CONTROL_PLANE: frozenset[str] = frozenset(
    {
        "sqlalchemy",
        "alembic",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "boto3",
        "botocore",
        "procrastinate",
        "fastapi",
    }
)

UNSAFE_WEIGHT_EXTENSIONS: tuple[str, ...] = (".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib")


def _iter_python_files(root: Path) -> list[Path]:
    if not root.exists():
        return []
    files: list[Path] = []
    for path in root.rglob("*.py"):
        parts = set(path.parts)
        if ".venv" in parts or "node_modules" in parts or "__pycache__" in parts:
            continue
        files.append(path)
    return files


def _extract_imports_and_unsafe_calls(source: str) -> tuple[set[str], list[str]]:
    tree = ast.parse(source)
    imported_roots: set[str] = set()
    unsafe_hits: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0].lower())
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported_roots.add(node.module.split(".")[0].lower())
        elif isinstance(node, ast.Call):
            # Detect dynamic importlib.import_module("fitz") or __import__("litellm")
            if isinstance(node.func, ast.Name) and node.func.id == "__import__" and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    imported_roots.add(arg0.value.split(".")[0].lower())
            elif isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr == "import_module" and node.args:
                    arg0 = node.args[0]
                    if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                        imported_roots.add(arg0.value.split(".")[0].lower())
                if attr in {"load", "loads"} and isinstance(node.func.value, ast.Name):
                    owner = node.func.value.id.lower()
                    if owner in {"pickle", "cpickle", "cloudpickle", "dill", "joblib", "torch"}:
                        unsafe_hits.append(f"{owner}.{attr}")
    return imported_roots, unsafe_hits


def test_no_forbidden_packages_in_manifests() -> None:
    """Reject PyMuPDF/fitz (AGPL-3.0), LiteLLM, and archived llm-guard across all manifests."""
    for pyproject in [API_ROOT / "pyproject.toml", WORKER_ROOT / "pyproject.toml"]:
        assert pyproject.exists(), f"Missing manifest: {pyproject}"
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        deps: list[str] = list(data.get("project", {}).get("dependencies", []))
        for group_deps in data.get("project", {}).get("optional-dependencies", {}).values():
            deps.extend(group_deps)
        normalized = " ".join(deps).lower()
        for token in FORBIDDEN_DEPENDENCY_TOKENS:
            assert token not in normalized, f"Forbidden dependency {token!r} found in {pyproject}"

    pkg_json = WEB_ROOT / "package.json"
    assert pkg_json.exists()
    pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
    all_js_deps = {
        **pkg.get("dependencies", {}),
        **pkg.get("devDependencies", {}),
    }
    for name in all_js_deps:
        lower = name.lower()
        assert "mupdf" not in lower, f"AGPL MuPDF package forbidden in {pkg_json}: {name}"
        assert "litellm" not in lower, f"LiteLLM forbidden in {pkg_json}: {name}"


def test_no_forbidden_imports_or_pickle_deserialization_in_source() -> None:
    """AST-scan apps/, services/, and scripts/ for forbidden imports and unsafe pickle/pt loaders."""
    roots = [REPO_ROOT / "apps", REPO_ROOT / "services", REPO_ROOT / "scripts"]
    for root in roots:
        for py_file in _iter_python_files(root):
            src = py_file.read_text(encoding="utf-8")
            imported, unsafe_calls = _extract_imports_and_unsafe_calls(src)
            forbidden_hit = imported & FORBIDDEN_MODULES
            assert not forbidden_hit, f"Forbidden import {forbidden_hit} in {py_file}"
            assert "pickle" not in imported, f"Raw pickle import forbidden in {py_file}"
            assert not unsafe_calls, f"Unsafe model/pickle loader {unsafe_calls} in {py_file}"

            for ext in UNSAFE_WEIGHT_EXTENSIONS:
                # Ban loading .pkl/.pt weights in production code
                if re.search(rf"""['"][^'"]+{re.escape(ext)}['"]""", src):
                    raise AssertionError(f"Unsafe weight extension {ext!r} referenced in {py_file}")


def test_two_boundary_import_isolation() -> None:
    """Enforce boundary separation: API never imports C parsers; worker never imports DB/KMS/FastAPI."""
    for py_file in _iter_python_files(API_ROOT / "app"):
        imported, _ = _extract_imports_and_unsafe_calls(py_file.read_text(encoding="utf-8"))
        bad_parsers = imported & API_FORBIDDEN_PARSERS
        assert not bad_parsers, f"API control plane must not import C/doc parser {bad_parsers} ({py_file})"

    for py_file in _iter_python_files(WORKER_ROOT / "app"):
        imported, _ = _extract_imports_and_unsafe_calls(py_file.read_text(encoding="utf-8"))
        bad_cp = imported & WORKER_FORBIDDEN_CONTROL_PLANE
        assert not bad_cp, f"Zero-egress worker must not import control-plane package {bad_cp} ({py_file})"


def test_web_studio_csp_and_no_vite_secrets() -> None:
    """Ensure web-studio ships strict no-eval CSP and zero secret keys in VITE_* config."""
    index_html = WEB_ROOT / "index.html"
    if index_html.exists():
        html = index_html.read_text(encoding="utf-8")
        assert "unsafe-eval" not in html.lower(), "CSP must never allow unsafe-eval"

    for env_file in list(REPO_ROOT.rglob(".env*")):
        if ".venv" in env_file.parts or "node_modules" in env_file.parts:
            continue
        text = env_file.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            if line.strip().startswith("VITE_") and any(
                k in line.upper() for k in ("SECRET", "PRIVATE_KEY", "PASSWORD", "AWS_", "KMS_")
            ):
                raise AssertionError(f"Secret-like VITE_* variable detected in {env_file}: {line}")


def test_dockerfiles_have_no_forbidden_packages_and_non_root_user() -> None:
    """Check Dockerfiles drop root privileges and never install PyMuPDF/LiteLLM/llm-guard."""
    install_line_re = re.compile(r"\b(pip\s+install|pip3\s+install|uv\s+pip\s+install|apt-get\s+install|apk\s+add)\b")
    for dockerfile in [API_ROOT / "Dockerfile", WORKER_ROOT / "Dockerfile"]:
        if not dockerfile.exists():
            continue
        lines = dockerfile.read_text(encoding="utf-8").splitlines()
        for raw_line in lines:
            stripped = raw_line.strip().lower()
            if not stripped or stripped.startswith("#"):
                continue
            if install_line_re.search(stripped):
                for token in FORBIDDEN_DEPENDENCY_TOKENS:
                    assert token not in stripped, f"Forbidden package {token!r} installed in {dockerfile}: {raw_line}"
        full_lower = "\n".join(lines).lower()
        assert "user 10001" in full_lower, f"{dockerfile} must switch to non-root UID 10001"


def test_ast_scanner_catches_obfuscated_forbidden_imports() -> None:
    """Negative self-test proving the AST guard catches direct and dynamic forbidden imports."""
    samples = [
        "imp" + "ort fi" + "tz\n",
        "fr" + "om litellm imp" + "ort completion\n",
        "import importlib\nimportlib.import_module('pymupdf')\n",
        "__import__('llm_guard')\n",
        "import pickle\npickle.loads(b'')\n",
    ]
    for sample in samples:
        imported, unsafe = _extract_imports_and_unsafe_calls(sample)
        assert (imported & FORBIDDEN_MODULES) or ("pickle" in imported) or unsafe, (
            f"Scanner failed to catch negative sample: {sample!r}"
        )
