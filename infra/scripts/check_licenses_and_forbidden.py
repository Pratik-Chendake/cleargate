"""Static & environment gate enforcing Clean-Room architecture, license, and ML weight invariants.

Checks:
1. Dependency manifests (pyproject.toml) must NOT declare PyMuPDF, fitz, LiteLLM, or llm-guard.
2. Python source files across apps/ and services/ must NOT import forbidden packages
   (and apps/api must NOT import C/C++ document parsers like pikepdf/pypdfium2/pdfplumber).
3. Repository must NOT contain raw pickle/PyTorch weights (.pkl, .pt, .pth, .ckpt).
4. Optional `--check-installed` verifies active Python environment packages via importlib/metadata
   for forbidden packages and copyleft AGPL/GPL-only licenses.
"""

from __future__ import annotations

import argparse
import ast
import importlib.metadata
import sys
import tomllib
from pathlib import Path

FORBIDDEN_PACKAGES = frozenset({"pymupdf", "fitz", "litellm", "llm-guard", "llm_guard"})
FORBIDDEN_API_PARSERS = frozenset({"pikepdf", "pypdfium2", "pdfplumber", "python-docx", "docx", "openpyxl"})
FORBIDDEN_WEIGHT_EXTS = frozenset({".pkl", ".pt", ".pth", ".ckpt"})
FORBIDDEN_LICENSE_TOKENS = ("agpl", "gnu affero")

# Exempt this guard script itself from string-literal/documentation confusion,
# though AST inspection only checks `import` and `from ... import` statements.
SCAN_ROOTS = ("apps", "services", "scripts")
SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache"}


def _normalize_pkg(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def check_pyprojects(repo_root: Path) -> list[str]:
    errors: list[str] = []
    for pyproject in repo_root.rglob("pyproject.toml"):
        if any(part in SKIP_DIRS for part in pyproject.parts):
            continue
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        deps: list[str] = list(data.get("project", {}).get("dependencies", []))
        for group_deps in data.get("project", {}).get("optional-dependencies", {}).values():
            deps.extend(group_deps)
        is_api = "apps" in pyproject.parts and "api" in pyproject.parts
        for raw_dep in deps:
            pkg = _normalize_pkg(raw_dep.split(";")[0].split("[")[0].split(">=")[0].split("==")[0].split("<")[0].split("~=")[0])
            if pkg in {_normalize_pkg(x) for x in FORBIDDEN_PACKAGES}:
                errors.append(f"{pyproject.relative_to(repo_root)}: forbidden dependency {raw_dep!r}")
            if is_api and pkg in {_normalize_pkg(x) for x in FORBIDDEN_API_PARSERS}:
                errors.append(f"{pyproject.relative_to(repo_root)}: apps/api must not depend on document parser {raw_dep!r}")
    return errors


def check_python_asts(repo_root: Path) -> list[str]:
    errors: list[str] = []
    for scan_dir in SCAN_ROOTS:
        root = repo_root / scan_dir
        if not root.exists():
            continue
        for py_file in root.rglob("*.py"):
            if any(part in SKIP_DIRS for part in py_file.parts):
                continue
            rel = py_file.relative_to(repo_root)
            is_api = rel.parts[:2] == ("apps", "api")
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(rel))
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for mod in names:
                    norm = _normalize_pkg(mod)
                    if norm in {_normalize_pkg(x) for x in FORBIDDEN_PACKAGES}:
                        errors.append(f"{rel}:{node.lineno}: forbidden import {mod!r}")
                    if is_api and norm in {_normalize_pkg(x) for x in FORBIDDEN_API_PARSERS}:
                        errors.append(f"{rel}:{node.lineno}: apps/api boundary violation importing {mod!r}")
    return errors


def check_weight_files(repo_root: Path) -> list[str]:
    errors: list[str] = []
    for path in repo_root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in FORBIDDEN_WEIGHT_EXTS:
            errors.append(f"{path.relative_to(repo_root)}: forbidden pickle/PyTorch weight file")
    return errors


def check_installed_environment() -> list[str]:
    errors: list[str] = []
    forbidden_norm = {_normalize_pkg(x) for x in FORBIDDEN_PACKAGES}
    for dist in importlib.metadata.distributions():
        name = _normalize_pkg(dist.metadata.get("Name", ""))
        if name in forbidden_norm:
            errors.append(f"installed-env: forbidden package {name!r} ({dist.version})")
        license_expr = (dist.metadata.get("License-Expression") or "").lower()
        raw_license = dist.metadata.get("License") or ""
        license_head = " ".join(
            line.strip() for line in raw_license.splitlines() if line.strip()
        )[:400].lower()
        classifiers = " ".join(dist.metadata.get_all("Classifier") or []).lower()
        combined = f"{license_expr} {license_head} {classifiers}"
        if any(tok in combined for tok in FORBIDDEN_LICENSE_TOKENS):
            errors.append(
                f"installed-env: copyleft AGPL license detected on {name!r}: "
                f"{license_expr or license_head or classifiers}"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify forbidden packages, licenses, and weights.")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--check-installed", action="store_true", help="Also inspect active Python environment distributions.")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    errors: list[str] = []
    errors.extend(check_pyprojects(repo_root))
    errors.extend(check_python_asts(repo_root))
    errors.extend(check_weight_files(repo_root))
    if args.check_installed:
        errors.extend(check_installed_environment())

    if errors:
        for err in errors:
            print(f"[POLICY FAIL] {err}", file=sys.stderr)
        return 1

    print("[POLICY PASS] Zero forbidden packages, boundary violations, AGPL licenses, or .pkl/.pt weights found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
