"""Thin zero-dependency package wrapper around scripts/sequrity_cli.py."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

_CLI_MOD: ModuleType | None = None


def load_cli() -> ModuleType:
    """Load the standalone sequrity CLI from a source checkout or wheel install."""
    global _CLI_MOD
    if _CLI_MOD is not None:
        return _CLI_MOD

    pkg_dir = Path(__file__).resolve().parent
    source_cli = pkg_dir.parent / "scripts" / "sequrity_cli.py"
    wheel_cli = pkg_dir / "_cli.py"
    target = source_cli if source_cli.is_file() else wheel_cli
    if not target.is_file():
        raise FileNotFoundError(f"sequrity CLI module not found at {source_cli} or {wheel_cli}")

    spec = importlib.util.spec_from_file_location("sequrity._loaded_cli", target)
    if spec is None or spec.loader is None:
        raise ImportError(f"unable to load sequrity CLI from {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["sequrity._loaded_cli"] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop("sequrity._loaded_cli", None)
        raise
    _CLI_MOD = mod
    return mod


def main(argv: list[str] | None = None) -> int:
    return int(load_cli().main(argv))


__all__ = ["load_cli", "main"]
