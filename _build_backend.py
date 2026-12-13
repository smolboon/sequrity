"""Zero-dependency stdlib-only PEP 517 / PEP 660 build backend for sequrity.

Packs the single source-of-truth files (`sequrity.md`, `sequrity-lite.md`, and
`scripts/sequrity_cli.py`) into wheels and sdists without duplicating them in
git and without requiring third-party build packages.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path
from typing import Any

NAME = "sequrity"
VERSION = "1.4.0"
DIST_INFO = f"{NAME}-{VERSION}.dist-info"
ROOT = Path(__file__).resolve().parent


def _metadata_text() -> str:
    readme = (ROOT / "README.md").read_text(encoding="utf-8") if (ROOT / "README.md").is_file() else ""
    headers = [
        "Metadata-Version: 2.1",
        f"Name: {NAME}",
        f"Version: {VERSION}",
        "Summary: Drop-in, 100% LLM-agnostic repository security auditing and compliance playbook with a zero-dependency CLI",
        "Home-page: https://github.com/smolboon/sequrity",
        "Author: smolboon",
        "License: MIT",
        "Requires-Python: >=3.10",
        "Description-Content-Type: text/markdown",
        "",
        readme,
    ]
    return "\n".join(headers)


def _wheel_text() -> str:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: sequrity-stdlib-backend\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    )


def _entry_points_text() -> str:
    return "[console_scripts]\nsequrity = sequrity.__main__:main\n"


def _record_row(arcname: str, data: bytes) -> tuple[str, str, str]:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return (arcname, f"sha256={digest}", str(len(data)))


def _write_dist_info(zf: zipfile.ZipFile, rows: list[tuple[str, str, str]]) -> None:
    files: list[tuple[str, bytes]] = [
        (f"{DIST_INFO}/METADATA", _metadata_text().encode("utf-8")),
        (f"{DIST_INFO}/WHEEL", _wheel_text().encode("utf-8")),
        (f"{DIST_INFO}/entry_points.txt", _entry_points_text().encode("utf-8")),
    ]
    lic = ROOT / "LICENSE"
    if lic.is_file():
        files.append((f"{DIST_INFO}/LICENSE", lic.read_bytes()))
    for arcname, data in files:
        zf.writestr(arcname, data)
        rows.append(_record_row(arcname, data))

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    for row in rows:
        writer.writerow(row)
    writer.writerow((f"{DIST_INFO}/RECORD", "", ""))
    zf.writestr(f"{DIST_INFO}/RECORD", buf.getvalue().encode("utf-8"))


def get_requires_for_build_wheel(config_settings: dict[str, Any] | None = None) -> list[str]:
    return []


def get_requires_for_build_editable(config_settings: dict[str, Any] | None = None) -> list[str]:
    return []


def get_requires_for_build_sdist(config_settings: dict[str, Any] | None = None) -> list[str]:
    return []


def prepare_metadata_for_build_wheel(metadata_directory: str, config_settings: dict[str, Any] | None = None) -> str:
    dist_dir = Path(metadata_directory) / DIST_INFO
    dist_dir.mkdir(parents=True, exist_ok=True)
    (dist_dir / "METADATA").write_text(_metadata_text(), encoding="utf-8")
    (dist_dir / "WHEEL").write_text(_wheel_text(), encoding="utf-8")
    (dist_dir / "entry_points.txt").write_text(_entry_points_text(), encoding="utf-8")
    lic = ROOT / "LICENSE"
    if lic.is_file():
        (dist_dir / "LICENSE").write_bytes(lic.read_bytes())
    return DIST_INFO


def prepare_metadata_for_build_editable(metadata_directory: str, config_settings: dict[str, Any] | None = None) -> str:
    return prepare_metadata_for_build_wheel(metadata_directory, config_settings)


def build_wheel(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    wheel_name = f"{NAME}-{VERSION}-py3-none-any.whl"
    wheel_path = Path(wheel_directory) / wheel_name
    payloads: list[tuple[str, Path]] = [
        ("sequrity/__init__.py", ROOT / "sequrity" / "__init__.py"),
        ("sequrity/__main__.py", ROOT / "sequrity" / "__main__.py"),
        ("sequrity/_cli.py", ROOT / "scripts" / "sequrity_cli.py"),
        ("sequrity/_data/sequrity.md", ROOT / "sequrity.md"),
        ("sequrity/_data/sequrity-lite.md", ROOT / "sequrity-lite.md"),
    ]
    rows: list[tuple[str, str, str]] = []
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, src in payloads:
            data = src.read_bytes()
            zf.writestr(arcname, data)
            rows.append(_record_row(arcname, data))
        _write_dist_info(zf, rows)
    return wheel_name


def build_editable(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    wheel_name = f"{NAME}-{VERSION}-py3-none-any.whl"
    wheel_path = Path(wheel_directory) / wheel_name
    pth_name = f"{NAME}.pth"
    pth_data = (str(ROOT) + "\n").encode("utf-8")
    rows: list[tuple[str, str, str]] = []
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(pth_name, pth_data)
        rows.append(_record_row(pth_name, pth_data))
        _write_dist_info(zf, rows)
    return wheel_name


def build_sdist(sdist_directory: str, config_settings: dict[str, Any] | None = None) -> str:
    sdist_name = f"{NAME}-{VERSION}.tar.gz"
    sdist_path = Path(sdist_directory) / sdist_name
    prefix = f"{NAME}-{VERSION}"
    files = [
        "pyproject.toml",
        "_build_backend.py",
        "README.md",
        "LICENSE",
        "sequrity.md",
        "sequrity-lite.md",
        "scripts/sequrity_cli.py",
        "sequrity/__init__.py",
        "sequrity/__main__.py",
    ]
    with tarfile.open(sdist_path, "w:gz") as tf:
        for rel in files:
            src = ROOT / rel
            if src.is_file():
                tf.add(src, arcname=f"{prefix}/{rel}")
        meta = _metadata_text().encode("utf-8")
        info = tarfile.TarInfo(name=f"{prefix}/PKG-INFO")
        info.size = len(meta)
        tf.addfile(info, io.BytesIO(meta))
    return sdist_name
