"""Zero-dependency stdlib-only PEP 517 / PEP 660 build backend for sequrity.

Packs the single source-of-truth files (`sequrity.md`, `sequrity-lite.md`, and
`scripts/sequrity_cli.py`) into wheels and sdists without duplicating them in
git and without requiring third-party build packages.
"""
from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import io
import os
import stat
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any

NAME = "sequrity"
VERSION = "1.4.0"
DIST_INFO = f"{NAME}-{VERSION}.dist-info"
ROOT = Path(__file__).resolve().parent

_DEFAULT_KEYWORDS = ("security", "appsec", "audit", "sarif", "compliance", "grc", "devsecops")
_DEFAULT_CLASSIFIERS = (
    "Development Status :: 5 - Production/Stable",
    "Environment :: Console",
    "Intended Audience :: Developers",
    "License :: OSI Approved :: MIT License",
    "Programming Language :: Python :: 3",
    "Programming Language :: Python :: 3.10",
    "Programming Language :: Python :: 3.11",
    "Programming Language :: Python :: 3.12",
    "Programming Language :: Python :: 3.13",
    "Topic :: Security",
)
_DEFAULT_PROJECT_URLS = (
    ("Homepage", "https://github.com/smolboon/sequrity"),
    ("Repository", "https://github.com/smolboon/sequrity"),
)


def _source_date_epoch() -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw:
        try:
            val = int(raw)
            if val >= 0:
                return val
        except ValueError:
            pass
    return 0


def _zip_date_time() -> tuple[int, int, int, int, int, int]:
    epoch = _source_date_epoch()
    if epoch <= 0:
        return (1980, 1, 1, 0, 0, 0)
    tm = time.gmtime(epoch)
    if tm.tm_year < 1980:
        return (1980, 1, 1, 0, 0, 0)
    return (tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)


def _write_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=_zip_date_time())
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # Unix
    zi.external_attr = (stat.S_IFREG | 0o644) << 16
    zf.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED)


def _load_pyproject_metadata() -> tuple[tuple[str, ...], tuple[str, ...], tuple[tuple[str, str], ...]]:
    pyproject = ROOT / "pyproject.toml"
    if not pyproject.is_file():
        return _DEFAULT_KEYWORDS, _DEFAULT_CLASSIFIERS, _DEFAULT_PROJECT_URLS
    try:
        import tomllib

        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except Exception:
        return _DEFAULT_KEYWORDS, _DEFAULT_CLASSIFIERS, _DEFAULT_PROJECT_URLS
    project = data.get("project") if isinstance(data, dict) else None
    if not isinstance(project, dict):
        return _DEFAULT_KEYWORDS, _DEFAULT_CLASSIFIERS, _DEFAULT_PROJECT_URLS
    kw_raw = project.get("keywords")
    keywords = tuple(str(k) for k in kw_raw) if isinstance(kw_raw, list) else _DEFAULT_KEYWORDS
    cls_raw = project.get("classifiers")
    classifiers = tuple(str(c) for c in cls_raw) if isinstance(cls_raw, list) else _DEFAULT_CLASSIFIERS
    urls_raw = project.get("urls")
    urls = (
        tuple((str(k), str(v)) for k, v in urls_raw.items())
        if isinstance(urls_raw, dict)
        else _DEFAULT_PROJECT_URLS
    )
    return keywords, classifiers, urls


def _metadata_text() -> str:
    readme = (ROOT / "README.md").read_text(encoding="utf-8") if (ROOT / "README.md").is_file() else ""
    keywords, classifiers, project_urls = _load_pyproject_metadata()
    headers = [
        "Metadata-Version: 2.1",
        f"Name: {NAME}",
        f"Version: {VERSION}",
        "Summary: Drop-in, 100% LLM-agnostic repository security auditing and compliance playbook with a zero-dependency CLI",
        "Home-page: https://github.com/smolboon/sequrity",
        "Author: smolboon",
        "License: MIT",
    ]
    if keywords:
        headers.append(f"Keywords: {','.join(keywords)}")
    for classifier in classifiers:
        headers.append(f"Classifier: {classifier}")
    headers.append("Requires-Python: >=3.10")
    headers.append("Description-Content-Type: text/markdown")
    for label, url in project_urls:
        headers.append(f"Project-URL: {label}, {url}")
    headers.extend(["", readme])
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
        _write_zip_entry(zf, arcname, data)
        rows.append(_record_row(arcname, data))

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    for row in rows:
        writer.writerow(row)
    writer.writerow((f"{DIST_INFO}/RECORD", "", ""))
    _write_zip_entry(zf, f"{DIST_INFO}/RECORD", buf.getvalue().encode("utf-8"))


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
            _write_zip_entry(zf, arcname, data)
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
        _write_zip_entry(zf, pth_name, pth_data)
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
    mtime = _source_date_epoch()
    with open(sdist_path, "wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=mtime) as gz_fh:
            with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.PAX_FORMAT) as tf:
                for rel in files:
                    src = ROOT / rel
                    if not src.is_file():
                        raise FileNotFoundError(f"Required sdist file missing: {rel}")
                    data = src.read_bytes()
                    info = tarfile.TarInfo(name=f"{prefix}/{rel}")
                    info.size = len(data)
                    info.mode = 0o644
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = mtime
                    tf.addfile(info, io.BytesIO(data))
                meta = _metadata_text().encode("utf-8")
                info = tarfile.TarInfo(name=f"{prefix}/PKG-INFO")
                info.size = len(meta)
                info.mode = 0o644
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = mtime
                tf.addfile(info, io.BytesIO(meta))
    return sdist_name
