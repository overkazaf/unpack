from __future__ import annotations

import hashlib
from pathlib import Path

from unpack.logging_config import get_logger
from unpack.utils.fs import file_sha256

log = get_logger(__name__)


def _quick_key(path: Path) -> str:
    size = path.stat().st_size
    hasher = hashlib.blake2b(digest_size=16)
    with path.open("rb") as fh:
        hasher.update(fh.read(64))
        if size > 192:
            fh.seek(size // 2)
            hasher.update(fh.read(64))
            fh.seek(max(0, size - 64))
            hasher.update(fh.read(64))
    return f"{size}:{hasher.hexdigest()}"


def _prefer_sort_key(path: Path) -> tuple[int, str]:
    """Prefer canonical `classes*.dex` filenames when deduplicating identical dumps."""
    name = path.name.lower()
    is_canonical = 0 if (name == "classes.dex" or name.startswith("classes")) else 1
    return (is_canonical, path.name)


def dedup_dex_files(dex_dir: Path) -> list[Path]:
    dex_files = sorted(dex_dir.glob("*.dex"))
    if len(dex_files) <= 1:
        return dex_files

    quick_groups: dict[str, list[Path]] = {}
    for p in dex_files:
        try:
            key = _quick_key(p)
        except OSError as exc:
            log.debug("dedup skipping unreadable file %s: %s", p, exc)
            continue
        quick_groups.setdefault(key, []).append(p)

    unique: list[Path] = []
    removed: list[Path] = []
    seen_hashes: set[str] = set()

    for group in quick_groups.values():
        if len(group) == 1:
            unique.append(group[0])
            continue

        for p in sorted(group, key=_prefer_sort_key):
            try:
                h = file_sha256(p)
            except OSError as exc:
                log.debug("dedup failed hashing %s: %s", p, exc)
                continue
            if h in seen_hashes:
                try:
                    p.unlink(missing_ok=True)
                    removed.append(p)
                    log.info("removed duplicate: %s", p.name)
                except OSError as exc:
                    log.warning("dedup could not remove duplicate %s: %s", p, exc)
                    unique.append(p)
            else:
                seen_hashes.add(h)
                unique.append(p)

    for p in removed:
        log.debug("dedup removed: %s", p.name)

    return sorted(unique)
