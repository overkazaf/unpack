"""Thread-safe StudioContext managing samples, bounded caches, artifacts, and persistence."""

from __future__ import annotations

import io
import os
import re
import shutil
import struct
import tempfile
import threading
import time
import uuid
import zipfile
from collections import OrderedDict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from unpack.cli.common import dex_natural_sort_key
from unpack.studio.jobs import DEFAULT_JOB_TTL_SECONDS, JobManager
from unpack.studio.schemas import (
    dir_fingerprint,
    file_sha256,
    get_logger,
    utc_now_iso,
)
from unpack.studio.security import (
    ALLOWED_UPLOAD_EXTS,
    APK_ARCHIVE_EXTS,
    discover_default_local_roots,
    is_safe_subpath,
    is_valid_apk_zip,
    is_valid_dex_header,
    resolve_allowed_local_path,
    safe_filename,
)
from unpack.studio.services.analysis import (
    DexBrowserSession,
    inspect_apk_rich,
    run_doctor_rich,
)

MAX_DEX_CACHE = 8
MAX_ARTIFACTS = 200
MAX_INSPECT_LOCKS = 128
DOCTOR_CACHE_TTL_SECONDS = 15.0

MAX_SINGLE_DEX_BYTES = 128 * 1024 * 1024
MAX_SPLIT_APK_BYTES = 512 * 1024 * 1024
MAX_TOTAL_EXTRACTED_DEX_BYTES = 2 * 1024 * 1024 * 1024

logger = get_logger("unpack.studio.context")


def _read_bounded_zip_entry(zf: zipfile.ZipFile, name: str, max_bytes: int = MAX_SINGLE_DEX_BYTES) -> bytes | None:
    """Read a ZIP entry safely via bounded streaming to defeat spoofed-header deflate zip-bombs."""
    chunks: list[bytes] = []
    total = 0
    with zf.open(name, "r") as fp:
        while True:
            chunk = fp.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                logger.warning("Rejected oversized ZIP entry %s (> %d bytes)", name, max_bytes)
                return None
            chunks.append(chunk)
    return b"".join(chunks)


def _split_apk_sort_key(member_name: str) -> tuple[int, str]:
    base = member_name.rsplit("/", 1)[-1].lower()
    if base in ("base.apk", "base-master.apk"):
        return (0, base)
    if base.startswith(("config.", "split_config.")):
        return (3, base)
    if base.startswith("split_"):
        return (2, base)
    return (1, base)


def _is_top_dex_entry(name: str) -> bool:
    return name.lower().endswith(".dex") and "/" not in name and "\\" not in name and "\x00" not in name


def _iter_apk_dex_headers(apk_path: Path) -> Iterator[tuple[str, bytes, int]]:
    """Yield ``(public_dex_name, header_bytes_0x70, uncompressed_size)`` in natural DEX order."""
    with zipfile.ZipFile(apk_path, "r") as zf:
        all_names = zf.namelist()
        top_dex = sorted((n for n in all_names if _is_top_dex_entry(n)), key=dex_natural_sort_key)
        if top_dex:
            for name in top_dex:
                info = zf.getinfo(name)
                with zf.open(name, "r") as fp:
                    head = fp.read(0x70)
                yield name, head, info.file_size
            return

        nested_apks = sorted(
            (
                n
                for n in all_names
                if n.lower().endswith(".apk")
                and not n.endswith("/")
                and "\x00" not in n
                and ".." not in n.replace("\\", "/").split("/")
            ),
            key=_split_apk_sort_key,
        )
        used_names: set[str] = set()
        for apk_member in nested_apks:
            raw_split = _read_bounded_zip_entry(zf, apk_member, max_bytes=MAX_SPLIT_APK_BYTES)
            if not raw_split:
                continue
            try:
                with zipfile.ZipFile(io.BytesIO(raw_split), "r") as inner_zf:
                    inner_dex = sorted(
                        (n for n in inner_zf.namelist() if _is_top_dex_entry(n)),
                        key=dex_natural_sort_key,
                    )
                    if not inner_dex:
                        continue
                    split_stem = re.sub(
                        r"[^A-Za-z0-9._-]+",
                        "_",
                        Path(apk_member.rsplit("/", 1)[-1]).stem,
                    ).strip("_") or "split"
                    for dname in inner_dex:
                        pub = dname if dname not in used_names else f"{split_stem}__{dname}"
                        used_names.add(pub)
                        info = inner_zf.getinfo(dname)
                        with inner_zf.open(dname, "r") as fp:
                            head = fp.read(0x70)
                        yield pub, head, info.file_size
            except zipfile.BadZipFile:
                continue


def _iter_apk_dex_blobs(
    apk_path: Path,
    *,
    wanted: set[str] | None = None,
) -> Iterator[tuple[str, bytes]]:
    """Stream ``(public_dex_name, raw_dex_bytes)`` one DEX at a time from an ``.apk``/``.apks``/``.xapk``."""
    total_read = 0
    with zipfile.ZipFile(apk_path, "r") as zf:
        all_names = zf.namelist()
        top_dex = sorted((n for n in all_names if _is_top_dex_entry(n)), key=dex_natural_sort_key)
        if top_dex:
            for name in top_dex:
                if wanted is not None and name not in wanted:
                    continue
                remaining = MAX_TOTAL_EXTRACTED_DEX_BYTES - total_read
                if remaining <= 0:
                    break
                payload = _read_bounded_zip_entry(zf, name, max_bytes=min(MAX_SINGLE_DEX_BYTES, remaining))
                if payload is None:
                    continue
                total_read += len(payload)
                yield name, payload
            return

        nested_apks = sorted(
            (
                n
                for n in all_names
                if n.lower().endswith(".apk")
                and not n.endswith("/")
                and "\x00" not in n
                and ".." not in n.replace("\\", "/").split("/")
            ),
            key=_split_apk_sort_key,
        )
        used_names: set[str] = set()
        for apk_member in nested_apks:
            raw_split = _read_bounded_zip_entry(zf, apk_member, max_bytes=MAX_SPLIT_APK_BYTES)
            if not raw_split:
                continue
            try:
                with zipfile.ZipFile(io.BytesIO(raw_split), "r") as inner_zf:
                    inner_dex = sorted(
                        (n for n in inner_zf.namelist() if _is_top_dex_entry(n)),
                        key=dex_natural_sort_key,
                    )
                    if not inner_dex:
                        continue
                    split_stem = re.sub(
                        r"[^A-Za-z0-9._-]+",
                        "_",
                        Path(apk_member.rsplit("/", 1)[-1]).stem,
                    ).strip("_") or "split"
                    for dname in inner_dex:
                        pub = dname if dname not in used_names else f"{split_stem}__{dname}"
                        used_names.add(pub)
                        if wanted is not None and pub not in wanted:
                            continue
                        remaining = MAX_TOTAL_EXTRACTED_DEX_BYTES - total_read
                        if remaining <= 0:
                            return
                        payload = _read_bounded_zip_entry(
                            inner_zf, dname, max_bytes=min(MAX_SINGLE_DEX_BYTES, remaining)
                        )
                        if payload is None:
                            continue
                        total_read += len(payload)
                        yield pub, payload
            except zipfile.BadZipFile:
                continue


def _count_apk_dex(apk_path: Path) -> int:
    try:
        return sum(1 for _ in _iter_apk_dex_headers(apk_path))
    except Exception:
        logger.debug("Failed to count DEX entries in %s", apk_path, exc_info=True)
        return 0


def _score_to_grade(score: int) -> str:
    if score <= 15:
        return "A"
    if score <= 35:
        return "B"
    if score <= 55:
        return "C"
    if score <= 75:
        return "D"
    return "F"


def _compute_sample_risk_profile(s: dict[str, Any]) -> dict[str, Any]:
    """Compute consistent fused audit risk plus distinct packer vs static posture scores (0..100)."""
    scan_res = s.get("scan_result") if isinstance(s.get("scan_result"), dict) else None
    insp_res = s.get("inspect_result") if isinstance(s.get("inspect_result"), dict) else None

    packer_score: int | None = None
    if scan_res is not None and isinstance(scan_res.get("risk_score"), (int, float)):
        packer_score = max(0, min(100, int(round(scan_res["risk_score"]))))
    elif insp_res is not None and isinstance(insp_res.get("packer_complexity_score"), (int, float)):
        packer_score = max(0, min(100, int(round(insp_res["packer_complexity_score"]))))

    static_score: int | None = None
    static_grade: str | None = None
    if insp_res is not None:
        raw_static = (
            insp_res.get("manifest_security_score")
            if isinstance(insp_res.get("manifest_security_score"), (int, float))
            else insp_res.get("risk_score")
        )
        if isinstance(raw_static, (int, float)):
            static_score = max(0, min(100, int(round(raw_static))))
        raw_grade = insp_res.get("manifest_security_grade") or insp_res.get("risk_grade")
        if raw_grade:
            static_grade = str(raw_grade)

    has_any = any(
        s.get(k) is not None
        for k in ("scan_result", "inspect_result", "vmp_result", "xref_result", "verify_results", "repair_diffs")
    )
    if not has_any:
        return {
            "risk_score": None,
            "risk_grade": None,
            "packer_risk_score": packer_score,
            "static_risk_score": static_score,
            "static_risk_grade": static_grade,
        }

    try:
        from unpack.core.reporter import Reporter

        audit = Reporter().build_audit_report(
            target=str(s.get("name") or "sample.apk"),
            scan=scan_res,
            inspect=insp_res,
            quality=s.get("quality_report"),
            verify_results=s.get("verify_results"),
            repair_results=s.get("repair_diffs"),
            vmp=s.get("vmp_result"),
            xref=s.get("xref_result"),
            lang="en",
        )
        fused_score = int(audit.risk_score)
        fused_grade = str(audit.grade)
        # If only scan has run so far (no inspect yet), keep risk_score aligned with scan's protection risk
        if insp_res is None and packer_score is not None and fused_score < packer_score:
            fused_score = packer_score
            fused_grade = _score_to_grade(fused_score)
    except Exception:
        candidates = [x for x in (packer_score, static_score) if x is not None]
        fused_score = max(candidates) if candidates else 0
        fused_grade = _score_to_grade(fused_score)

    return {
        "risk_score": fused_score,
        "risk_grade": fused_grade,
        "packer_risk_score": packer_score,
        "static_risk_score": static_score,
        "static_risk_grade": static_grade,
    }


def _dex_quick_meta(name: str, head: bytes, full_size: int | None = None) -> dict[str, Any]:
    sz = full_size if full_size is not None else len(head)
    magic = ""
    classes = methods = strings = 0
    valid_magic = False
    if len(head) >= 0x70 and head[:4] in (b"dex\n", b"cdex"):
        valid_magic = True
        magic = head[:7].decode("ascii", errors="replace").replace("\n", " ")
        strings = struct.unpack_from("<I", head, 56)[0]
        methods = struct.unpack_from("<I", head, 88)[0]
        classes = struct.unpack_from("<I", head, 96)[0]
    return {
        "name": name,
        "size_bytes": sz,
        "size_kb": round(sz / 1024, 1),
        "magic": magic,
        "valid_magic": valid_magic,
        "classes": classes,
        "methods": methods,
        "strings": strings,
    }


def _relative_display_path(p: Path, roots: list[Path]) -> str:
    for r in roots:
        try:
            rel = p.resolve().relative_to(r.resolve())
            return f"{r.name}/{rel.as_posix()}" if str(rel) != "." else r.name
        except ValueError:
            continue
    return p.name


def _is_valid_sample_target(path: Path, kind: str) -> bool:
    if kind == "dex_dir":
        return path.is_dir()
    if kind == "apk":
        return is_valid_apk_zip(path)
    if kind == "dex":
        return is_valid_dex_header(path)
    return False


class StudioContext:
    """Encapsulates all runtime state, bounded caches, and stores for one Studio app instance."""

    def __init__(
        self,
        *,
        local_roots: list[Path | str] | None = None,
        workspace_dir: Path | str | None = None,
        max_artifacts: int = MAX_ARTIFACTS,
        max_dex_cache: int = MAX_DEX_CACHE,
        max_inspect_locks: int = MAX_INSPECT_LOCKS,
        job_ttl_seconds: float = DEFAULT_JOB_TTL_SECONDS,
    ):
        from unpack.core.ai_engine import AIConfigStore
        from unpack.core.workspace_store import DEFAULT_WORKSPACE_ID, WorkspaceStore

        self.default_workspace_id = DEFAULT_WORKSPACE_ID
        self.started_mono = time.monotonic()
        self.started_at = utc_now_iso()

        self.allowed_local_roots: list[Path] = (
            [Path(r).resolve() for r in local_roots if Path(r).exists()]
            if local_roots is not None
            else discover_default_local_roots()
        )

        self.workspace_root = Path(tempfile.mkdtemp(prefix="unpack_studio_"))
        self.uploads_dir = self.workspace_root / "uploads"
        self.artifacts_dir = self.workspace_root / "artifacts"
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

        if workspace_dir is not None:
            ws_base = Path(workspace_dir).expanduser()
            self.ws_store = WorkspaceStore(base_dir=ws_base / "studio")
            self.ai_config_store = AIConfigStore(base_dir=ws_base)
        else:
            self.ws_store = WorkspaceStore()
            self.ai_config_store = AIConfigStore()
        self.ws_store.ensure_default_workspace()

        self.lock = threading.RLock()
        self._active_workspace_id: str = DEFAULT_WORKSPACE_ID
        self._max_artifacts = max(1, int(max_artifacts))
        self._max_dex_cache = max(1, int(max_dex_cache))
        self._max_inspect_locks = max(1, int(max_inspect_locks))

        self.samples: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.artifacts: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.inspect_locks: OrderedDict[str, threading.Lock] = OrderedDict()
        self.dex_sessions: OrderedDict[tuple[str, str], DexBrowserSession] = OrderedDict()
        self._doctor_cache: dict[str, Any] = {"ts": 0.0, "data": None}

        self.job_mgr = JobManager(on_finish=self.persist_job_run, job_ttl_seconds=job_ttl_seconds)
        self.restore_workspace_samples(DEFAULT_WORKSPACE_ID)

    # ── Lifecycle & Health ──

    def cleanup(self) -> None:
        try:
            self.job_mgr.shutdown()
        except Exception:
            logger.debug("Error shutting down JobManager", exc_info=True)
        try:
            self.ws_store.close()
        except Exception:
            logger.debug("Error closing WorkspaceStore", exc_info=True)
        shutil.rmtree(self.workspace_root, ignore_errors=True)

    def active_ws_id(self) -> str:
        with self.lock:
            return self._active_workspace_id

    def health_metrics(self) -> dict[str, Any]:
        with self.lock:
            sample_count = len(self.samples)
            artifact_count = len(self.artifacts)
            dex_cache_count = len(self.dex_sessions)
        job_stats = self.job_mgr.stats()
        ws_ok = True
        try:
            ws_count = len(self.ws_store.list_workspaces())
        except Exception:
            logger.debug("Failed to count workspaces for health endpoint", exc_info=True)
            ws_count = 1
            ws_ok = False
        try:
            ai_configured = bool(self.ai_config_store.load().configured)
        except Exception:
            logger.debug("Failed to inspect AI config for health endpoint", exc_info=True)
            ai_configured = False
        uploads_ok = self.uploads_dir.is_dir() and os.access(self.uploads_dir, os.W_OK)
        return {
            "uptime_seconds": round(time.monotonic() - self.started_mono, 2),
            "started_at": self.started_at,
            "sample_count": sample_count,
            "artifact_count": artifact_count,
            "dex_cache_count": dex_cache_count,
            "workspace_count": ws_count,
            "active_workspace_id": self.active_ws_id(),
            "active_jobs": job_stats["active_jobs"],
            "total_jobs": job_stats["total_jobs"],
            "completed_jobs": job_stats["completed_jobs"],
            "failed_jobs": job_stats["failed_jobs"],
            "cancelled_jobs": job_stats["cancelled_jobs"],
            "sse_subscribers": job_stats["sse_subscribers"],
            "readiness": {
                "ready": bool(ws_ok and uploads_ok),
                "workspace_db": ws_ok,
                "uploads_writable": uploads_ok,
            },
            "capabilities": {
                "ai_configured": ai_configured,
                "offline_ai_copilot": True,
                "local_library_enabled": bool(self.allowed_local_roots),
                "sse_streaming": True,
                "persistent_workspaces": True,
            },
        }

    # ── Persistence & Auto-Relocation ──

    def persist_sample(self, record: dict[str, Any], ws_id: str | None = None) -> None:
        """Persist sample snapshot and analysis results into WorkspaceStore."""
        target_ws = ws_id or record.get("workspace_id") or self.active_ws_id()
        try:
            path_obj = record.get("path")
            src_path = str(path_obj) if path_obj else str(record.get("source_path") or "")
            saved = self.ws_store.save_sample(
                target_ws,
                {
                    "sample_id": record["id"],
                    "filename": record["name"],
                    "sha256": record.get("sha256", ""),
                    "kind": record.get("kind", "apk"),
                    "size_bytes": int(record.get("size_bytes") or 0),
                    "source_path": src_path,
                    "scan_result": record.get("scan_result"),
                    "inspect_result": record.get("inspect_result"),
                    "vmp_result": record.get("vmp_result"),
                    "xref_result": record.get("xref_result"),
                    "repair_result": record.get("repair_diffs"),
                    "notes": record.get("notes", ""),
                    "bookmarks": record.get("bookmarks", []),
                    "ai_analyses": record.get("ai_analyses", []),
                },
            )
            with self.lock:
                record["workspace_id"] = saved["workspace_id"]
                record["updated_at"] = saved["updated_at"]
        except Exception:
            logger.debug("Failed to persist sample %s", record.get("id"), exc_info=True)

    def persist_job_run(self, job_snap: dict[str, Any]) -> None:
        ws_id = job_snap.get("workspace_id") or self.active_ws_id()
        try:
            stages = job_snap.get("stages") or []
            done_cnt = sum(1 for st in stages if st.get("status") == "done")
            summary = (
                f"{job_snap.get('mode', 'pipeline')} · {done_cnt}/{len(stages)} stages"
                if stages
                else f"{job_snap.get('phase', '')}"
            )
            self.ws_store.save_pipeline_run(
                ws_id,
                {
                    "id": job_snap["id"],
                    "sample_id": job_snap.get("sample_id") or job_snap.get("apk_hash"),
                    "name": f"{job_snap.get('mode', 'pipeline')}:{job_snap.get('apk', '')}",
                    "stage": job_snap.get("phase", ""),
                    "status": job_snap.get("status", "done"),
                    "started_at": job_snap.get("created_at", ""),
                    "finished_at": job_snap.get("finished_at") or utc_now_iso(),
                    "duration_ms": int(job_snap.get("duration_ms") or 0),
                    "summary": summary,
                    "error": job_snap.get("error") or "",
                    "stages": stages,
                    "payload": {
                        "apk": job_snap.get("apk"),
                        "mode": job_snap.get("mode"),
                        "phases": job_snap.get("phases", {}),
                    },
                },
            )
            sid = job_snap.get("sample_id") or job_snap.get("apk_hash")
            if sid:
                rec = self.get_sample(str(sid))
                if rec is not None:
                    self.persist_sample(rec, ws_id=ws_id)
        except Exception:
            logger.debug("Failed to persist job run %s", job_snap.get("id"), exc_info=True)

    def restore_workspace_samples(self, ws_id: str) -> list[dict[str, Any]]:
        """Load persisted samples for ``ws_id`` into the active vault (sandboxed + SHA-256 auto-relocation)."""
        persisted = self.ws_store.list_samples(workspace_id=ws_id)
        sandbox_roots = [*self.allowed_local_roots, self.workspace_root]
        with self.lock:
            self._active_workspace_id = ws_id
            self.samples.clear()
            self.dex_sessions.clear()
            for item in reversed(persisted):
                sid = str(item["sample_id"])
                raw_src = str(item.get("source_path") or "").strip()
                kind = str(item.get("kind") or "apk")
                p_obj: Path | None = None
                file_ok = False
                if raw_src:
                    allowed_cand = resolve_allowed_local_path(raw_src, sandbox_roots)
                    if allowed_cand is not None and _is_valid_sample_target(allowed_cand, kind):
                        p_obj = allowed_cand
                        file_ok = True

                # Auto-relocate local-library samples when workspace/repo directory was moved
                if not file_ok and self.allowed_local_roots:
                    target_name = safe_filename(
                        Path(raw_src).name if raw_src else str(item.get("filename") or ""),
                        "",
                    )
                    expected_sha = str(item.get("sha256") or "")
                    if target_name:
                        for root in self.allowed_local_roots:
                            relocated = resolve_allowed_local_path(str(root / target_name), self.allowed_local_roots)
                            if relocated is None or not _is_valid_sample_target(relocated, kind):
                                continue
                            if kind == "dex_dir":
                                p_obj = relocated
                                raw_src = str(p_obj)
                                file_ok = True
                                break
                            if kind in {"apk", "dex"} and (
                                not expected_sha or file_sha256(relocated) == expected_sha
                            ):
                                p_obj = relocated
                                raw_src = str(p_obj)
                                file_ok = True
                                break

                dex_cnt = 0
                if file_ok and p_obj is not None:
                    if kind == "dex":
                        dex_cnt = 1
                    elif kind == "dex_dir":
                        dex_cnt = len(
                            [p for p in p_obj.glob("*.dex") if p.is_file() and is_safe_subpath(p, p_obj)]
                        )
                    elif kind == "apk":
                        dex_cnt = _count_apk_dex(p_obj)
                elif item.get("inspect_result") and isinstance(item["inspect_result"], dict):
                    dex_cnt = len(item["inspect_result"].get("dex_files") or [])

                safe_sid = safe_filename(sid, uuid.uuid4().hex[:16])
                work_dir = self.uploads_dir / f"restored_{safe_sid}"
                work_dir.mkdir(parents=True, exist_ok=True)
                repair_diffs = item.get("repair_result")
                verify_res = None
                if isinstance(repair_diffs, list):
                    verify_res = [
                        d["after"] for d in repair_diffs if isinstance(d, dict) and d.get("after")
                    ] or None
                ai_list = self.ws_store.list_ai_analyses(workspace_id=ws_id, sample_id=sid, limit=50)
                if not ai_list and item.get("ai_analyses"):
                    ai_list = list(item["ai_analyses"])

                self.samples[sid] = {
                    "id": sid,
                    "workspace_id": ws_id,
                    "name": item["filename"],
                    "kind": kind,
                    "source": "local" if file_ok else "saved",
                    "path": p_obj,
                    "source_path": raw_src if file_ok else "",
                    "file_available": file_ok,
                    "work_dir": work_dir,
                    "display_path": (
                        _relative_display_path(p_obj, self.allowed_local_roots)
                        if (file_ok and p_obj is not None)
                        else f"saved://{item['filename']}"
                    ),
                    "size_bytes": int(item.get("size_bytes") or 0),
                    "sha256": item.get("sha256") or "",
                    "created_at": item.get("created_at") or utc_now_iso(),
                    "updated_at": item.get("updated_at") or utc_now_iso(),
                    "dex_count": dex_cnt,
                    "scan_result": item.get("scan_result"),
                    "inspect_result": item.get("inspect_result"),
                    "vmp_result": item.get("vmp_result"),
                    "xref_result": item.get("xref_result"),
                    "verify_results": verify_res,
                    "repair_diffs": repair_diffs if isinstance(repair_diffs, list) else None,
                    "quality_report": None,
                    "last_job_id": None,
                    "artifacts": [],
                    "notes": item.get("notes") or "",
                    "bookmarks": list(item.get("bookmarks") or []),
                    "ai_analyses": ai_list,
                }
            return [self.public_sample(s) for s in reversed(self.samples.values())]

    # ── Doctor Cache ──

    def get_doctor_cached(self, *, check_devices: bool = True, force_refresh: bool = False) -> dict[str, Any]:
        if not check_devices:
            return run_doctor_rich(check_devices=False)
        now = time.monotonic()
        with self.lock:
            if (
                not force_refresh
                and self._doctor_cache["data"] is not None
                and (now - self._doctor_cache["ts"]) < DOCTOR_CACHE_TTL_SECONDS
            ):
                return self._doctor_cache["data"]
        fresh = run_doctor_rich(check_devices=True)
        with self.lock:
            self._doctor_cache["data"] = fresh
            self._doctor_cache["ts"] = time.monotonic()
        return fresh

    # ── Bounded Artifact Registry ──

    def register_artifact(
        self,
        path: Path,
        name: str,
        kind: str,
        mimetype: str = "application/octet-stream",
    ) -> dict[str, Any]:
        token = uuid.uuid4().hex[:16]
        size = path.stat().st_size if path.exists() else 0
        meta = {
            "token": token,
            "path": path,
            "name": safe_filename(name, "artifact.bin"),
            "kind": kind,
            "size_bytes": size,
            "mimetype": mimetype,
            "created_at": utc_now_iso(),
        }
        with self.lock:
            self.artifacts[token] = meta
            while len(self.artifacts) > self._max_artifacts:
                _, evicted = self.artifacts.popitem(last=False)
                logger.debug("Evicted oldest artifact %s (%s)", evicted["token"], evicted["name"])
        return {
            "token": token,
            "name": meta["name"],
            "kind": kind,
            "size_bytes": size,
            "download_url": f"/api/v1/artifacts/{token}/download",
        }

    def get_artifact(self, token: str) -> dict[str, Any] | None:
        with self.lock:
            meta = self.artifacts.get(token)
            if meta is not None:
                self.artifacts.move_to_end(token)
            return meta

    # ── Sample Vault Helpers ──

    @staticmethod
    def sample_file_exists(sample: dict[str, Any]) -> bool:
        p = sample.get("path")
        return bool(p is not None and Path(p).exists())

    def get_sample(self, sample_id: str) -> dict[str, Any] | None:
        with self.lock:
            return self.samples.get(sample_id)

    def public_sample(self, s: dict[str, Any], include_details: bool = False) -> dict[str, Any]:
        file_ok = self.sample_file_exists(s)
        ai_list = s.get("ai_analyses") or []
        scan_res = s.get("scan_result") or {}
        insp_res = s.get("inspect_result") or {}
        risk_profile = _compute_sample_risk_profile(s)
        out: dict[str, Any] = {
            "id": s["id"],
            "workspace_id": s.get("workspace_id") or self.active_ws_id(),
            "name": s["name"],
            "kind": s["kind"],
            "source": s["source"],
            "file_available": file_ok,
            "display_path": s["display_path"],
            "size_bytes": s["size_bytes"],
            "size_mb": round(s["size_bytes"] / (1024 * 1024), 2),
            "sha256": s["sha256"],
            "created_at": s["created_at"],
            "updated_at": s.get("updated_at") or s["created_at"],
            "dex_count": s.get("dex_count", 0),
            "packer": scan_res.get("packer_name"),
            "protection_level": scan_res.get("protection_level"),
            "confidence_tier": scan_res.get("confidence_tier"),
            "anti_frida_risk": scan_res.get("anti_frida_risk"),
            "detected_frameworks": list(scan_res.get("detected_frameworks") or insp_res.get("frameworks") or []),
            "native_obfuscators": list(scan_res.get("native_obfuscators") or []),
            "risk_score": risk_profile["risk_score"],
            "risk_grade": risk_profile["risk_grade"],
            "packer_risk_score": risk_profile["packer_risk_score"],
            "static_risk_score": risk_profile["static_risk_score"],
            "static_risk_grade": risk_profile["static_risk_grade"],
            "last_job_id": s.get("last_job_id"),
            "has_scan": s.get("scan_result") is not None,
            "has_inspect": s.get("inspect_result") is not None,
            "has_vmp": s.get("vmp_result") is not None,
            "has_xref": s.get("xref_result") is not None,
            "has_repair": bool(s.get("repair_diffs")),
            "notes": s.get("notes") or "",
            "bookmarks_count": len(s.get("bookmarks") or []),
            "ai_analyses_count": len(ai_list),
        }
        if include_details:
            out["scan_result"] = s.get("scan_result")
            out["inspect_result"] = s.get("inspect_result")
            out["vmp_result"] = s.get("vmp_result")
            out["xref_result"] = s.get("xref_result")
            out["verify_results"] = s.get("verify_results")
            out["repair_diffs"] = s.get("repair_diffs")
            out["artifacts"] = s.get("artifacts", [])
            out["bookmarks"] = list(s.get("bookmarks") or [])
            out["ai_analyses"] = list(ai_list)
        return out

    def save_uploaded_file(self, file_storage) -> dict[str, Any]:
        raw_name = file_storage.filename or ""
        safe_name = safe_filename(raw_name, "")
        ext = Path(safe_name).suffix.lower()
        if not safe_name or ext not in ALLOWED_UPLOAD_EXTS:
            raise ValueError("Only .apk, .apks, .xapk, and .dex files are supported")

        tmp_dir = self.uploads_dir / uuid.uuid4().hex[:10]
        tmp_dir.mkdir(parents=True, exist_ok=True)
        dest = tmp_dir / safe_name
        file_storage.save(str(dest))

        is_apk_ext = ext in APK_ARCHIVE_EXTS
        if is_apk_ext and not is_valid_apk_zip(dest):
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise ValueError(f"'{safe_name}' is not a valid APK or split-APK archive")
        if ext == ".dex" and not is_valid_dex_header(dest):
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise ValueError(f"'{safe_name}' does not have a valid DEX/CDEX header")

        sha = file_sha256(dest)
        sid = sha[:16]
        with self.lock:
            if sid in self.samples:
                existing = self.samples[sid]
                if not self.sample_file_exists(existing):
                    existing["path"] = dest
                    existing["source_path"] = str(dest)
                    existing["source"] = "upload"
                    existing["work_dir"] = tmp_dir
                    existing["file_available"] = True
                    existing["display_path"] = f"upload://{safe_name}"
                else:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                return existing

            dex_count = 1 if ext == ".dex" else _count_apk_dex(dest)
            record = {
                "id": sid,
                "workspace_id": self.active_ws_id(),
                "name": safe_name,
                "kind": "apk" if is_apk_ext else "dex",
                "source": "upload",
                "path": dest,
                "source_path": str(dest),
                "file_available": True,
                "work_dir": tmp_dir,
                "display_path": f"upload://{safe_name}",
                "size_bytes": dest.stat().st_size,
                "sha256": sha,
                "created_at": utc_now_iso(),
                "updated_at": utc_now_iso(),
                "dex_count": dex_count,
                "scan_result": None,
                "inspect_result": None,
                "vmp_result": None,
                "xref_result": None,
                "verify_results": None,
                "repair_diffs": None,
                "quality_report": None,
                "last_job_id": None,
                "artifacts": [],
                "notes": "",
                "bookmarks": [],
                "ai_analyses": [],
            }
            self.samples[sid] = record
        self.persist_sample(record)
        return record

    def import_local_sample(self, resolved: Path) -> dict[str, Any]:
        if resolved.is_dir():
            sha, total_size, dex_count = dir_fingerprint(resolved)
            if dex_count == 0:
                raise ValueError(f"Directory '{resolved.name}' contains no .dex files")
            kind = "dex_dir"
            name = resolved.name
        else:
            ext = resolved.suffix.lower()
            if ext not in ALLOWED_UPLOAD_EXTS:
                raise ValueError("Local sample must be an .apk, .apks, .xapk, .dex, or DEX directory")
            is_apk_ext = ext in APK_ARCHIVE_EXTS
            if is_apk_ext and not is_valid_apk_zip(resolved):
                raise ValueError(f"'{resolved.name}' is not a valid APK or split-APK archive")
            if ext == ".dex" and not is_valid_dex_header(resolved):
                raise ValueError(f"'{resolved.name}' does not have a valid DEX/CDEX header")
            sha = file_sha256(resolved)
            total_size = resolved.stat().st_size
            kind = "apk" if is_apk_ext else "dex"
            dex_count = 1 if kind == "dex" else _count_apk_dex(resolved)
            name = resolved.name

        sid = sha[:16]
        with self.lock:
            if sid in self.samples:
                existing = self.samples[sid]
                if not self.sample_file_exists(existing):
                    existing["path"] = resolved
                    existing["source_path"] = str(resolved)
                    existing["source"] = "local"
                    existing["file_available"] = True
                    existing["display_path"] = _relative_display_path(resolved, self.allowed_local_roots)
                return existing

            work_dir = self.uploads_dir / f"local_{sid}"
            work_dir.mkdir(parents=True, exist_ok=True)
            rel_display = _relative_display_path(resolved, self.allowed_local_roots)
            record = {
                "id": sid,
                "workspace_id": self.active_ws_id(),
                "name": name,
                "kind": kind,
                "source": "local",
                "path": resolved,
                "source_path": str(resolved),
                "file_available": True,
                "work_dir": work_dir,
                "display_path": rel_display,
                "size_bytes": total_size,
                "sha256": sha,
                "created_at": utc_now_iso(),
                "updated_at": utc_now_iso(),
                "dex_count": dex_count,
                "scan_result": None,
                "inspect_result": None,
                "vmp_result": None,
                "xref_result": None,
                "verify_results": None,
                "repair_diffs": None,
                "quality_report": None,
                "last_job_id": None,
                "artifacts": [],
                "notes": "",
                "bookmarks": [],
                "ai_analyses": [],
            }
            self.samples[sid] = record
        self.persist_sample(record)
        return record

    def delete_sample(self, sample_id: str) -> dict[str, Any] | None:
        with self.lock:
            sample = self.samples.pop(sample_id, None)
            if sample is None:
                return None
            for k in [k for k in self.dex_sessions if k[0] == sample_id]:
                self.dex_sessions.pop(k, None)
            self.inspect_locks.pop(sample_id, None)
        try:
            self.ws_store.delete_sample(sample_id)
        except Exception:
            logger.debug("Failed to delete persisted sample %s", sample_id, exc_info=True)
        if sample["source"] == "upload" and sample.get("work_dir"):
            shutil.rmtree(sample["work_dir"], ignore_errors=True)
        return sample

    # ── Single-Flight Inspect & DEX Access ──

    def _get_inspect_lock(self, sample_id: str) -> threading.Lock:
        with self.lock:
            if sample_id in self.inspect_locks:
                self.inspect_locks.move_to_end(sample_id)
                return self.inspect_locks[sample_id]
            slock = threading.Lock()
            self.inspect_locks[sample_id] = slock
            while len(self.inspect_locks) > self._max_inspect_locks:
                self.inspect_locks.popitem(last=False)
            return slock

    def ensure_apk_inspect(self, sample: dict[str, Any], force: bool = False) -> dict[str, Any]:
        slock = self._get_inspect_lock(sample["id"])
        with slock:
            if sample["inspect_result"] is None or force:
                if not self.sample_file_exists(sample):
                    return sample.get("inspect_result") or {
                        "file": sample["name"],
                        "sha256": sample["sha256"],
                        "size_bytes": sample["size_bytes"],
                        "manifest": {},
                        "signing": {},
                        "permissions": [],
                        "components": {"activities": [], "services": [], "receivers": [], "providers": []},
                        "native_libs": [],
                        "dex_files": [],
                        "findings": [],
                        "risk_score": 0,
                        "risk_grade": "A",
                        "warnings": ["Original APK file not on disk; showing saved snapshot."],
                    }
                insp = inspect_apk_rich(sample["path"], scan_result=sample.get("scan_result"))
                with self.lock:
                    sample["inspect_result"] = insp
                self.persist_sample(sample)
            return sample["inspect_result"]

    def list_sample_dex_entries(self, sample: dict[str, Any]) -> list[dict[str, Any]]:
        path: Path | None = sample.get("path")
        if path is None or not path.exists():
            insp = sample.get("inspect_result") or {}
            saved_dex = list(insp.get("dex_files") or [])
            return sorted(saved_dex, key=lambda entry: dex_natural_sort_key(str(entry.get("name") or "")))
        kind = sample["kind"]
        entries: list[dict[str, Any]] = []

        if kind == "dex":
            with open(path, "rb") as fp:
                head = fp.read(0x70)
            entries.append(_dex_quick_meta(path.name, head, full_size=path.stat().st_size))
        elif kind == "dex_dir":
            dex_paths = sorted(
                (p for p in path.glob("*.dex") if p.is_file() and is_safe_subpath(p, path)),
                key=lambda p: dex_natural_sort_key(p.name),
            )
            for p in dex_paths:
                with open(p, "rb") as fp:
                    head = fp.read(0x70)
                entries.append(_dex_quick_meta(p.name, head, full_size=p.stat().st_size))
        elif kind == "apk":
            for name, head, full_sz in _iter_apk_dex_headers(path):
                entries.append(_dex_quick_meta(name, head, full_size=full_sz))
        return entries

    def iter_sample_dex_blobs(
        self,
        sample: dict[str, Any],
        *,
        dex_names: list[str] | None = None,
    ) -> Iterator[tuple[str, bytes]]:
        """Stream ``(dex_name, raw_bytes)`` one DEX at a time in natural order (``O(1-DEX)`` peak RAM)."""
        path: Path | None = sample.get("path")
        if path is None or not path.exists():
            return
        wanted: set[str] | None = None
        if dex_names:
            wanted = {
                s
                for d in dex_names
                if d and (s := safe_filename(d, "")) and s == d
            }
            if not wanted:
                return

        kind = sample["kind"]
        if kind == "dex":
            if (wanted is None or path.name in wanted) and path.stat().st_size <= MAX_SINGLE_DEX_BYTES:
                yield path.name, path.read_bytes()
            return

        if kind == "dex_dir":
            total_read = 0
            dex_paths = sorted(
                (p for p in path.glob("*.dex") if p.is_file() and is_safe_subpath(p, path)),
                key=lambda p: dex_natural_sort_key(p.name),
            )
            for p in dex_paths:
                if wanted is not None and p.name not in wanted:
                    continue
                sz = p.stat().st_size
                if sz > MAX_SINGLE_DEX_BYTES or total_read + sz > MAX_TOTAL_EXTRACTED_DEX_BYTES:
                    continue
                blob = p.read_bytes()
                total_read += len(blob)
                yield p.name, blob
            return

        if kind == "apk":
            yield from _iter_apk_dex_blobs(path, wanted=wanted)

    def read_sample_dex_bytes(self, sample: dict[str, Any], dex_name: str) -> bytes | None:
        safe = safe_filename(dex_name, "")
        if not safe or safe != dex_name:
            return None
        for _, payload in self.iter_sample_dex_blobs(sample, dex_names=[safe]):
            return payload
        return None

    def get_dex_browser(self, sample: dict[str, Any], dex_name: str) -> DexBrowserSession | None:
        key = (sample["id"], dex_name)
        with self.lock:
            if key in self.dex_sessions:
                self.dex_sessions.move_to_end(key)
                return self.dex_sessions[key]

        raw = self.read_sample_dex_bytes(sample, dex_name)
        if raw is None:
            return None
        session = DexBrowserSession(raw, dex_name)
        with self.lock:
            self.dex_sessions[key] = session
            while len(self.dex_sessions) > self._max_dex_cache:
                self.dex_sessions.popitem(last=False)
        return session

    def extract_sample_dex_files(
        self,
        sample: dict[str, Any],
        target_dir: Path,
        dex_names: list[str] | None = None,
    ) -> list[Path]:
        """Materialize selected or all DEX files of ``sample`` into ``target_dir`` in natural DEX order."""
        target_dir.mkdir(parents=True, exist_ok=True)
        out: list[Path] = []
        for name, payload in self.iter_sample_dex_blobs(sample, dex_names=dex_names):
            dst = target_dir / safe_filename(name, "classes.dex")
            dst.write_bytes(payload)
            out.append(dst)
        return out
