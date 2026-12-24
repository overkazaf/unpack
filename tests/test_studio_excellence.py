"""End-to-end commercial excellence, adversarial security, concurrency/TTL, XSS, and i18n parity tests for UNPACK Studio."""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import struct
import subprocess
import threading
import time
import zipfile
import zlib
from pathlib import Path

import pytest

flask = pytest.importorskip("flask")

import unpack  # noqa: E402
from unpack.studio.jobs import JobManager  # noqa: E402
from unpack.studio.security import safe_content_disposition, safe_filename  # noqa: E402
from unpack.web import create_app  # noqa: E402

# ---------------------------------------------------------------------------
# Rich Synthetic DEX & APK Fixture Builders (with URL, Secret, Anti-Analysis & Reflection)
# ---------------------------------------------------------------------------


def _uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_rich_dex(
    *,
    class_desc: str = "Lcom/example/Vault;",
    method_name: str = "probe",
    url_lit: str = "https://c2.example.org/beacon",
    secret_lit: str = "AKIAIOSFODNN7EXAMPLE",
    anti_lit: str = "/system/bin/su",
    ip_lit: str = "10.20.30.40",
    corrupt_checksum: bool = False,
) -> bytes:
    """Build a valid DEX 035 with multiple categorized IOC literals and instructions."""
    strings = sorted(
        {
            class_desc,
            "Ljava/lang/Object;",
            "V",
            method_name,
            url_lit,
            secret_lit,
            anti_lit,
            ip_lit,
        }
    )
    str_idx = {s: i for i, s in enumerate(strings)}
    types = [class_desc, "Ljava/lang/Object;", "V"]
    type_idx = {t: i for i, t in enumerate(types)}

    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + len(strings) * 4
    proto_ids_off = type_ids_off + len(types) * 4
    method_ids_off = proto_ids_off + 12
    class_defs_off = method_ids_off + 8
    data_off = class_defs_off + 32

    buf = bytearray(data_off)
    string_data_offs: list[int] = []
    for s in strings:
        string_data_offs.append(len(buf))
        raw = s.encode("utf-8")
        buf.extend(_uleb128(len(s)))
        buf.extend(raw)
        buf.append(0)

    while len(buf) % 4 != 0:
        buf.append(0)

    # Code item: 4x const-string v0, <lit> + return-void
    code_off = len(buf)
    insns = bytearray()
    for lit in (url_lit, secret_lit, anti_lit, ip_lit):
        insns.extend(struct.pack("<BBH", 0x1A, 0x00, str_idx[lit]))
    insns.extend(struct.pack("<BB", 0x0E, 0x00))
    insns_size = len(insns) // 2
    buf.extend(struct.pack("<HHHHII", 1, 0, 0, 0, 0, insns_size))
    buf.extend(insns)

    class_data_off = len(buf)
    buf.extend(_uleb128(0))
    buf.extend(_uleb128(0))
    buf.extend(_uleb128(1))
    buf.extend(_uleb128(0))
    buf.extend(_uleb128(0))
    buf.extend(_uleb128(0x0009))
    buf.extend(_uleb128(code_off))

    for i, off in enumerate(string_data_offs):
        struct.pack_into("<I", buf, string_ids_off + i * 4, off)
    for i, t in enumerate(types):
        struct.pack_into("<I", buf, type_ids_off + i * 4, str_idx[t])
    struct.pack_into("<III", buf, proto_ids_off, str_idx["V"], type_idx["V"], 0)
    struct.pack_into("<HHI", buf, method_ids_off, type_idx[class_desc], 0, str_idx[method_name])
    struct.pack_into(
        "<IIIIIIII",
        buf,
        class_defs_off,
        type_idx[class_desc],
        0x0001,
        type_idx["Ljava/lang/Object;"],
        0,
        0xFFFFFFFF,
        0,
        class_data_off,
        0,
    )

    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 32, len(buf))
    struct.pack_into("<I", buf, 36, header_size)
    struct.pack_into("<I", buf, 40, 0x12345678)
    struct.pack_into("<I", buf, 56, len(strings))
    struct.pack_into("<I", buf, 60, string_ids_off)
    struct.pack_into("<I", buf, 64, len(types))
    struct.pack_into("<I", buf, 68, type_ids_off)
    struct.pack_into("<I", buf, 72, 1)
    struct.pack_into("<I", buf, 76, proto_ids_off)
    struct.pack_into("<I", buf, 88, 1)
    struct.pack_into("<I", buf, 92, method_ids_off)
    struct.pack_into("<I", buf, 96, 1)
    struct.pack_into("<I", buf, 100, class_defs_off)
    struct.pack_into("<I", buf, 104, len(buf) - data_off)
    struct.pack_into("<I", buf, 108, data_off)

    buf[12:32] = hashlib.sha1(bytes(buf[32:])).digest()
    checksum = zlib.adler32(bytes(buf[12:])) & 0xFFFFFFFF
    if corrupt_checksum:
        checksum ^= 0xCAFEBABE
    struct.pack_into("<I", buf, 8, checksum)
    return bytes(buf)


def _build_rich_apk(*, dex_bytes: bytes | None = None) -> bytes:
    dex = dex_bytes or _build_rich_dex()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        zf.writestr("classes.dex", dex)
        elf_hdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 3, 183) + b"\x00" * 44
        zf.writestr("lib/arm64-v8a/libjiagu_a64.so", elf_hdr)
        zf.writestr("assets/.appkey", b"demo-key")
    return out.getvalue()


# ---------------------------------------------------------------------------
# 1. Adversarial Security: Workspace Import Sandbox, Symlink Escapes & Headers
# ---------------------------------------------------------------------------


def test_workspace_import_blocks_arbitrary_host_source_path(tmp_path):
    """Importing an untrusted workspace JSON must NEVER mount files outside allowlisted local roots."""
    allowed_dir = tmp_path / "allowed_apks"
    allowed_dir.mkdir()

    outside_apk = tmp_path / "outside_secret.apk"
    outside_apk.write_bytes(_build_rich_apk())

    app = create_app(local_roots=[allowed_dir], workspace_dir=tmp_path / "ws_home")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            malicious_bundle = {
                "schema_version": 1,
                "workspace": {"name": "Untrusted Import", "description": "Attacker bundle"},
                "samples": [
                    {
                        "sample_id": "deadbeefcafe0001",
                        "filename": "outside_secret.apk",
                        "sha256": hashlib.sha256(outside_apk.read_bytes()).hexdigest(),
                        "kind": "apk",
                        "size_bytes": outside_apk.stat().st_size,
                        "source_path": str(outside_apk),
                    }
                ],
                "pipeline_runs": [],
                "ai_analyses": [],
            }
            imp = client.post("/api/v1/workspaces/import", json={"bundle": malicious_bundle})
            assert imp.status_code == 201
            ws_id = imp.get_json()["workspace"]["id"]

            act = client.post(f"/api/v1/workspaces/{ws_id}/activate")
            assert act.status_code == 200
            samples = act.get_json()["samples"]
            assert len(samples) == 1
            assert samples[0]["file_available"] is False
            imported_sid = samples[0]["id"]

            # Attempting to scan or read DEX bytes from the unmounted outside path is blocked
            r_scan = client.post(f"/api/v1/samples/{imported_sid}/scan")
            assert r_scan.status_code == 400
            assert r_scan.get_json()["code"] == "FILE_UNAVAILABLE"

            r_dex = client.get(f"/api/v1/samples/{imported_sid}/dex/classes.dex/classes")
            assert r_dex.status_code == 404
    finally:
        app.config["UNPACK_CLEANUP"]()


def test_symlink_escape_blocked_in_local_library_and_dex_dir(tmp_path):
    """Symlinks inside local_roots or inside a dex_dir pointing outside must be ignored and blocked."""
    allowed_dir = tmp_path / "allowed"
    dex_dump = allowed_dir / "dump_dir"
    dex_dump.mkdir(parents=True)
    (dex_dump / "classes.dex").write_bytes(_build_rich_dex())

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_apk = outside_dir / "secret.apk"
    outside_apk.write_bytes(_build_rich_apk())
    outside_dex = outside_dir / "secret.dex"
    outside_dex.write_bytes(_build_rich_dex(url_lit="https://leaked-outside.invalid/pwn"))

    # Create top-level symlink and nested dex_dir symlink pointing outside allowed_dir
    top_link = allowed_dir / "linked_secret.apk"
    nested_link = dex_dump / "classes2.dex"
    try:
        top_link.symlink_to(outside_apk)
        nested_link.symlink_to(outside_dex)
    except OSError:
        pytest.skip("Symlinks unsupported on this filesystem")

    app = create_app(local_roots=[allowed_dir], workspace_dir=tmp_path / "ws_home")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            lib = client.get("/api/v1/local-library").get_json()["items"]
            names = {item["name"] for item in lib}
            assert "linked_secret.apk" not in names
            dump_entry = next(item for item in lib if item["name"] == "dump_dir")
            assert dump_entry["dex_count"] == 1

            # Direct import of symlink pointing outside returns 403 FORBIDDEN_PATH
            r_forb = client.post("/api/v1/samples/import-local", json={"path": str(top_link)})
            assert r_forb.status_code == 403
            assert r_forb.get_json()["code"] == "FORBIDDEN_PATH"

            # Importing dump_dir only exposes the legitimate classes.dex, never classes2.dex symlink
            sid = client.post(
                "/api/v1/samples/import-local",
                json={"path": str(dex_dump)},
            ).get_json()["sample"]["id"]

            dex_files = client.get(f"/api/v1/samples/{sid}/dex").get_json()["dex_files"]
            assert [d["name"] for d in dex_files] == ["classes.dex"]

            r_escape = client.get(f"/api/v1/samples/{sid}/dex/classes2.dex/strings")
            assert r_escape.status_code == 404
    finally:
        app.config["UNPACK_CLEANUP"]()


def test_header_injection_sanitization_and_magic_byte_guards(tmp_path):
    # Content-Disposition header helper strips CR/LF, quotes, control chars, and traversal
    hdr = safe_content_disposition('../../evil"\r\nX-Injected: pwned.apk', "fallback.apk")
    assert "\r" not in hdr and "\n" not in hdr
    assert "X-Injected" not in hdr
    assert ".." not in hdr
    assert hdr.startswith('attachment; filename="')
    assert safe_filename("\x00bad", "def.bin") == "def.bin"

    local_dir = tmp_path / "local"
    local_dir.mkdir()
    fake_apk = local_dir / "corrupt.apk"
    fake_apk.write_bytes(b"NOT_A_VALID_ZIP_ARCHIVE")
    fake_dex = local_dir / "corrupt.dex"
    fake_dex.write_bytes(b"NOT_A_DEX_HEADER")

    app = create_app(local_roots=[local_dir], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            # Local import rejects invalid magic bytes cleanly with 400
            for bad_path in (fake_apk, fake_dex):
                r = client.post("/api/v1/samples/import-local", json={"path": str(bad_path)})
                assert r.status_code == 400
                assert r.get_json()["code"] == "INVALID_SAMPLE"

            # Legacy /api/scan rejects non-ZIP bytes with 400 INVALID_FILE (not 500)
            r_legacy = client.post(
                "/api/scan",
                data={"file": (io.BytesIO(b"garbage-bytes"), "bad.apk")},
                content_type="multipart/form-data",
            )
            assert r_legacy.status_code == 400
            assert r_legacy.get_json()["code"] == "INVALID_FILE"

            # Modern isolation & no-store headers on API responses
            r_health = client.get("/api/v1/health")
            assert r_health.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
            assert r_health.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
            assert r_health.headers.get("Cache-Control") == "no-store"
            h_json = r_health.get_json()
            assert h_json["readiness"]["ready"] is True
            assert h_json["readiness"]["workspace_db"] is True
            assert h_json["readiness"]["uploads_writable"] is True

            # Bounded streaming ZIP reader blocks deflate zip-bombs cleanly
            from unpack.studio.context import _read_bounded_zip_entry

            bomb_buf = io.BytesIO()
            with zipfile.ZipFile(bomb_buf, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * (256 * 1024))
            bomb_buf.seek(0)
            with zipfile.ZipFile(bomb_buf, "r") as zf:
                assert _read_bounded_zip_entry(zf, "classes.dex", max_bytes=32 * 1024) is None
    finally:
        app.config["UNPACK_CLEANUP"]()


# ---------------------------------------------------------------------------
# 2. Categorized Strings, Dedicated IOCs API & Canonical Disassembly Descriptors
# ---------------------------------------------------------------------------


def test_categorized_strings_dedicated_iocs_and_disasm_descriptor(tmp_path):
    local_dir = tmp_path / "apks"
    local_dir.mkdir()
    apk_path = local_dir / "rich_ioc.apk"
    apk_path.write_bytes(_build_rich_apk())

    app = create_app(local_roots=[local_dir], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            sid = client.post(
                "/api/v1/samples/import-local",
                json={"path": str(apk_path), "auto_scan": True},
            ).get_json()["sample"]["id"]

            # Disassembly includes canonical class_descriptor regardless of Java/descriptor input
            dis = client.get(
                f"/api/v1/samples/{sid}/dex/classes.dex/disasm?class=com.example.Vault&method=probe"
            ).get_json()
            assert dis["class_descriptor"] == "Lcom/example/Vault;"

            # Categorized string search filters cleanly by category
            for cat, expected in (
                ("url", "https://c2.example.org/beacon"),
                ("secret", "AKIAIOSFODNN7EXAMPLE"),
                ("anti_analysis", "/system/bin/su"),
                ("ip", "10.20.30.40"),
            ):
                res = client.get(
                    f"/api/v1/samples/{sid}/dex/classes.dex/strings?category={cat}"
                )
                assert res.status_code == 200
                values = [s["value"] for s in res.get_json()["strings"]]
                assert expected in values

            # Invalid string category returns 400 BAD_REQUEST
            bad_cat = client.get(f"/api/v1/samples/{sid}/dex/classes.dex/strings?category=unknown_cat")
            assert bad_cat.status_code == 400
            assert bad_cat.get_json()["code"] == "BAD_REQUEST"

            # Dedicated /api/v1/samples/<id>/iocs endpoint aggregates all threat indicators
            iocs_res = client.get(f"/api/v1/samples/{sid}/iocs")
            assert iocs_res.status_code == 200
            iocs = iocs_res.get_json()["iocs"]
            assert iocs["total"] >= 4
            assert iocs["counts"]["secret"] >= 1
            assert iocs["counts"]["anti_analysis"] >= 1
            assert iocs["counts"]["url"] >= 1
            assert iocs["counts"]["ip"] >= 1
    finally:
        app.config["UNPACK_CLEANUP"]()


# ---------------------------------------------------------------------------
# 3. Job Queue Concurrency, Stage Cancellation, Delete Guard & TTL Eviction
# ---------------------------------------------------------------------------


def test_job_manager_ttl_eviction_cancellation_and_cleanup_routes(tmp_path):
    # 1. Direct JobManager TTL eviction + stage cancellation invariants
    mgr = JobManager(max_jobs=10, max_workers=2, job_ttl_seconds=0.05)
    try:
        gate = threading.Event()
        started = threading.Event()

        jid_run = mgr.create_job(
            job_type="pipeline",
            apk="cancel_me.apk",
            extra={"mode": "offline_audit", "stages": [{"id": "intake", "stage_id": "intake", "status": "running"}]},
        )

        def _slow_worker():
            started.set()
            gate.wait(timeout=2.0)
            # Post-cancel mutations must be ignored safely
            mgr.set_phase(jid_run, "late_phase", 99)
            mgr.update_stage(jid_run, "intake", status="done", summary="Should not overwrite cancel")
            mgr.finish(jid_run, status="done")

        mgr.submit(_slow_worker)
        assert started.wait(timeout=2.0)

        # Cancel running job -> transitions running stage to cancelled & blocks late worker writes
        assert mgr.cancel(jid_run) is True
        gate.set()
        time.sleep(0.03)
        snap = mgr.get(jid_run)
        assert snap is not None
        assert snap["status"] == "cancelled"
        assert snap["phase"] == "cancelled"
        assert snap["stages"][0]["status"] == "cancelled"

        # Wait past 50ms TTL -> terminal job is automatically pruned!
        time.sleep(0.08)
        assert mgr.prune_expired() >= 1
        assert mgr.get(jid_run) is None
    finally:
        mgr.shutdown()

    # 2. REST API job delete guard (409 while running) and /api/v1/jobs/cleanup
    app = create_app(local_roots=[], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        ctx = app.config["UNPACK_CTX"]
        with app.test_client() as client:
            j_running = ctx.job_mgr.create_job(job_type="pipeline", apk="live.apk")
            j_done = ctx.job_mgr.create_job(job_type="pipeline", apk="done.apk")
            ctx.job_mgr.finish(j_done, status="done")

            # Running job cannot be deleted before cancelling
            r_conflict = client.delete(f"/api/v1/jobs/{j_running}")
            assert r_conflict.status_code == 409
            assert r_conflict.get_json()["code"] == "JOB_RUNNING"

            # Cleanup clears finished jobs while preserving active running jobs
            r_clean = client.post("/api/v1/jobs/cleanup")
            assert r_clean.status_code == 200
            clean_data = r_clean.get_json()
            assert clean_data["cleared"] == 1
            assert [j["id"] for j in clean_data["jobs"]] == [j_running]

            # Cancel running job, then delete it cleanly
            assert client.post(f"/api/v1/jobs/{j_running}/cancel").status_code == 200
            assert client.delete(f"/api/v1/jobs/{j_running}").status_code == 200
            assert client.get("/api/v1/jobs").get_json()["jobs"] == []
    finally:
        app.config["UNPACK_CLEANUP"]()


# ---------------------------------------------------------------------------
# 4. Frontend JS Syntax, Node XSS/URL Sandbox Execution, Design & i18n Parity
# ---------------------------------------------------------------------------


def test_frontend_js_syntax_xss_sanitizers_design_and_i18n_complete_parity():
    pkg_dir = Path(unpack.__file__).resolve().parent
    js_dir = pkg_dir / "static/js"
    js_files = sorted(js_dir.glob("*.js"))
    assert len(js_files) >= 10

    node_bin = shutil.which("node")
    if node_bin:
        # 1. Verify zero JS syntax errors across every frontend module
        for jf in js_files:
            proc = subprocess.run([node_bin, "--check", str(jf)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"Syntax error in {jf.name}: {proc.stderr}"

        # 2. Execute components.js & ai.js in Node VM against adversarial XSS & URL payloads
        xss_script = f"""
        global.window = global;
        global.document = {{
          documentElement: {{ setAttribute() {{}}, lang: "en" }},
          getElementById() {{ return null; }},
          querySelectorAll() {{ return []; }},
        }};
        global.localStorage = {{ getItem() {{ return null; }}, setItem() {{}} }};
        global.navigator = {{ language: "en-US" }};
        global.location = {{ search: "" }};
        require({json.dumps(str(js_dir / "i18n.js"))});
        require({json.dumps(str(js_dir / "state.js"))});
        require({json.dumps(str(js_dir / "components.js"))});
        require({json.dumps(str(js_dir / "ai.js"))});

        const UI = global.UnpackUI;
        const AI = global.UnpackAI;

        const escaped = UI.esc('<img src=x onerror="alert(`1`)">');
        if (escaped.includes("<") || escaped.includes(">") || escaped.includes("`")) {{
          throw new Error("esc failed: " + escaped);
        }}
        for (const badUrl of ["javascript:alert(1)", "data:text/html,<h1>x</h1>", "//evil.org/pwn", "https://evil.org/a"]) {{
          if (UI.safeUrl(badUrl) !== "#") {{
            throw new Error("safeUrl allowed dangerous URL: " + badUrl);
          }}
        }}
        if (UI.safeUrl("/api/v1/artifacts/abc123/download") !== "/api/v1/artifacts/abc123/download") {{
          throw new Error("safeUrl blocked legitimate artifact URL");
        }}
        const mdHtml = AI.renderSafeMarkdown("# <script>alert(1)</script>\\n- **bold** `<img onerror=alert(1)>`");
        if (mdHtml.includes("<script>") || mdHtml.includes("<img")) {{
          throw new Error("Markdown XSS escape failed: " + mdHtml);
        }}
        """
        vm_proc = subprocess.run([node_bin, "-e", xss_script], capture_output=True, text=True, check=False)
        assert vm_proc.returncode == 0, f"Frontend XSS check failed: {vm_proc.stderr}"

    # 3. Verify zero purple-gradient or sparkle AI clichés in CSS, HTML & JS
    css_src = (pkg_dir / "static/css/studio.css").read_text(encoding="utf-8")
    for banned_color in ("#a78bfa", "#7c3aed", "167, 139, 250", "124, 58, 237"):
        assert banned_color not in css_src, f"Banned purple token {banned_color} found in studio.css"

    html_src = (pkg_dir / "templates/index.html").read_text(encoding="utf-8")
    assert 'name="description"' in html_src
    assert "✦" not in html_src

    # 4. Verify 100% EN vs ZH key parity, {placeholder} parity, and zero missing t(...) / data-i18n refs
    i18n_src = (js_dir / "i18n.js").read_text(encoding="utf-8")
    en_match = re.search(r"\ben:\s*\{(.*?)\n    \},", i18n_src, re.S)
    zh_match = re.search(r"\bzh:\s*\{(.*?)\n    \},", i18n_src, re.S)
    assert en_match and zh_match

    entry_re = re.compile(r'^\s*"([^"]+)"\s*:\s*\n?\s*"((?:[^"\\]|\\.)*)"', re.M)
    en_dict = dict(entry_re.findall(en_match.group(1)))
    zh_dict = dict(entry_re.findall(zh_match.group(1)))
    assert set(en_dict) == set(zh_dict)

    ph_re = re.compile(r"\{([a-zA-Z0-9_]+)\}")
    for key in en_dict:
        assert set(ph_re.findall(en_dict[key])) == set(ph_re.findall(zh_dict[key])), f"Placeholder drift on {key}"

    referenced_keys: set[str] = set()
    for attr in ("data-i18n", "data-i18n-placeholder", "data-i18n-title"):
        referenced_keys.update(re.findall(rf'{attr}="([^"]+)"', html_src))
    for jf in js_files:
        src = jf.read_text(encoding="utf-8")
        assert "✦" not in src, f"Sparkle cliché found in {jf.name}"
        referenced_keys.update(re.findall(r'\bt\(\s*"([a-z0-9_.]+)"', src))
        referenced_keys.update(re.findall(r'(?:titleKey|bodyKey|tipKey|descKey):\s*"([a-z0-9_.]+)"', src))
        referenced_keys.update(re.findall(r'\bkey:\s*"([a-z0-9_]+\.[a-z0-9_.]+)"', src))

    missing_keys = referenced_keys - set(en_dict)
    assert not missing_keys, f"Missing i18n keys referenced in HTML/JS: {missing_keys}"


# ---------------------------------------------------------------------------
# 5. Adversarial Fuzzing Regressions: Corrupt/Encrypted DEX, Doctor TTL & CSRF
# ---------------------------------------------------------------------------


def test_corrupt_truncated_and_encrypted_dex_graceful_422_handling(tmp_path):
    """Truncated DEX headers are rejected at upload, and encrypted/malformed APK DEXs never 500."""
    local_dir = tmp_path / "local"
    local_dir.mkdir()

    # 1. Truncated dex (< 0x70) and cdex (< 0x40) rejected by upload & local import
    trunc_dex = b"dex\n035\x00" + b"\xff" * 24
    trunc_cdex = b"cdex001\x00" + b"\x00" * 16
    (local_dir / "trunc.dex").write_bytes(trunc_dex)
    (local_dir / "trunc_cdex.dex").write_bytes(trunc_cdex)

    # 2. Packed APK whose classes.dex is encrypted/unparseable
    enc_apk_buf = io.BytesIO()
    with zipfile.ZipFile(enc_apk_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        zf.writestr("classes.dex", b"\xaa\xbb\xcc\xdd" * 64)
    enc_apk = local_dir / "encrypted_dex.apk"
    enc_apk.write_bytes(enc_apk_buf.getvalue())

    # 3. Multi-DEX APK with 1 valid classes.dex and 1 encrypted classes2.dex
    mixed_apk_buf = io.BytesIO()
    with zipfile.ZipFile(mixed_apk_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        zf.writestr("classes.dex", _build_rich_dex())
        zf.writestr("classes2.dex", b"dex\n035\x00" + b"\xff" * 24)
    mixed_apk = local_dir / "mixed_dex.apk"
    mixed_apk.write_bytes(mixed_apk_buf.getvalue())

    app = create_app(local_roots=[local_dir], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            for payload, fname in ((trunc_dex, "trunc.dex"), (trunc_cdex, "trunc_cdex.dex")):
                up = client.post(
                    "/api/v1/samples/upload",
                    data={"files": (io.BytesIO(payload), fname)},
                    content_type="multipart/form-data",
                )
                assert up.status_code == 400
                imp = client.post("/api/v1/samples/import-local", json={"path": str(local_dir / fname)})
                assert imp.status_code == 400
                assert imp.get_json()["code"] == "INVALID_SAMPLE"

            # Mount encrypted-DEX APK and probe all 6 DEX/IOC/FART endpoints -> clean 422 INVALID_DEX
            enc_sid = client.post(
                "/api/v1/samples/import-local",
                json={"path": str(enc_apk), "auto_scan": False},
            ).get_json()["sample"]["id"]

            for get_url in (
                f"/api/v1/samples/{enc_sid}/dex/classes.dex/classes",
                f"/api/v1/samples/{enc_sid}/dex/classes.dex/class?name=Lcom/example/Vault;",
                f"/api/v1/samples/{enc_sid}/dex/classes.dex/disasm?class=Lcom/example/Vault;&method=probe",
                f"/api/v1/samples/{enc_sid}/dex/classes.dex/strings",
                f"/api/v1/samples/{enc_sid}/iocs",
            ):
                r = client.get(get_url)
                assert r.status_code == 422, f"{get_url} returned {r.status_code}: {r.get_data(as_text=True)}"
                body = r.get_json()
                assert body["code"] == "INVALID_DEX"
                assert body.get("hint")

            r_fart = client.post(f"/api/v1/samples/{enc_sid}/export/fart", json={})
            assert r_fart.status_code == 422
            assert r_fart.get_json()["code"] == "INVALID_DEX"

            # Multi-DEX APK skips corrupt classes2.dex and succeeds on valid classes.dex for /iocs and /export/fart
            mix_sid = client.post(
                "/api/v1/samples/import-local",
                json={"path": str(mixed_apk), "auto_scan": False},
            ).get_json()["sample"]["id"]

            r_mix_iocs = client.get(f"/api/v1/samples/{mix_sid}/iocs")
            assert r_mix_iocs.status_code == 200
            assert r_mix_iocs.get_json()["iocs"]["total"] >= 4

            r_mix_fart = client.post(f"/api/v1/samples/{mix_sid}/export/fart", json={})
            assert r_mix_fart.status_code == 200
            assert r_mix_fart.get_json()["total_methods"] == 1
    finally:
        app.config["UNPACK_CLEANUP"]()


def test_doctor_ttl_cache_hit_and_explicit_refresh(tmp_path, monkeypatch):
    """GET /api/v1/doctor uses the 15s TTL cache by default and refreshes when ?refresh=true."""
    import unpack.studio.context as ctx_mod

    call_count = 0

    def _fake_doctor_rich(check_devices: bool = True):
        nonlocal call_count
        call_count += 1
        return {
            "overall_status": "healthy",
            "call_seq": call_count,
            "check_devices": check_devices,
            "checks": [],
            "engines": [],
            "devices": [],
        }

    monkeypatch.setattr(ctx_mod, "run_doctor_rich", _fake_doctor_rich)

    app = create_app(local_roots=[], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            d1 = client.get("/api/v1/doctor").get_json()
            d2 = client.get("/api/v1/doctor?check_devices=true").get_json()
            assert d1["call_seq"] == 1
            assert d2["call_seq"] == 1  # Served from 15s TTL cache!

            d3 = client.get("/api/v1/doctor?check_devices=true&refresh=true").get_json()
            assert d3["call_seq"] == 2  # Explicit refresh bypasses cache!
    finally:
        app.config["UNPACK_CLEANUP"]()


def test_cross_origin_csrf_guard_blocks_external_mutating_api_calls(tmp_path):
    """Cross-origin browser requests to mutating /api/* routes are blocked with 403 CROSS_ORIGIN_BLOCKED."""
    app = create_app(local_roots=[], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            # 1. Cross-site Sec-Fetch-Site blocked
            r_sfs = client.post(
                "/api/v1/workspaces",
                json={"name": "CSRF1"},
                headers={"Sec-Fetch-Site": "cross-site"},
            )
            assert r_sfs.status_code == 403
            assert r_sfs.get_json()["code"] == "CROSS_ORIGIN_BLOCKED"

            # 2. External Origin and null Origin blocked across POST/PUT/PATCH/DELETE
            for bad_origin in ("https://evil.attacker.example", "http://127.0.0.1:9999", "null"):
                r_org = client.put(
                    "/api/v1/ai/config",
                    json={"provider": "openai", "model": "gpt-4o-mini"},
                    headers={"Origin": bad_origin},
                )
                assert r_org.status_code == 403
                assert r_org.get_json()["code"] == "CROSS_ORIGIN_BLOCKED"

            # 3. Same-origin browser request (Origin matches request.host == 'localhost') succeeds
            r_same = client.post(
                "/api/v1/workspaces",
                json={"name": "Legit Same Origin"},
                headers={"Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"},
            )
            assert r_same.status_code == 201

            # 4. Headerless curl / CLI / test_client request succeeds
            r_cli = client.post("/api/v1/jobs/cleanup")
            assert r_cli.status_code == 200
    finally:
        app.config["UNPACK_CLEANUP"]()


# ---------------------------------------------------------------------------
# 6. Wave-2 Cross-Module Synergy: Offline AI Copilot, Rich Telemetry & classify_ioc
# ---------------------------------------------------------------------------


def test_wave2_zero_key_offline_ai_copilot_end_to_end(tmp_path):
    """Offline Deterministic Copilot works out-of-the-box with zero API key across all 5 modules."""
    local_dir = tmp_path / "apks"
    local_dir.mkdir()
    apk_path = local_dir / "offline_ai_demo.apk"
    apk_path.write_bytes(_build_rich_apk())

    app = create_app(local_roots=[local_dir], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            cfg_res = client.get("/api/v1/ai/config").get_json()
            assert cfg_res["offline_copilot_available"] is True
            assert cfg_res["default_fallback_provider"] == "offline"
            offline_preset = next(p for p in cfg_res["presets"] if p["id"] == "offline")
            assert offline_preset["requires_api_key"] is False

            sid = client.post(
                "/api/v1/samples/import-local",
                json={"path": str(apk_path), "auto_scan": True},
            ).get_json()["sample"]["id"]

            # 1. First-click out-of-the-box UI call (before saving any AI settings!) works immediately
            r_first = client.post(
                f"/api/v1/samples/{sid}/ai/scan",
                json={"lang": "en", "offline_fallback": True},
            )
            assert r_first.status_code == 200
            a_first = r_first.get_json()["analysis"]
            assert a_first["provider"] == "offline"
            assert a_first["model"] == "unpack-heuristic-v2"
            assert "## 1." in a_first["markdown"]

            # 2. Test connection & persist provider="offline" without any API key
            r_test = client.post("/api/v1/ai/test", json={"lang": "zh", "config": {"provider": "offline"}})
            assert r_test.status_code == 200
            assert r_test.get_json()["ok"] is True

            r_put = client.put("/api/v1/ai/config", json={"provider": "offline", "enabled": True})
            assert r_put.status_code == 200
            assert r_put.get_json()["config"]["configured"] is True
            assert r_put.get_json()["config"]["provider"] == "offline"

            # 3. All 5 modules succeed directly with saved provider="offline"
            for mod, extra in (
                ("scan", {}),
                ("security", {}),
                ("method", {"dex_name": "classes.dex", "class_name": "Lcom/example/Vault;", "method_name": "probe"}),
                ("vmp_native", {}),
                ("pipeline_issue", {"stage": {"name": "dynamic_dump"}, "error_text": "No ADB device"}),
            ):
                r_mod = client.post(f"/api/v1/samples/{sid}/ai/{mod}", json={"lang": "zh", **extra})
                assert r_mod.status_code == 200, f"Offline AI failed on {mod}: {r_mod.get_data(as_text=True)}"
                assert r_mod.get_json()["analysis"]["provider"] == "offline"
    finally:
        app.config["UNPACK_CLEANUP"]()

    # 4. Node VM check: UnpackAI defaults to zero-key offline mode and hides API key input when offline
    node_bin = shutil.which("node")
    if node_bin:
        pkg_dir = Path(unpack.__file__).resolve().parent
        js_dir = pkg_dir / "static/js"
        modal_probe = f"""
        let modalHtml = "";
        global.window = global;
        global.document = {{
          documentElement: {{ setAttribute() {{}}, lang: "en" }},
          getElementById() {{ return null; }},
          querySelectorAll() {{ return []; }},
        }};
        global.localStorage = {{ getItem() {{ return null; }}, setItem() {{}} }};
        global.navigator = {{ language: "en-US" }};
        global.location = {{ search: "" }};
        require({json.dumps(str(js_dir / "i18n.js"))});
        require({json.dumps(str(js_dir / "state.js"))});
        require({json.dumps(str(js_dir / "components.js"))});
        global.UnpackUI.openModal = (_t, body) => {{ modalHtml = body; }};
        require({json.dumps(str(js_dir / "ai.js"))});

        const mode = global.UnpackAI.getEffectiveMode({{ enabled: true, configured: false, provider: "openai" }});
        if (!mode.ready || !mode.offline || mode.provider !== "offline") {{
          throw new Error("Expected default zero-key offline mode, got: " + JSON.stringify(mode));
        }}
        global.UnpackStore.aiPresets = [{{ id: "offline", label: "Offline", default_model: "unpack-heuristic-v2", base_url: "https://offline.unpack.local/v1", models: ["unpack-heuristic-v2"], requires_api_key: false }}];
        global.UnpackAI.openSettingsModal();
        if (modalHtml.includes('id="aiCfgApiKey"')) {{
          throw new Error("API key field should be hidden when offline provider is active");
        }}
        """
        proc = subprocess.run([node_bin, "-e", modal_probe], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr


def test_wave2_scan_and_pipeline_plan_rich_telemetry(tmp_path):
    """Studio scan, sample detail, and pipeline plan expose detected_frameworks, native_obfuscators, confidence_tier & anti_frida_risk."""
    local_dir = tmp_path / "apks"
    local_dir.mkdir()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        zf.writestr("classes.dex", _build_rich_dex())
        elf_hdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 3, 183) + b"\x00" * 44
        zf.writestr("lib/arm64-v8a/libjiagu_a64.so", elf_hdr)
        zf.writestr("lib/arm64-v8a/libflutter.so", elf_hdr + b"UPX!" + b"\x00" * 32)
        zf.writestr("assets/flutter_assets/AssetManifest.json", b"{}")
    apk_path = local_dir / "flutter_packed.apk"
    apk_path.write_bytes(out.getvalue())

    app = create_app(local_roots=[local_dir], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            sample = client.post(
                "/api/v1/samples/import-local",
                json={"path": str(apk_path), "auto_scan": True},
            ).get_json()["sample"]
            sid = sample["id"]

            assert "Flutter" in sample["detected_frameworks"]
            assert sample["confidence_tier"] in {"high", "medium", "low"}
            assert sample["anti_frida_risk"] in {"low", "medium", "high", "extreme"}
            assert isinstance(sample["native_obfuscators"], list)

            plan = client.post(
                "/api/v1/pipeline/plan",
                json={"sample_id": sid, "mode": "offline_audit", "check_devices": False},
            ).get_json()
            assert "Flutter" in plan["detected_frameworks"]
            assert plan["confidence_tier"] == sample["confidence_tier"]
            assert plan["anti_frida_risk"] == sample["anti_frida_risk"]
            assert plan["native_obfuscators"] == sample["native_obfuscators"]
    finally:
        app.config["UNPACK_CLEANUP"]()


def test_wave2_high_signal_ioc_classification_and_xml_noise_suppression(tmp_path):
    """Studio IOC & String views classify weak_crypto, domain, dynamic_loading, and secret subcategories while suppressing XML schema URLs."""
    # Build DEX with benign Android XML schema URL + weak_crypto + domain + dynamic_loading + AWS secret
    dex_bytes = _build_rich_dex(
        url_lit="http://schemas.android.com/apk/res/android",
        secret_lit="AKIAIOSFODNN7EXAMPLE",
        anti_lit="AES/ECB/PKCS5Padding",
        ip_lit="c2-panel.evil.xyz",
        method_name="Ldalvik/system/InMemoryDexClassLoader;",
    )
    local_dir = tmp_path / "apks"
    local_dir.mkdir()
    dex_path = local_dir / "high_signal.dex"
    dex_path.write_bytes(dex_bytes)

    app = create_app(local_roots=[local_dir], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            sid = client.post(
                "/api/v1/samples/import-local",
                json={"path": str(dex_path)},
            ).get_json()["sample"]["id"]

            # 1. Benign Android XML schema URL is completely suppressed from URL category
            url_hits = client.get(
                f"/api/v1/samples/{sid}/dex/high_signal.dex/strings?category=url"
            ).get_json()["strings"]
            assert all("schemas.android.com" not in h["value"] for h in url_hits)

            # 2. Extended categories & subcategories work in /strings
            wc_hits = client.get(
                f"/api/v1/samples/{sid}/dex/high_signal.dex/strings?category=weak_crypto"
            ).get_json()["strings"]
            assert any(h["value"] == "AES/ECB/PKCS5Padding" and h["subcategory"] == "aes_ecb" for h in wc_hits)

            dom_hits = client.get(
                f"/api/v1/samples/{sid}/dex/high_signal.dex/strings?category=domain"
            ).get_json()["strings"]
            assert any(
                h["value"] == "c2-panel.evil.xyz" and h["subcategory"] == "suspicious_domain" and h["severity"] == "high"
                for h in dom_hits
            )

            dyn_hits = client.get(
                f"/api/v1/samples/{sid}/dex/high_signal.dex/strings?category=dynamic_loading"
            ).get_json()["strings"]
            assert any("InMemoryDexClassLoader" in h["value"] for h in dyn_hits)

            # 3. Dedicated /iocs endpoint aggregates all extended buckets with zero XML schema noise
            iocs = client.get(f"/api/v1/samples/{sid}/iocs").get_json()["iocs"]
            assert iocs["counts"]["url"] == 0
            assert iocs["counts"]["secret"] == 1
            assert iocs["counts"]["weak_crypto"] == 1
            assert iocs["counts"]["domain"] == 1
            assert iocs["counts"]["dynamic_loading"] == 1
            secret_item = next(it for it in iocs["items"] if it["category"] == "secret")
            assert secret_item["subcategory"] == "aws_access_key"
            assert secret_item["severity"] == "critical"
    finally:
        app.config["UNPACK_CLEANUP"]()


# ---------------------------------------------------------------------------
# 7. Wave-3 Real-World Excellence: CLI Flag Dedup, NN/100 Risk Fusion & .apks/.xapk Streaming
# ---------------------------------------------------------------------------


def test_wave3_studio_command_bar_deduplication_and_nn_over_100_risk_gauges():
    """Studio Overview never duplicates -e/--engine flags and renders risk gauges as NN/100 (never NN%)."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("Node.js runtime not available")

    pkg_dir = Path(unpack.__file__).resolve().parent
    js_dir = pkg_dir / "static/js"
    probe = f"""
    global.window = global;
    global.document = {{
      documentElement: {{ setAttribute() {{}}, lang: "en" }},
      getElementById() {{ return null; }},
      querySelectorAll() {{ return []; }},
    }};
    global.localStorage = {{ getItem() {{ return null; }}, setItem() {{}} }};
    global.navigator = {{ language: "en-US" }};
    global.location = {{ search: "" }};
    require({json.dumps(str(js_dir / "i18n.js"))});
    require({json.dumps(str(js_dir / "state.js"))});
    require({json.dumps(str(js_dir / "components.js"))});
    require({json.dumps(str(js_dir / "views.js"))});
    require({json.dumps(str(js_dir / "pipeline.js"))});

    const UI = global.UnpackUI;
    // 1. Flag deduplication covers -e, --engine, --engine=val, and duplicate --deep
    const cmd1 = UI.buildDumpCliCommand("NeteaseCloudMusic_9.6.48.apk", "ebpf", ["-e", "ebpf", "--deep"]);
    if (cmd1 !== 'unpack dump "NeteaseCloudMusic_9.6.48.apk" -e ebpf --deep') {{
      throw new Error("Unexpected cmd1: " + cmd1);
    }}
    const cmd2 = UI.buildDumpCliCommand("app.apk", "ebpf", ["--engine", "ebpf", "--deep", "--deep"]);
    if (cmd2 !== 'unpack dump "app.apk" -e ebpf --deep') {{
      throw new Error("Unexpected cmd2: " + cmd2);
    }}
    const cmd3 = UI.buildDumpCliCommand("app.apk", "frida", ["--engine=frida", "--timeout", "30"]);
    if (cmd3 !== 'unpack dump "app.apk" -e frida --timeout 30') {{
      throw new Error("Unexpected cmd3: " + cmd3);
    }}

    // 2. Natural DEX ordering comparator
    const dexNames = ["classes10.dex", "classes2.dex", "classes.dex", "split_a__classes2.dex", "split_a__classes.dex"];
    dexNames.sort(UI.dexNaturalCompare);
    if (JSON.stringify(dexNames) !== JSON.stringify(["classes.dex", "classes2.dex", "classes10.dex", "split_a__classes.dex", "split_a__classes2.dex"])) {{
      throw new Error("Unexpected natural DEX order: " + JSON.stringify(dexNames));
    }}

    // 3. Full Overview View render check: Confidence is %, Packer Score & Audit Risk are NN/100, zero duplicate engine flags!
    global.UnpackStore.activeSample = {{
      id: "abcd1234abcd1234",
      name: "NeteaseCloudMusic_9.6.48.apk",
      kind: "apk",
      sha256: "a".repeat(64),
      risk_score: 86,
      risk_grade: "F",
      packer_risk_score: 90,
      static_risk_score: 55,
      static_risk_grade: "D",
      scan_result: {{
        packer_name: "网易易盾",
        packer_version: "v2",
        protection_level: "vmp",
        confidence: 0.74,
        confidence_tier: "high",
        anti_frida_risk: "high",
        risk_score: 90,
        recommended_engine: "ebpf",
        recommended_flags: ["-e", "ebpf", "--deep"],
        matched_signatures: ["so:libnesec.so"],
        score_breakdown: [],
      }},
      inspect_result: {{
        risk_score: 55,
        risk_grade: "D",
        manifest: {{ package: "com.netease.cloudmusic" }},
        signing: {{ schemes: ["v1", "v2"] }},
        permissions: [],
        dex_files: [],
        native_libs: [],
        findings: [],
      }},
    }};

    const html = global.UnpackViews.overview();
    if (html.includes("--engine ebpf -e ebpf")) {{
      throw new Error("Duplicate engine flags still present in Overview HTML!");
    }}
    if (!html.includes("unpack dump &quot;NeteaseCloudMusic_9.6.48.apk&quot; -e ebpf --deep")) {{
      throw new Error("Expected idiomatic deduplicated dump command in Overview HTML");
    }}
    if (!html.includes(">74%<")) {{
      throw new Error("Expected Confidence gauge to render 74%");
    }}
    if (!html.includes(">90/100<") || !html.includes(">86/100<")) {{
      throw new Error("Expected Packer Score (90/100) and Audit Risk (86/100) gauges in Overview HTML");
    }}
    if (html.includes(">55%<") || html.includes(">90%<") || html.includes(">86%<")) {{
      throw new Error("Risk scores must never render with % sign!");
    }}
    if (!html.includes("STATIC GRADE D") || !html.includes("55/100")) {{
      throw new Error("Expected STATIC GRADE D · 55/100 badge on Manifest card");
    }}
    """
    proc = subprocess.run([node_bin, "-e", probe], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr


def test_wave3_studio_risk_fusion_parity_and_apks_xapk_streaming(tmp_path):
    """Studio scan + inspect fuses risk consistently with exported report, and .apks/.xapk bundles stream >12 DEXs in natural order."""
    local_dir = tmp_path / "apks"
    local_dir.mkdir()

    # 1. Packed APK: verify scan -> inspect preserves packer_risk_score & matches JSON audit report risk_score!
    packed_apk = local_dir / "packed_vmp.apk"
    packed_apk.write_bytes(_build_rich_apk())

    # 2. Multi-DEX .apks and .xapk split bundles with 14 scrambled DEX entries (> old 8/12 DEX caps!)
    base_buf = io.BytesIO()
    with zipfile.ZipFile(base_buf, "w", zipfile.ZIP_DEFLATED) as bzf:
        bzf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        for idx in (12, 2, 10, 1, 3, 11, 4, 5, 6, 7, 8, 9, 13):
            dname = "classes.dex" if idx == 1 else f"classes{idx}.dex"
            dex_b = _build_rich_dex(
                url_lit=f"https://c2-{idx}.example.org/gate",
                secret_lit="AKIAIOSFODNN7EXAMPLE" if idx == 13 else "benign_token_placeholder",
            )
            bzf.writestr(dname, dex_b)

    feat_buf = io.BytesIO()
    with zipfile.ZipFile(feat_buf, "w", zipfile.ZIP_DEFLATED) as fzf:
        fzf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        fzf.writestr("classes.dex", _build_rich_dex(url_lit="https://feature-split.example.org/api"))

    apks_bundle = local_dir / "super_bundle.apks"
    with zipfile.ZipFile(apks_bundle, "w", zipfile.ZIP_DEFLATED) as ozf:
        ozf.writestr("splits/split_feature.apk", feat_buf.getvalue())
        ozf.writestr("splits/base-master.apk", base_buf.getvalue())

    xapk_bytes = io.BytesIO()
    with zipfile.ZipFile(xapk_bytes, "w", zipfile.ZIP_DEFLATED) as xzf:
        xzf.writestr("manifest.json", b'{"xapk_version":2}')
        xzf.writestr("com.demo.app.apk", base_buf.getvalue())

    app = create_app(local_roots=[local_dir], workspace_dir=tmp_path / "ws")
    app.config["TESTING"] = True
    try:
        with app.test_client() as client:
            # A. Local-library lists .apks as kind="apk"
            lib_items = client.get("/api/v1/local-library").get_json()["items"]
            apks_lib = next(it for it in lib_items if it["name"] == "super_bundle.apks")
            assert apks_lib["kind"] == "apk"

            # B. Scan -> Inspect risk consistency with exported Audit Report
            s_packed = client.post(
                "/api/v1/samples/import-local",
                json={"path": str(packed_apk), "auto_scan": True},
            ).get_json()["sample"]
            sid_p = s_packed["id"]
            assert s_packed["packer_risk_score"] is not None and s_packed["packer_risk_score"] >= 50

            insp_res = client.get(f"/api/v1/samples/{sid_p}/inspect").get_json()
            after_insp_sample = insp_res["sample"]
            assert after_insp_sample["packer_risk_score"] == s_packed["packer_risk_score"]
            expected_static = insp_res["inspect"].get(
                "manifest_security_score", insp_res["inspect"]["risk_score"]
            )
            assert after_insp_sample["static_risk_score"] == expected_static

            rep_json = json.loads(
                client.get(f"/api/v1/samples/{sid_p}/reports?format=json").get_data(as_text=True)
            )
            assert after_insp_sample["risk_score"] == rep_json["risk_score"]
            assert after_insp_sample["risk_grade"] == rep_json["grade"]

            # C. Import .apks bundle -> kind="apk", 14 DEX entries in natural order, /iocs finds secret in classes13.dex!
            s_bundle = client.post(
                "/api/v1/samples/import-local",
                json={"path": str(apks_bundle), "auto_scan": True},
            ).get_json()["sample"]
            assert s_bundle["kind"] == "apk"
            assert s_bundle["dex_count"] == 14
            bsid = s_bundle["id"]

            dex_list = client.get(f"/api/v1/samples/{bsid}/dex").get_json()["dex_files"]
            expected_order = [
                "classes.dex",
                *[f"classes{i}.dex" for i in range(2, 14)],
                "split_feature__classes.dex",
            ]
            assert [d["name"] for d in dex_list] == expected_order

            # Single-pass O(1-DEX) /iocs reaches classes13.dex & split_feature__classes.dex (beyond old 8-DEX cap!)
            iocs = client.get(f"/api/v1/samples/{bsid}/iocs").get_json()["iocs"]
            assert iocs["counts"]["secret"] == 1
            assert iocs["counts"]["url"] == 14

            # O(1-DEX) /vmp analyzes all 14 DEXs (beyond old 12-DEX cap!)
            vmp = client.post(f"/api/v1/samples/{bsid}/vmp", json={}).get_json()["vmp"]
            assert vmp["dex_analyzed"] == 14

            # DEX class browser works on secondary split DEX too
            split_cls = client.get(
                f"/api/v1/samples/{bsid}/dex/split_feature__classes.dex/classes"
            )
            assert split_cls.status_code == 200
            assert split_cls.get_json()["total"] == 1

            # D. Direct multipart upload of .xapk bundle succeeds with kind="apk"
            r_up = client.post(
                "/api/v1/samples/upload",
                data={"files": (io.BytesIO(xapk_bytes.getvalue()), "uploaded_app.xapk")},
                content_type="multipart/form-data",
            )
            assert r_up.status_code == 201
            assert r_up.get_json()["items"][0]["kind"] == "apk"
            assert r_up.get_json()["items"][0]["dex_count"] == 13
    finally:
        app.config["UNPACK_CLEANUP"]()



