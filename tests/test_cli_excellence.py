"""Commercial CLI Excellence Test Suite.

Covers:
1. 100% EN/ZH i18n catalog key parity, placeholder parity, POSIX locale precedence,
   and AST-verified repo-wide `t("...")` key completeness.
2. Pure machine-readable stdout (`--json -`, `-F json`, `-F sarif`) across every CLI
   command, even when `--log-level debug` is active.
3. `NO_COLOR`, `TERM=dumb` pure-ASCII degradation, markup injection safety, and
   narrow terminal width responsiveness.
4. Actionable error ergonomics (zero raw Python tracebacks on corrupt APKs/DEXs,
   directory-vs-file mistakes, missing classes/methods, missing targets) with
   deterministic semantic exit codes and remediation hints.
5. High-value analyst commands & flags: `ioc`, `disasm`, `scan` batch triage summary
   & recursive directory scan, `inspect` package hierarchy & embedded APK DEX drill-down,
   `vmp`/`xref` direct APK analysis & `--sensitive` API view, `verify --strict`,
   `doctor --strict`, `guide --json`, `workspace list --search/--tag`, and `ai analyze -F markdown`.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import string
import struct
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console
from typer.testing import CliRunner

from unpack._i18n_en import CATALOG_EN
from unpack._i18n_zh import CATALOG_ZH
from unpack.cli import (
    EXIT_ERROR,
    EXIT_NO_PACKER,
    EXIT_NOT_FOUND,
    EXIT_OK,
    app,
)
from unpack.cli_format import (
    UNPACK_THEME,
    confidence_bar,
    create_console,
    print_batch_scan_summary,
    print_disasm_result,
    print_ioc_summary,
    render_error,
    render_health_badge,
    render_kv_card,
    render_table,
    spark_meter,
)
from unpack.i18n import resolve_lang

runner = CliRunner()
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_analyst_dex() -> bytes:
    """Build a valid multi-class DEX containing normal/VMP/NOP methods, IOCs, and sensitive calls."""
    strings = [
        "Lcom/acme/app/Main;",             # 0
        "Lcom/acme/packer/Disp;",          # 1
        "Ljava/lang/Object;",              # 2
        "Ljava/lang/Class;",               # 3
        "Ljava/lang/String;",              # 4
        "Ljavax/crypto/Cipher;",           # 5
        "I",                               # 6
        "V",                               # 7
        "L",                               # 8
        "run",                             # 9
        "secretStub",                      # 10
        "exec",                            # 11
        "forName",                         # 12
        "getInstance",                     # 13
        "count",                           # 14
        "AKIAIOSFODNN7EXAMPLE",            # 15 (critical secret)
        "http://c2.evil.example/gate",     # 16 (high cleartext URL)
        "/proc/self/maps",                 # 17 (high anti_analysis)
        "198.51.100.42",                   # 18 (medium IP)
        "AES/ECB/PKCS5Padding",            # 19
    ]
    types = [0, 1, 2, 3, 4, 5, 6, 7]  # LMain, LDisp, LObject, LClass, LString, LCipher, I, V
    # protos: (shorty_str_idx, return_type_idx, params_off)
    protos = [
        (7, 7, 0),  # 0: ()V
        (8, 3, 0),  # 1: ()Ljava/lang/Class;
        (8, 5, 0),  # 2: ()Ljavax/crypto/Cipher;
    ]
    fields = [(0, 6, 14)]  # Main->count:I
    methods = [
        (0, 0, 9),   # 0: Main->run()V
        (0, 0, 10),  # 1: Main->secretStub()V
        (1, 0, 11),  # 2: Disp->exec()V
        (3, 1, 12),  # 3: Class->forName()Class
        (5, 2, 13),  # 4: Cipher->getInstance()Cipher
    ]

    buf = bytearray(0x70)
    str_offs = []
    for s in strings:
        str_offs.append(len(buf))
        buf += _uleb128(len(s)) + s.encode("utf-8") + b"\x00"

    string_ids_off = len(buf)
    for o in str_offs:
        buf += struct.pack("<I", o)

    type_ids_off = len(buf)
    for tidx in types:
        buf += struct.pack("<I", tidx)

    proto_ids_off = len(buf)
    for sh, rt, po in protos:
        buf += struct.pack("<3I", sh, rt, po)

    field_ids_off = len(buf)
    for c, t_idx, n in fields:
        buf += struct.pack("<HHI", c, t_idx, n)

    method_ids_off = len(buf)
    for c, p, n in methods:
        buf += struct.pack("<HHI", c, p, n)

    # Method 0 (Main->run): references IOCs + invokes Disp->exec, Class->forName, Cipher->getInstance
    insns_normal = (
        bytes([0x12, 0x10])                  # const/4 v0, #1
        + bytes([0x1A, 0x01, 15, 0])         # const-string v1, AKIA...
        + bytes([0x1A, 0x01, 16, 0])         # const-string v1, http://c2...
        + bytes([0x1A, 0x01, 17, 0])         # const-string v1, /proc/self/maps
        + bytes([0x1A, 0x01, 18, 0])         # const-string v1, 198.51.100.42
        + bytes([0x71, 0x00, 2, 0, 0, 0])    # invoke-static {}, Disp->exec
        + bytes([0x71, 0x00, 3, 0, 0, 0])    # invoke-static {}, Class->forName
        + bytes([0x71, 0x00, 4, 0, 0, 0])    # invoke-static {}, Cipher->getInstance
        + bytes([0x0E, 0x00])                # return-void
    )
    # Method 1 (Main->secretStub): VMP stub (bare invoke-static Disp->exec)
    insns_vmp = bytes([0x71, 0x00, 2, 0, 0, 0])
    # Method 2 (Disp->exec): NOP-only method (4 code units)
    insns_nop = b"\x00\x00" * 4

    def _append_ci(code: bytes) -> int:
        while len(buf) % 4 != 0:
            buf.append(0)
        off = len(buf)
        buf.extend(struct.pack("<4H2I", 2, 0, 0, 0, 0, len(code) // 2))
        buf.extend(code)
        return off

    ci_normal = _append_ci(insns_normal)
    ci_vmp = _append_ci(insns_vmp)
    ci_nop = _append_ci(insns_nop)

    cd_main = len(buf)
    buf += _uleb128(1) + _uleb128(0) + _uleb128(2) + _uleb128(0)
    buf += _uleb128(0) + _uleb128(0x0009)
    buf += _uleb128(0) + _uleb128(0x0009) + _uleb128(ci_normal)
    buf += _uleb128(1) + _uleb128(0x0002) + _uleb128(ci_vmp)

    cd_disp = len(buf)
    buf += _uleb128(0) + _uleb128(0) + _uleb128(1) + _uleb128(0)
    buf += _uleb128(2) + _uleb128(0x0009) + _uleb128(ci_nop)

    while len(buf) % 4 != 0:
        buf.append(0)
    class_defs_off = len(buf)
    buf += struct.pack("<8I", 0, 0x1, 2, 0, 0xFFFFFFFF, 0, cd_main, 0)
    buf += struct.pack("<8I", 1, 0x1, 2, 0, 0xFFFFFFFF, 0, cd_disp, 0)

    file_size = len(buf)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 32, file_size)
    struct.pack_into("<I", buf, 36, 0x70)
    struct.pack_into("<I", buf, 40, 0x12345678)
    struct.pack_into("<I", buf, 56, len(strings))
    struct.pack_into("<I", buf, 60, string_ids_off)
    struct.pack_into("<I", buf, 64, len(types))
    struct.pack_into("<I", buf, 68, type_ids_off)
    struct.pack_into("<I", buf, 72, len(protos))
    struct.pack_into("<I", buf, 76, proto_ids_off)
    struct.pack_into("<I", buf, 80, len(fields))
    struct.pack_into("<I", buf, 84, field_ids_off)
    struct.pack_into("<I", buf, 88, len(methods))
    struct.pack_into("<I", buf, 92, method_ids_off)
    struct.pack_into("<I", buf, 96, 2)
    struct.pack_into("<I", buf, 100, class_defs_off)
    struct.pack_into("<I", buf, 104, file_size - 0x70)
    struct.pack_into("<I", buf, 108, 0x70)

    buf[12:32] = hashlib.sha1(bytes(buf[32:])).digest()
    struct.pack_into("<I", buf, 8, zlib.adler32(bytes(buf[12:])) & 0xFFFFFFFF)
    return bytes(buf)


def _make_apk(path: Path, dex_bytes: bytes, *, packed: bool = True) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("classes.dex", dex_bytes)
        zf.writestr("AndroidManifest.xml", b"manifest")
        if packed:
            zf.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF" + b"\x00" * 64)
            zf.writestr("assets/jiagu_data.bin", b"packed-payload")
    return path


@pytest.fixture(scope="module")
def analyst_dex_bytes() -> bytes:
    return _build_analyst_dex()


class TestRepoWideI18nIntegrity:
    def test_catalog_key_and_placeholder_parity(self):
        assert set(CATALOG_EN) == set(CATALOG_ZH)
        fmt = string.Formatter()
        for key, en_val in CATALOG_EN.items():
            zh_val = CATALOG_ZH[key]
            assert en_val.strip(), f"Empty EN string for {key}"
            assert zh_val.strip(), f"Empty ZH string for {key}"
            en_fields = {f for _, f, _, _ in fmt.parse(en_val) if f is not None}
            zh_fields = {f for _, f, _, _ in fmt.parse(zh_val) if f is not None}
            assert en_fields == zh_fields, f"Placeholder mismatch on {key}: {en_fields} vs {zh_fields}"

    def test_every_literal_t_call_in_repo_exists_in_both_catalogs(self):
        repo_src = Path(__file__).resolve().parents[1] / "src" / "unpack"
        missing: list[tuple[str, int, str]] = []
        for py_file in sorted(repo_src.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else None)
                if name == "t":
                    arg0 = node.args[0]
                    if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                        k = arg0.value
                        if k not in CATALOG_EN or k not in CATALOG_ZH:
                            missing.append((str(py_file.relative_to(repo_src)), node.lineno, k))
        assert missing == [], f"Found t() calls referencing missing catalog keys: {missing}"

    def test_posix_locale_precedence_c_utf8_and_lc_messages(self, monkeypatch):
        monkeypatch.delenv("UNPACK_LANG", raising=False)
        monkeypatch.setenv("LANG", "zh_CN.UTF-8")
        monkeypatch.setenv("LC_MESSAGES", "C.UTF-8")
        monkeypatch.delenv("LC_ALL", raising=False)
        assert resolve_lang("auto") == "en"

        monkeypatch.setenv("LC_ALL", "zh_TW.UTF-8")
        assert resolve_lang("auto") == "zh"


class TestTerminalDegradationAndTypography:
    def test_no_color_and_term_dumb_degrade_to_pure_ascii_without_ansi(self, monkeypatch):
        monkeypatch.setenv("TERM", "dumb")
        monkeypatch.setenv("NO_COLOR", "1")
        con = create_console()
        assert con.no_color is True

        buf = io.StringIO()
        rec = Console(
            file=buf,
            theme=UNPACK_THEME,
            no_color=True,
            color_system=None,
            safe_box=True,
            highlight=False,
            width=72,
        )
        render_kv_card(
            rec,
            "SUMMARY",
            [
                ("Confidence", confidence_bar(0.75, width=10)),
                ("Risk", spark_meter(0.8, width=10, invert=True)),
                ("Health", render_health_badge("vmp_stub")),
            ],
        )
        render_table(
            rec,
            [("File", {}), ("Verdict", {"width": 10})],
            [["very_long_sample_package_name_for_narrow_term.apk", "DETECTED"]],
            title="Narrow Table",
        )
        render_error(rec, "Corrupt header", detail="bad magic", hint="unpack repair a.dex", code="INVALID_DEX")
        out = buf.getvalue()

        assert _ANSI_RE.search(out) is None
        assert "########--" in out
        assert "█" not in out
        assert "╭" not in out
        assert "[X] Corrupt header" in out
        assert "[INVALID_DEX]" in out
        assert "vmp_stub" in out

    def test_cli_invocation_with_term_dumb_has_zero_ansi(self, analyst_dex_bytes, tmp_path, monkeypatch):
        monkeypatch.setenv("TERM", "dumb")
        monkeypatch.setenv("NO_COLOR", "1")
        apk = _make_apk(tmp_path / "dumb.apk", analyst_dex_bytes, packed=True)
        res = runner.invoke(app, ["scan", str(apk)])
        assert res.exit_code == EXIT_OK
        assert _ANSI_RE.search(res.stdout) is None
        assert "DETECTED" in res.stdout
        assert "╭" not in res.stdout

    def test_term_dumb_strict_7bit_ascii_across_packages_scan_verbose_disasm_and_guide(
        self, analyst_dex_bytes, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("TERM", "dumb")
        monkeypatch.setenv("NO_COLOR", "1")
        monkeypatch.delenv("UNPACK_LANG", raising=False)

        dex_path = tmp_path / "classes.dex"
        dex_path.write_bytes(analyst_dex_bytes)
        clean_apk = _make_apk(tmp_path / "clean.apk", analyst_dex_bytes, packed=False)
        packed_apk = _make_apk(tmp_path / "packed.apk", analyst_dex_bytes, packed=True)

        # 1. inspect --packages (Rich Tree must use ASCII_GUIDES `+--` / `` `-- ``)
        res_pkg = runner.invoke(app, ["inspect", str(dex_path), "--packages"])
        assert res_pkg.exit_code == EXIT_OK
        assert "+-- " in res_pkg.stdout or "`-- " in res_pkg.stdout
        assert all(ord(c) < 128 for c in res_pkg.stdout), [
            (i, c, hex(ord(c))) for i, c in enumerate(res_pkg.stdout) if ord(c) >= 128
        ]

        # 2. scan -v (clean APK -> 100% 7-bit ASCII; packed APK -> zero Unicode punctuation/box glyphs)
        res_scan_clean = runner.invoke(app, ["scan", str(clean_apk), "-v"])
        assert res_scan_clean.exit_code == EXIT_NO_PACKER
        assert all(ord(c) < 128 for c in res_scan_clean.stdout), [
            (i, c, hex(ord(c))) for i, c in enumerate(res_scan_clean.stdout) if ord(c) >= 128
        ]

        res_scan_packed = runner.invoke(app, ["scan", str(packed_apk), "-v"])
        assert res_scan_packed.exit_code == EXIT_OK
        for forbidden in ("—", "·", "…", "▸", "✓", "✗", "ℹ", "⚠", "╭", "╰", "├", "└", "│", "━", "█", "░"):
            assert forbidden not in res_scan_packed.stdout, f"Leaked {forbidden!r} in scan -v under TERM=dumb"

        # 3. disasm (registers dot separator, hex truncation ellipsis, table borders -> 100% 7-bit ASCII)
        res_dis = runner.invoke(app, ["disasm", str(dex_path), "com.acme.app.Main::run"])
        assert res_dis.exit_code == EXIT_OK
        assert all(ord(c) < 128 for c in res_dis.stdout), [
            (i, c, hex(ord(c))) for i, c in enumerate(res_dis.stdout) if ord(c) >= 128
        ]

        # 4. guide / wizard (all 5 steps, quick scan preview, tables -> 100% 7-bit ASCII)
        res_guide = runner.invoke(
            app,
            ["guide", "-s", "audit", "-t", str(clean_apk), "--non-interactive", "--no-devices"],
        )
        assert res_guide.exit_code == EXIT_OK
        assert all(ord(c) < 128 for c in res_guide.stdout), [
            (i, c, hex(ord(c))) for i, c in enumerate(res_guide.stdout) if ord(c) >= 128
        ]

    def test_chinese_localization_across_repair_reassemble_and_rescan(
        self, analyst_dex_bytes, tmp_path, monkeypatch
    ):
        dex_dir = tmp_path / "dex_zh"
        dex_dir.mkdir()
        dex_file = dex_dir / "classes.dex"
        dex_file.write_bytes(analyst_dex_bytes)

        # 1. repair --lang zh localized count summary (while --lang en keeps "repaired")
        res_rep_zh = runner.invoke(app, ["repair", str(dex_file), "--lang", "zh"])
        assert res_rep_zh.exit_code == EXIT_OK
        assert "已完成 1/1 个 DEX 文件修复" in res_rep_zh.output
        assert "1/1 repaired" not in res_rep_zh.output

        # 2. reassemble --lang zh when APK has no classes*.dex
        nodex_apk = tmp_path / "nodex.apk"
        with zipfile.ZipFile(nodex_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"manifest")
        res_reasm_zh = runner.invoke(app, ["reassemble", str(nodex_apk), str(dex_dir), "--lang", "zh"])
        assert res_reasm_zh.exit_code == EXIT_ERROR
        assert "目标 APK 中未找到 classes*.dex 文件" in res_reasm_zh.output

        # 3. rescan --lang zh missing report.json & missing ADB device
        apk = _make_apk(tmp_path / "app.apk", analyst_dex_bytes, packed=True)
        res_no_rep = runner.invoke(app, ["rescan", str(apk), str(dex_dir), "--lang", "zh"])
        assert res_no_rep.exit_code == EXIT_ERROR
        assert "未找到 report.json" in res_no_rep.output
        assert "请先运行" in res_no_rep.output

        (dex_dir / "report.json").write_text(
            json.dumps(
                {
                    "nop_methods": 2,
                    "per_dex": [{"file": "classes.dex", "nop_methods": 2}],
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr("unpack.utils.apk.get_package_name", lambda _p: "com.acme.app")
        monkeypatch.setattr("unpack.utils.adb.get_device_serial", lambda *a, **kw: None)
        res_no_dev = runner.invoke(app, ["rescan", str(apk), str(dex_dir), "--lang", "zh"])
        assert res_no_dev.exit_code != EXIT_OK
        assert "未检测到已连接的 ADB 设备" in res_no_dev.output
        assert "unpack doctor" in res_no_dev.output


class TestStdoutPurityAcrossAllCommands:
    def test_json_and_sarif_stdout_purity_under_debug_logging(
        self, analyst_dex_bytes, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("UNPACK_HOME", str(tmp_path / "home"))
        apk = _make_apk(tmp_path / "packed.apk", analyst_dex_bytes, packed=True)
        dex_dir = tmp_path / "dex_dir"
        dex_dir.mkdir()
        dex_path = dex_dir / "classes.dex"
        dex_path.write_bytes(analyst_dex_bytes)

        commands_expecting_json = [
            (["--log-level", "debug", "scan", str(apk), "--json", "-"], EXIT_OK),
            (["--log-level", "debug", "scan", str(apk), "-F", "sarif"], EXIT_OK),
            (["--log-level", "debug", "inspect", str(apk), "--json", "-"], EXIT_OK),
            (["--log-level", "debug", "inspect", str(dex_path), "--classes", "--json", "-"], EXIT_OK),
            (["--log-level", "debug", "doctor", "--no-devices", "-F", "json"], EXIT_OK),
            (["--log-level", "debug", "repair", str(dex_path), "--json", "-"], EXIT_OK),
            (["--log-level", "debug", "verify", str(dex_path), "--json", "-"], EXIT_OK),
            (["--log-level", "debug", "vmp", str(apk), "--json", "-"], EXIT_OK),
            (["--log-level", "debug", "vmp", str(dex_dir), "-F", "sarif"], EXIT_OK),
            (["--log-level", "debug", "xref", str(apk), "--json", "-"], EXIT_OK),
            (["--log-level", "debug", "xref", str(dex_dir), "-F", "sarif"], EXIT_OK),
            (["--log-level", "debug", "ioc", str(apk), "--json", "-"], EXIT_OK),
            (["--log-level", "debug", "ioc", str(apk), "-F", "sarif"], EXIT_OK),
            (
                ["--log-level", "debug", "disasm", str(apk), "com.acme.app.Main::run", "--json", "-"],
                EXIT_OK,
            ),
            (["--log-level", "debug", "report", str(apk), "--json", "-"], EXIT_OK),
            (["--log-level", "debug", "pipeline", str(apk), "--no-devices", "-F", "json"], EXIT_OK),
            (["--log-level", "debug", "dump", str(apk), "--explain", "--no-devices", "--json", "-"], EXIT_OK),
            (
                ["--log-level", "debug", "guide", "-s", "audit", "-t", str(apk), "--no-devices", "--json", "-"],
                EXIT_OK,
            ),
            (["--log-level", "debug", "workspace", "list", "-F", "json"], EXIT_OK),
            (["--log-level", "debug", "ai", "show", "-F", "json"], EXIT_OK),
        ]

        for argv, expected_code in commands_expecting_json:
            res = runner.invoke(app, argv)
            assert res.exit_code == expected_code, f"Failed on {argv}: {res.output}"
            parsed = json.loads(res.stdout)
            assert isinstance(parsed, (dict, list)), f"Non-JSON root for {argv}"


class TestIocCommand:
    def test_ioc_table_json_sarif_markdown_and_filters(self, analyst_dex_bytes, tmp_path):
        apk = _make_apk(tmp_path / "ioc_app.apk", analyst_dex_bytes, packed=False)

        # 1. JSON output & default non-plain filtering (including weak_crypto & subcategories)
        res_json = runner.invoke(app, ["ioc", str(apk), "--json", "-"])
        assert res_json.exit_code == EXIT_OK
        data = json.loads(res_json.stdout)
        assert data["dex_count"] == 1
        assert data["total_iocs"] >= 5
        cats = {it["category"] for it in data["items"]}
        assert {"secret", "url", "anti_analysis", "ip", "weak_crypto"}.issubset(cats)
        assert "plain" not in cats
        assert data["by_severity"]["critical"] >= 1
        assert any(it.get("subcategory") == "aws_access_key" for it in data["items"])

        # 2. Severity filter (--severity critical -> only critical hits)
        res_crit = runner.invoke(app, ["ioc", str(apk), "-S", "critical", "--json", "-"])
        assert res_crit.exit_code == EXIT_OK
        crit_items = json.loads(res_crit.stdout)["items"]
        assert crit_items and all(it["severity"] == "critical" for it in crit_items)

        # 3. Category + search filter
        res_cat = runner.invoke(app, ["ioc", str(apk), "-c", "url", "-s", "evil.example", "--json", "-"])
        assert res_cat.exit_code == EXIT_OK
        url_items = json.loads(res_cat.stdout)["items"]
        assert len(url_items) == 1
        assert "http://c2.evil.example/gate" in url_items[0]["value"]

        # 4. SARIF 2.1.0 output
        res_sarif = runner.invoke(app, ["ioc", str(apk), "-F", "sarif"])
        assert res_sarif.exit_code == EXIT_OK
        sarif = json.loads(res_sarif.stdout)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 4

        # 5. Markdown file output & Chinese TUI output
        md_file = tmp_path / "ioc.md"
        res_md = runner.invoke(app, ["ioc", str(apk), "-F", "markdown", "-o", str(md_file), "--lang", "zh"])
        assert res_md.exit_code == EXIT_OK
        assert "失陷指标与敏感特征汇总" in md_file.read_text(encoding="utf-8")

        res_zh = runner.invoke(app, ["ioc", str(apk), "--lang", "zh"])
        assert res_zh.exit_code == EXIT_OK
        assert "失陷指标与敏感特征汇总" in res_zh.output
        assert "推荐下一步" in res_zh.output


class TestDisasmCommand:
    def test_disasm_java_and_smali_specs_class_listing_and_exports(self, analyst_dex_bytes, tmp_path):
        apk = _make_apk(tmp_path / "disasm_app.apk", analyst_dex_bytes, packed=False)
        dex_file = tmp_path / "classes.dex"
        dex_file.write_bytes(analyst_dex_bytes)

        # 1. Java Class::method notation on APK in English & Chinese
        res_en = runner.invoke(app, ["disasm", str(apk), "com.acme.app.Main::run"])
        assert res_en.exit_code == EXIT_OK
        assert "METHOD DISASSEMBLY" in res_en.output
        assert "const-string" in res_en.output
        assert "invoke-static" in res_en.output

        res_zh = runner.invoke(app, ["disasm", str(dex_file), "com.acme.app.Main::run", "--lang", "zh"])
        assert res_zh.exit_code == EXIT_OK
        assert "Dalvik 方法字节码反汇编" in res_zh.output

        # 2. Smali descriptor notation with trailing signature + instruction search filter
        res_smali_spec = runner.invoke(
            app,
            ["disasm", str(apk), "-m", "Lcom/acme/app/Main;->run()V", "-s", "invoke", "--json", "-"],
        )
        assert res_smali_spec.exit_code == EXIT_OK
        dis_data = json.loads(res_smali_spec.stdout)
        assert dis_data["method_name"] == "run"
        assert dis_data["instructions"]
        assert all("invoke" in i["mnemonic"] for i in dis_data["instructions"])

        # 3. Smali text export format
        res_smali_fmt = runner.invoke(app, ["disasm", str(dex_file), "com.acme.app.Main::run", "-F", "smali"])
        assert res_smali_fmt.exit_code == EXIT_OK
        assert ".method" in res_smali_fmt.stdout
        assert ".end method" in res_smali_fmt.stdout

        # 4. --class method listing mode
        res_cls = runner.invoke(app, ["disasm", str(dex_file), "--class", "com.acme.app.Main"])
        assert res_cls.exit_code == EXIT_OK
        assert "run" in res_cls.output
        assert "secretStub" in res_cls.output

        # 5. Missing method on valid class suggests available methods!
        res_miss = runner.invoke(app, ["disasm", str(dex_file), "com.acme.app.Main::doesNotExist"])
        assert res_miss.exit_code == EXIT_NOT_FOUND
        assert "run" in res_miss.output
        assert "secretStub" in res_miss.output


class TestEnrichedExistingCommands:
    def test_scan_directory_triage_batch_summary_and_recursive(self, analyst_dex_bytes, tmp_path):
        sub = tmp_path / "apks" / "nested"
        sub.mkdir(parents=True)
        _make_apk(tmp_path / "apks" / "packed.apk", analyst_dex_bytes, packed=True)
        _make_apk(sub / "clean.apk", analyst_dex_bytes, packed=False)

        # Direct directory scan renders TUI triage summary without crashing
        res_dir = runner.invoke(app, ["scan", str(tmp_path / "apks"), "--recursive"])
        assert res_dir.exit_code == EXIT_OK
        assert "BATCH APK TRIAGE SUMMARY" in res_dir.output
        assert "packed.apk" in res_dir.output
        assert "clean.apk" in res_dir.output
        assert "Failed to determine ELF class" not in res_dir.output

        # --batch --summary --json - outputs structured summary JSON
        res_sum_json = runner.invoke(
            app,
            ["scan", str(tmp_path / "apks"), "--batch", "--summary", "--recursive", "--json", "-"],
        )
        assert res_sum_json.exit_code == EXIT_OK
        summary = json.loads(res_sum_json.stdout)
        assert summary["total"] == 2
        assert summary["packed_count"] == 1
        assert summary["clean_count"] == 1

        # --batch -o writes JSONL file cleanly
        jsonl_out = tmp_path / "out.jsonl"
        res_jsonl = runner.invoke(
            app,
            ["scan", str(tmp_path / "apks"), "--batch", "--recursive", "-o", str(jsonl_out)],
        )
        assert res_jsonl.exit_code == EXIT_OK
        lines = [json.loads(line) for line in jsonl_out.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(lines) == 2

    def test_inspect_packages_filters_and_apk_embedded_dex_drilldown(self, analyst_dex_bytes, tmp_path):
        dex_file = tmp_path / "classes.dex"
        dex_file.write_bytes(analyst_dex_bytes)
        apk = _make_apk(tmp_path / "app.apk", analyst_dex_bytes, packed=False)

        # DEX package hierarchy tree + health filter
        res_dex = runner.invoke(
            app,
            ["inspect", str(dex_file), "--packages", "--classes", "--health", "vmp_stub"],
        )
        assert res_dex.exit_code == EXIT_OK
        assert "Package Hierarchy" in res_dex.output
        assert "com.acme.app" in res_dex.output
        assert "Health Score" in res_dex.output

        # APK embedded DEX drill-down via --disasm
        res_apk_dis = runner.invoke(
            app,
            ["inspect", str(apk), "--disasm", "Lcom/acme/app/Main;->run"],
        )
        assert res_apk_dis.exit_code == EXIT_OK
        assert "APK OVERVIEW" in res_apk_dis.output
        assert "const-string" in res_apk_dis.output

    def test_vmp_and_xref_on_apk_with_sensitive_and_search(self, analyst_dex_bytes, tmp_path):
        apk = _make_apk(tmp_path / "app.apk", analyst_dex_bytes, packed=False)

        res_vmp = runner.invoke(app, ["vmp", str(apk), "-s", "secretStub"])
        assert res_vmp.exit_code == EXIT_OK
        assert "VMP CLASSIFICATION" in res_vmp.output
        assert "secretStub" in res_vmp.output

        res_xref = runner.invoke(app, ["xref", str(apk), "--sensitive", "-s", "c2.evil"])
        assert res_xref.exit_code == EXIT_OK
        assert "XREF SUMMARY" in res_xref.output
        assert "Sensitive API Call Sites" in res_xref.output
        assert "Matching String References" in res_xref.output

    def test_verify_strict_and_single_dex_export_bilingual(self, tmp_dex, analyst_dex_bytes, tmp_path):
        nop_dex = tmp_path / "nop_encrypted.dex"
        nop_dex.write_bytes(analyst_dex_bytes)
        bad_dex = tmp_path / "bad.dex"
        bad_dex.write_bytes(b"dex\n035\x00" + b"\x00" * 104)

        assert runner.invoke(app, ["verify", str(tmp_dex), "--strict"]).exit_code == EXIT_OK
        assert runner.invoke(app, ["verify", str(nop_dex), "--strict"]).exit_code == EXIT_ERROR
        assert runner.invoke(app, ["verify", str(bad_dex), "--strict"]).exit_code == EXIT_ERROR

        # Single-DEX file export in Chinese
        fart_dir = tmp_path / "fart_zh"
        res_exp = runner.invoke(app, ["export", str(nop_dex), "-o", str(fart_dir), "--lang", "zh"])
        assert res_exp.exit_code == EXIT_OK
        assert "FART 格式导出明细" in res_exp.output

    def test_dump_json_stdout_and_workspace_search_filter(self, analyst_dex_bytes, tmp_path, monkeypatch):
        monkeypatch.setenv("UNPACK_HOME", str(tmp_path / "ws_home"))
        apk = _make_apk(tmp_path / "dump.apk", analyst_dex_bytes, packed=True)
        out_dir = tmp_path / "dumped"

        def _fake_dispatch(self, apk, scan_result, output_dir, **kwargs):
            d = output_dir / "classes_000.dex"
            d.write_bytes(analyst_dex_bytes)
            return SimpleNamespace(dex_files=[d], duration_ms=33, error=None)

        monkeypatch.setattr("unpack.core.dispatcher.Dispatcher.dispatch", _fake_dispatch)

        res_dump = runner.invoke(app, ["dump", str(apk), "-o", str(out_dir), "--json", "-"])
        assert res_dump.exit_code == EXIT_OK
        dump_json = json.loads(res_dump.stdout)
        assert dump_json["dumped_count"] == 1
        assert dump_json["unique_count"] == 1

        # Workspace list filtering by --tag and --search
        runner.invoke(app, ["workspace", "create", "Bank VMP Case", "--tags", "finance,vmp"])
        runner.invoke(app, ["workspace", "create", "Game Mod Review", "--tags", "unity"])

        res_tag = runner.invoke(app, ["workspace", "list", "--tag", "vmp", "--json", "-"])
        assert res_tag.exit_code == EXIT_OK
        tag_items = json.loads(res_tag.stdout)
        assert len(tag_items) == 1 and tag_items[0]["name"] == "Bank VMP Case"

        res_q = runner.invoke(app, ["workspace", "list", "-s", "Game", "-F", "json"])
        assert res_q.exit_code == EXIT_OK
        q_items = json.loads(res_q.stdout)
        assert len(q_items) == 1 and q_items[0]["name"] == "Game Mod Review"


class TestActionableErrorErgonomics:
    def test_corrupt_apk_and_corrupt_dex_never_emit_raw_tracebacks(self, tmp_path):
        corrupt_apk = tmp_path / "broken.apk"
        corrupt_apk.write_bytes(b"NOT_A_ZIP_ARCHIVE_PAYLOAD")
        corrupt_dex = tmp_path / "broken.dex"
        corrupt_dex.write_bytes(b"TRUNCATED_GARBAGE")

        error_cases = [
            (["scan", str(corrupt_apk)], EXIT_ERROR, "INVALID_APK"),
            (["inspect", str(corrupt_apk)], EXIT_ERROR, "INVALID_APK"),
            (["dump", str(corrupt_apk)], EXIT_ERROR, "INVALID_APK"),
            (["pipeline", str(corrupt_apk), "--no-devices"], EXIT_ERROR, "INVALID_APK"),
            (["report", str(corrupt_apk)], EXIT_ERROR, "INVALID_APK"),
            (["inspect", str(corrupt_dex)], EXIT_ERROR, "INVALID_DEX"),
            (["ioc", str(corrupt_dex)], EXIT_ERROR, "INVALID_DEX"),
            (["disasm", str(corrupt_dex), "com.A::b"], EXIT_ERROR, "INVALID_DEX"),
            (["inspect", str(tmp_path)], EXIT_ERROR, "EXPECTED_FILE"),
        ]

        for argv, expected_exit, expected_code in error_cases:
            res_tui = runner.invoke(app, argv)
            assert res_tui.exit_code == expected_exit, f"Unexpected exit for {argv}: {res_tui.output}"
            assert "Traceback (most recent call last)" not in res_tui.output
            assert "Hint:" in res_tui.output

            # Also verify structured JSON error when `--json -` is appended (for commands supporting -j)
            if argv[0] != "report":
                res_j = runner.invoke(app, [*argv, "--json", "-"])
            else:
                res_j = runner.invoke(app, [*argv, "-F", "json"])
            assert res_j.exit_code == expected_exit
            err_obj = json.loads(res_j.stdout)
            assert "error" in err_obj
            assert err_obj["code"] == expected_code

    def test_missing_targets_return_deterministic_exit_not_found(self, tmp_path):
        missing = tmp_path / "does_not_exist.apk"
        for cmd in ("scan", "inspect", "vmp", "xref", "ioc", "report", "pipeline"):
            argv = [cmd, str(missing), "-F", "json"] if cmd == "report" else [cmd, str(missing), "--json", "-"]
            res = runner.invoke(app, argv)
            assert res.exit_code == EXIT_NOT_FOUND, f"{cmd} returned {res.exit_code}"
            err = json.loads(res.stdout)
            assert err["code"] == "FILE_NOT_FOUND"
            assert err["exit_code"] == EXIT_NOT_FOUND

        # Batch mode on missing directory also returns EXIT_NOT_FOUND
        res_batch = runner.invoke(app, ["scan", str(tmp_path / "no_dir"), "--batch", "--json", "-"])
        assert res_batch.exit_code == EXIT_NOT_FOUND

    def test_oversized_apk_dex_entry_rejected_safely(self, tmp_path, monkeypatch):
        from unpack.cli import common as cli_common

        monkeypatch.setattr(cli_common, "_MAX_SINGLE_DEX_BYTES", 1024)
        bomb_apk = tmp_path / "bomb.apk"
        with zipfile.ZipFile(bomb_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("classes.dex", b"0" * 8192)
            zf.writestr("AndroidManifest.xml", b"manifest")

        res = runner.invoke(app, ["ioc", str(bomb_apk), "--json", "-"])
        assert res.exit_code == EXIT_ERROR
        err = json.loads(res.stdout)
        assert err["code"] == "INVALID_APK"
        assert "exceeds safety limit" in err["error"]

    def test_clean_apk_scan_still_returns_exit_no_packer(self, analyst_dex_bytes, tmp_path):
        clean_apk = _make_apk(tmp_path / "clean.apk", analyst_dex_bytes, packed=False)
        res = runner.invoke(app, ["scan", str(clean_apk)])
        assert res.exit_code == EXIT_NO_PACKER
        assert "NO PACKER" in res.output


class TestNewFormatRenderersUnit:
    def test_new_renderers_handle_empty_and_populated_inputs(self):
        buf = io.StringIO()
        con = Console(file=buf, theme=UNPACK_THEME, no_color=True, width=100)
        print_ioc_summary(
            con,
            {
                "target": "sample.apk",
                "dex_count": 1,
                "total_strings_scanned": 50,
                "total_iocs": 0,
                "by_severity": {},
                "by_category": {},
                "items": [],
            },
        )
        print_disasm_result(
            con,
            {
                "class_name": "com.acme.Native",
                "method_name": "init",
                "signature": "()V",
                "health": "native",
                "instructions": [],
            },
        )
        print_batch_scan_summary(
            con,
            {
                "directory": "./apks",
                "total": 1,
                "packed_count": 0,
                "clean_count": 0,
                "error_count": 1,
                "results": [{"file": "corrupt.apk", "error": "Bad magic"}],
            },
        )
        text = buf.getvalue()
        assert "IOC INTELLIGENCE SUMMARY" in text
        assert "METHOD DISASSEMBLY" in text
        assert "BATCH APK TRIAGE SUMMARY" in text


class TestWave2Synergy:
    def test_scan_surfaces_frameworks_native_obfuscators_and_anti_frida_risk(
        self, analyst_dex_bytes, tmp_path, monkeypatch
    ):
        # Build a Flutter + UPX native-obfuscated + Promon SHIELD (extreme anti-Frida) APK
        apk = tmp_path / "flutter_promon.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", analyst_dex_bytes)
            zf.writestr("AndroidManifest.xml", b"manifest")
            zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF" + b"\x00" * 64)
            zf.writestr("lib/arm64-v8a/libcustom_sec.so", b"\x7fELF" + b"\x00" * 32 + b"UPX!" + b"\x00" * 32)
            zf.writestr("lib/arm64-v8a/libpromon.so", b"\x7fELF" + b"\x00" * 64)

        # 1. English TUI scan + verbose table
        res_en = runner.invoke(app, ["scan", str(apk), "-v"])
        assert res_en.exit_code == EXIT_OK
        assert "Anti-Frida Risk" in res_en.output
        assert "EXTREME" in res_en.output
        assert "Flutter" in res_en.output
        assert "Native Obfuscation" in res_en.output
        assert "UPX" in res_en.output
        assert "Native Obfuscators & Bridges" in res_en.output

        # 2. Chinese TUI scan
        res_zh = runner.invoke(app, ["scan", str(apk), "--lang", "zh"])
        assert res_zh.exit_code == EXIT_OK
        assert "反 Frida 对抗风险" in res_zh.output
        assert "Native 混淆/加固" in res_zh.output

        # 3. Default JSON contract (6 keys) stays 100% intact, verbose JSON includes Wave-2 fields
        res_json = runner.invoke(app, ["scan", str(apk), "--json", "-"])
        assert res_json.exit_code == EXIT_OK
        basic_d = json.loads(res_json.stdout)
        assert set(basic_d.keys()) == {
            "packer_name",
            "packer_version",
            "confidence",
            "protection_level",
            "matched_signatures",
            "details",
        }
        res_vjson = runner.invoke(app, ["scan", str(apk), "-v", "--json", "-"])
        verb_d = json.loads(res_vjson.stdout)
        assert "Flutter" in verb_d["detected_frameworks"]
        assert any("UPX" in x for x in verb_d["native_obfuscators"])
        assert verb_d["anti_frida_risk"] == "extreme"

        # 4. Strict TERM=dumb 7-bit ASCII on non-CJK protector (Promon SHIELD + Flutter + UPX)
        monkeypatch.setenv("TERM", "dumb")
        monkeypatch.setenv("NO_COLOR", "1")
        res_dumb = runner.invoke(app, ["scan", str(apk), "-v"])
        assert res_dumb.exit_code == EXIT_OK
        assert all(ord(c) < 128 for c in res_dumb.stdout), [
            (i, c, hex(ord(c))) for i, c in enumerate(res_dumb.stdout) if ord(c) >= 128
        ]

    def test_ai_offline_provider_out_of_the_box_and_missing_key_hint(
        self, analyst_dex_bytes, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("UNPACK_HOME", str(tmp_path / "ai_home"))
        for k in ("UNPACK_AI_PROVIDER", "UNPACK_AI_API_KEY", "UNPACK_AI_MODEL", "UNPACK_AI_BASE_URL"):
            monkeypatch.delenv(k, raising=False)

        apk = _make_apk(tmp_path / "packed.apk", analyst_dex_bytes, packed=True)

        # 1. `unpack ai providers` lists zero-key `offline` preset in JSON and TUI
        res_prov_json = runner.invoke(app, ["ai", "providers", "--json", "-"])
        assert res_prov_json.exit_code == EXIT_OK
        presets = json.loads(res_prov_json.stdout)
        offline_preset = next(p for p in presets if p["id"] == "offline")
        assert offline_preset["requires_api_key"] is False

        res_prov_tui = runner.invoke(app, ["ai", "providers"])
        assert res_prov_tui.exit_code == EXIT_OK
        assert "offline" in res_prov_tui.output

        # 2. Unconfigured default cloud provider suggests `--provider offline` in hint!
        res_no_key = runner.invoke(app, ["ai", "analyze", str(apk), "--json", "-"])
        assert res_no_key.exit_code != EXIT_OK
        err_no_key = json.loads(res_no_key.stdout)
        assert "--provider offline" in err_no_key.get("hint", "")

        res_test_fail = runner.invoke(app, ["ai", "test", "--json", "-"])
        assert res_test_fail.exit_code != EXIT_OK
        test_fail_d = json.loads(res_test_fail.stdout)
        assert "--provider offline" in test_fail_d.get("hint", "")

        # 3. One-shot `--provider offline` works out-of-the-box with zero API key across all 4 modules!
        for argv in (
            ["ai", "test", "--provider", "offline", "--json", "-"],
            ["ai", "analyze", str(apk), "-m", "scan", "--provider", "offline", "--json", "-"],
            ["ai", "analyze", str(apk), "-m", "security", "--provider", "offline", "--json", "-"],
            ["ai", "analyze", str(apk), "-m", "vmp", "--provider", "offline", "--json", "-"],
            [
                "ai",
                "analyze",
                str(apk),
                "-m",
                "method",
                "--method",
                "com.acme.app.Main::run",
                "--provider",
                "offline",
                "--json",
                "-",
            ],
        ):
            res_ok = runner.invoke(app, argv)
            assert res_ok.exit_code == EXIT_OK, f"Failed {argv}: {res_ok.output}"
            parsed = json.loads(res_ok.stdout)
            assert parsed["provider"] == "offline"
        # 4. `--offline-fallback` also gracefully succeeds when cloud key is missing
        res_fb = runner.invoke(app, ["ai", "analyze", str(apk), "--offline-fallback"])
        assert res_fb.exit_code == EXIT_OK
        assert "offline" in res_fb.output


class TestWave3SuperAppStreamingAndBundles:
    def test_iter_dex_blobs_natural_ordering_and_generator_streaming(self, analyst_dex_bytes, tmp_path):
        from unpack.cli.common import _MAX_TOTAL_DEX_BYTES, dex_natural_sort_key, iter_dex_blobs

        # 2 GiB archive limit supports 54+ DEX super-apps (>512 MiB raw DEX)
        assert _MAX_TOTAL_DEX_BYTES >= 2 * 1024 * 1024 * 1024

        scrambled = ["classes10.dex", "classes2.dex", "classes.dex", "classes20.dex", "classes3.dex"]
        assert sorted(scrambled, key=dex_natural_sort_key) == [
            "classes.dex",
            "classes2.dex",
            "classes3.dex",
            "classes10.dex",
            "classes20.dex",
        ]

        multi_apk = tmp_path / "superapp.apk"
        with zipfile.ZipFile(multi_apk, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"manifest")
            for name in scrambled:
                zf.writestr(name, analyst_dex_bytes)

        stream = iter_dex_blobs(multi_apk)
        # Must be a true lazy iterator/generator, not a pre-materialized list
        assert hasattr(stream, "__next__") and not isinstance(stream, list)
        yielded_names = [name for name, _ in stream]
        assert yielded_names == [
            "classes.dex",
            "classes2.dex",
            "classes3.dex",
            "classes10.dex",
            "classes20.dex",
        ]

        # `unpack scan -v` renders DEX table in natural classes.dex, classes2.dex ... classes20.dex order
        res_scan_v = runner.invoke(app, ["scan", str(multi_apk), "-v"])
        assert res_scan_v.exit_code == EXIT_NO_PACKER
        pos_1 = res_scan_v.stdout.index("classes.dex")
        pos_2 = res_scan_v.stdout.index("classes2.dex")
        pos_3 = res_scan_v.stdout.index("classes3.dex")
        pos_10 = res_scan_v.stdout.index("classes10.dex")
        pos_20 = res_scan_v.stdout.index("classes20.dex")
        assert pos_1 < pos_2 < pos_3 < pos_10 < pos_20

        # `unpack inspect` JSON and TUI also list embedded DEX files in natural order
        res_insp_j = runner.invoke(app, ["inspect", str(multi_apk), "--json", "-"])
        assert res_insp_j.exit_code == EXIT_OK
        insp_dex_names = [d["name"] for d in json.loads(res_insp_j.stdout)["dex_files"]]
        assert insp_dex_names == [
            "classes.dex",
            "classes2.dex",
            "classes3.dex",
            "classes10.dex",
            "classes20.dex",
        ]

    def test_apks_and_xapk_split_bundles_work_across_ioc_vmp_xref_and_disasm(
        self, analyst_dex_bytes, tmp_path
    ):
        base_buf = io.BytesIO()
        with zipfile.ZipFile(base_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"manifest")
            zf.writestr("classes10.dex", analyst_dex_bytes)
            zf.writestr("classes2.dex", analyst_dex_bytes)
            zf.writestr("classes.dex", analyst_dex_bytes)

        feat_buf = io.BytesIO()
        with zipfile.ZipFile(feat_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"manifest")
            zf.writestr("classes.dex", analyst_dex_bytes)

        for ext in (".apks", ".xapk"):
            bundle_path = tmp_path / f"split_bundle{ext}"
            with zipfile.ZipFile(bundle_path, "w", zipfile.ZIP_DEFLATED) as outer:
                outer.writestr("splits/split_feature_pay.apk", feat_buf.getvalue())
                outer.writestr("splits/base-master.apk", base_buf.getvalue())

            # 1. `unpack vmp` streams all 4 DEX files from the split bundle
            r_vmp = runner.invoke(app, ["vmp", str(bundle_path), "--json", "-"])
            assert r_vmp.exit_code == EXIT_OK, r_vmp.output
            vmp_d = json.loads(r_vmp.stdout)
            assert vmp_d["total_methods"] == 12  # 3 methods * 4 DEX entries
            assert [m["dex_file"] for m in vmp_d["vmp_methods"]] == [
                "classes.dex",
                "classes2.dex",
                "classes10.dex",
                "split_feature_pay__classes.dex",
            ]

            # 2. `unpack ioc` extracts clean indicators across the split bundle
            r_ioc = runner.invoke(app, ["ioc", str(bundle_path), "--json", "-"])
            assert r_ioc.exit_code == EXIT_OK, r_ioc.output
            ioc_d = json.loads(r_ioc.stdout)
            assert ioc_d["dex_count"] == 4
            assert ioc_d["by_category"].get("secret", 0) >= 1

            # 3. `unpack xref` & `unpack disasm` work seamlessly on `.apks` / `.xapk`
            r_xref = runner.invoke(app, ["xref", str(bundle_path), "--json", "-"])
            assert r_xref.exit_code == EXIT_OK, r_xref.output

            r_dis = runner.invoke(
                app,
                ["disasm", str(bundle_path), "com.acme.app.Main::run", "--json", "-"],
            )
            assert r_dis.exit_code == EXIT_OK, r_dis.output
            assert json.loads(r_dis.stdout)["dex_file"] == "classes.dex"

    def test_ioc_propagates_clean_finding_value_and_pipeline_execute_omits_redundant_next_steps(
        self, analyst_dex_bytes, tmp_path, monkeypatch
    ):
        from unpack.analysis import ioc as ioc_mod
        from unpack.analysis.ioc import IocFinding

        orig_classify = ioc_mod.classify_ioc

        def _stub_classify(val: str):
            if "http://c2.evil.example/gate" in val:
                return IocFinding(
                    value="http://c2.evil.example/gate",
                    category="url",
                    extended_category="url",
                    subcategory="suspicious_endpoint",
                    severity="high",
                    confidence=0.95,
                )
            return orig_classify(val)

        monkeypatch.setattr(ioc_mod, "classify_ioc", _stub_classify)
        apk = _make_apk(tmp_path / "clean_pipe.apk", analyst_dex_bytes, packed=True)
        r_ioc = runner.invoke(app, ["ioc", str(apk), "--json", "-"])
        assert r_ioc.exit_code == EXIT_OK
        urls = [it["value"] for it in json.loads(r_ioc.stdout)["items"] if it["category"] == "url"]
        assert "http://c2.evil.example/gate" in urls

        out_dir = tmp_path / "pipe_exec_out"
        r_pipe = runner.invoke(
            app,
            [
                "pipeline",
                str(apk),
                "--mode",
                "offline",
                "--no-devices",
                "--execute",
                "-o",
                str(out_dir),
            ],
        )
        assert r_pipe.exit_code == EXIT_OK, r_pipe.output
        assert "Next steps:" not in r_pipe.stdout
        assert "7/7" in r_pipe.stdout


