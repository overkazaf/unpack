"""Packer & framework signature database — 30 domestic and international Android protectors."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class _PackerSig:
    so_files: list[str] = field(default_factory=list)
    asset_files: list[str] = field(default_factory=list)
    app_classes: list[str] = field(default_factory=list)
    dex_class_prefixes: list[str] = field(default_factory=list)
    cert_keywords: list[str] = field(default_factory=list)
    vmp_indicators: list[str] = field(default_factory=list)
    dex2c_indicators: list[str] = field(default_factory=list)
    version_hints: list[tuple[str, str]] = field(default_factory=list)
    # Additive commercial precision fields
    so_regexes: list[str] = field(default_factory=list)
    asset_prefixes: list[str] = field(default_factory=list)
    anti_frida_level: str = "low"  # "low" | "medium" | "high" | "extreme"
    default_protection: str = ""


PackerSignature = _PackerSig


@dataclass(frozen=True)
class FrameworkSignature:
    """Cross-platform mobile framework signature used for false-positive disambiguation."""

    name: str
    so_files: tuple[str, ...] = ()
    asset_markers: tuple[str, ...] = ()
    entry_prefixes: tuple[str, ...] = ()
    dex_markers: tuple[bytes, ...] = ()
    owns_primary_logic: bool = False


FRAMEWORK_SIGNATURES: tuple[FrameworkSignature, ...] = (
    FrameworkSignature(
        name="Flutter",
        so_files=("libflutter.so", "libapp.so"),
        entry_prefixes=("assets/flutter_assets/",),
        dex_markers=(b"Lio/flutter/embedding/", b"Lio/flutter/app/FlutterApplication;"),
        owns_primary_logic=True,
    ),
    FrameworkSignature(
        name="React Native (Hermes)",
        so_files=("libhermes.so", "libhermes_executor.so"),
        asset_markers=("assets/index.android.bundle",),
        dex_markers=(b"Lcom/facebook/hermes/",),
        owns_primary_logic=True,
    ),
    FrameworkSignature(
        name="React Native",
        so_files=("libreactnativejni.so", "libreactnative.so", "libfbjni.so"),
        asset_markers=("assets/index.android.bundle",),
        dex_markers=(b"Lcom/facebook/react/ReactApplication;",),
        owns_primary_logic=True,
    ),
    FrameworkSignature(
        name="Unity (IL2CPP)",
        so_files=("libil2cpp.so",),
        entry_prefixes=("assets/bin/Data/Managed/Metadata/",),
        owns_primary_logic=True,
    ),
    FrameworkSignature(
        name="Unity",
        so_files=("libunity.so",),
        entry_prefixes=("assets/bin/Data/",),
        owns_primary_logic=True,
    ),
    FrameworkSignature(
        name="Xamarin / .NET MAUI",
        so_files=("libmonodroid.so", "libmonosgen-2.0.so", "libxamarin-app.so"),
        entry_prefixes=("assemblies/",),
        dex_markers=(b"Lmono/MonoPackageManager;", b"Lcrc64"),
        owns_primary_logic=True,
    ),
    FrameworkSignature(
        name="Kotlin / Compose",
        dex_markers=(b"Landroidx/compose/runtime/", b"Landroidx/compose/ui/"),
        owns_primary_logic=False,
    ),
    FrameworkSignature(
        name="Kotlin",
        entry_prefixes=("kotlin/",),
        dex_markers=(b"Lkotlin/Metadata;", b"Lkotlin/jvm/internal/Intrinsics;"),
        owns_primary_logic=False,
    ),
    FrameworkSignature(
        name="Cordova / Capacitor",
        asset_markers=("assets/www/cordova.js", "assets/capacitor.config.json"),
        dex_markers=(b"Lorg/apache/cordova/", b"Lcom/getcapacitor/BridgeActivity;"),
        owns_primary_logic=True,
    ),
    FrameworkSignature(
        name="Unreal Engine",
        so_files=("libUE4.so", "libUnreal.so"),
        dex_markers=(b"Lcom/epicgames/ue4/GameActivity;", b"Lcom/epicgames/unreal/GameActivity;"),
        owns_primary_logic=True,
    ),
    FrameworkSignature(
        name="Cocos2d",
        so_files=("libcocos2djs.so", "libcocos2dlua.so", "libcocos2dcpp.so", "libcocos.so"),
        dex_markers=(b"Lorg/cocos2dx/lib/Cocos2dxActivity;",),
        owns_primary_logic=True,
    ),
)

KNOWN_FRAMEWORK_SOS: frozenset[str] = frozenset(
    {
        "libflutter.so",
        "libapp.so",
        "libhermes.so",
        "libhermes_executor.so",
        "libreactnativejni.so",
        "libreactnative.so",
        "libfbjni.so",
        "libjscexecutor.so",
        "libjsi.so",
        "libyoga.so",
        "libunity.so",
        "libil2cpp.so",
        "libmain.so",
        "libmonobdwgc-2.0.so",
        "libmonodroid.so",
        "libmonosgen-2.0.so",
        "libxamarin-app.so",
        "libUE4.so",
        "libUnreal.so",
        "libcocos2djs.so",
        "libcocos2dlua.so",
        "libcocos2dcpp.so",
        "libcocos.so",
        "libc++_shared.so",
        "libBugly.so",
        "libBugly-rqd.so",
        "libBugly_Native.so",
        "libbuglyrqd.so",
        "libxcrash.so",
        "libxcrash_dumper.so",
        "libmarsxlog.so",
        "libmmkv.so",
        "libsqliteJni.so",
    }
)


PACKER_SIGNATURES: dict[str, _PackerSig] = {
    # ── Chinese domestic packers ──────────────────────────────────────

    "360加固保": _PackerSig(
        so_files=[
            "libjiagu.so", "libjiagu_a64.so", "libjiagu_64.so",
            "libjiagu_x86.so", "libjiagu_x64.so",
            "libprotectClass.so", "libjiagu_art.so", "libjiagu_ls.so",
            "libjiagu_ls_a64.so", "libjiagu_vmp.so",
            "libjgdtc.so", "libjgdtc_a64.so", "libjgdtc_x86.so", "libjgdtc_x64.so",
        ],
        asset_files=[
            "libjiagu.so", "libjiagu_a64.so", "libjiagu_64.so",
            "libjiagu_x86.so", "libjiagu_x64.so",
            ".appkey", ".jgapp",
        ],
        app_classes=[
            "com.stub.StubApp",
            "com.qihoo.util.StubApp",
            "com.qihoo360.replugin.loader.a.PluginApp",
        ],
        dex_class_prefixes=["Lcom/stub/StubApp", "Lcom/qihoo/util/StubApp"],
        cert_keywords=["qihoo", "360"],
        vmp_indicators=["libjiagu_vmp.so", "libjiagu_ls.so", "libjiagu_ls_a64.so"],
        dex2c_indicators=["libjgdtc.so", "libjgdtc_a64.so", "libjgdtc_x86.so", "libjgdtc_x64.so"],
        version_hints=[
            ("libjgdtc_a64.so", "v5 (dex2c arm64)"),
            ("libjgdtc.so", "v4 (dex2c)"),
            ("libjiagu_vmp.so", "v5 (vmp)"),
            ("libjiagu_ls.so", "v4 (vmp)"),
            ("libjiagu_64.so", "v4 (64-bit)"),
            ("libjiagu_a64.so", "v3"),
            ("libjiagu_art.so", "v2 (art)"),
            ("libprotectClass.so", "v1"),
            ("monster.dex", "v1 (monster)"),
        ],
        anti_frida_level="high",
    ),

    "腾讯乐固": _PackerSig(
        # NOTE: Generic SDK SOs (`libmain.so` from Unity, standalone `libBugly.so`
        # crash SDK, `liblbs.so` location SDK) are intentionally excluded from
        # standalone SO triggers to eliminate Unity & Bugly SDK false positives.
        so_files=[
            "libshell-super.so", "libshellx-super.so",
            "libshell-super.2019.so", "libshellx-super.2019.so",
            "libshell-super.2021.so", "libshellx-super.2021.so",
            "libshell-super.2023.so", "libshellx-super.2023.so",
            "libtxAppProtect.so",
            "libBugly-yaq.so", "libzBugly-yaq.so",
            "libshell.so", "libshella.so", "libshellx.so",
            "libtup.so", "liblegudb.so",
        ],
        so_regexes=[
            r"^libshell[ax]?-\d+(?:\.\d+)+\.so$",
            r"^libshellx?-super\.\d{4}\.so$",
        ],
        asset_files=[
            "tosversion", "0OO00l111l1l", "o0oooOO0ooOo.dat",
            "00O000ll111l.dex", "000O00ll111l.dex",
            "0000000lllll.dex", "00000olllll.dex",
            "mix.dex", "mixz.dex", "yaq.dex",
        ],
        app_classes=[
            "com.tencent.StubShell.TxAppEntry",
            "com.tencent.bugly.legu.CrashModule",
        ],
        dex_class_prefixes=["Lcom/tencent/StubShell/"],
        cert_keywords=["tencent"],
        vmp_indicators=[
            "libshell-super.2.so", "libshell-super.2019.so",
            "libshell-super.2021.so", "libshell-super.2023.so",
            "libBugly-yaq.so", "libzBugly-yaq.so",
        ],
        dex2c_indicators=[],
        version_hints=[
            ("libshell-super.2023.so", "v4 (2023+ enterprise)"),
            ("libshell-super.2021.so", "v4 (2021+ enterprise)"),
            ("libshell-super.2019.so", "v3 (2019+)"),
            ("libshellx-super.2019.so", "v3 (2019+ x86)"),
            ("libBugly-yaq.so", "v3 (yaq)"),
            ("libshell-super.so", "v2"),
            ("libtup.so", "v1"),
            ("liblegudb.so", "v1"),
        ],
        anti_frida_level="high",
    ),

    "腾讯御安全": _PackerSig(
        so_files=[
            "libtosprotection.so",
            "libtosprotection.armeabi.so", "libtosprotection.armeabi-v7a.so",
            "libtosprotection.arm64-v8a.so",
            "libtosprotection.x86.so",
            "libTmsdk-2.0.9-mfr.so",
        ],
        asset_files=["t86", "tosversion"],
        app_classes=["com.tencent.tos.TosApplication"],
        dex_class_prefixes=["Lcom/tencent/tos/"],
        cert_keywords=[],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[
            ("libtosprotection.arm64-v8a.so", "arm64"),
            ("libtosprotection.x86.so", "multi-arch"),
            ("libtosprotection.so", "default"),
        ],
        anti_frida_level="medium",
    ),

    "梆梆安全": _PackerSig(
        so_files=[
            "libDexHelper.so", "libDexHelper-x86.so", "libDexHelper-x86_64.so",
            "libSecShell.so", "libSecShell-x86.so", "libSecShell_art.so",
            "libsecexe.so", "libsecmain.so",
            "libSecPreLaunch.so",
            "libsecsecsdk.so",
            "libDexHelper_vmp.so",
        ],
        asset_files=[
            "classes.dgc", "secData0.jar", "bangcle_classes.jar",
            "bangcleplugin/container.dex", "meta-data/manifest.mf",
        ],
        app_classes=[
            "com.secshell.app.SecAppWrapper",
            "com.secshell.secData.SecAppApplication",
            "com.secshell.secData.ApplicationWrapper",
            "com.secneo.apkwrapper.ApplicationWrapper",
            "com.secneo.apkwrapper.AW",
            "com.bangcle.everisk.stub.NewStub",
        ],
        dex_class_prefixes=["Lcom/secshell/", "Lcom/secneo/apkwrapper/"],
        cert_keywords=["bangcle", "secshell", "secneo"],
        vmp_indicators=["libDexHelper_vmp.so", "libsecmain.so", "libSecPreLaunch.so"],
        dex2c_indicators=[],
        version_hints=[
            ("libDexHelper_vmp.so", "企业版 (VMP)"),
            ("libDexHelper.so", "企业版"),
            ("libSecShell.so", "企业版"),
            ("com.secneo.apkwrapper", "SecNeo 企业版"),
            ("libsecexe.so", "免费版"),
            ("libsecmain.so", "免费版"),
        ],
        anti_frida_level="high",
    ),

    "爱加密": _PackerSig(
        so_files=[
            "libexec.so", "libexecmain.so", "libexecv3.so",
            "libexecv3vmp.so", "libexecCrypto.so",
            "libijmDataEncryption.so", "libijmdetect-drisk.so",
            "libijm2c.so",
        ],
        asset_files=["ijiami.dat", "ijiami.ajm", "ijiami5.ajm", "af.bin", "signed.bin"],
        asset_prefixes=["ijm_lib/"],
        app_classes=[
            "s.h.e.l.l.S",
            "com.shell.SuperApplication",
            "com.shell.NativeApplication",
        ],
        dex_class_prefixes=["Ls/h/e/l/l/", "Lcom/shell/SuperApplication", "Lcom/shell/NativeApplication"],
        cert_keywords=["ijiami"],
        vmp_indicators=["libexecv3vmp.so"],
        dex2c_indicators=["libijm2c.so"],
        version_hints=[
            ("ijiami5.ajm", "v5 (enterprise)"),
            ("libijm2c.so", "v5 (dex2c)"),
            ("libexecv3vmp.so", "v3 (vmp)"),
            ("libexecv3.so", "v3"),
            ("libexecmain.so", "v2"),
            ("libexec.so", "v1"),
        ],
        anti_frida_level="high",
    ),

    "网易易盾": _PackerSig(
        so_files=[
            "libnqshield.so", "libnqshieldx86.so",
            "libnesec.so", "libnesec_x86.so",
            "libnesec_vmp.so", "libnesec_d2c.so",
            "libyxsecurity.so",
        ],
        asset_files=["libreinforce.so", "yd_data", "nesec.dat"],
        app_classes=[
            "com.netease.nis.wrapper.MyApplication",
            "com.netease.nis.wrapper.Entry",
            "com.nq.shield.MyApplication",
        ],
        dex_class_prefixes=["Lcom/netease/nis/wrapper/", "Lcom/nq/shield/"],
        cert_keywords=["netease"],
        vmp_indicators=["libnesec_vmp.so", "libnesec.so"],
        dex2c_indicators=["libnesec_d2c.so"],
        version_hints=[
            ("libnesec_d2c.so", "v4 (dex2c)"),
            ("libnesec_vmp.so", "v3 (vmp)"),
            ("libnesec.so", "v2"),
            ("libnqshield.so", "v1"),
        ],
        anti_frida_level="high",
    ),

    "百度加固": _PackerSig(
        so_files=[
            "libbaiduprotect.so", "libbaiduprotect_x86.so",
            "libbaiduprotect_art.so", "libdl_fix.so",
        ],
        asset_files=["baiduprotect.jar", "baiduprotect1.jar", "baiduprotect.icu"],
        app_classes=["com.baidu.protect.StubApplication"],
        dex_class_prefixes=["Lcom/baidu/protect/"],
        cert_keywords=["baidu"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[
            ("libbaiduprotect_art.so", "art-aware"),
            ("libbaiduprotect.so", "default"),
        ],
        anti_frida_level="medium",
    ),

    "阿里聚安全": _PackerSig(
        # Excludes standalone `libsgmain.so` / `SecurityGuardManager` anti-fraud SDK
        # components that ship in unpacked apps, focusing on genuine Mobisec packers.
        so_files=[
            "libmobisec.so", "libmobisecy.so", "libfakejni.so",
            "libzuma.so", "libzumadata.so",
            "libpreverify1.so",
            "libdemolish.so", "libdemolishdata.so",
        ],
        asset_files=["aliprotect.dat", "morpheus.dat"],
        app_classes=[
            "com.ali.mobisecenhance.StubApplication",
            "com.ali.fixHelper.FixHelperApplication",
        ],
        dex_class_prefixes=[
            "Lcom/ali/mobisecenhance/",
            "Lcom/ali/fixHelper/",
        ],
        cert_keywords=["alibaba", "taobao"],
        vmp_indicators=["libdemolish.so", "libzuma.so"],
        dex2c_indicators=[],
        version_hints=[
            ("libdemolish.so", "v2 (demolish)"),
            ("libzuma.so", "v2 (zuma)"),
            ("libmobisec.so", "v1 (mobisec)"),
        ],
        anti_frida_level="high",
    ),

    "娜迦加固": _PackerSig(
        so_files=[
            "libchaosvmp.so", "libddog.so", "libfdog.so", "libedog.so",
        ],
        asset_files=["libchaosvmp.so"],
        app_classes=["com.naga.NagaApplication"],
        dex_class_prefixes=["Lcom/naga/"],
        cert_keywords=["nagain", "naga"],
        vmp_indicators=["libchaosvmp.so"],
        dex2c_indicators=[],
        version_hints=[
            ("libedog.so", "企业版"),
            ("libchaosvmp.so", "vmp"),
            ("libddog.so", "standard"),
        ],
        anti_frida_level="medium",
    ),

    "通付盾": _PackerSig(
        so_files=["libegis.so", "libNSaferOnly.so", "libegisboot.so"],
        asset_files=["payegis.dat"],
        app_classes=["com.tongfudun.StubApplication", "com.payegis.ProxyApplication"],
        dex_class_prefixes=["Lcom/tongfudun/", "Lcom/payegis/ProxyApplication"],
        cert_keywords=["tongfudun", "payegis"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[
            ("libNSaferOnly.so", "v2"),
            ("libegis.so", "v1"),
        ],
        anti_frida_level="medium",
    ),

    "几维安全": _PackerSig(
        so_files=["libkwscmm.so", "libkwscr.so", "libkwslinker.so", "libkiwisec.so"],
        asset_files=["kws_data.bin"],
        app_classes=["com.kiwisec.KiwiApplication"],
        dex_class_prefixes=["Lcom/kiwisec/"],
        cert_keywords=["kiwisec"],
        vmp_indicators=["libkwscmm.so"],
        dex2c_indicators=["libkwscr.so"],
        version_hints=[
            ("libkwslinker.so", "v3 (linker)"),
            ("libkwscmm.so", "v2 (vmp)"),
            ("libkwscr.so", "v1 (dex2c)"),
        ],
        anti_frida_level="high",
    ),

    "海云安": _PackerSig(
        so_files=["libitsec.so"],
        asset_files=["itse"],
        app_classes=["c.b.c.b"],
        dex_class_prefixes=[],
        cert_keywords=["haiyunan"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[],
    ),

    "中国移动加固": _PackerSig(
        so_files=[
            "libcmvmp.so",
            "libmogosec_dex.so", "libmogosec_sodecrypt.so",
            "libmogosecurity.so",
        ],
        asset_files=[
            "mogosec_classes", "mogosec_data",
            "mogosec_dexinfo", "mogosec_march",
        ],
        app_classes=["com.mogosec.AppMgr"],
        dex_class_prefixes=["Lcom/mogosec/"],
        cert_keywords=["cmcc", "mogosec"],
        vmp_indicators=["libcmvmp.so"],
        dex2c_indicators=[],
        version_hints=[
            ("libcmvmp.so", "vmp"),
            ("libmogosec_dex.so", "standard"),
        ],
        anti_frida_level="medium",
    ),

    "珊瑚灵御": _PackerSig(
        so_files=["libreincp.so", "libreincp_x86.so"],
        asset_files=[],
        app_classes=["com.coral.util.StubApplication"],
        dex_class_prefixes=["Lcom/coral/util/"],
        cert_keywords=["coral"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[],
    ),

    "瑞星": _PackerSig(
        so_files=["librsprotect.so"],
        asset_files=[],
        app_classes=["com.rsprotect.MSApplication"],
        dex_class_prefixes=["Lcom/rsprotect/"],
        cert_keywords=["rising"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[],
    ),

    "顶象": _PackerSig(
        so_files=["libx3g.so", "libdxbase.so"],
        asset_files=["x3g"],
        app_classes=["com.dingxiang.mobile.StubApp"],
        dex_class_prefixes=["Lcom/dingxiang/mobile/StubApp"],
        cert_keywords=["dingxiang"],
        vmp_indicators=["libx3g.so"],
        dex2c_indicators=[],
        version_hints=[("libx3g.so", "x3g vmp")],
        anti_frida_level="high",
    ),

    "盛大加固": _PackerSig(
        so_files=["libapssec.so"],
        asset_files=[],
        app_classes=[],
        dex_class_prefixes=[],
        cert_keywords=["shanda"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[],
    ),

    "网秦": _PackerSig(
        so_files=["libnqshield.so"],
        asset_files=[],
        app_classes=[],
        dex_class_prefixes=[],
        cert_keywords=["nqshield", "netqin"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[],
    ),

    "UU安全": _PackerSig(
        so_files=["libuusafe.jar.so", "libuusafe.so", "libuusafeempty.so"],
        asset_files=[],
        app_classes=[],
        dex_class_prefixes=[],
        cert_keywords=["uusafe"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[],
    ),

    "apktoolplus": _PackerSig(
        so_files=["libapktoolplus_jiagu.so"],
        asset_files=["jiagu_data.bin", "sign.bin"],
        app_classes=[],
        dex_class_prefixes=[],
        cert_keywords=[],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[],
    ),

    "Virbox Protector": _PackerSig(
        so_files=["libvirbox.so", "libvirbox64.so", "libsense_vmp.so"],
        asset_files=["virbox_data.bin"],
        app_classes=["com.virbox.StubApp"],
        dex_class_prefixes=["Lcom/virbox/"],
        cert_keywords=["virbox", "senselock"],
        vmp_indicators=["libsense_vmp.so", "libvirbox64.so"],
        dex2c_indicators=[],
        version_hints=[
            ("libsense_vmp.so", "VMP Enterprise"),
            ("libvirbox64.so", "64-bit"),
        ],
        anti_frida_level="high",
    ),

    # ── International & Platform Protectors ───────────────────────────

    "DexProtector": _PackerSig(
        so_files=["libdexprotector.so", "libdexprotector_h.so", "libdexprotector.a64.so"],
        so_regexes=[r"^libdexprotector\.[a-z0-9_-]+\.so$"],
        asset_files=[
            "classes.dex.dat", "dexprotector.dat",
            "dp.arm-v7.so.dat", "dp.arm.so.dat",
            "dp.arm-v8.so.dat", "dp.arm64-v8a.so.dat", "dp.armeabi-v7a.so.dat",
            "dp.x86.so.dat", "dp.x86_64.so.dat",
        ],
        asset_prefixes=["dexprotector/"],
        app_classes=["com.licel.dexprotector.ProtectedApplication"],
        dex_class_prefixes=["Lcom/licel/dexprotector/"],
        cert_keywords=["licel", "dexprotect"],
        vmp_indicators=["libdexprotector_h.so"],
        dex2c_indicators=[],
        version_hints=[
            ("dp.arm64-v8a.so.dat", "v9+ (arm64-v8a)"),
            ("dp.arm-v8.so.dat", "v2 (arm64)"),
            ("dp.arm-v7.so.dat", "v1"),
            ("classes.dex.dat", "default"),
        ],
        anti_frida_level="extreme",
    ),

    "Google Play Pairip": _PackerSig(
        so_files=["libpairipcore.so", "libpairip.so"],
        asset_files=[],
        app_classes=[
            "com.pairip.application.Application",
            "com.pairip.StartupLauncher",
        ],
        dex_class_prefixes=[
            "Lcom/pairip/application/Application;",
            "Lcom/pairip/VMRunner;",
            "Lcom/pairip/licensecheck/",
        ],
        cert_keywords=[],
        vmp_indicators=["libpairipcore.so"],
        dex2c_indicators=[],
        version_hints=[
            ("libpairipcore.so", "PairipCore VMRunner"),
            ("libpairip.so", "Pairip Integrity"),
        ],
        anti_frida_level="high",
        default_protection="vmp",
    ),

    "Promon SHIELD": _PackerSig(
        so_files=["libshield.so", "libpromon.so", "libpromonshield.so"],
        asset_files=["promon_shield.dat"],
        asset_prefixes=["promon/"],
        app_classes=[
            "no.promon.shield.ProtectedApplication",
            "no.promon.shield.ShieldApplication",
        ],
        dex_class_prefixes=["Lno/promon/shield/"],
        cert_keywords=["promon"],
        vmp_indicators=["libshield.so"],
        dex2c_indicators=[],
        version_hints=[
            ("libshield.so", "SHIELD Mobile RASP"),
            ("libpromon.so", "Promon Core"),
        ],
        anti_frida_level="extreme",
    ),

    "Guardsquare DexGuard": _PackerSig(
        so_files=["libdexguard.so"],
        asset_files=["dexguard-project.txt"],
        asset_prefixes=["dexguard/"],
        app_classes=["com.guardsquare.dexguard.runtime.Application"],
        dex_class_prefixes=["Lcom/guardsquare/dexguard/"],
        cert_keywords=["guardsquare", "dexguard"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[("libdexguard.so", "Enterprise RASP")],
        anti_frida_level="extreme",
    ),

    "APKProtect": _PackerSig(
        so_files=["libAPKProtect.so"],
        asset_files=[],
        app_classes=[],
        dex_class_prefixes=[],
        cert_keywords=["apkprotect"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[],
    ),

    "LIAPP": _PackerSig(
        so_files=["libLIAPP.so", "libliapp.so", "liblockin.so"],
        asset_files=["LIAPP.ini", "LIAPPEgg.dex", "LIAPPClient.sc"],
        app_classes=["com.lockincomp.liapp.LiappApplication"],
        dex_class_prefixes=["Lcom/lockincomp/liapp/"],
        cert_keywords=["lockin", "liapp"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[
            ("LIAPPEgg.dex", "egg packer"),
            ("LIAPPClient.sc", "enterprise rasp"),
            ("LIAPP.ini", "standard"),
        ],
        anti_frida_level="extreme",
    ),

    "AppSealing": _PackerSig(
        so_files=["libcovault-appsec.so", "libcovault.so", "libappsealing.so"],
        asset_files=["appsealing.dat", "AppSealing/sealing.dat"],
        asset_prefixes=["AppSealing/"],
        app_classes=["com.inka.appsealing.AppSealingApplication"],
        dex_class_prefixes=["Lcom/inka/appsealing/"],
        cert_keywords=["appsealing", "covault"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[("libcovault-appsec.so", "CoVault AppSec")],
        anti_frida_level="extreme",
    ),

    "Appdome": _PackerSig(
        so_files=["libappdome.so", "libloader_appdome.so"],
        asset_files=["appdome.dat"],
        asset_prefixes=["appdome/"],
        app_classes=["com.appdome.AppdomeApplication"],
        dex_class_prefixes=["Lcom/appdome/"],
        cert_keywords=["appdome"],
        vmp_indicators=["libappdome.so"],
        dex2c_indicators=[],
        version_hints=[("libappdome.so", "ONESHIELD")],
        anti_frida_level="extreme",
    ),

    "Digital.ai Arxan": _PackerSig(
        so_files=["libarxan.so", "libguardit.so"],
        asset_files=[],
        app_classes=["com.arxan.guardit.ArxanApplication"],
        dex_class_prefixes=["Lcom/arxan/"],
        cert_keywords=["arxan"],
        vmp_indicators=[],
        dex2c_indicators=[],
        version_hints=[("libguardit.so", "GuardIT")],
        anti_frida_level="high",
    ),
}

__all__ = [
    "FRAMEWORK_SIGNATURES",
    "KNOWN_FRAMEWORK_SOS",
    "PACKER_SIGNATURES",
    "FrameworkSignature",
    "PackerSignature",
    "_PackerSig",
]
