<div align="center">

# UNPACK

**Commercial-Grade Android APK Unpacker, 10-Step DEX Repair & Mobile RE Workbench (CLI + Web Studio)**

*Identify · Unpack · Repair · Disassemble · Audit — Zero-Device Static Triage to 3-Engine Dynamic Unpacking*

**[English](./README.md) | [简体中文](./README_CN.md)** · **[🌐 Live Documentation & Showcase](https://overkazaf.github.io/unpack/)**

[![Stars](https://img.shields.io/github/stars/overkazaf/unpack?style=flat-square&color=22d3ee)](https://github.com/overkazaf/unpack/stargazers)
[![Live Docs](https://img.shields.io/badge/Docs-GitHub_Pages-22d3ee?style=flat-square&logo=github)](https://overkazaf.github.io/unpack/)
[![Protectors](https://img.shields.io/badge/Protectors-30_Packers_%2B_8_Frameworks-38bdf8?style=flat-square)](#packer--framework-detection-matrix)
[![Engines](https://img.shields.io/badge/Engines-Memory_%7C_Frida_%7C_eBPF-f59e0b?style=flat-square)](#three-engine-runtime-architecture)
[![DEX Repair](https://img.shields.io/badge/DEX_Repair-10--Step_Pipeline-10b981?style=flat-square)](#10-step-adversarial-dex-repair-pipeline)
[![Workbench](https://img.shields.io/badge/Workbench-CLI_%2B_Web_Studio-8b5cf6?style=flat-square)](#quickstart-by-workflow)
[![Tests](https://img.shields.io/badge/Tests-620%2B_Passing-10b981?style=flat-square)](#project-structure)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#30-second-installation)
[![License](https://img.shields.io/badge/License-MIT-fbbf24?style=flat-square)](./LICENSE)

<br>

<img src="docs/screenshots/case-music-studio-scan.png" alt="UNPACK Studio 7-View Mobile Reverse-Engineering Workbench" width="95%">

</div>

---

## Why UNPACK?

Traditional Android unpacking workflows scatter fragmented scripts across packer scanners, Frida dumpers, hex editors, and manual DEX header fixers. **UNPACK** unifies them into a deterministic, CI-ready **`scan → dump → repair → verify → audit`** platform that works **offline without an Android device** for static security triage and **automatically routes across 3 runtime engines** when connected to a rooted device:

- **High-Precision Identification (Zero Benign-SDK False Positives)**: Weighted 6-dimension fingerprinting across **30 domestic & international protectors** (expanded from our 24-vendor core baseline with Google Play Pairip, Promon SHIELD, Guardsquare DexGuard, Appdome, Digital.ai Arxan, and Virbox), automatic disambiguation of **8 cross-platform frameworks** (Flutter, Unity IL2CPP, React Native Hermes, Compose, MAUI, Cordova, Unreal, Cocos2d), and native ELF detection for **UPX**, **OLLVM / Hikari**, and **JNI-VMP (`RegisterNatives`)**.
- **3-Engine Smart Dispatcher (Android 8–15)**: Automatically routes targets across **Memory** (zero-injection `/proc/<pid>/mem` carving), **eBPF** (kernel-space `bpftrace` uprobes on APEX `libdexfile.so` & `libart.so`), and **Frida** (Stage-1 Seccomp guard + 5 capture strategies + 7 pre-resume anti-detect hooks + `--deep` active method invocation) based on anti-Frida hostility.
- **Decompiler-Ready Output**: Built-in **10-step adversarial DEX repair pipeline** (including CDEX-to-DEX conversion and wiped-magic `dex\n035\0` header recovery) plus **4096-byte page-aligned APK repacking** so outputs load directly into `jadx`, `JEB`, or `Ghidra`.
- **Dual Workbench + Offline-First AI**: Zero-CDN bilingual **UNPACK Studio** (`unpack web`, 7 views + `⌘K` command palette), persistent SQLite workspaces, SARIF 2.1.0 / HTML5 reporting, and a built-in **zero-API-key deterministic offline AI analyzer** (`--provider offline`) alongside 7 cloud/local LLM providers.

---

## Open-Source Benchmark Matrix

| Capability | **UNPACK** | `frida-dexdump` / Frida Scripts | `BlackDex` | `FART` / `r0dump` | `eBPFDexDumper` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **End-to-End Pipeline** | **`scan → dump → repair → verify → repack → report`** | Memory dump only | In-app dump + partial fix | Custom ROM dump + CodeItem bin | Raw eBPF DEX dump |
| **Packer Vendor Detection** | **30 vendors (24 core + 6 global RASP/VMP) + 8 frameworks** | None | None | None | Behavioral only |
| **Runtime Unpack Engines** | **3 auto-dispatched (`Memory` + `Frida` + `eBPF`)** | 1 (Frida userspace scan) | 1 (`DexFile` cookie hook) | 1 (Modified ART ROM) | 1 (Kernel eBPF uprobe) |
| **Zero-Injection / Anti-RASP** | **Yes (`Memory` `/proc/pid/mem` & kernel `eBPF`)** | No (detected by RASP/Seccomp) | Virtual-env / hook surface | Yes (requires custom AOSP flash) | Yes (kernel ≥ 5.4) |
| **Function-Extraction (`--deep`)** | **Active invocation + FART `CodeItem` bytecode merge** | Not supported | Deep cookie mode | Native ART active invocation | Not supported |
| **Wiped-Header & CDEX Repair** | **10-step adversarial repair + structural diff & gate** | Basic magic scan only | Partial header repair | External repair scripts needed | Raw dump only |
| **No Custom ROM Required** | **Yes (stock rooted Android 8–15)** | Yes | Yes | No (custom flashed ROM required) | Yes (kernel eBPF support) |
| **Post-Unpack RE & Disasm** | **256-opcode Dalvik disasm, XRef, VMP stub finder, IOC, ELF** | None | None | None | None |
| **Web Studio, AI & SARIF** | **7-view Web Studio + Offline/7-LLM AI + SQLite + SARIF 2.1.0** | CLI only | Android APK UI only | CLI / scripts only | CLI only |

---

## End-to-End Pipeline Architecture

```mermaid
flowchart LR
    APK["Input APK / DEX / SO"] --> SCAN["1. Static Recon<br/>unpack scan / inspect<br/>30 Packers · 8 Frameworks · ELF"]

    SCAN --> ROUTE{"Anti-Frida &<br/>Device Router"}

    subgraph Offline["Zero-Device Static Triage"]
        STATIC["Dalvik Disasm · VMP Stubs<br/>High-SNR IOCs · XRef"]
    end

    subgraph Runtime["3-Engine Dynamic Unpacking (Android 8–15)"]
        E_MEM["Memory Engine<br/>Zero-Injection /proc/pid/mem<br/>Multi-PID + Wiped-Magic Carve"]
        E_FRIDA["Frida Engine<br/>Seccomp Guard + 5 Strategies<br/>7 Anti-Detect + --deep Invoke"]
        E_EBPF["eBPF Engine<br/>Kernel bpftrace Uprobes<br/>APEX libdexfile.so / libart.so"]
    end

    ROUTE -- "No Device / --mode offline" --> STATIC
    ROUTE -- "High RASP / Seccomp" --> E_MEM & E_EBPF
    ROUTE -- "Method Extraction (--deep)" --> E_FRIDA

    E_MEM & E_FRIDA & E_EBPF --> REPAIR["2. 10-Step DEX Repair<br/>CDEX→DEX · Magic · Bounds<br/>CodeItem Merge · Checksums"]
    REPAIR --> VERIFY["3. Integrity Gate & Repack<br/>unpack verify / repack (4096B)"]
    STATIC & VERIFY --> AUDIT["4. AI & Audit Workbench<br/>UNPACK Studio · SQLite Workspace<br/>Offline/7-LLM AI · HTML5 & SARIF"]
```

![UNPACK Architecture](docs/architecture.svg)

---

## 30-Second Installation

```bash
git clone https://github.com/overkazaf/unpack.git
cd unpack
python3 -m venv .venv && source .venv/bin/activate

# Recommended: Static RE + Dalvik Disassembler + UNPACK Studio Web UI (no phone required)
pip install -e ".[web,analysis]"

# Full Suite: Include Frida dynamic instrumentation engine (for rooted Android devices/emulators)
pip install -e ".[all]"

# Check environment readiness, ADB, root, Frida, and eBPF capabilities
unpack doctor
```

---

## Quickstart by Workflow

### Workflow 1: Zero-Command Visual Workbench (`UNPACK Studio`)

Upload APKs in your browser to inspect packer evidence, browse the 3-pane Dalvik disassembler, audit native ELF mitigations, run zero-key offline AI playbooks, and export standalone HTML5/SARIF reports:

```bash
unpack web --port 8080        # Open http://127.0.0.1:8080 (supports Dark/Light, EN/中文, and ⌘K palette)
unpack guide                  # Or launch the interactive step-by-step terminal wizard
```

### Workflow 2: Zero-Device Static Security Triage & Threat Hunting

Profile an unknown APK in under 60 seconds without running untrusted code or connecting hardware:

```bash
unpack scan app.apk -v                                    # 1. Detect 30 packers, 8 frameworks, Native-VMP & anti-Frida level
unpack inspect app.apk                                    # 2. Audit signing certs, exported components, permissions & ELF flags
unpack ioc app.apk --severity high                        # 3. Extract hardcoded keys, weak crypto, dynamic loads & C2 URLs
unpack disasm app.apk "com.example.App::onCreate"         # 4. Disassemble specific Dalvik methods across all 256 opcodes
unpack ai analyze app.apk --provider offline              # 5. Generate deterministic RE playbook without any external API key
unpack pipeline app.apk --mode offline --execute          # One-liner: execute the complete offline static audit pipeline
```

### Workflow 3: Live-Device Dynamic Unpacking, 10-Step Repair & Repacking

```bash
unpack dump app.apk -o ./unpacked                         # Auto-select engine: scan → dump → dedup → 10-step repair → verify
unpack dump app.apk -o ./unpacked -e memory               # Host-side zero-injection /proc/pid/mem carving (defeats hard RASP)
unpack dump app.apk -o ./unpacked -e ebpf                 # Kernel-level bpftrace uprobe extraction on APEX libdexfile.so
unpack dump app.apk -o ./unpacked -e frida --deep         # Function-extraction packers: active invocation + CodeItem backfill
unpack vmp ./unpacked/                                    # Locate residual JNI-VMP stubs & RegisterNatives bridges
unpack repack app.apk ./unpacked/ -o ./repacked           # Rebuild 4096B-aligned APK ready for jadx / JEB decompilation
```

### Workflow 4: Batch CI/CD Gates, SARIF 2.1.0 & Agent Piping

All commands guarantee zero log pollution on `stdout` under `--json -` and `-F sarif`, honoring `NO_COLOR=1` and `TERM=dumb`:

```bash
unpack scan ./apks/ --batch --summary -o scan.jsonl       # Parallel batch packer triage with JSONL telemetry
unpack ioc app.apk -F sarif -o iocs.sarif                 # GitHub Code Scanning compatible SARIF 2.1.0 output
unpack report ./unpacked/ --apk app.apk -F html -o r.html # Self-contained zero-CDN executive HTML5 audit dossier
unpack analyze app.apk | claude -p                        # Pipe structured reverse-engineering telemetry into Claude / Codex CLI
```

---

## Feature & Engine Deep Dive

### Three-Engine Runtime Architecture

| Engine | Core Mechanism | Best Target Profile | Key Technical Capabilities |
| :--- | :--- | :--- | :--- |
| **[Memory](https://overkazaf.github.io/unpack/engine-memory.html)** | Zero process injection; host parses `/proc/<pid>/maps` & `/proc/<pid>/mem` over root ADB | Aggressive RASP / Seccomp / ptrace-suicide commercial protectors | Multi-process & Zygote child tracking (`pgrep -P`), CDEX/VDEX/OAT container carving, **automatic wiped-magic (`00 00 00 00`) DEX header reconstruction** |
| **[Frida](https://overkazaf.github.io/unpack/engine-frida.html)** | Stage-1 Seccomp signal guard + dual-module ART hooks + 2 MiB chunked streaming | Method-extraction packers (`--deep` active invocation) & dynamic `.so` decryption | Android 8–15 `libdexfile.so` & `libart.so` coverage, 5 cooperative strategies (`MemScan`, `DexFile::Open`, `ClassLoader`, `dlopen`, `DefineClass`), 7 pre-resume anti-detect hooks |
| **[eBPF](https://overkazaf.github.io/unpack/engine-ebpf.html)** | Kernel-space `bpftrace` uprobes attached to `OpenCommon` / `LoadMethod` (Kernel ≥ 5.4) | Targets blocking all userspace memory hooks & inline patches | Zero userspace memory footprint, Android 10+ APEX symbol auto-discovery, `bpftrace -l` probeability verification, 4 KiB page-aligned DEX/CDEX capture |

### Packer & Framework Detection Matrix

- **30 Supported Packers (Expanded from 24 Core Signatures)**:
  - **21 Domestic Protectors**: 360 Jiagu (v1–v4), Tencent Legu (v1–v3), Tencent YuAnQuan, Bangbang / SecNeo (Free & Enterprise), Ijiami (v1–v3), NetEase Yidun (v1–v2), Baidu, Aliyun / JAQ, Naga, Payegis (Tongfudun), Kiwisec, Haiyunan, CMCC Jiagu, Coral Security, Rising, Dingxiang (`x3g` VMP), Shanda, NetQin, UUSafe, apktoolplus, Virbox Protector (Senselock).
  - **9 International & Platform Protectors**: Google Play Pairip (`libpairipcore.so` VMRunner), Promon SHIELD, Guardsquare DexGuard, Licel DexProtector (v1–v9+), Appdome ONESHIELD, Digital.ai Arxan GuardIT, Lockin LIAPP, INKA AppSealing, APKProtect.
- **8 Cross-Platform Framework Disambiguators**: Flutter, Unity (`IL2CPP`), React Native (`Hermes`), Xamarin / `.NET MAUI`, Kotlin / Jetpack Compose, Cordova / Capacitor, Unreal Engine, Cocos2d — preventing benign engine libraries (`libflutter.so`, `libil2cpp.so`, `libmain.so`) from triggering false packer alarms.

### 10-Step Adversarial DEX Repair Pipeline

1. **CDEX → Standard DEX Conversion** (`cdex001` compact header & shared data table unpacking)
2. **Wiped-Magic Recovery** (restores zeroed `dex\n035\0` headers under strict structural structural invariant checks)
3. **Header Size Synchronization** (`file_size` and `data_off` / `data_size` normalization)
4. **Out-of-Bounds Section Pointer Sanitization** (prevents parser crashes on corrupted section headers)
5. **EOF Truncation Recovery** (safely zeroes dangling offsets truncated during memory dumps)
6. **`map_list` Reconstruction & Cross-Check** (synchronizes item counts with header tables)
7. **4-Byte `CodeItem` Alignment Enforcement**
8. **Malformed `debug_info_off` Hygiene** (eliminates deliberate anti-`jadx` / anti-`baksmali` crash traps)
9. **Extracted-Method `NOP` Stub Detection & FART `CodeItem` Backfill**
10. **Cryptographic Header Finalization** (recomputes SHA-1 signature and Adler32 checksum)

---

## Sanitized Production Case Studies

Evaluated on real-world commercial Android applications (all package identifiers, signing certificates, hashes, and proprietary endpoints sanitized):

| Dimension | Case A: Tier-1 Streaming Music App (Hardened Commercial VMP) | Case B: Mega-Scale Short-Video App (54 DEX + Zero False Positives) |
| :--- | :--- | :--- |
| **Sample Scale** | `SampleA_Music_9.x.apk` (**169 MB · 19 DEX · 200+ Native `.so`**) | `SampleB_Video_41.x.apk` (**340 MB · 54 DEX · 242 Native `.so`**) |
| **Identification** | **NetEase Yidun v2** (`VMP` · `74%` confidence · Anti-Frida `HIGH`) | **No 3rd-Party Commercial Packer (0 False Positives)** + **9 `Native-VMP` `.so`** |
| **Frameworks** | `React Native (Hermes)`, `Kotlin` | `Unity (IL2CPP)`, `Kotlin / Compose` (`libmain.so` false positive suppressed) |
| **Key Findings** | 4 high-SNR IOCs in stub DEX · 65 unprotected exported components | **92 VMP dispatcher stubs** pinpointed across 33,445 main-DEX methods |
| **Routing & Grade** | `unpack dump -e ebpf --deep` · Risk Grade **`F (86/100)`** | Direct static RE + Ghidra/IDA audit on high-entropy `.so` · Grade **`D (64/100)`** |

<details>
<summary><b>View Sanitized CLI & UNPACK Studio Screenshots (Case A & Case B)</b></summary>

<br>

| Case A: CLI Packer Triage & Zero-Noise IOCs | Case A: UNPACK Studio Evidence Matrix |
| :---: | :---: |
| ![Case A CLI](docs/screenshots/case-music-cli.png) | ![Case A Studio Scan](docs/screenshots/case-music-studio-scan.png) |
| **Case A: 3-Pane DEX Browser & Stub Disassembly** | **Case B: 242 Native ELF64 Security Mitigations** |
| ![Case A Disasm](docs/screenshots/case-music-studio-disasm.png) | ![Case B Native](docs/screenshots/case-video-studio-native.png) |

</details>

---

## CLI Command Reference

Global flags: `--lang en|zh|auto` (or `UNPACK_LANG=zh`), `--quiet`, `--no-color`, `--log-level`. Full interactive flag search at [overkazaf.github.io/unpack/cli.html](https://overkazaf.github.io/unpack/cli.html).

| Stage | Commands | Summary |
| :--- | :--- | :--- |
| **Preflight & Guided** | `doctor` · `guide` · `wizard` · `pipeline` | Check ADB/Root/SELinux/Frida/eBPF readiness; interactive wizard; 6-stage offline/device pipeline |
| **Recon & Triage** | `scan` · `inspect` · `analyze` | 30-packer + 8-framework + ELF VMP detection; Manifest/cert/component/DEX/ELF structural audit |
| **Dynamic Unpacking** | `dump` · `rescan` | Auto-dispatched Memory / Frida / eBPF unpacking (`--deep` active invocation); multi-process component rescan |
| **Repair & Rebuild** | `repair` · `verify` · `repack` · `reassemble` · `export` | 10-step DEX repair; integrity verification gate; 4096B APK repack; multi-DEX merge; FART export |
| **Bytecode & Intel** | `disasm` · `ioc` · `vmp` · `xref` | 256-opcode Dalvik disassembler; high-SNR key/C2 IOC extractor; VMP stub classifier; method/string XRefs |
| **AI, Studio & Audit** | `ai` · `report` · `web` · `workspace` | Zero-key `offline` + 7 LLM providers; HTML5/MD/JSON/SARIF 2.1.0 reports; 7-view Web Studio; SQLite workspaces |

---

## Project Structure

```text
unpack/
├── src/unpack/
│   ├── core/          # 30-packer & 8-framework signatures, scanner, inspector, smart dispatcher,
│   │                  # 6-stage pipeline, offline + 7-provider AI engine, SQLite workspaces, HTML5/SARIF reports
│   ├── engines/       # Memory (/proc/pid/mem), Frida (Seccomp guard + 5 strategies + 7 anti-detect),
│   │                  # and eBPF (APEX bpftrace uprobes) engines, active invocation & incremental rescan
│   ├── repair/        # DEX 035–041 / CDEX / OAT parsers, 10-step adversarial DEX repair, verifier & FART merger
│   ├── analysis/      # 256-opcode Dalvik disassembler, XRef engine, VMP classifier, sectionless ELF & IOC analyzer
│   ├── repack/        # 4096-byte page-aligned APK repacker & multi-format FART exporter (export/)
│   ├── cli/           # Modular Typer + Rich CLI (strict JSON/SARIF stdout purity + 720-key EN/ZH i18n)
│   └── studio/        # Flask Blueprint API v1 backend + zero-CDN bilingual 7-view Web Studio (static/)
├── docs/              # Bilingual static documentation & interactive architecture/engine showcase
└── tests/             # 620+ automated unit, adversarial binary, Studio security & CLI contract tests
```

---

## Related Reverse-Engineering & Security AI Ecosystem

| Project | Domain | Description |
| :--- | :--- | :--- |
| **[unpack](https://github.com/overkazaf/unpack)** | Android Unpacking & RE | 30-packer detector, 3-engine auto-unpacker (Memory / Frida / eBPF), 10-step DEX repair & Web Studio |
| **[D810G](https://github.com/overkazaf/D810G)** | Binary Deobfuscation | OLLVM / Tigress / 96-rule Z3 MBA / VM deobfuscation framework for Ghidra 11.x & standalone CLI |
| **[qwen4-distill-frida17](https://github.com/overkazaf/qwen4-distill-frida17)** | Security AI Distillation | Distilling `.so` ELF Static Contract Analysis + Frida 17 Dynamic Observability from `GLM-5.4` (754B) into `Qwen4-35B-A3B` |
| **[cap](https://github.com/overkazaf/cap)** | Binary Capability Analysis | Fast binary capability & behavioral reverse-engineering toolkit |
| **[re-agent](https://github.com/overkazaf/re-agent)** | Autonomous RE Agent | AI-assisted reverse-engineering workflow automation agent |
| **[Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra)** · **[Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra)** · **[VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra)** · **[FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)** | `*4Ghidra` Suite | Symbolic taint/execution, automated struct recovery, vulnerability hunting & fuzz-harness synthesis for Ghidra |

---

## Acknowledgments & License

Standing on the shoulders of open-source mobile security research: [BlackDex](https://github.com/CodingGay/BlackDex) · [frida-dexdump](https://github.com/hluwa/frida-dexdump) · [FART](https://github.com/hanbinglengyue/FART) · [drizzleDumper](https://github.com/DrizzleRisk/drizzleDumper) · [frida_dump](https://github.com/lasting-yang/frida_dump) · [DexHunter](https://github.com/zyq8709/DexHunter) · [Youpk](https://github.com/Youlor/Youpk) · [dumpDex](https://github.com/WrBug/dumpDex) · [r0dump](https://github.com/tiwe0/r0dump) · [eBPFDexDumper](https://github.com/LLeavesG/eBPFDexDumper) · [clsdumper](https://github.com/TheQmaks/clsdumper).

Released under the **[MIT License](./LICENSE)**.
