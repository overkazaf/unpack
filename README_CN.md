<div align="center">

# UNPACK

**商业级 Android APK 查壳、三引擎自动脱壳、10 步 DEX 修复与逆向审计工作台（CLI + Web Studio）**

*Identify · Unpack · Repair · Disassemble · Audit — 无真机可静态深度审计，连真机可三引擎自动脱壳修复*

**[English](./README.md) | [简体中文](./README_CN.md)** · **[🌐 Live Documentation & Showcase](https://overkazaf.github.io/unpack/)**

[![Stars](https://img.shields.io/github/stars/overkazaf/unpack?style=flat-square&color=22d3ee)](https://github.com/overkazaf/unpack/stargazers)
[![Live Docs](https://img.shields.io/badge/Docs-GitHub_Pages-22d3ee?style=flat-square&logo=github)](https://overkazaf.github.io/unpack/)
[![Protectors](https://img.shields.io/badge/Protectors-30_Packers_%2B_8_Frameworks-38bdf8?style=flat-square)](#壳厂商与框架识别矩阵)
[![Engines](https://img.shields.io/badge/Engines-Memory_%7C_Frida_%7C_eBPF-f59e0b?style=flat-square)](#三大动态脱壳引擎对比)
[![DEX Repair](https://img.shields.io/badge/DEX_Repair-10--Step_Pipeline-10b981?style=flat-square)](#10-步对抗级-dex-修复流水线)
[![Workbench](https://img.shields.io/badge/Workbench-CLI_%2B_Web_Studio-8b5cf6?style=flat-square)](#按场景快速上手)
[![Tests](https://img.shields.io/badge/Tests-620%2B_Passing-10b981?style=flat-square)](#项目目录结构)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#30-秒安装)
[![License](https://img.shields.io/badge/License-MIT-fbbf24?style=flat-square)](./LICENSE)

<br>

<img src="docs/screenshots/case-music-studio-scan.png" alt="UNPACK Studio 七视图逆向工作台" width="95%">

</div>

---

## 一分钟看懂 UNPACK

传统 Android 逆向流程往往分散在十几个零碎脚本、脱壳插件与十六进制手动修头工具之间。**UNPACK** 将全链路收敛为一套 **无真机可静态深度审计、连真机可三引擎自动脱壳修复** 的确定性工程闭环（`scan → dump → repair → verify → repack → report`）：

- **识别准（零良性 SDK 误报）**：基于 6 维加权证据模型精准识别 **30 家国内外保护壳**（在经典 24 家特征库基础上扩展覆盖 Google Play Pairip、Promon SHIELD、DexGuard、Appdome、Arxan、深思数盾 Virbox 等），自动消歧 **Flutter / Unity (IL2CPP) / React Native (Hermes) / Compose** 等 **8 大跨平台框架**，并独立检出原生 ELF 层 `UPX`、`OLLVM / Hikari` 与 `JNI-VMP (RegisterNatives)`。
- **脱壳稳（适配 Android 8–15）**：按目标反 Frida 对抗强度在 **Memory**（零注入 `/proc/<pid>/mem`）、**eBPF**（内核态 `bpftrace` uprobe 挂载 APEX `libdexfile.so` & `libart.so`）与 **Frida**（Stage-1 Seccomp 守护 + 5 策略捕获 + 7 项反检测 + `--deep` 主动调用）三大引擎间自动路由并支持降级回退。
- **产物净（直拖 `jadx` / `JEB`）**：内置 **10 步对抗级 DEX 修复流水线**（含 CDEX 还原与内存抹头 `dex\n035\0` 魔数恢复）与 **4096B 页对齐安全 APK 重打包**。
- **上手快（双工作台 + 免 Key 离线 AI）**：自带零外部 CDN 依赖的双语 **UNPACK Studio Web 工作台**（`unpack web`，7 大视图 + `⌘K` 命令面板）、本地 SQLite 工作区归档、SARIF 2.1.0 / HTML5 离线审计报告，以及 **免 API Key 确定性离线 AI 逆向引擎**（`--provider offline`）与 7 大云/本地模型接口。

---

## 开源生态横向对标

| 对比维度 | **UNPACK** | `frida-dexdump` / Frida 脚本 | `BlackDex` | `FART` / `r0dump` | `eBPFDexDumper` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **端到端闭环** | **`scan → dump → repair → verify → repack → report`** | 仅内存扫描转储 | App 内脱壳 + 基础修头 | 定制 ROM 转储 + `bin` 导出 | 仅内核态原始 DEX 转储 |
| **壳与框架识别** | **30 家加固壳（24 核心 + 6 国际 RASP/VMP）+ 8 大框架消歧** | 无 | 无 | 无 | 仅运行时行为触发 |
| **动态脱壳引擎** | **3 引擎智能路由（`Memory` + `Frida` + `eBPF`）** | 单一 Frida 用户态扫描 | 单一 `DexFile` Cookie | 单一修改版 ART ROM | 单一 eBPF uprobe |
| **零注入 / 抗强 RASP** | **原生支持（`Memory` 直读 `/proc/pid/mem` + 内核 `eBPF`）** | 易触发反 Frida / Seccomp 强退 | 依赖沙箱/Hook 环境 | 支持（但需重刷自编译 AOSP） | 支持（需内核 ≥ 5.4） |
| **函数抽取壳还原 (`--deep`)** | **主动调用引擎 + FART `CodeItem` 字节码择优回填** | 不支持 | Deep Cookie 模式 | 原生 ART 主动调用标杆 | 不支持 |
| **抹头与 CDEX 对抗修复** | **10 步对抗级修复流水线 + 修复前后结构 Diff 与校验门禁** | 仅基础魔数定位 | 局部头部修复 | 需配合外部修复脚本 | 无内置修复 |
| **免刷机兼容性** | **免刷机（支持常规 Root 真机 Android 8–15）** | 免刷机 | 免刷机 | 需刷入定制系统镜像 | 免刷机（需内核支持） |
| **脱壳后逆向分析** | **全 256 指令集 Dalvik 反汇编、XRef、VMP 桩定位、IOC、ELF** | 无 | 无 | 无 | 无 |
| **可视化、AI 与合规报告** | **7 视图 Web Studio + 免 Key/7 模型 AI + SQLite + SARIF 2.1.0** | 仅命令行 | 仅手机端简易界面 | 仅命令行/脚本 | 仅命令行 |

---

## 全链路架构与流水线图解

```mermaid
flowchart LR
    APK["输入样本<br/>APK / DEX / SO"] --> SCAN["1. 静态侦察与查壳<br/>unpack scan / inspect<br/>30 壳 · 8 框架 · 原生 ELF"]

    SCAN --> ROUTE{"反 Frida 等级与<br/>设备状态路由器"}

    subgraph Offline["无真机纯静态审计路径"]
        STATIC["Dalvik 全指令反汇编 · VMP 桩分类<br/>高信噪比 IOC 提取 · 交叉引用 XRef"]
    end

    subgraph Runtime["三引擎动态脱壳路径 (Android 8–15)"]
        E_MEM["Memory 引擎<br/>零注入 /proc/pid/mem<br/>多进程追踪 + 抹头 DEX 雕刻"]
        E_FRIDA["Frida 引擎<br/>Seccomp 守护 + 5 捕获策略<br/>7 项反检测 + --deep 主动调用"]
        E_EBPF["eBPF 引擎<br/>内核态 bpftrace Uprobe<br/>APEX libdexfile.so / libart.so"]
    end

    ROUTE -- "无设备 / --mode offline" --> STATIC
    ROUTE -- "强 RASP / Seccomp 对抗" --> E_MEM & E_EBPF
    ROUTE -- "函数抽取壳 (--deep)" --> E_FRIDA

    E_MEM & E_FRIDA & E_EBPF --> REPAIR["2. 10 步对抗级 DEX 修复<br/>CDEX 转换 · 抹头恢复 · 越界净化<br/>CodeItem 回填 · SHA-1/Adler32"]
    REPAIR --> VERIFY["3. 完整性门禁与重打包<br/>unpack verify / repack (4096B)"]
    STATIC & VERIFY --> AUDIT["4. AI 研判与工作台归档<br/>UNPACK Studio · SQLite 工作区<br/>离线/7 大模型 AI · HTML5 & SARIF"]
```

![UNPACK Architecture](docs/architecture.svg)

---

## 30 秒安装

```bash
git clone https://github.com/overkazaf/unpack.git
cd unpack
python3 -m venv .venv && source .venv/bin/activate

# 推荐安装：静态深度审计 + Dalvik 反汇编 + UNPACK Studio Web 工作台（无需连接手机即可使用 80% 功能）
pip install -e ".[web,analysis]"

# 全功能安装：额外启用 Frida 动态脱壳引擎（配合 Root Android 真机或模拟器）
pip install -e ".[all]"

# 一键体检运行环境、ADB、SELinux 与三大脱壳引擎可用状态
unpack doctor
```

---

## 按场景快速上手

### 路径 1：零门槛可视化工作台（`UNPACK Studio`）

无需记忆命令行参数，在浏览器中完成上传、查壳、三栏 DEX 反汇编、ELF 安全缓解检视、免 Key 离线 AI 研判与报告导出：

```bash
unpack web --port 8080        # 浏览器访问 http://127.0.0.1:8080（支持暗/亮主题、中英切换与 ⌘K 命令面板）
unpack guide                  # 或在终端启动交互式分步引导向导
```

### 路径 2：无真机静态安全审计与威胁狩猎

拿到未知 APK，60 秒内摸清加固厂商、导出攻击面、硬编码密钥/C2 与逆向切入点：

```bash
unpack scan app.apk -v                                    # 1. 识别 30 家保护壳、8 类跨平台框架、Native-VMP 与反 Frida 风险
unpack inspect app.apk                                    # 2. 检视签名证书、导出组件、高危权限与原生 ELF 安全编译标志
unpack ioc app.apk --severity high                        # 3. 提取硬编码密钥、弱加密、动态加载与可疑域名/C2 URL
unpack disasm app.apk "com.example.App::onCreate"         # 4. 直接反汇编指定类方法的 Dalvik 字节码（支持全部 256 指令）
unpack ai analyze app.apk --provider offline              # 5. 免 API Key 离线生成脱壳与逆向作战手册
unpack pipeline app.apk --mode offline --execute          # 一键跑完静态审计全流程流水线
```

### 路径 3：真机动态脱壳、10 步修复与重打包（需连接 Root 真机）

```bash
unpack dump app.apk -o ./unpacked                         # 自动按壳特征调度最优引擎：dump → dedup → repair → verify
unpack dump app.apk -o ./unpacked -e memory               # 强 RASP 目标：强制零注入 /proc/pid/mem 脱壳（含抹头恢复）
unpack dump app.apk -o ./unpacked -e ebpf                 # 用户态受限目标：内核态 bpftrace 探针挂载 APEX libdexfile.so
unpack dump app.apk -o ./unpacked -e frida --deep         # 函数抽取壳：开启主动调用与 CodeItem 字节码回填
unpack vmp ./unpacked/                                    # 定位残留 JNI-VMP 虚拟机分发桩与 RegisterNatives 桥接点
unpack repack app.apk ./unpacked/ -o ./repacked           # 重打包为 4096B 页对齐 APK，直接拖入 jadx / JEB 反编译
```

### 路径 4：批量扫描、CI/CD 门禁与 AI Agent 管道集成

所有命令在 `--json -` / `-F sarif` 模式下严格保证 `stdout` 零日志污染，原生兼容 `NO_COLOR=1` 与 `TERM=dumb`：

```bash
unpack scan ./apks/ --batch --summary -o scan.jsonl       # 目录并行批量查壳并输出统计面板 + JSONL
unpack ioc app.apk -F sarif -o iocs.sarif                 # 导出 GitHub Code Scanning 兼容的 SARIF 2.1.0 审计报告
unpack report ./unpacked/ --apk app.apk -F html -o r.html # 生成零外部依赖的高管级离线 HTML5 审计档案
unpack analyze app.apk | claude -p                        # 将结构化逆向情报通过 Unix 管道直喂 Claude / Codex CLI
```

---

## 核心技术规格详解

### 三大动态脱壳引擎对比

| 引擎 | 核心原理 | 适用对抗场景 | 关键工程能力 |
| :--- | :--- | :--- | :--- |
| **[Memory](https://overkazaf.github.io/unpack/engine-memory.html)** | 零进程注入；Host 侧经 Root 解析 `/proc/<pid>/maps` 与 `mem` | 强 RASP / Seccomp / ptrace 自杀型商业加固壳 | 多进程与 Zygote 子进程追踪（`pgrep -P`）、CDEX/VDEX/OAT 容器雕刻、**头部清零（抹头）DEX 自动还原** |
| **[Frida](https://overkazaf.github.io/unpack/engine-frida.html)** | Stage-1 Seccomp 信号守护 + 双模块 ART Hook + 2 MiB 分块回传 | 函数抽取壳（配合 `--deep` 主动调用）与动态解密 SO | 覆盖 Android 8–15 `libdexfile.so` & `libart.so`、五策略协同捕获、7 项 resume 前同步生效的反检测绕过 |
| **[eBPF](https://overkazaf.github.io/unpack/engine-ebpf.html)** | 内核态 `bpftrace` uprobe 挂载 `OpenCommon` / `LoadMethod`（内核 ≥ 5.4） | 用户态 Hook 与内存扫描全面受限的高对抗样本 | 零用户态内存篡改痕迹，Android 10+ APEX 符号自动发现与 `bpftrace -l` 可探测性预检，4 KiB 块对齐提取 |

### 壳厂商与框架识别矩阵

- **30 家加固壳覆盖（由 24 家核心特征矩阵全面扩展）**：
  - **国内保护壳（21 家）**：360 加固保（v1–v4）、腾讯乐固（v1–v3）、腾讯御安全、梆梆安全（免费版/企业版/SecNeo）、爱加密（v1–v3）、网易易盾（v1–v2）、百度加固、阿里聚安全、娜迦加固、通付盾、几维安全、海云安、中国移动加固、珊瑚灵御、瑞星、顶象（`x3g` VMP）、盛大加固、网秦、UU 安全、apktoolplus、深思数盾（Virbox Protector）。
  - **国际与平台级保护（9 家）**：Google Play Pairip（`libpairipcore.so` VMRunner）、Promon SHIELD、Guardsquare DexGuard、Licel DexProtector（v1–v9+）、Appdome ONESHIELD、Digital.ai Arxan GuardIT、Lockin LIAPP、INKA AppSealing、APKProtect。
- **8 大跨平台框架自动消歧**：Flutter、Unity (`IL2CPP`)、React Native (`Hermes`)、Xamarin / `.NET MAUI`、Kotlin / Compose、Cordova / Capacitor、Unreal Engine、Cocos2d —— 彻底消除 `libflutter.so`、`libil2cpp.so`、`libmain.so` 等良性框架特征引起的误报。

### 10 步对抗级 DEX 修复流水线

1. **CDEX (`cdex001`) 转标准 DEX 还原**
2. **严格结构不变量校验下恢复被抹零的 `dex\n035\0` 魔数**
3. **`file_size` 与 `data_off` / `data_size` 头部尺寸同步修正**
4. **Section 越界指针前置净化**（防止下游反编译器解析崩溃）
5. **EOF 截断悬空偏移安全清零**
6. **`map_list` 映射表重建与条目数交叉校验**
7. **`CodeItem` 4 字节对齐强制修正**
8. **畸形 `debug_info_off` 恶意反编译炸弹清理**（防止 `jadx` / `baksmali` 崩溃）
9. **函数抽取 `NOP` 空桩识别与 FART `CodeItem` 字节码择优回填**
10. **SHA-1 签名与 Adler32 校验和重算封包**

---

## 真实样本实测案例（已合规脱敏）

在无真机静态/工作台模式下对两款头部商业应用进行实测，包名、证书、哈希与私有域名均已脱敏：

| 对比维度 | 案例 A：头部商业音乐流媒体 App（强商业壳加固） | 案例 B：超大型短视频 App（极限多 DEX + 框架零误报） |
| :--- | :--- | :--- |
| **样本规模** | `SampleA_Music_9.x.apk`（**169 MB · 19 DEX · 200+ 原生 SO**） | `SampleB_Video_41.x.apk`（**340 MB · 54 DEX · 242 原生 SO**） |
| **识别结论** | **网易易盾 v2**（`VMP` · 置信度 `74%` · 反 Frida `HIGH`） | **无第三方商业壳（零误报）** + 检出 **9 个 `Native-VMP` SO** |
| **框架消歧** | `React Native (Hermes)`, `Kotlin` | `Unity (IL2CPP)`, `Kotlin / Compose`（自动抑制 `libmain.so` 误报） |
| **关键发现** | 壳引导 DEX 4 条高价值 IOC · 65 个未受保护导出组件 | 主 DEX 33,445 个方法中精准定位 **92 个 VMP 分发桩** |
| **推荐路由** | `unpack dump -e ebpf --deep` · 风险评级 **`F (86/100)`** | 静态反编译 + Ghidra/IDA 重点审计高熵 SO · 风险评级 **`D (64/100)`** |

<details>
<summary><b>展开查看案例 A 与案例 B 实测 CLI 及 UNPACK Studio 截图</b></summary>

<br>

| 案例 A：CLI 壳识别与高信噪比 IOC 提取 | 案例 A：Studio 安全情报与多维证据矩阵 |
| :---: | :---: |
| ![案例 A CLI](docs/screenshots/case-music-cli.png) | ![案例 A Studio Scan](docs/screenshots/case-music-studio-scan.png) |
| **案例 A：DEX 三栏浏览器与壳入口实时反汇编** | **案例 B：242 个原生 ELF64 安全缓解分析** |
| ![案例 A Disasm](docs/screenshots/case-music-studio-disasm.png) | ![案例 B Native](docs/screenshots/case-video-studio-native.png) |

</details>

---

## 核心命令速查

全局参数：`--lang zh|en|auto`（或环境变量 `UNPACK_LANG=zh`）· `--quiet` · `--no-color` · `--log-level`。完整交互式检索手册见 [overkazaf.github.io/unpack/cli.html](https://overkazaf.github.io/unpack/cli.html)。

| 阶段 | 命令 | 一句话说明 |
| :--- | :--- | :--- |
| **预检与引导** | `doctor` · `guide` · `wizard` · `pipeline` | 检查依赖/ADB/SELinux/引擎状态；交互式向导；6 阶段离线/真机流水线编排 |
| **查壳与检视** | `scan` · `inspect` · `analyze` | 30 家壳 + 8 框架 + OLLVM/JNI-VMP 识别；Manifest/证书/组件/ELF/DEX 深度剖析 |
| **脱壳与增量** | `dump` · `rescan` | Memory / Frida / eBPF 三引擎自动脱壳（支持 `--deep` 主动调用）；多进程组件唤醒重扫 |
| **修复与重构** | `repair` · `verify` · `repack` · `reassemble` · `export` | 10 步 DEX 修复；完整性校验门禁；4096B 页对齐 APK 重打包；多 DEX 重组；FART 导出 |
| **字节码与情报** | `disasm` · `ioc` · `vmp` · `xref` | 全 256 指令集反汇编；高信噪比密钥/C2 提取；VMP 桩分类；交叉引用与敏感 API 追踪 |
| **AI、工作台与归档** | `ai` · `report` · `web` · `workspace` | 免 Key 离线引擎 + 7 大模型研判；HTML5/MD/JSON/SARIF 2.1.0 报告；Web Studio；SQLite 工作区 |

---

## 项目目录结构

```text
unpack/
├── src/unpack/
│   ├── core/          # 30 壳与 8 框架特征库、扫描检视、反 Frida 智能调度器、6 阶段流水线、
│   │                  # 免 Key 离线/7 模型 AI 引擎、SQLite 持久化工作区、HTML5/SARIF 2.1.0 报告
│   ├── engines/       # Memory (/proc/pid/mem)、Frida (Seccomp 守护 + 5 策略 + 7 反检测)、
│   │                  # eBPF (APEX bpftrace 探针) 三大脱壳引擎、主动调用与多进程增量重扫
│   ├── repair/        # DEX 035–041 / CDEX / OAT 解析器、10 步对抗级修复、校验器与 FART CodeItem 回填
│   ├── analysis/      # 全 256 指令集 Dalvik 反汇编、XRef 引擎、VMP 分类、无节表 ELF 与高信噪比 IOC
│   ├── repack/        # 4096B 页对齐安全 APK 重打包与多格式 FART 导出 (export/)
│   ├── cli/           # 模块化 Typer + Rich CLI（严格 JSON/SARIF stdout 零污染 + 720 键中英双语目录）
│   └── studio/        # Flask Blueprint API v1 后端 + 零外部 CDN 双语 7 视图 Web Studio (static/)
├── docs/              # 中英双语静态产品文档站、交互式架构图与三大引擎原理页
└── tests/             # 620+ 项自动化单元、对抗二进制样本、Studio 安全加固与 CLI 契约测试
```

---

## 相关逆向工程与安全 AI 开源生态

| 项目 | 领域 | 简介 |
| :--- | :--- | :--- |
| **[unpack](https://github.com/overkazaf/unpack)** | Android 脱壳与审计 | 30 家壳识别、Memory / Frida / eBPF 三引擎自动脱壳、10 步 DEX 修复与 Web Studio 工作台 |
| **[D810G](https://github.com/overkazaf/D810G)** | 二进制反混淆 | 面向 Ghidra 11.x 与独立 CLI 的 OLLVM / Tigress / 96 规则 Z3 MBA / VM 综合反混淆框架 |
| **[qwen4-distill-frida17](https://github.com/overkazaf/qwen4-distill-frida17)** | 安全 AI 模型蒸馏 | 将 `GLM-5.4` (754B) 的 `.so` 静态契约分析 + Frida 17 动态探针能力蒸馏至本地 `Qwen4-35B-A3B` |
| **[cap](https://github.com/overkazaf/cap)** | 二进制能力画像 | 高速二进制行为能力识别与逆向分诊工具集 |
| **[re-agent](https://github.com/overkazaf/re-agent)** | 自主逆向智能体 | AI 驱动的自动化逆向分析工作流智能体 |
| **[Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra)** · **[Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra)** · **[VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra)** · **[FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)** | `*4Ghidra` 插件矩阵 | 面向 Ghidra 的符号污点执行、自动化结构体恢复、漏洞狩猎与 Fuzz Harness 生成套件 |

---

## 致谢与开源协议

设计参考并致敬移动安全社区优秀开源作品：[BlackDex](https://github.com/CodingGay/BlackDex) · [frida-dexdump](https://github.com/hluwa/frida-dexdump) · [FART](https://github.com/hanbinglengyue/FART) · [drizzleDumper](https://github.com/DrizzleRisk/drizzleDumper) · [frida_dump](https://github.com/lasting-yang/frida_dump) · [DexHunter](https://github.com/zyq8709/DexHunter) · [Youpk](https://github.com/Youlor/Youpk) · [dumpDex](https://github.com/WrBug/dumpDex) · [r0dump](https://github.com/tiwe0/r0dump) · [eBPFDexDumper](https://github.com/LLeavesG/eBPFDexDumper) · [clsdumper](https://github.com/TheQmaks/clsdumper)。

基于 **[MIT License](./LICENSE)** 开源发布。
