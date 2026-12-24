<div align="center">

# UNPACK

**Android APK 查壳、脱壳、DEX 修复与逆向审计工作台（CLI + Web Studio）**
<br>
*Identify · Unpack · Repair · Disassemble · Audit — From Static Triage to Dynamic Unpacking*

[![Stars](https://img.shields.io/github/stars/overkazaf/unpack?style=flat-square&color=38bdf8)](https://github.com/overkazaf/unpack)
[![Protectors](https://img.shields.io/badge/Protectors-30_%2B_8_Frameworks-38bdf8?style=flat-square)](#进阶架构与技术规格)
[![Workbench](https://img.shields.io/badge/Workbench-CLI_%2B_Web_Studio-14b8a6?style=flat-square)](#按场景快速上手)
[![Tests](https://img.shields.io/badge/Tests-620%2B_Passing-10b981?style=flat-square)](#进阶架构与技术规格)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#30-秒安装)
[![License](https://img.shields.io/badge/License-MIT-fbbf24?style=flat-square)](#license)

**[在线文档](https://overkazaf.github.io/unpack/)** ·
**[快速上手](#按场景快速上手)** ·
**[命令速查](#核心命令速查)** ·
**[实测案例](#真实样本实测案例已脱敏)** ·
**[UNPACK Studio](docs/studio.html)** ·
**[架构图](docs/architecture.html)** ·
**[CLI 手册](docs/cli.html)**

<img src="docs/screenshots/case-music-studio-scan.png" alt="UNPACK Studio Workbench" width="94%">

</div>

---

## 一分钟看懂 UNPACK

UNPACK 把分散在十几个脚本里的 Android 逆向流程，收敛为一套 **无真机可静态审计、连真机可自动脱壳修复** 的标准化工具链：

```text
APK / DEX ──▶ 查壳与框架识别 ──▶ 三引擎动态脱壳 ──▶ 10 步 DEX 修复 ──▶ 反汇编 / VMP / IOC ──▶ HTML5 / SARIF 报告
               (scan/inspect)    (Memory/Frida/eBPF)   (repair/verify)     (disasm/vmp/ioc)       (AI + Workspace)
```

- **识别准**：覆盖 **30 家国内外保护壳**（易盾、360、乐固、梆梆、爱加密、Pairip、Promon、DexGuard 等），自动区分 **Flutter / Unity / React Native / Compose** 等 8 大框架与原生 **UPX / OLLVM / JNI-VMP**，消除良性 SDK 误报。
- **脱壳稳**：适配 **Android 8–15**（双模块 `libdexfile.so` + `libart.so`），按反 Frida 对抗强度在 **Memory / eBPF / Frida** 三引擎间自动路由，原生支持**内存抹头 DEX** 与 CDEX 还原。
- **产物净**：内置 **10 步对抗级 DEX 修复** 与 **4096B 页对齐 APK 重打包**，修复后可直接拖入 `jadx` / `JEB` 反编译。
- **上手快**：提供 **零命令记忆的 Web 工作台（`unpack web`）** 与 **免 API Key 离线 AI 逆向引擎（`--provider offline`）**，开箱即用。

---

## 30 秒安装

```bash
git clone https://github.com/overkazaf/unpack.git && cd unpack
python3 -m venv .venv && source .venv/bin/activate

# 推荐：静态审计 + Web Studio 工作台（无需连接手机即可使用 80% 功能）
pip install -e ".[web,analysis]"

# 全功能：额外安装 Frida 动态脱壳引擎（需配合 Android 真机/模拟器）
pip install -e ".[all]"

# 验证环境与可用引擎
unpack doctor
```

---

## 按场景快速上手

根据你的使用习惯与手头环境，任选一条路径即可直接开始：

### 路径 1：零门槛可视化工作台（适合首次体验 / 交互式分析）

无需记忆 CLI 参数，在浏览器中完成上传、查壳、三栏 DEX 反汇编、ELF 检视、免 Key AI 研判与报告导出：

```bash
unpack web                    # 打开浏览器访问 http://127.0.0.1:8080（支持 ⌘K 命令面板与中英切换）
unpack guide                  # 或在终端启动交互式分步向导
```

### 路径 2：静态安全审计与威胁狩猎（无需 Android 真机）

拿到一个未知 APK，1 分钟摸清壳厂商、组件暴露面、硬编码密钥/C2 与逆向切入点：

```bash
unpack scan app.apk -v                                    # 1. 识别加固壳、跨平台框架、Native-VMP 与反 Frida 风险
unpack inspect app.apk                                    # 2. 检视签名证书、导出组件、高危权限与 ELF 安全缓解
unpack ioc app.apk --severity high                        # 3. 提取硬编码密钥、弱加密、动态加载与可疑域名/URL
unpack disasm app.apk "com.example.App::onCreate"         # 4. 直接反汇编指定类方法的 Dalvik 字节码
unpack ai analyze app.apk --provider offline              # 5. 免 API Key 生成脱壳作战手册（或 -F html 导出离线报告）
```

> 一键跑完静态全流程：`unpack pipeline app.apk --mode offline --execute`

### 路径 3：真机动态脱壳、修复与重打包（需连接 Root 真机）

针对加壳或函数抽取 APK，自动完成内存转储、10 步结构修复与可反编译重打包：

```bash
unpack dump app.apk -o ./unpacked                         # 自动按壳特征选择最优引擎完成 dump → dedup → repair → verify
unpack dump app.apk -o ./unpacked -e memory               # 强反 Frida 目标：强制零注入 /proc/pid/mem 脱壳（含抹头恢复）
unpack dump app.apk -o ./unpacked -e frida --deep         # 函数抽取壳：开启主动调用与 CodeItem 字节码回填
unpack vmp ./unpacked/                                    # 定位残留 VMP 虚拟机分发桩与 JNI RegisterNatives 桥接点
unpack repack app.apk ./unpacked/ -o ./repacked           # 重打包为 4096B 对齐 APK，直接拖入 jadx / JEB 分析
```

### 路径 4：批量扫描、CI/CD 门禁与 AI 管道（适合自动化集成）

所有命令在 `--json -` / `-F sarif` 模式下严格保证 `stdout` 零日志污染，支持 `NO_COLOR=1` 与 `TERM=dumb`：

```bash
unpack scan ./apks/ --batch --summary -o scan.jsonl       # 目录批量查壳并输出统计面板 + JSONL
unpack ioc app.apk -F sarif -o iocs.sarif                 # 导出 GitHub Code Scanning 兼容的 SARIF 2.1.0 报告
unpack report ./unpacked/ --apk app.apk -F html -o r.html # 生成零外部依赖的高管级离线 HTML5 审计档案
unpack analyze app.apk | claude -p                        # 将结构化逆向情报通过管道喂给 Claude / Codex CLI
```

---

## 核心命令速查

> 全局参数：`--lang zh|en`（默认自动或英文，可设 `UNPACK_LANG=zh`）· `--quiet` · `--no-color` · `--log-level`。完整参数见 [交互式 CLI 手册](docs/cli.html)。

| 阶段 | 命令 | 一句话说明 |
|------|------|------------|
| **预检与引导** | `doctor` · `guide` · `pipeline` | 检查依赖/ADB/SELinux/引擎状态；交互式向导；6 阶段流水线规划与执行 |
| **查壳与检视** | `scan` · `inspect` | 30 家壳 + 8 框架 + OLLVM/JNI-VMP 识别；APK Manifest/证书/组件/ELF/DEX 剖析 |
| **字节码与情报** | `disasm` · `ioc` · `vmp` · `xref` | 全 256 指令集反汇编；高信噪比密钥/C2 提取；VMP 桩分类；交叉引用与敏感 API 追踪 |
| **脱壳与增量** | `dump` · `rescan` | Memory / Frida / eBPF 三引擎自动脱壳（支持 `--deep` 主动调用）；多进程组件唤醒重扫 |
| **修复与重构** | `repair` · `verify` · `repack` · `reassemble` · `export` | 10 步 DEX 修复；完整性门禁；APK 重打包；multi-DEX 重组；FART 格式导出 |
| **AI 与报告** | `ai` · `report` · `analyze` · `web` | 免 Key 离线引擎 + 7 大云/本地模型研判；HTML5/MD/JSON/SARIF 报告；启动 Web Studio |
| **工程归档** | `workspace` (`list`/`create`/`show`/`export`/`import`) | 基于本地 SQLite 的分析历史、笔记书签与跨机 JSON 快照包管理 |

---

## 真实样本实测案例（已脱敏）

在云端 Linux 环境（Python 3.12 · 无连接真机静态/工作台模式）对两款典型头部商业应用进行实机评测，包名、证书、哈希与敏感串均已合规脱敏：

| 对比维度 | 案例 A：商业音乐流媒体 App（强商业壳加固） | 案例 B：超大型短视频 App（极限多 DEX + 框架零误报） |
|----------|--------------------------------------------|-----------------------------------------------------|
| **样本规模** | `SampleA_Music_9.x.apk`（**169 MB · 19 DEX · 200+ SO**） | `SampleB_Video_41.x.apk`（**340 MB · 54 DEX · 242 SO**） |
| **识别结论** | **网易易盾 v2**（`VMP` · 置信度 `74%` · 反 Frida `HIGH`） | **无第三方商业壳（零误报）** + 检出 **9 个 `Native-VMP` SO** |
| **框架消歧** | `React Native (Hermes)`, `Kotlin` | `Unity (IL2CPP)`, `Kotlin / Compose`（自动抑制 `libmain.so` 误报） |
| **关键发现** | 壳引导 DEX 4 条高价值 IOC · 65 未保护导出组件 | 主 DEX 33,445 方法中定位 **92 个 VMP 分发桩** · 158 导出组件 |
| **推荐路由** | `unpack dump -e ebpf --deep` · 风险评级 **`F (86/100)`** | 静态反编译 + IDA 重点审计高熵 SO · 风险评级 **`D (64/100)`** |

<details open>
<summary><b>展开查看：案例 A（169 MB 强加固样本）复现命令与实测截图</b></summary>

```bash
unpack --lang zh scan SampleA_Music_9.x.apk -v
unpack --lang zh ioc classes.dex -n 10
unpack --lang zh disasm classes.dex "com.packer.wrapper.StubApplication::onCreate"
unpack --lang zh ai analyze SampleA_Music_9.x.apk --provider offline
```

| CLI 壳识别与零噪声 IOC 提取 | Studio 安全情报与多维证据矩阵 |
| :---: | :---: |
| ![案例 A CLI](docs/screenshots/case-music-cli.png) | ![案例 A Studio Scan](docs/screenshots/case-music-studio-scan.png) |
| **DEX 三栏浏览器与壳入口实时反汇编** | **免 Key 离线 AI 作战手册 & 离线 HTML5 报告** |
| ![案例 A Disasm](docs/screenshots/case-music-studio-disasm.png) | ![案例 A Report](docs/screenshots/case-music-report.png) |

</details>

<details>
<summary><b>展开查看：案例 B（340 MB / 54 DEX 超大型样本）复现命令与实测截图</b></summary>

```bash
unpack --lang zh scan SampleB_Video_41.x.apk -v
unpack --lang zh vmp classes.dex -n 10
unpack --lang zh inspect SampleB_Video_41.x.apk
unpack --lang zh ai analyze SampleB_Video_41.x.apk --provider offline
```

| CLI 框架零误报消歧与 92 个 VMP 桩定位 | Studio 无壳 + Native-VMP 穿透视图 |
| :---: | :---: |
| ![案例 B CLI](docs/screenshots/case-video-cli.png) | ![案例 B Studio Scan](docs/screenshots/case-video-studio-scan.png) |
| **18,510 类主 DEX 检索 `02Yz [VMP]` 实时反汇编** | **242 个原生 ELF64 安全缓解分析 & HTML5 审计档案** |
| ![案例 B Disasm](docs/screenshots/case-video-studio-disasm.png) | ![案例 B Native](docs/screenshots/case-video-studio-native.png) |

</details>

---

## 进阶架构与技术规格

![UNPACK Architecture](docs/architecture.svg)

<details>
<summary><b>1. 动态脱壳三引擎对比（Memory / Frida / eBPF）与反检测体系</b></summary>

<br>

| 引擎 | 核心原理 | 适用场景 | 关键能力 |
|------|----------|----------|----------|
| **Memory**（[详情](docs/engine-memory.html)） | 零进程注入，Host 侧经 Root 解析 `/proc/<pid>/maps` 与 `mem` | 强 RASP / Seccomp / ptrace 自杀型商业壳 | 多进程与 Zygote 子进程追踪、CDEX/VDEX/OAT 雕刻、**头部清零（抹头）DEX 自动还原** |
| **Frida**（[详情](docs/engine-frida.html)） | Stage-1 Seccomp 守护 + 双模块 ART Hook + 2 MiB 分块流式回传 | 函数抽取壳（配合 `--deep` 主动调用）、动态解密 SO | 覆盖 Android 8–15 `libdexfile.so` & `libart.so`、多态 `DexFile*` 解析、字节精确 `/proc` 隐身与自陷指令跳过 |
| **eBPF**（[详情](docs/engine-ebpf.html)） | 内核态 `bpftrace` uprobe 挂载 `OpenCommon` / `LoadMethod`（内核 ≥ 5.4） | 用户态 Hook 全面受限的高对抗样本 | 零用户态内存篡改痕迹，4 KiB 块对齐提取标准 DEX、CDEX 与抹头 DEX |

</details>

<details>
<summary><b>2. 支持的 30 家保护壳、8 大跨平台框架与 10 步 DEX 修复流水线</b></summary>

<br>

- **国内保护壳（21 家）**：360 加固保、腾讯乐固、腾讯御安全、梆梆安全（免费版/企业版/SecNeo）、爱加密、网易易盾、百度加固、阿里聚安全、娜迦、通付盾、几维安全、海云安、中国移动加固、珊瑚灵御、瑞星、顶象、盛大、网秦、UU 安全、apktoolplus、深思数盾（Virbox）。
- **国际与平台级保护（9 家）**：Google Play Pairip、Promon SHIELD、Guardsquare DexGuard、DexProtector、Appdome、Digital.ai Arxan、LIAPP、AppSealing、APKProtect。
- **框架消歧（8 类）与原生混淆**：Flutter、Unity (IL2CPP)、React Native (Hermes)、Xamarin / MAUI、Kotlin / Compose、Cordova / Capacitor、Unreal、Cocos2d；独立识别 ELF 层 `UPX`、`OLLVM / Hikari / Armariris` 与 `JNI-VMP / RegisterNatives`。
- **10 步对抗级 DEX 修复**：① CDEX 转标准 DEX → ② 严格校验下恢复抹零 `dex\n035\0` 魔数 → ③ `file_size`/`data_off` 修正 → ④ Section 越界指针前置净化 → ⑤ EOF 截断偏移清零 → ⑥ `map_list` 同步校验 → ⑦ `CodeItem` 4B 对齐 → ⑧ 畸形 `debug_info_off` 清理（防 `jadx` 崩溃） → ⑨ 函数抽取 NOP 桩识别 → ⑩ SHA-1 与 Adler32 重算。

</details>

<details>
<summary><b>3. 多模型 AI 配置（含免 Key 离线引擎）与代码目录结构</b></summary>

<br>

支持 `offline`（内置免 Key 确定性逆向引擎）、`openai`、`anthropic`、`gemini`、`deepseek`、`qwen`、`ollama` 及自定义 OpenAI 兼容端点，所有不可信 APK 字符串均封装于 `<untrusted_telemetry_json>` 隔离边界防提示词注入：

```bash
unpack ai providers                                                          # 查看全部 8 类 AI 预设
unpack ai analyze app.apk --provider offline                                 # 零配置离线研判
unpack ai config --provider deepseek --model deepseek-chat --api-key sk-...  # 配置云端或本地 Ollama 模型
```

```text
src/unpack/
├── core/          # 30 壳特征库、扫描检视、反 Frida 调度器、6 阶段流水线、离线/多模型 AI、SQLite 工作区、HTML5/SARIF 报告
├── engines/       # Memory / Frida (含 Seccomp 与反检测 JS) / eBPF 三大脱壳引擎、主动调用与增量重扫
├── repair/        # DEX 035–041 / CDEX / OAT 解析器、10 步对抗级修复、完整性校验与 FART CodeItem 择优回填
├── analysis/      # 全 256 指令集 Dalvik 反汇编、载荷同步 XRef、VMP 分类、无节表 ELF 分析与高信噪比 IOC 引擎
├── repack/ & export/ # 4096B 页对齐安全 APK 重打包与多格式 FART 导出
├── cli/ & i18n.py # 模块化 Rich CLI（支持 NO_COLOR / TERM=dumb 纯 ASCII）与 720 键中英双语目录
└── studio/ & static/ # UNPACK Studio 模块化 Flask 后端与零 CDN 双语精密前端（⌘K 命令面板 + 7 视图）
```

</details>

---

## 致谢与协议

设计参考并致敬：[BlackDex](https://github.com/CodingGay/BlackDex) · [frida-dexdump](https://github.com/hluwa/frida-dexdump) · [FART](https://github.com/hanbinglengyue/FART) · [drizzleDumper](https://github.com/DrizzleRisk/drizzleDumper) · [frida_dump](https://github.com/lasting-yang/frida_dump) · [DexHunter](https://github.com/zyq8709/DexHunter) · [Youpk](https://github.com/Youlor/Youpk) · [dumpDex](https://github.com/WrBug/dumpDex) · [r0dump](https://github.com/tiwe0/r0dump) · [eBPFDexDumper](https://github.com/LLeavesG/eBPFDexDumper) · [clsdumper](https://github.com/TheQmaks/clsdumper)

### License

[MIT](LICENSE)
