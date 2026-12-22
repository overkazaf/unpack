<div align="center">

# UNPACK

**商业级 Android 脱壳、10 步 DEX 修复、静态/VMP/IOC 逆向分析、免 Key 离线/多模型 AI 研判与合规审计平台**
<br>
*End-to-End Android Unpacking · 10-Step DEX Repair · UNPACK Studio · 8-Provider + Offline AI · SQLite Workspaces · SARIF 2.1.0*

[![Stars](https://img.shields.io/github/stars/overkazaf/unpack?style=flat-square&color=38bdf8)](https://github.com/overkazaf/unpack)
[![Packers](https://img.shields.io/badge/Protectors_Supported-30_%2B_Frameworks-38bdf8?style=flat-square)](#30-家保护壳识别跨平台框架消歧--10-步-dex-修复)
[![CLI Commands](https://img.shields.io/badge/CLI_Commands-20_%2B_ai_%2B_workspace-14b8a6?style=flat-square)](#cli-完整命令参考)
[![Tests](https://img.shields.io/badge/Tests-600%2B_Passing-10b981?style=flat-square)](#项目结构)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#安装)
[![License](https://img.shields.io/badge/License-MIT-fbbf24?style=flat-square)](#license)

**[产品主页](https://overkazaf.github.io/unpack/)** ·
**[实机案例（脱敏）](#商业级真实样本实测案例已脱敏)** ·
**[交互式架构图](docs/architecture.html)** ·
**[UNPACK Studio](docs/studio.html)** ·
**[CLI 参考](docs/cli.html)** ·
**[Memory 引擎](docs/engine-memory.html)** ·
**[Frida 引擎](docs/engine-frida.html)** ·
**[eBPF 引擎](docs/engine-ebpf.html)**

</div>

---

## 核心价值：一站式解决 Android 脱壳与逆向工程痛点

传统 Android 脱壳工具往往“各自为战、遇抹头或 Android 10–15 APEX 即失效、dump 完 jadx 崩溃、无可视化与归档能力”。UNPACK 将 **30 家壳与框架精准识别 → 反 Frida 感知智能路由 → 三引擎脱壳（含抹头 DEX 恢复） → 主动调用 → 10 步对抗级修复 → 全指令集反汇编/XRef/VMP/IOC/ELF 检视 → 免 Key 离线/多模型 AI 研判 → SQLite 工作区 → 合规审计报告** 整合为一套商业级 CLI + Web 工作台：

| 痛点 | UNPACK 商业级解决方案 |
|------|----------------------|
| **工具碎片化 & 强 RASP 自杀** | **反 Frida 感知三引擎调度**（`core/dispatcher.py`）：结合壳特征、`anti_frida_risk` 与运行时 `/proc` 行为指纹（`Seccomp` BPF、`TracerPid`、匿名 `RWX`、`memfd`），在 eBPF / Memory / Frida 间自动路由与失败降级。 |
| **Android 10–15 与抹头 DEX 失效** | **APEX `libdexfile.so` + 抹头 DEX 结构化恢复**：覆盖 Android 8–15 `libdexfile.so` / `libart.so` 多态 `art::DexFile*` 虚表解引用与 `InMemoryDexClassLoader`，三引擎均支持头部清零（`0x70` + `0x12345678` + 6 段边界校验）内存 DEX 精准还原。 |
| **dump 完就丢，jadx 崩溃** | **10 步对抗级 DEX 修复 + 4096 字节对齐重打包**（`repair/` + `repack/`）：支持 DEX `035`–`041` 与 `cdex001`/`cdex002`，防解析器炸弹（5 字节 LEB128 与 EOF 边界钳制），重打包原生 `.so` 自动满足 Android `zipalign -p 4`（4096B 页对齐）。 |
| **跨平台与 SDK 误报严重** | **30 家保护壳 × 跨平台框架与 Native 混淆消歧**（`core/scanner.py`）：涵盖 Google Play Pairip、Promon SHIELD、DexGuard、Appdome 等 30 家国内外保护壳；自动区分 Flutter / Unity IL2CPP / React Native Hermes / Xamarin MAUI 薄桥接 DEX，识别 UPX / OLLVM / Hikari / JNI-VMP `RegisterNatives`。 |
| **静态逆向与威胁情报割裂** | **全 256 指令集反汇编 + 高信噪比 IOC 提取**（`unpack disasm` / `unpack ioc`）：支持变长 switch/array 载荷的精准 `XrefBuilder`、无节表 ELF `PT_LOAD` 符号恢复、自动剔除 XML/W3C schema 噪音的密钥/弱加密/动态加载/C2 提取。 |
| **AI 强依赖云端 Key & 缺乏工作台** | **UNPACK Studio（`⌘K` 精密工作台）+ 内置免 Key 离线专家 AI + 7 大云/本地模型**：开箱即用的离线确定性逆向专家引擎（`--provider offline`）与防提示词注入隔离（`<untrusted_telemetry_json>`），配合 SQLite 工作区与 GitHub Code Scanning **SARIF 2.1.0** / 离线高管级 HTML5 档案。 |

### 全链路数据驱动流水线

```text
APK / DEX 输入（流式防 Zip-Bomb / Zip-Slip 安全预检）
  → scan / inspect（30 家壳识别 + 框架/OLLVM/JNI-VMP 消歧 + Manifest / 签名 / 无节表 ELF / DEX 检视）
    → doctor / pipeline（实时环境与隐匿 Frida 27042 端口预检 + 零设备离线或真机 6 阶段规划）
      → dispatcher（按保护等级 + anti_frida_risk + /proc Seccomp/RWX 指纹自动路由：eBPF / Memory / Frida）
        → engine dump（Android 10–15 libdexfile.so + 多进程扫描 + 抹头 DEX 恢复 + 2 MiB 分块流式回传）
          → --deep 主动调用（Frida ClassLinker Hook 或 免 Frida App Exerciser + 字节码质量评分 CodeItem 回填）
            → 10 步 DEX 修复 + FIPS 安全 BLAKE2b 去重 + 完整性与信息熵评估
              → disasm / ioc / vmp / xref / 4096B 页对齐 APK 重打包 / multi-DEX 重组 / FART 导出
                → 免 Key 离线或 7 模型 AI 研判 + SQLite 0600 工作区归档 + 高管级 HTML5 / MD / JSON / SARIF 2.1.0
```

---

## 安装

```bash
python3 -m venv .venv
source .venv/bin/activate

# 基础核心（CLI + 30 壳识别 + 10 步修复 + 反汇编/IOC/VMP/XRef + 报告 + SQLite 工作区 + 免 Key 离线/多模型 AI）
pip install -e .

# 按需安装扩展能力
pip install -e ".[web]"        # UNPACK Studio (Flask 精密 Web 逆向工作台)
pip install -e ".[frida]"      # Frida 脱壳引擎、Seccomp 守护与主动调用
pip install -e ".[analysis]"   # androguard + lief + cryptography（深度 APK/ELF/证书检视）
pip install -e ".[all]"        # 全部功能（推荐）
```

> 首次使用建议运行 `unpack doctor` 检查环境依赖、ADB 设备、内核版本、SELinux 与引擎就绪度，或运行 `unpack guide`（别名 `unpack wizard`）进入交互式向导。

---

## 快速开始

### 1. 环境体检、静态识别、反汇编与 IOC 狩猎（无需真机）

![scan](docs/screenshots/scan-detect.svg)

```bash
# 环境与引擎体检（支持 --strict CI 门禁模式）
unpack doctor

# 识别 30 家壳厂商、版本、跨平台框架与 Native OLLVM/JNI-VMP（支持目录扫描与 --batch --summary）
unpack scan app.apk -v
unpack scan ./apks/ --batch --summary -o batch_scan.jsonl

# 深度静态检视 APK（Manifest、v1/v2/v3 签名、权限、原生 ELF 信息熵）或 DEX（包树、类、健康度）
unpack inspect app.apk --permissions
unpack inspect classes.dex --packages --health

# 全 256 指令集 Dalvik 反汇编（支持 Java Class::method 或 Smali 描述符，支持 -F table|json|smali）
unpack disasm app.apk "com.example.MainActivity::onCreate"
unpack disasm classes.dex "Lcom/example/Vault;->decrypt([B)[B" -F smali

# 高信噪比威胁情报与硬编码密钥/弱加密/动态加载/反分析 IOC 扫描（支持 table|json|sarif|markdown）
unpack ioc app.apk --severity high
unpack ioc ./unpacked/ -F sarif -o iocs.sarif

# 零设备离线全链路分析（scan → inspect → extract → repair → verify → vmp → HTML5 报告）
unpack pipeline app.apk --mode offline --execute
```

### 2. 真机自动脱壳、10 步修复与验证

```bash
# 自动调度最优引擎完成 scan → dump → dedup → repair → verify
unpack dump app.apk
unpack dump app.apk -o ./output -e memory                        # 零注入 /proc/pid/mem 扫描（含抹头 DEX 恢复）
unpack dump app.apk -e frida --deep --report-html report.html    # 主动调用对抗函数抽取壳 + 高管级 HTML5 档案
unpack dump app.apk -e ebpf -d DEVICE_SERIAL                     # 内核态 APEX libdexfile.so / libart.so 探针

# 独立修复与质量验证
unpack repair ./unpacked/ --in-place
unpack verify ./unpacked/ --strict --json verify.json
```

### 3. 脱壳后分析与重构

![xref](docs/screenshots/xref.svg)

![vmp](docs/screenshots/vmp.svg)

![export](docs/screenshots/export-fart.svg)

```bash
# APK 重打包（4096B 页对齐 .so + 4B 对齐 resources.arsc → 直接安装或拖入 jadx / JEB）
unpack repack app.apk ./unpacked/ -o ./repacked

# 交叉引用索引（直接支持 .apk 或 DEX 目录：字符串、方法调用、反射汇点、敏感 API）
unpack xref ./unpacked/ --sensitive --search "Cipher" -j xref.json

# VMP 方法级分类与 JNI RegisterNatives 桥接定位（normal / NOP / VMP-stub / CFF 疑似）
unpack vmp ./unpacked/ -j vmp.json

# DEX 重组（还原原始 multi-DEX 编号分布）与 FART 格式导出（fart.bin + fart.txt）
unpack reassemble app.apk ./unpacked/
unpack export ./unpacked/ -f fart

# 免 Frida 增量重扫（多 PID 追踪 + 组件唤醒按需解密方法）
unpack rescan app.apk ./unpacked/ -r 5

# 生成商业级审计报告（离线高管级 HTML5 / Markdown / JSON / GitHub Code Scanning SARIF 2.1.0）
unpack report ./unpacked/ --apk app.apk --format sarif --vmp --xref --out audit.sarif
```

---

## UNPACK Studio（商业级 7 视图精密逆向工作台）

> 完整介绍见 [docs/studio.html](docs/studio.html)

```bash
pip install -e ".[web,analysis]"
unpack web                    # 默认启动 http://127.0.0.1:8080
unpack web --port 3000        # 自定义端口（亦可使用独立入口 unpack-web）
```

UNPACK Studio 采用零外部 CDN 依赖的高对比度精密仪器设计系统与模块化 Flask Blueprint 后端（`src/unpack/studio/`）：

- **7 大核心视图**：
  1. **Samples & Intake**：拖拽上传 APK/DEX（严格魔数与最小头部校验）、本地样本库安全导入、SHA-256 去重与自动重定位、离线**快照只读模式（Snapshot-Only）**。
  2. **Scan & Intelligence**：30 家壳识别 6 维证据链、跨平台框架徽章、Native OLLVM/JNI-VMP 标签、反 Frida 风险等级、一键复制等效 CLI 命令与 AI 策略简报。
  3. **APK & DEX Inspector**：Manifest / 签名证书 / 权限风险 + **交互式三栏 DEX 浏览器（原地实时过滤类树 · 方法表 · Dalvik 反汇编 · 分类字符串与高信噪比 IOC 面板）**。
  4. **VMP & Native Studio**：VMP/NOP 桩筛选（支持 **一键跳转目标方法反汇编**）+ 原生 ELF `.so` 节区信息熵、无节表恢复、OLLVM 与 `RegisterNatives` 指标检视。
  5. **Repair & Verify Lab**：10 步 DEX 修复前后 **Header/指标 Diff 对比**、覆盖率评估、FART 导出与 4096B 页对齐 APK 重打包。
  6. **Pipeline Studio**：**6 阶段引导式流水线规划器**，联动 Environment Doctor TTL 缓存预检，支持任务取消传播、自动过期清理与三引擎 SSE 实时日志流。
  7. **Reports & Export**：无脚本安全沙箱（`sandbox=""`）内即时预览高管级 HTML5 安全档案，一键导出 Markdown / JSON / SARIF 2.1.0。
- **效率快捷键与纵深安全基线**：
  - **全键盘流**：多词元 `⌘K / Ctrl+K` 命令面板、`/` 快速聚焦当前筛选框、`?` 快捷键速查弹窗、`1`–`7` 视图直达、`D` 环境体检、`W` 工作区、`T` 任务抽屉、`Esc` 分层关闭；100% EN/ZH 双语对齐与 Dark/Light 主题切换。
  - **纵深防御**：同源跨站请求保护（`Sec-Fetch-Site` / `Origin` CSRF 拦截）、`CSP` / `COOP` / `CORP` / `X-Frame-Options: SAMEORIGIN` / `Cache-Control: no-store`、符号链接逃逸与工作区导入路径沙箱、流式防伪造头 Zip-Bomb 截断、加密/损坏 DEX 优雅 `422 INVALID_DEX` 诊断与全量 DOM XSS URL/HTML 转义防线。

---

## 商业级真实样本实测案例（已脱敏）

> 以下两个实测案例均在云端 Linux 环境（Ubuntu 24.04 · Python 3.12 · `unpack[all]`）中对真实头部商业 Android 安装包完成全链路实机运行，所有展示数据与截图均已对 **应用名称、包名、签名证书主体、完整 SHA-256、敏感密钥与内部业务路径** 进行合规脱敏处理。

### 双样本横向对比总览

| 维度 | 案例 A：商业音乐流媒体 App（强加固典型） | 案例 B：超大型商业短视频 App（极限多 DEX + 框架消歧典型） |
|------|------------------------------------------|-------------------------------------------------------------|
| **脱敏标识 / 体积** | `SampleA_Music_9.x.apk`（**169.0 MB**） | `SampleB_Video_41.x.apk`（**340.1 MB** · 45,309 条目） |
| **DEX 规模** | **19 DEX**（155.0 MB；主 `classes.dex` 仅 70.1 KB 壳引导） | **54 DEX**（451.4 MB；主 `classes.dex` 18,510 类 / 33,445 方法） |
| **Native 动态库** | **200+ `arm64-v8a` SO**（121 个安全/加固特征库） | **242 `arm64-v8a` SO**（109 个安全/加固特征库） |
| **加固识别结论** | 命中 **网易易盾 v2（VMP 虚拟化 · 置信度 74% · 反 Frida HIGH）** | **无第三方商业壳（零误报）**，穿透检出 **9 个 Native-VMP SO**（反 Frida MEDIUM） |
| **跨平台框架消歧** | `React Native (Hermes)`, `Kotlin` | `Unity (IL2CPP)`, `Kotlin / Compose`（自动抑制薄 DEX / `libmain.so` 误报） |
| **静态与 VMP 发现** | `classes.dex` 4 条高信噪比 IOC · 65 未保护导出组件 · 2 导出 Provider | `classes.dex` 检出 **92 个 VMP 分发桩** · 158 未保护导出组件 · 15 导出 Provider |
| **推荐策略 / 评级** | `ebpf (-e ebpf --deep)` · 综合风险评级 **`F (86/100)`** | `memory (-e memory)` + 静态逆向 · 综合风险评级 **`D (64/100)`** |

---

### 案例 A：强商业壳加固样本实战（`SampleA_Music_9.x.apk` · 169 MB）

#### 实机分析过程

```bash
# 1. 云端环境初始化与依赖体检
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,web,analysis]"
unpack --lang zh doctor

# 2. 加固厂商识别、跨平台框架消歧与高信噪比 IOC 狩猎
unpack --lang zh scan SampleA_Music_9.x.apk -v
unpack --lang zh ioc classes.dex -n 10

# 3. 壳入口类 Dalvik 字节码反汇编 & 免 Key 离线 AI 脱壳策略生成
unpack --lang zh disasm classes.dex "com.packer.wrapper.StubApplication::onCreate"
unpack --lang zh ai analyze SampleA_Music_9.x.apk --provider offline

# 4. 启动 UNPACK Studio 深度检视并导出融合版离线 HTML5 安全审计档案
unpack web --port 8080
```

#### 核心能力实测截图（已脱敏）

1. **CLI 商业壳识别与 IOC 狩猎**：精准命中 **网易易盾 v2**（`so` + `app_class` + `dex_class` + `cert_keyword` 4 维证据，置信度 74%，风险评分 90/100，反 Frida 对抗 `HIGH`），同时在 824 条字符串中零噪声提取 2 条高危加密串与 2 条动态 DEX 加载指标。

![案例 A CLI 加固扫描与 IOC 实测](docs/screenshots/case-music-cli.png)

2. **UNPACK Studio 扫描与安全情报总览**：统一呈现商业壳结论、`React Native (Hermes), Kotlin` 框架、10 个 `Native-VMP` 动态库标签、多维证据评分拆解矩阵，以及自动路由的 `ebpf --deep` 脱壳命令。

![案例 A Studio 扫描与安全情报](docs/screenshots/case-music-studio-scan.png)

3. **DEX 三栏类浏览器与 Dalvik 实时反汇编**：直接钻取 70.1 KB 壳引导 `classes.dex`，定位 `StubApplication` 的 14 个方法（自动标出 `g()` / `l()` 等 `NATIVE` 壳桥接方法）并实时展示 `onCreate()V` 完整 56 条 Dalvik 字节码与 `AI 伪代码还原` 入口。

![案例 A DEX 三栏浏览器与 Dalvik 反汇编](docs/screenshots/case-music-studio-disasm.png)

4. **零 Key 离线 AI 逆向副驾驶（`offline/unpack-heuristic-v2`）**：无需任何云端 API Key，`1 ms` 内结合实机证据链输出中文脱壳作战手册（零注入 `ebpf --deep` 首选命令、反自杀绕过要点、`JNI_OnLoad` / `RegisterNatives` 逆向切入点及按熵值排序的高危 SO 列表）。

![案例 A 零 Key 离线 AI 副驾驶](docs/screenshots/case-music-studio-ai.png)

5. **融合版独立离线 HTML5 安全审计档案**：整合 Scan + Inspect 双引擎结果，展示综合风险评级 **`F (86/100)`**、19 DEX 统计、8 项可检索筛选的真实风险发现（检出 65 个无权限保护导出组件及 2 个未保护导出 `ContentProvider`），支持明暗主题切换与 PDF 打印。

![案例 A 独立离线 HTML5 安全审计报告](docs/screenshots/case-music-report.png)

---

### 案例 B：超大型多 DEX 短视频样本实战（`SampleB_Video_41.x.apk` · 340 MB · 54 DEX）

#### 实机分析过程

```bash
# 1. 极限体积样本全维扫描：验证 Unity (IL2CPP) + Kotlin / Compose 零误报消歧与 Native-VMP 检出
unpack --lang zh scan SampleB_Video_41.x.apk -v

# 2. 对 7.7 MB 主 classes.dex（18,510 类 / 33,445 方法）执行 VMP 分发桩分类与 IOC 扫描
unpack --lang zh vmp classes.dex -n 10
unpack --lang zh ioc classes.dex -n 15

# 3. 深度检视 54 DEX、242 Native ELF64 SO、四大组件与权限面，生成离线 AI 研判与 HTML5 报告
unpack --lang zh inspect SampleB_Video_41.x.apk
unpack --lang zh ai analyze SampleB_Video_41.x.apk --provider offline
```

#### 核心能力实测截图（已脱敏）

1. **CLI 跨平台零误报消歧与 VMP 分发桩分类**：面对 340.1 MB / 54 DEX / 242 SO 的超大型商业应用，`unpack scan` 准确识别 **`Unity (IL2CPP), Kotlin / Compose`** 且 **零第三方壳误报**，同时定位 **9 个 `Native-VMP` 动态库**（`反 Frida: MEDIUM`）；`unpack vmp` 在主 DEX 33,445 个方法中精准标出 **92 个高频分发桩方法**（指向 `LX/0004;->invoke` / `LX/0005;-><init>`）。

![案例 B CLI 扫描与 VMP 分类实测](docs/screenshots/case-video-cli.png)

2. **UNPACK Studio 扫描与安全情报（无壳 + Native 保护穿透视图）**：清晰区分“未加第三方 DEX 商业壳”与“Native 层存在 9 处 VMP/自定义混淆保护”，避免分析人员误入盲目脱壳死胡同，自动引导进入原生 ELF 与静态 DEX 分析。

![案例 B Studio 扫描与安全情报](docs/screenshots/case-video-studio-scan.png)

3. **VMP 与原生 ELF64 动态库安全分析工作室**：批量解析 200+ `ELF64 arm64-v8a` 动态库，识别 **109 个安全/加固特征库**，精确呈现 `PIE`、`NX`、`RELRO:full`、`CANARY` 编译安全缓解状态与 `vmp_symbols` / `dynamic_register_natives` 符号指标。

![案例 B Studio 原生 ELF 动态库分析](docs/screenshots/case-video-studio-native.png)

4. **超大规模 DEX（18,510 类）毫秒级检索与 VMP 桩字节码反汇编**：在 7.88 MB 单体主 DEX 中实时检索 `02Yz` 分发桩类，立即定位 `LIZ` / `LIZIZ` 方法并还原 `invoke-virtual` / `new-instance` 分发指令流。

![案例 B DEX 浏览器与 VMP 桩反汇编](docs/screenshots/case-video-studio-disasm.png)

5. **零 Key 离线 AI 副驾驶（针对无壳超大型 Native-VMP 样本的定向研判）**：`0 ms` 零 Key 输出差异化专家建议——判定主 DEX 可直接进入静态反编译，并按信息熵列出需优先导入 IDA/Ghidra 的核心 Native SO 清单。

![案例 B 零 Key 离线 AI 副驾驶](docs/screenshots/case-video-studio-ai.png)

6. **54 DEX 超大型样本独立离线 HTML5 审计档案**：稳定完成 45,309 条目全包审计，生成综合风险评级 **`D (64/100)`** 离线报告，精准暴露 **158 个未受权限保护的导出组件（`APK-COMP-001`）** 与 **15 个未保护导出 `ContentProvider`（`APK-COMP-002`）** 及完整整改建议。

![案例 B 独立离线 HTML5 安全审计报告](docs/screenshots/case-video-report.png)

---

## 内置免 Key 离线专家 AI + 7 大模型逆向引擎 & Claude/Codex 集成

### 内置 AI 引擎（8 大 Provider 预设：含免 Key 离线引擎）

支持 **内置离线确定性逆向专家引擎（`offline`，零 API Key / 纯离线可用）**、**OpenAI**、**Anthropic Claude**、**Google Gemini**、**DeepSeek**、**Qwen / DashScope**、**本地 Ollama**、**自定义 OpenAI 兼容端点**。
- **防提示词注入与密钥安全**：所有来自不可信 APK/DEX 的类名、Manifest 与字符串常量均经过控制字符/双向 Trojan-Source Unicode/分隔符清洗并封装于 `<untrusted_telemetry_json>` 数据隔离边界内；API Key 以 `0600` 权限存储且全链路掩码输出，Base URL 强制执行 `http://` / `https://` SSRF 校验。

```bash
# 查看当前配置与 8 大预设（含 offline 免 Key 引擎）
unpack ai show

# 免 API Key 离线确定性专家模式（支持 scan / security / vmp / method 伪代码还原 / pipeline_issue）
unpack ai config --provider offline
unpack ai analyze app.apk --module scan --lang zh
unpack ai analyze classes.dex --module method --method "com.example.Loader::attachBaseContext"

# 配置云端或本地大模型（例：DeepSeek 或本地 Ollama）
unpack ai config --provider deepseek --model deepseek-chat --api-key sk-...
unpack ai config --provider ollama --model qwen2.5-coder:14b --base-url http://127.0.0.1:11434/v1
unpack ai test

# 执行 AI 逆向研判并归档至 SQLite 工作区（支持 -F markdown -o 导出）
unpack ai analyze app.apk --save-workspace default -F markdown -o ai_report.md
```

### Claude / Codex 管道集成

```bash
unpack analyze app.apk | claude -p
unpack analyze app.apk --prompt "分析这个壳的反调试与 Seccomp 机制，给出脱壳顺序建议" | claude -p
unpack scan app.apk --report | claude -p "基于扫描报告分析加壳厂商技术特征与关键 SO"
```

---

## 持久化 SQLite 工作区（`unpack workspace`）

所有样本元数据、扫描结论、流水线运行历史、分析师笔记/书签与 AI 分析报告均沉淀至 `~/.unpack/studio/` 下的 `0600` 权限 SQLite WAL 数据库（具备启动 `PRAGMA quick_check` 损坏隔离与索引自愈能力，CLI 与 Studio 实时共享）：

```bash
unpack workspace create "Q4-Finance-Audit" --desc "金融类加固样本分析" --tags bank,vmp
unpack workspace list --tag vmp
unpack workspace show <WORKSPACE_ID>
unpack workspace export <WORKSPACE_ID> --out audit-bundle.json   # 导出可迁移 JSON 快照包
unpack workspace import audit-bundle.json --name "Restored"      # 原子事务导入与沙箱内样本校验
unpack workspace delete <WORKSPACE_ID>
```

---

## CLI 完整命令参考

> 可检索的交互式完整手册见 [docs/cli.html](docs/cli.html)。共 **20 个顶级命令 + `ai`（4）+ `workspace`（6）**。全面支持 `NO_COLOR=1` 与 `TERM=dumb` 纯 7-bit ASCII 管道退化，以及 `--json -` / `-F sarif` 标准输出零日志污染契约。

**全局参数**：`--lang zh|en|auto`（或 `UNPACK_LANG`）· `--log-level DEBUG|INFO|WARNING|ERROR` · `--no-color` · `--quiet` · `--version`

| 分类 | 命令 | 核心用途 |
|------|------|----------|
| **预检与向导** | `doctor` · `guide` · `wizard` · `pipeline` | 环境/设备/隐匿 Frida 体检、交互式向导、6 阶段引导式流水线规划与离线执行 |
| **识别与检视** | `scan` · `inspect` | 30 家壳与跨平台框架/OLLVM 识别（单包/目录/批量汇总）、APK/DEX/ELF 深度检视 |
| **字节码与情报** | `disasm` · `ioc` | 全 256 指令集 Dalvik 反汇编（Table/JSON/Smali）、高信噪比密钥/C2/弱加密 IOC 扫描 |
| **提取与重扫** | `dump` · `rescan` | 三引擎自动脱壳（含抹头恢复与 `--deep` 主动调用）、多 PID 增量组件触发重扫 |
| **修复与验证** | `repair` · `verify` | 10 步对抗级 DEX 修复流水线、完整性/覆盖率/NOP/信息熵质量门禁校验 |
| **逆向与重构** | `vmp` · `xref` · `repack` · `reassemble` · `export` | VMP 与 JNI 桥接分类、交叉引用索引、4096B 对齐重打包、multi-DEX 重组、FART 导出 |
| **报告与工作台** | `report` · `analyze` · `web` | 高管级 HTML5/MD/JSON/SARIF 2.1.0 审计档案、Claude 管道档案、UNPACK Studio |
| **内置 AI** | `ai show` · `ai config` · `ai test` · `ai analyze` | 免 Key 离线引擎与 7 大模型配置、连通性测试及领域专家级 AI 逆向分析 |
| **工作区** | `workspace list` · `show` · `create` · `delete` · `export` · `import` | SQLite 持久化工程管理、标签检索与原子事务 JSON 快照包导入导出 |

**标准退出码**：`0` (`EXIT_OK`) · `1` (`EXIT_ERROR`) · `2` (`EXIT_NO_DEVICE`) · `3` (`EXIT_NO_PACKER`) · `4` (`EXIT_DUMP_FAILED`) · `5` (`EXIT_NOT_FOUND`)

---

## 系统架构

> 打开 [docs/architecture.html](docs/architecture.html) 查看带流动动画的交互式架构图（支持零依赖导出 SVG / PNG / PDF）。

![UNPACK Architecture](docs/architecture.svg)

---

## 脱壳引擎详解

> 各引擎交互式流程图：[Memory](docs/engine-memory.html) · [Frida](docs/engine-frida.html) · [eBPF](docs/engine-ebpf.html)

### 1. Memory 引擎（零注入主力，支持抹头 DEX 与 CDEX）

**原理**：不注入目标进程，由 host 侧 Python 解析 `/proc/pid/maps` 并通过 root 读取 `/proc/pid/mem`，对用户态 anti-Frida / seccomp / ptrace 自杀检测天然免疫。

- **多进程与 Zygote 同源发现**：自动追踪主进程、`fork()` 子进程及同包名多进程组件并执行流式 SHA-256 去重。
- **抹头（Erased-Magic）与多容器雕刻**：同时支持标准 `dex\n`、`cdex`、VDEX、OAT ELF 以及**头部 8 字节被清零的抹头内存 DEX**（通过 `+0x24 == 0x70`、`+0x28 == 0x12345678` 与 6 段结构边界严格校验自动还原 `dex\n035\0`）。
- **匿名内存滑动扫描与自适应收敛等待**：扫描匿名 `rw-p`/`r--p` 映射区，配合 `SmartWaiter`（支持 Android 10–15 `hidepid=2` 线程数回退与平台期抖动容忍）。
- **实测数据**：大型音乐流媒体 App（网易易盾 v2）18 DEX / 150MB / 19.6s / 96.2% 覆盖率；大型音频 App（164MB）31 DEX / 33.7s / **31/31 PASS**。

### 2. Frida 引擎（Android 10–15 双模块覆盖 + Seccomp/反检测纵深防御）

**原理**：在进程 `spawn` 挂起态同步注入 Stage-1 Seccomp 守护（`arm64`/`arm`/`x64`/`ia32`）与统一反检测模块后唤醒执行，以 **5 种策略 + 2 MiB 分块流式 RPC** 捕获 DEX 与解密 SO（避免大包单次 RPC OOM）：

1. **S1 内存扫描（含抹头恢复）**：扫描可读内存区，匹配标准 DEX 与抹头 DEX 签名并执行 6 段结构合法性校验，在导出副本中无损恢复 magic（不篡改目标进程内存）。
2. **S2 Android 8–15 双模块 ART Hook**：同时枚举 APEX `libdexfile.so` 与 `libart.so` 中的 `ArtDexFileLoader::OpenCommon` / `DexFileLoader::OpenCommon` / `OpenMemory` 及 Java `InMemoryDexClassLoader.<init>`。
3. **S3 64 位安全 ClassLoader 遍历**：遍历 `DexPathList → mCookie`（避免 JS 64 位指针精度丢失）并兼容 Android 10–15 多态 `art::DexFile*` 虚表偏移解析 `begin_`。
4. **S4 SO Dump**：挂钩 `dlopen` / `android_dlopen_ext` 分块导出动态解密的原生 `.so` 至 `output_dir/so/`。
5. **S5 `ClassLinker::DefineClass` & `LoadMethod`**：在类注册与方法加载热路径通过 O(1) 指针缓存捕获懒加载 DEX。

**纵深反检测绕过体系（默认开启，`--no-anti-detect` 可关闭）**：
- **无溢出字节精确 `/proc` 隐身**：`open*`/`read`/`close` FD 生命周期追踪，无越界 `\0` 过滤 `/proc/self/maps`、`/proc/self/task/<tid>/status`（`Name:` + `TracerPid: 0`）、`/proc/self/task/<tid>/comm`（隐藏 `gmain`/`gdbus`/`gum-js-loop`/`pool-frida`/`linjector`）及 `readlink*` FD 路径。
- **反自杀与指令陷阱跳过**：拦截非系统库 `seccomp`/`prctl(PR_SET_SECCOMP)`、伪造 `ptrace(PTRACE_TRACEME)`、保持 `PR_SET_DUMPABLE(1)`、将看门狗线程 `_exit` 降级为单线程 `pthread_exit(0)`、拦截 `127.0.0.1:27042` 扫描与 `strstr` 特征匹配，并自动跳过 ARM64 `BRK` / ARM `BKPT` / x86 `INT3`/`UD2` 反调试自陷指令。

### 3. eBPF 引擎（Android 10–15 APEX 感知内核探针）

**原理**：通过内核态 `bpftrace` uprobe 挂钩 `libdexfile.so` / `libart.so`（含 `ArtDexFileLoader::OpenCommon`、`StandardDexFile`、`CompactDexFile`、`ClassLinker::LoadMethod`），结合 4 KiB 块对齐 `dd`/`od` 回退读取标准 DEX、CDEX 与抹头 DEX，零用户态注入痕迹。

---

## 30 家保护壳识别、跨平台框架消歧 & 10 步 DEX 修复

### 支持的保护壳与加固厂商（30 家）

- **国内厂商（21 家）**：360加固保（v1–v5 / VMP / DEX2C）、腾讯乐固（v1–v4 企业版 / `libshella-*`）、腾讯御安全、梆梆安全（免费版 / 企业版 / SecNeo / VMP）、爱加密（v1–v5 / VMP / DEX2C）、网易易盾（v1–v4 / VMP / DEX2C）、百度加固、阿里聚安全（Mobisec / Zuma / Demolish）、娜迦加固、通付盾、几维安全（VMP / DEX2C / Linker）、海云安、中国移动加固、珊瑚灵御、瑞星、顶象（x3g VMP）、盛大加固、网秦、UU安全、apktoolplus、深思数盾（Virbox Protector）
- **国际与平台级保护（9 家）**：Google Play Pairip（`libpairipcore.so` / `VMRunner` VMP）、Promon SHIELD、Guardsquare DexGuard、DexProtector（v1–v9+）、Appdome（ONESHIELD）、Digital.ai Arxan（GuardIT）、LIAPP、AppSealing（CoVault）、APKProtect
- **跨平台框架与 Native 混淆消歧**：自动识别 **Flutter**、**Unity (IL2CPP / Mono)**、**React Native (Hermes)**、**Xamarin / .NET MAUI**、**Kotlin / Jetpack Compose**、**Cordova / Capacitor**、**Unreal Engine**、**Cocos2d**（消除 Unity `libmain.so`、Bugly `libBugly.so`、SecurityGuard SDK 与跨平台薄桥接 DEX 误报），并独立指纹识别原生 ELF 的 **UPX**、**OLLVM / Hikari / Armariris / Pluto** 控制流平坦化及 **JNI-VMP / `RegisterNatives`** 动态注册桥。

### 10 步对抗级 DEX 修复流水线

| 步骤 | 操作 | 说明 |
|------|------|------|
| 1 | CDEX 转换 | 检测 CompactDex (`cdex001`/`cdex002`) 并转换为标准 DEX |
| 2 | 安全 Magic 恢复 | 仅在 `header_size` (`0x70`/`0x78`) 与 `endian_tag` 合法时恢复被抹零的 `dex\n035\0`，拒绝覆写非 DEX 文件 |
| 3 | `file_size` 修正 | 按实际文件大小修正 `file_size` / `data_size` / `data_off` 与头部重叠校验 |
| 4 | Section 边界前置净化 | 在解析 `CodeItem` 前校验并清零越界 string/type/proto/field/method/class/link 段指针 |
| 5 | 截断恢复 | 清零指向 EOF 之外的 `class_data_off` / `annotations_off` / `static_values_off` |
| 6 | `map_list` 同步校验 | 校验 `map_off` 指向的 `map_list` 并与 Header 保持一致，损坏则安全置零 |
| 7 | CodeItem 对齐 | 校验并修正 `CodeItem` 4 字节对齐与指令区边界 |
| 8 | `debug_info` 校验 | 清零越界或畸形 `debug_info_off`，防止 baksmali / jadx 反编译崩溃 |
| 9 | NOP 方法检测 | 精确区分截断空体与全 `0x0000` 填充的残留函数抽取方法 |
| 10 | 签名重算 | 重新计算 SHA-1 signature 与 Adler32 checksum |

---

## 项目结构

```text
src/unpack/
├── __init__.py                 # 统一版本号 SSoT (__version__) 与包元数据
├── logging_config.py           # 统一结构化日志配置（严格隔离 stderr，保障 JSON/SARIF stdout 纯净）
├── py.typed                    # PEP 561 类型注解标记
├── cli/ & cli_format.py        # 模块化 CLI（20 顶级命令 + ai(4) + workspace(6) + NO_COLOR/TERM=dumb TUI）
├── i18n.py & _i18n_*.py        # EN/ZH 双语目录（715 键 100% 键位与占位符对齐）
├── core/
│   ├── signatures.py           # 30 家保护壳特征库 + 跨平台移动框架识别签名库
│   ├── scanner.py              # 6 维加权壳识别、框架消歧与 UPX/OLLVM/JNI-VMP 检测引擎
│   ├── inspector.py            # APK 深度静态检视（流式防炸弹 + Manifest/v1-v3.1 签名/权限/组件/ELF/DEX）
│   ├── dispatcher.py           # 反 Frida 风险感知的三引擎路由与失败降级调度器
│   ├── pipeline.py             # CLI 与 Studio 共享的 6 阶段引导式流水线规划与离线执行器
│   ├── ai_engine.py            # 内置免 Key 离线专家引擎 + 7 大模型客户端（防提示词注入 + SSRF 防护）
│   ├── workspace_store.py      # SQLite WAL 0600 持久化工作区（quick_check 损坏隔离 + 索引自愈 + 原子导入）
│   ├── reporting/              # 高管级 HTML5 安全档案 / GFM Markdown / JSON / GitHub SARIF 2.1.0 渲染器
│   ├── reporter.py             # 报告门面（向后兼容导出）
│   ├── doctor.py               # 环境、依赖、内核/SELinux、隐匿 Frida 27042 端口与引擎体检
│   ├── dedup.py                # FIPS 安全多偏移 BLAKE2b + SHA-256 流式 DEX 去重
│   ├── fingerprint.py          # 运行时 /proc 行为指纹（Seccomp BPF / TracerPid / RWX / memfd / 保护壳 SO）
│   └── errors.py               # 结构化领域异常与语义退出码映射
├── engines/
│   ├── base.py                 # 引擎抽象接口、DumpOptions 与 unavailable_reason 契约
│   ├── memory_engine.py        # Memory 引擎（零注入 + 多进程/Zygote + 抹头 DEX/VDEX/OAT/CDEX 雕刻）
│   ├── frida_engine.py         # Frida 引擎（Android 10–15 libdexfile.so + 抹头恢复 + 2 MiB 分块流式 RPC）
│   ├── frida_guard.py          # 早期启动生存控制器与 ADB 信号/组件校验
│   ├── frida_scripts.py        # 纵深 /proc 与反自杀绕过 JS、指令陷阱跳过与诊断探针
│   ├── frida_seccomp_guard.js  # Stage-1 多架构（arm64/arm/x64/ia32）Seccomp 拦截脚本
│   ├── ebpf_engine.py          # eBPF 引擎（APEX libdexfile.so + Standard/Compact/抹头 DEX 内核探针）
│   ├── active_invoke.py        # 主动调用（多 DEX 安全命名 + 事件驱动完成等待 + 免 Frida Exerciser）
│   └── rescan.py               # 多 PID 增量式组件触发重扫与抹头恢复
├── repair/
│   ├── dex_parser.py           # DEX 035–041 / CDEX 解析器（5 字节 LEB128 校验 + 防解析炸弹钳制）
│   ├── dex_repair.py           # 10 步对抗级修复流水线 + Diff 对比
│   ├── verifier.py             # 结构完整性校验与方法覆盖率指标
│   ├── codeitem_merger.py      # 字节码质量评分与多次捕获择优 CodeItem 回填合并
│   ├── reassemble.py           # 流式安全 multi-DEX 布局重组
│   └── oat_parser.py           # OAT / VDEX 容器解析与防诱饵头 DEX 提取
├── analysis/
│   ├── dex_inspector.py        # 交互式 DEX 浏览器与流式安全加载
│   ├── disasm.py               # 全 256 指令集 + 变长 switch/array 载荷 Dalvik 反汇编器
│   ├── ioc.py                  # 高信噪比 IOC 分类引擎（密钥细分/弱加密/动态加载/C2 域名/去 Schema 噪音）
│   ├── native.py               # 原生 ELF .so 分析（无节表 PT_LOAD 恢复 / OLLVM CFF / RegisterNatives / 熵）
│   ├── xref.py                 # 载荷感知的精准交叉引用索引（字符串/方法/类型/反射/字段）
│   └── vmp.py                  # 方法级 VMP / NOP / JNI 桥接与 Dalvik 控制流平坦化分类器
├── export/fart.py              # 多格式 FART 导出与解析器（fart.bin + 官方 base64 CodeItem fart.txt）
├── repack/repacker.py          # 4096B 页对齐 .so + 4B resources.arsc 安全 APK 重打包
├── utils/
│   ├── fs.py                   # 原子 JSON 写入、流式防伪造头 Zip-Bomb 读取与防符号链接解压
│   ├── adb.py                  # 参数强校验 ADB 设备管理与 /proc 内存读取
│   ├── apk.py                  # 防炸弹预检 APK / Split APK Manifest 解析
│   ├── wait.py                 # 自适应智能等待（hidepid=2 回退 + 抖动容忍 + logcat）
│   └── exerciser.py            # 分辨率自适应免 Frida App 组件与广播触发器
├── web.py & studio/            # UNPACK Studio（Flask Blueprints / 同源 CSRF 与路径沙箱 / TTL 任务池）
├── templates/ & static/        # 零 CDN 高精密双语前端（⌘K 命令面板 + 快捷键体系 + 7 视图）
tests/                          # 600+ 自动化单元、对抗模糊测试、Node VM XSS/BPF 与端到端契约回归测试
docs/                           # GitHub Pages 商业产品站点（中英双语 + Dark/Light + 交互式架构图）
```

---

## 参考项目

本项目在设计上参考并致敬以下开源安全研究项目：
[BlackDex](https://github.com/CodingGay/BlackDex) ·
[frida-dexdump](https://github.com/hluwa/frida-dexdump) ·
[FART](https://github.com/hanbinglengyue/FART) ·
[drizzleDumper](https://github.com/DrizzleRisk/drizzleDumper) ·
[frida_dump](https://github.com/lasting-yang/frida_dump) ·
[DexHunter](https://github.com/zyq8709/DexHunter) ·
[Youpk](https://github.com/Youlor/Youpk) ·
[dumpDex](https://github.com/WrBug/dumpDex) ·
[r0dump](https://github.com/tiwe0/r0dump) ·
[eBPFDexDumper](https://github.com/LLeavesG/eBPFDexDumper) ·
[clsdumper](https://github.com/TheQmaks/clsdumper)

## License

MIT
