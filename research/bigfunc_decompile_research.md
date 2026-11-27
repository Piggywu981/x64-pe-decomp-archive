# Ghidra 超大函数反编译攻克方案（实证研究报告）

来源：子智能体联网研究（Ghidra 12.1.4 官方源码 / GitHub issue / PR），2026-11-27。
适用：8 个 DECOMP_FAILED 函数（见下）。

## 目标函数（VA 字节数 / 失败原因）
1. 129632 B @ 0x141f45850 — TIMEOUT
2. 88196 B @ 0x141f128f0 — TIMEOUT
3. 56351 B @ 0x141f04cd0 — Response buffer size exceeded
4. 48990 B @ 0x143685f40 — TIMEOUT
5. 46353 B @ 0x142ab3d70 — TIMEOUT
6. 45626 B @ 0x1432f00f0 — TIMEOUT
7. 36117 B @ 0x140ff0120 — TIMEOUT
8. 22953 B @ 0x14298b0e0 — TIMEOUT

## A. "Response buffer size exceeded" 根因与解法
- 原生 decompiler 是独立进程，Java 侧接收缓冲默认 50MB。超限的是整个打包响应（语法树+符号+p-code+token markup），不是最终 .c 文本。56KB 机器码函数的 XML 响应轻松破 50MB。
- 源码链：`DecompileProcess.java` `private int maxResultSizeMBYtes = 50;` → `readResponse()` case 14 `currentResponse.open(maxResultSizeMBYtes << 20, ...)` → `LinkedByteBuffer` 空间不足抛异常。`setMaxResultSize()` 唯一调用点在 `DecompInterface.initializeProcess()` / `setOptions()`，值来自 `options.getMaxPayloadMBytes()`。
- **确切 API**：`DecompileOptions.setMaxPayloadMBytes(int mbytes)`（单位 MB）。常量 `SUGGESTED_MAX_PAYLOAD_BYTES=50`（名字叫 BYTES 实为 MB）、`SUGGESTED_DECOMPILE_TIMEOUT_SECS=30`、`SUGGESTED_MAX_INSTRUCTIONS=100000`、`SUGGESTED_MAX_JUMPTABLE_ENTRIES=1024`。
- **没有 -D JVM 系统属性可调**；headless 下 `new DecompileOptions()` 不读 ToolOptions，必须显式 setter（或 `grabFromToolAndProgram`）。
- 为什么旧方案"Did not accept decompiler options"：`DecompileOptions.encode()` 把显示类字段（如 `setMaxWidth`）写进发往原生进程的 XML，非法值被拒。而 `payloadLimitMBytes` / `decompileTimeoutSeconds` **不进 XML**，故 `setMaxPayloadMBytes` 安全。
- 头号建议：`opts.setMaxPayloadMBytes(1024)`。实证：rea PR #5325 在 Ghidra 12.1.4 / Windows x86 PE 上 101,285B / ~14,020 行过程，把 cap 提到 1024MB 后成功。

## B. TIMEOUT 真实解法
- **根因1**：`setDefaultTimeout(180)` 对 `decompileFunction()` 完全无效——源码里只有 `decompProcess.sendCommandTimeout("decompileAt", timeoutSecs, activeSet)`，没有任何 `options.getDefaultTimeout()` 调用。必须用 `decompileFunction(func, secs, monitor)` 第2参数传值。（本项目 BigFunctionDecompile 已正确用第2参数=600。）
- **根因2**：超时到点执行 `dispose()` 原生进程并置 DISPOSED_ON_TIMEOUT，抛 `DecompileException("process","timeout")`。复杂度近似立方级：issue #7368 实测 125行0.4s、500行13s、900行72s、1000行118s。万行级跑几十分钟正常。
- **不要用 timeout=0**：`getTimeoutMs(0)` 返回 -1（无超时），病态函数独占 FIFO 17–75 分钟（rea #5340、craft-anything #1711）。
- **手段1（收益最大）**：`ifc.toggleSyntaxTree(false); ifc.toggleCCode(true);` —— 删掉 payload 最大块并省原生侧大量工作，因为我们只要 .c。先对两个最大的函数试。
- 进一步关显示类分析（进 XML，须合法值）：`setAnalyzeForLoops(false)`、`setSplitStructures(false)`、`setSplitArrays(false)`、`setSplitPointers(false)`、`setInferConstantPointers(false)`、`setBitfieldAccess(false)`、`setPRECommentIncluded(false)`、`setWARNCommentIncluded(false)`、`setHeadCommentIncluded(false)`。
- **手段2（换分析档）**：`setSimplificationStyle(String)` 接受 `"decompile"`（默认全套）、`"normalize"`（省类型恢复和收尾，可读/速度折中）、`"firstpass"`（不做分析，输出原始 p-code 语法树 + goto，最快）。须在 openProgram 前调用。
- **手段3（修病根）**：多数"永远跑不完"是输入错了（数据当代码、间接跳转误判、巨型 switch 表、opaque predicate）。用 `setMaxJumpTableEntries(N)` 限制跳转表规模；用 `enableDebug(File)` dump 中间态定位卡住的 p-code op（issue #9753 二分法）；`SwitchOverride.java` 修正 switch 表（issue #6682/#9425）；加 callfixup/intrinsic 砍递归分析；检查函数体是否吞掉零填充区。
- **手段4（内存）**：原生 decompiler 是独立进程，`-Xmx`/MAXMEM 只管 Java 堆，**对原生进程无效**（Discussion #8418）。每函数用全新 DecompInterface 实例或 `resetDecompiler()`。
- **手段5（分段）**：见 C。
- **手段6（换工具交叉验证）**：RetDec `retdec-decompiler input.exe --select-ranges 0x1000-0x2000`（原生支持按地址区间，绕开整函数限制）；Binary Ninja（issue #9753 同样本 5s vs Ghidra >300s，闭源需授权）；angr CFGFast+Decompiler（非银弹，#6404/#6968）；radare2 r2ghidra `pdg`。

## C. 分段反编译（最后手段）
- Ghidra DecompInterface 只接受 Function 对象，**没有 decompile address range API**，须自己造临时函数。
- 可读性损失三类：跨段控制流（跳表跨段恢复失败）、数据流（局部变量不统一、类型不一致）、栈帧（local_18 在两段指向不同位置）。产物是"可分析近似"，非等价 C，须在头部显式声明并保留全函数失败错误作为证据。
- 流程：算原函数体字节 SHA-256 → `fm.removeFunction(original)` → 按 CHUNK_BYTES(试 4096/8192/16384) 切片，每片 `CreateFunctionCmd` + `setBody(AddressSet)` + `decompileFunction(tmp,300,monitor)` → 写 `chunk_<va>_<idx>.c`（头部含 parent_va/parent_rva/chunk 区间/parent_body_sha256/binary_sha256/工具/近似声明）→ `fm.removeFunction(tmp)` → 恢复原函数。**先复制项目副本再跑**。
- manifest.json：`{parent_va, parent_rva, parent_body_sha256, binary_sha256, chunk_count, per_chunk_sha256[], failed_chunks[], ghidra_version, options_used}`。全函数若后来成功，与分段产物并列保留（`full_*.c` 与 `chunk_*.c`），不互相覆盖。

## D. 执行顺序（针对本项目）
1. `0x141f04cd0`（buffer 超限）→ `setMaxPayloadMBytes(1024)`+`setMaxInstructions(Integer.MAX_VALUE)`，600s。成功率最高。
2. `0x141f45850`、`0x141f128f0` → `toggleSyntaxTree(false)` + 大 payload；仍超时则 `normalize`，再分段。
3. 36–49KB 四个 → 先修边界/跳表，再 toggleSyntaxTree，通常不必分段。
4. `0x14298b0e0`（最小却超时）→ 高度提示控制流病态，优先 SwitchOverride + 边界检查。
5. 每函数全新 DecompInterface，超时显式传第2参数，绝不传 0。

## E. 来源 URL
源码：
- https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompileOptions.java
- https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompInterface.java
- https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompileProcess.java
- https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/master/Ghidra/Features/Decompiler/src/main/help/help/topics/DecompilePlugin/DecompilerOptions.html
- https://ghidra.re/ghidra_docs/api/ghidra/app/cmd/function/CreateFunctionCmd.html

issue/PR：
- https://github.com/NationalSecurityAgency/ghidra/issues/9425 （buffer 超限 headless 完整代码）
- https://github.com/NationalSecurityAgency/ghidra/issues/6682 （payload workaround + SwitchOverride）
- https://github.com/NationalSecurityAgency/ghidra/issues/2440 （options 拒绝与 native 重建）
- https://github.com/NationalSecurityAgency/ghidra/issues/7368 （复杂度立方增长实测）
- https://github.com/NationalSecurityAgency/ghidra/issues/9753 （opaque predicate 路径爆炸，BN 5s vs Ghidra >300s）
- https://github.com/NationalSecurityAgency/ghidra/discussions/8418 （MAXMEM 不影响原生 decompiler）
- https://github.com/morluto/rea/pull/5325 （setMaxPayloadMBytes(1024) 实证）
- https://github.com/morluto/rea/issues/5340 （timeout=0 FIFO 阻塞）
- https://github.com/storytold/craft-anything/issues/1711 （无超时实测 753–1608s）
- https://github.com/angr/angr/issues/6404 （angr 限制）
- https://raw.githubusercontent.com/spotlightishere/ghidra_scripts/main/ActuallyUsableSwitchOverride.java
- https://github.com/GITGENT/Reverse-Engineering/blob/main/src/retdec.md （RetDec 命令参考）
