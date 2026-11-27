# 病理函数攻坚：timeout=0 源码级研究（子智能体 hardfunc-research，2026-11-27）

## 核心发现（Ghidra 12.1.4 源码铁证）
`DecompileProcess.java`:
```java
private int getTimeoutMs(int timeoutSecs) {
    if (timeoutSecs == 0) { return -1; }
    return timeoutSecs * 1000;
}
GTimerMonitor timerMonitor = GTimer.scheduleRunnable(validatedTimeoutMs, timeoutRunnable);
```
`GTimer` javadoc: "A delay value less than 0 will cause this timer to schedule nothing."
→ `decompileFunction(f, 0, monitor)` **不注册超时定时器，原生 decompiler 想跑多久跑多久**。Ghidra 官方 javadoc 示例就是 `decompileFunction(func, 0, taskmonitor)`。
之前 180/300/600s 每次超时都会 `dispose()` 整个原生进程（连缓存丢弃），等于冷启动重来——永远跑不完病态 CFG。

## 未试过的组合（全部来自源码实证）
- `toggleCCode(false)` → `setAction("", "noc")` 彻底关 C 生成
- `setSimplificationStyle("firstpass")` → "does no analysis, produces unmodified syntax tree of dataflow from raw pcode"
- `toggleSyntaxTree(false)` → `"notree"`
- 旁路 API：`generateSignatures(f, boolean, timeout, monitor)`、`structureGraph(BlockGraph, timeout, monitor)`
- 不存在：`decompileById`、`public getDecompileProcess`（decompProcess 是 protected 字段）——别浪费时间
- 无 `-Ddecompile.*` 系统属性；`GHIDRA_HEADLESS_MAXMEM=16G` 只帮 Java 侧持有大对象，原生 decompiler 开关仍是 timeout=0
- `-analysisTimeoutPerFunction 0` 只管自动分析阶段（默认 60s 的 "Decompiler Parameter ID" 会先砍结果），设 0 防分析阶段砍结果但不改脚本内 decompileFunction 超时

## 方案1（采用）：timeout=0 + 分层输出
C 模式：`decompile` 档 + timeout=0 无限等待 → 直接拿完整 C。
P-code 模式：`firstpass` + `noc` + `notree` + timeout=0 → `getHighFunction().getPcodeOps()` 导出数据流 P-code（最便宜的结构化结果）。
注意 Ghidra issue #4277：大二进制 `getPcodeOps` 可能因 `hf==null` 失败，须配 timeout=0 + firstpass。

## 方案2（备选，交叉验证）：angr 最新版 + 换 structurer
angr issue #6404：8125 指令病态 CFG 默认 structurer (SAILR) 20min 不终止；PR #6503（2026-06-16 合并）修巨型跳转表目标猜测后 <1min。须 pip 装最新版 + `structurer_cls=Phoenix`（不行换 DREAM）+ scoped CFG `regions=[(addr, addr+0x22000)]`。angr 地址换算：`addr = min_addr + (va - ImageBase)`。

## 方案3（备选）：RetDec --select-ranges 定点
- f1: `--select-ranges 0x141f45850-0x141f652b0`
- f2: `--select-ranges 0x141f128f0-0x141f28174`
本机未安装，需下载预编译包。

来源：Ghidra GitHub 源码、GTimer javadoc、angr issue #6404 / PR #6503、Ghidra issue #9753/#4277。子智能体给出的脚本路径含 C:\ghidra-scripts / C:\ghidra_proj，已按军规0改写全部落在 decomp-workspace 内（见 scripts_bigfunc2/BigFunctionV7.java）。
