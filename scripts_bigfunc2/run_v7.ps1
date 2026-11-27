$ErrorActionPreference = 'Continue'
$env:GHIDRA_HEADLESS_MAXMEM = '12G'
$env:GHIDRA_JAVA_OPTIONS = '-Xmx12g -XX:MaxMetaspaceSize=2g'
$ah = 'D:\Program Files\ghidra_12.1.4_PUBLIC_20260921\ghidra_12.1.4_PUBLIC\support\analyzeHeadless.bat'
$dir = 'G:\workspace\decomp-workspace\findings\v4'
# timeout=0 = UNLIMITED is inside BigFunctionV7.java (decompileFunction(f, 0, monitor)).
# -noanalysis because project is already analyzed; headless timeout params do not
# exist in 12.1.4 and are not needed (they only affect auto-analysis stage anyway).
$onlyVa = $args[0]
if ($onlyVa) {
  & $ah 'G:\workspace\decomp-workspace\ghidra_project_decomp3' X64App `
    -process target_app_master.exe -noanalysis -max-cpu 2 `
    -scriptPath 'G:\workspace\decomp-workspace\scripts_bigfunc2' `
    -postScript BigFunctionV7.java $dir $onlyVa 2>&1 |
    Tee-Object 'G:\workspace\decomp-workspace\logs\bigfunc_v7.log'
} else {
  & $ah 'G:\workspace\decomp-workspace\ghidra_project_decomp3' X64App `
    -process target_app_master.exe -noanalysis -max-cpu 2 `
    -scriptPath 'G:\workspace\decomp-workspace\scripts_bigfunc2' `
    -postScript BigFunctionV7.java $dir 2>&1 |
    Tee-Object 'G:\workspace\decomp-workspace\logs\bigfunc_v7.log'
}
