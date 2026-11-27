$ErrorActionPreference = 'Continue'
$env:GHIDRA_HEADLESS_MAXMEM = '8G'
$ah = 'D:\Program Files\ghidra_12.1.4_PUBLIC_20260921\ghidra_12.1.4_PUBLIC\support\analyzeHeadless.bat'
$dir = 'G:\workspace\decomp-workspace\findings\v4'
& $ah 'G:\workspace\decomp-workspace\ghidra_project_decomp3' X64App `
  -process target_app_master.exe -noanalysis -max-cpu 2 `
  -scriptPath 'G:\workspace\decomp-workspace\scripts_bigfunc2' `
  -postScript BigFunctionV6.java $dir 2>&1 |
  Tee-Object 'G:\workspace\decomp-workspace\logs\bigfunc_v6.log'
