# 启动 pi 专用的 JADX 静态分析 MCP 服务（只监听本机）。已在运行就跳过。
# 每个实例同一时间只能加载一个 APK，所以各用各的：本地窗口 8652（默认），云端窗口 8653（start-pi-cloud 传 -Port 8653），
#   QikoAgent 自己的 8651。pi 经 tools/jadx_bridge.py 连，桥按 PI_JADX_PORT 选端口。
# 用法： powershell -ExecutionPolicy Bypass -File D:\Forensics\tools\start-jadx.ps1 [-Port 8653] [-Stop]
param([int]$Port = 8652, [switch]$Stop)
$ErrorActionPreference = 'Continue'

$listen = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
if ($Stop) {
    if ($listen) { Stop-Process -Id $listen[0].OwningProcess -Force; Write-Host "已停止 JADX 服务（端口 $Port）" }
    return
}
if ($listen) { Write-Host "[OK] JADX 静态分析服务已在运行（端口 $Port）" -ForegroundColor Green; return }

$pkg = Join-Path $env:USERPROFILE '.QikoAgent\user-mcp\jadx-headless-mcp'
$java = Join-Path $pkg 'runtime\bin\java.exe'
$jar = Join-Path $pkg 'jadx-headless-mcp-v2.jar'
if (-not (Test-Path $java) -or -not (Test-Path $jar)) {
    Write-Warning "找不到 JADX MCP（$pkg），APK 静态分析不可用。"
    return
}
$ws = Split-Path $PSScriptRoot -Parent
# 缓存按实例分开：两个实例同时反编译同一个 APK 时不会写坏同一份缓存
$cache = Join-Path $ws $(if ($Port -eq 8652) { 'cache\jadx' } else { "cache\jadx-$Port" })
New-Item -ItemType Directory -Force -Path $cache | Out-Null
$env:JADX_CACHE_DIR = $cache
# Java 在 Windows 上用 Unix 套接字做内部管道，临时目录路径太长会报 "Invalid argument: connect"，所以指定短路径
$tmp = Join-Path $ws 'tmp'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$env:TEMP = $tmp; $env:TMP = $tmp
$log = Join-Path $ws $(if ($Port -eq 8652) { 'tmp\jadx-server.log' } else { "tmp\jadx-server-$Port.log" })
$p = Start-Process -FilePath $java -WorkingDirectory $pkg -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput $log -RedirectStandardError "$log.err" `
    -ArgumentList '-Xmx4g', '-Djava.awt.headless=true', "-Djdk.net.unixdomain.tmpdir=$tmp", "-Djava.io.tmpdir=$tmp", '-jar', "`"$jar`"", '--host', '127.0.0.1', '--port', "$Port"
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 500
    if (Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue) {
        Write-Host "[OK] JADX 静态分析服务已启动（端口 $Port，PID $($p.Id)）" -ForegroundColor Green
        return
    }
    if ($p.HasExited) { break }
}
Write-Warning "JADX 服务没有起来，日志见 $log"
