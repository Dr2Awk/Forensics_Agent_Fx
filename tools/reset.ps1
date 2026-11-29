# 清场：把上一轮留下的结果归档，让工作区回到干净状态（比赛开始前、练习结束后用）。不动检材、工具和配置。
#   reset.cmd            先列出要归档的东西，问一句再动
#   reset.cmd -Yes       不问，直接归档
# 归档位置：D:\LocalLLM\logs\archive-<北京时间>\（case、wp、handoff、tmp 里的中间文件、sessions、guard.log；
#   云端窗口 start-pi-cloud 的会话记录 sessions-cloud 和交接文件 handoff\当前任务-云端.md 也一起归档）
# tmp 里只留运行缓存（jiti、node-compile-cache、hsperfdata_*、jadx-*、sqlite-*jdbc*），其余都是上一轮做题拷出来的 apk、库、脚本，
# 留着会让比赛时的 pi 误当成本场检材，所以一起归档。
# 有文件被占用（别的程序开着）时不会中途报错退出：能移的移走，移不走的先复制一份再列出来，最后提示你手动处理。
# pi 还开着时不归档会话记录（会把正在写的会话拆成两半），其余照常清理。
param([switch]$Yes)
$ErrorActionPreference = 'Continue'
$ws = Split-Path $PSScriptRoot -Parent
$sess = Join-Path $env:USERPROFILE '.pi\agent\sessions\--D--Forensics--'
$handoff = Join-Path $ws 'handoff\当前任务.md'
$sessCloud = Join-Path $env:USERPROFILE '.pi\agent\sessions\--D--Forensics--cloud'
$handoffCloud = Join-Path $ws 'handoff\当前任务-云端.md'
$tpl = "# 当前任务`r`n`r`n- 题目：`r`n- 已确认事实：`r`n- 证据位置：`r`n- 还缺什么：`r`n- 下一步：`r`n"

$piRunning = $false
try {
    $piRunning = @(Get-CimInstance Win32_Process -Filter "Name='node.exe'" -ErrorAction Stop |
        Where-Object { $_.CommandLine -match 'pi-launcher|pi-coding-agent' }).Count -gt 0
} catch { }

$items = @(
    @{ Name = 'case';     Path = (Join-Path $ws 'case');     Children = $true },
    @{ Name = 'wp';       Path = (Join-Path $ws 'wp');       Children = $true },
    @{ Name = 'tmp';      Path = (Join-Path $ws 'tmp');      Children = $true;
       Keep = '^(jiti|node-compile-cache|hsperfdata_.*|jadx-.*|sqlite-.*sqlitejdbc\.dll.*|guard\.log)$' }
)
function Get-Todo($it) {
    @(Get-ChildItem -LiteralPath $it.Path -Force -ErrorAction SilentlyContinue |
        Where-Object { -not $it.Keep -or $_.Name -notmatch $it.Keep })
}
if ($piRunning) {
    Write-Host 'pi 正在运行：这次不归档会话记录（sessions），其余照常清理。' -ForegroundColor Yellow
} else {
    $items += @{ Name = 'sessions'; Path = $sess; Children = $true }
    $items += @{ Name = 'sessions-cloud'; Path = $sessCloud; Children = $true }
}
$todo = @()
foreach ($it in $items) {
    if (-not (Test-Path $it.Path)) { continue }
    $n = (Get-Todo $it).Count
    if ($n -gt 0) { $todo += $it; Write-Host ("  {0,-9} {1} 项  {2}" -f $it.Name, $n, $it.Path) }
}
$guard = Join-Path $ws 'tmp\guard.log'
if (Test-Path $guard) { Write-Host "  guard.log  $guard" }
$handoffDirty = (Test-Path $handoff) -and ((Get-Content $handoff -Raw -Encoding utf8).Trim() -ne $tpl.Trim())
if ($handoffDirty) { Write-Host "  handoff    有内容，会归档并重置" }
$cloudHandoff = Test-Path -LiteralPath $handoffCloud
if ($cloudHandoff) { Write-Host "  handoff    云端窗口的交接文件，会归档（下次云端窗口重新写）" }
if (-not $todo -and -not (Test-Path $guard) -and -not $handoffDirty -and -not $cloudHandoff) { Write-Host '工作区已经是干净的，没有要归档的东西。'; exit 0 }

if (-not $Yes) {
    $a = Read-Host '把上面这些归档并清空？输入 y 确认'
    if ($a -ne 'y') { Write-Host '已取消，什么都没动。'; exit 1 }
}
$stamp = [DateTime]::UtcNow.AddHours(8).ToString('yyyyMMdd-HHmmss')
$dst = "D:\LocalLLM\logs\archive-$stamp"
New-Item -ItemType Directory -Force $dst | Out-Null
$stuck = New-Object System.Collections.Generic.List[string]

function Move-OneFile([string]$src, [string]$dstFile) {
    $d = Split-Path $dstFile -Parent
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force $d | Out-Null }
    try { Move-Item -LiteralPath $src -Destination $dstFile -Force -ErrorAction Stop; return } catch { }
    # 移不动（被别的程序占用）：只复制一份进归档，原文件留在工作区，绝不删没归档的东西
    $copied = $false
    try { Copy-Item -LiteralPath $src -Destination $dstFile -Force -ErrorAction Stop; $copied = $true } catch { }
    $stuck.Add($(if ($copied) { $src } else { "$src（读不了，归档里没有副本）" }))
}

function Move-Safe([string]$from, [string]$to) {
    try { Move-Item -LiteralPath $from -Destination $to -Force -ErrorAction Stop; return } catch { }
    if (-not (Test-Path -LiteralPath $from -PathType Container)) { Move-OneFile $from $to; return }
    # 整个目录移不动（里面有文件被占用，或跨盘）：逐个文件搬
    $base = (Get-Item -LiteralPath $from -Force).FullName.TrimEnd('\')
    foreach ($f in @(Get-ChildItem -LiteralPath $from -Recurse -Force -File -ErrorAction SilentlyContinue)) {
        Move-OneFile $f.FullName (Join-Path $to $f.FullName.Substring($base.Length).TrimStart('\'))
    }
    # 删掉已经搬空的目录（只删空目录；还留着占用文件的目录保留）
    $dirs = @(Get-ChildItem -LiteralPath $from -Recurse -Force -Directory -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending)
    foreach ($d in $dirs) { try { [System.IO.Directory]::Delete($d.FullName, $false) } catch { } }
    try { [System.IO.Directory]::Delete($from, $false) } catch { }
}

foreach ($it in $todo) {
    $to = Join-Path $dst $it.Name
    if ($it.Children) {
        New-Item -ItemType Directory -Force $to | Out-Null
        foreach ($c in (Get-Todo $it)) {
            Move-Safe $c.FullName (Join-Path $to $c.Name)
        }
    } else {
        Move-Safe $it.Path $to
    }
}
if (Test-Path $guard) { Move-Safe $guard (Join-Path $dst 'guard.log') }
if ($handoffDirty) { try { Copy-Item -LiteralPath $handoff (Join-Path $dst 'handoff-当前任务.md') -ErrorAction Stop } catch { } }
if ($cloudHandoff) { Move-Safe $handoffCloud (Join-Path $dst 'handoff-当前任务-云端.md') }
try {
    New-Item -ItemType Directory -Force (Split-Path $handoff -Parent) | Out-Null
    [System.IO.File]::WriteAllText($handoff, $tpl, (New-Object System.Text.UTF8Encoding($false)))
} catch { $stuck.Add("$handoff（没能重置成空模板）") }
if ($stuck.Count -gt 0) {
    Write-Host ("已归档到 $dst ，但有 {0} 个文件被别的程序占用，留在了工作区（没有另外标注的，归档里已有副本）：" -f $stuck.Count) -ForegroundColor Yellow
    $stuck | Select-Object -First 10 | ForEach-Object { Write-Host "    $_" }
    Write-Host '关掉占用它们的程序（资源管理器预览、编辑器、正在跑的脚本）后再运行一次 reset.cmd。' -ForegroundColor Yellow
    exit 2
}
Write-Host "已归档到 $dst ，工作区已清空（case、wp、handoff、tmp 中间文件$(if (-not $piRunning) {'、会话记录'})）。" -ForegroundColor Green
exit 0
