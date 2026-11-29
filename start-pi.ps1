# 取证工作区启动器：检查本地模型和超级取证大师，然后在本工作区启动 pi
#   双击 start-pi.cmd，或：powershell -ExecutionPolicy Bypass -File D:\Forensics\start-pi.ps1 [-Continue]
param([switch]$Continue)    # -Continue：接着上一次的会话
$ErrorActionPreference = 'Continue'
$ws = $PSScriptRoot
Set-Location $ws
$host.UI.RawUI.WindowTitle = '取证工作区 - pi + Qwen3.8（本地）'

# 环境：工作区工具优先；Python 用 Miniconda（系统里的 python/python3 是微软商店空壳）
$env:PATH = "$ws\tools\bin;$ws\tools;$ws\tools\tshark;$ws\tools\exiftool;$ws\tools\aleapp;$ws\tools\ileapp;C:\ProgramData\miniconda3;C:\ProgramData\miniconda3\Library\bin;C:\ProgramData\miniconda3\Scripts;$ws\tools\dissect-env\Scripts;D:\GoldenEyesV4\skills\ges-case-analysis\bin;D:\APPAnalysis\skills\bin;$env:USERPROFILE\.pi\agent\bin;" + $env:PATH
$gitBash = Join-Path $ws 'tools\PortableGit\bin'
if (Test-Path $gitBash) { $env:PATH = "$gitBash;" + $env:PATH }
$env:PYTHONUTF8 = '1'; $env:PYTHONIOENCODING = 'utf-8'
# 离线比赛：关掉 pi 的自动联网、版本检查和遥测
$env:PI_OFFLINE = '1'; $env:PI_SKIP_VERSION_CHECK = '1'; $env:PI_TELEMETRY = '0'
# 本窗口的 JADX 端口：pi 经 tools/jadx_bridge.py 连 JADX，桥按这个变量选实例（云端窗口用 8653）
$env:PI_JADX_PORT = '8652'
# 比赛日默认（2026-11-14 上午个人赛的教训）：题目不写标签也按快答处理（每题三行，不写 WP）；
# 快答限时从 2/4 分钟放宽到 5/9 分钟：上午一次贴 5–13 道题，4 分钟一到取证工具就被禁用，10 批里有 5 批没查完。
# 用 ask 发的题自带 [限时N]，不受影响；要详答就在题目里写 [详答]。想换别的值：启动前先设好这三个环境变量。
if (-not $env:PI_QUICK) { $env:PI_QUICK = '1' }
if (-not $env:PI_QUICK_SOFT) { $env:PI_QUICK_SOFT = '5' }
if (-not $env:PI_QUICK_HARD) { $env:PI_QUICK_HARD = '9' }

# 0) 只开一个本地 pi：本地模型只有一个推理槽，两个 pi 同时提问会互相排队、来回重算上下文
#    （2026-11-12 精武杯实测：单跑每轮约 15 秒，两个同时跑 37 秒，三个 63 秒）
#    云端窗口（start-pi-cloud，--provider contest）用赛方服务器，不占本机推理槽，不算在内
function Get-Pis {
    $nodes = @(Get-CimInstance Win32_Process -Filter "Name='node.exe'" -ErrorAction SilentlyContinue)
    $launchers = @($nodes | Where-Object { $_.CommandLine -match 'pi-launcher\.js' })
    $launcherIds = @($launchers | ForEach-Object { $_.ProcessId })
    $direct = @($nodes | Where-Object { $_.CommandLine -match 'pi-coding-agent' -and $launcherIds -notcontains $_.ParentProcessId })
    @($launchers) + @($direct)
}
$running = @(Get-Pis | Where-Object { $_.CommandLine -notmatch '--provider\s+"?contest' })
if ($running.Count -gt 0) {
    Write-Warning ("已经有 {0} 个 pi 在运行（进程 {1}）。本地模型只有一个推理槽：两个 pi 同时答题，每轮都会慢 2–4 倍。" -f $running.Count, (($running | ForEach-Object { $_.ProcessId }) -join ', '))
    $ans = Read-Host '还要再开一个吗？(y/N)'
    if ($ans -notmatch '^[yY]') { return }
}

# 1) 本地模型
try {
    $null = Invoke-RestMethod http://127.0.0.1:8080/v1/models -TimeoutSec 3
    Write-Host '[OK] 本地模型（Strata，端口 8080）在运行' -ForegroundColor Green
} catch {
    Write-Host '[..] 本地模型没有运行，正在启动 Strata（约 1 分钟）' -ForegroundColor Yellow
    & powershell -NoProfile -ExecutionPolicy Bypass -File 'D:\LocalLLM\scripts\start-qwen38.ps1'
}
# 模型进程设为"高"优先级（每次都设，重复设没有副作用）：火眼/美亚解析检材、模拟器、录屏占满 CPU 时模型不被挤慢。
# 2026-11-14 上午个人赛整场只有 20 tok/s 就是 CPU 被抢造成的，原因和实测数字见 start-qwen38.ps1 里的说明。
Get-Process -Name 'strata' -ErrorAction SilentlyContinue | ForEach-Object { try { $_.PriorityClass = 'High' } catch { } }

# 2) 超级取证大师（MCP 依赖它）
if (Get-Process -Name 'ForensicDesktop' -ErrorAction SilentlyContinue) {
    Write-Host '[OK] 超级取证大师在运行' -ForegroundColor Green
} else {
    Write-Warning '超级取证大师没有运行：MCP 会连不上。请先启动它，然后在 pi 里输入 /mcp 重新连接。'
}

# 2.5) 检材还没预处理就提醒：case\MAP.md 是 prep.cmd 生成的，没有它 pi 只能临时去翻原始检材
#      （2026-11-14 上午个人赛没跑 prep，第一个小时发的三批题基本没查到东西）
if (-not (Test-Path (Join-Path $ws 'case\MAP.md'))) {
    Write-Host '[!!] 还没有检材提取结果（case\MAP.md 不存在）。拿到检材、解压好之后，另开一个窗口运行：' -ForegroundColor Yellow
    Write-Host '         prep.cmd <检材所在目录>          （跑的时候 pi 可以照常用；跑完 pi 的 cs 才搜得到东西）' -ForegroundColor Yellow
    Write-Host '     题目：保存答题网页（Ctrl+S）后运行  ask --load "<保存的网页.html>"，再用  ask 1-6 --ev <检材编号>  发题' -ForegroundColor Yellow
}

# 3) APK 静态分析服务（JADX，本地窗口自己的实例，端口 8652；云端窗口用 8653，各装各的 APK）
& (Join-Path $ws 'tools\start-jadx.ps1')

# 明确指定本地模型：在云端窗口里用过 /model 会把全局默认模型改成云端的，这里不受影响
$prov = 'strata'; $mdl = 'qwen3.8-flash-next-iq3_s'
try {
    $st = Get-Content (Join-Path $env:USERPROFILE '.pi\agent\settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($st.defaultProvider -match '^strata' -and $st.defaultModel) { $prov = $st.defaultProvider; $mdl = $st.defaultModel }
} catch { }

Write-Host '常用：/skill:forensics-exam 答题流程   /skill:myos-mcp MCP 手册   /mcp 查看连接   Ctrl+C 两次退出'
$piArgs = @('--provider', $prov, '--model', $mdl)
if ($Continue) { $piArgs += '--continue' }
pi @piArgs

# 退出 pi 后，没有别的本地 pi 在用时关掉 8652 的 JADX（它最多占 4GB 内存；云端窗口的 8653 由它自己管）
if (@(Get-Pis | Where-Object { $_.CommandLine -notmatch '--provider\s+"?contest' }).Count -eq 0) { & (Join-Path $ws 'tools\start-jadx.ps1') -Stop }
