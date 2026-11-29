# 云端窗口启动器：用赛方云端模型（newapi 中转的 DeepSeek）在本工作区再开一个 pi，和本地窗口（start-pi.cmd）分开跑
#   双击 start-pi-cloud.cmd，或：powershell -ExecutionPolicy Bypass -File D:\Forensics\start-pi-cloud.ps1 [-Setup] [-Test] [-Continue]
#   -Setup     第一次用，或者地址、密钥换了：填地址和密钥，自动测一遍，然后进 pi
#   -Test      只测云端（连通、速度、思考、工具调用、max_tokens 上限），按结果调好 pi 的配置，不进 pi
#   -Continue  接着云端窗口自己的上一次会话
#   -Off       赛后用：从 pi 的配置里删掉云端地址和密钥
# 和本地窗口的区别：模型在赛方服务器上，不占本机显卡，可以和本地 pi 同时开；交接文件是 handoff/当前任务-云端.md；
#   会话记录单独放（sessions\--D--Forensics--cloud）；JADX 用自己的实例（端口 8653，本地窗口是 8652），load_apk 互不影响。
#   工作区、守卫、规则、case/ 和 wp 台账两个窗口共用。
#   地址和接口参数在 %USERPROFILE%\.pi\agent\models.json（providers.contest），密钥在同目录 auth.json，都不在工作区里。
param([switch]$Setup, [switch]$Test, [switch]$Off, [switch]$Continue)
$ErrorActionPreference = 'Continue'
$ws = $PSScriptRoot
Set-Location $ws
$host.UI.RawUI.WindowTitle = '取证工作区 - pi + DeepSeek（云端）'

# 环境：和 start-pi.ps1 一样（工作区工具优先；Python 用 Miniconda）
$env:PATH = "$ws\tools\bin;$ws\tools;$ws\tools\tshark;$ws\tools\exiftool;$ws\tools\aleapp;$ws\tools\ileapp;C:\ProgramData\miniconda3;C:\ProgramData\miniconda3\Library\bin;C:\ProgramData\miniconda3\Scripts;$ws\tools\dissect-env\Scripts;D:\GoldenEyesV4\skills\ges-case-analysis\bin;D:\APPAnalysis\skills\bin;$env:USERPROFILE\.pi\agent\bin;" + $env:PATH
$gitBash = Join-Path $ws 'tools\PortableGit\bin'
if (Test-Path $gitBash) { $env:PATH = "$gitBash;" + $env:PATH }
$env:PYTHONUTF8 = '1'; $env:PYTHONIOENCODING = 'utf-8'
$env:PI_OFFLINE = '1'; $env:PI_SKIP_VERSION_CHECK = '1'; $env:PI_TELEMETRY = '0'
# 本窗口自己的交接文件：守卫开局和压缩后读它；本地窗口用 handoff/当前任务.md，两边互不覆盖
$env:PI_HANDOFF = 'handoff/当前任务-云端.md'
# 云端上下文 512K：工具输出截断放宽（本地 6000 / 16000 字符），一轮看到更多、少排几次队
$env:PI_MAX_OUT = '16000'; $env:PI_MAX_READ = '32000'
# 本窗口的 JADX 端口：pi 经 tools/jadx_bridge.py 连 JADX，桥按这个变量选实例（本地窗口是 8652）
$env:PI_JADX_PORT = '8653'

$py = 'C:\ProgramData\miniconda3\python.exe'
$cloud = Join-Path $ws 'tools\cloud.py'
$agentDir = if ($env:PI_CODING_AGENT_DIR) { $env:PI_CODING_AGENT_DIR } else { Join-Path $env:USERPROFILE '.pi\agent' }

function Ask-Go([string]$msg) {
    $ans = Read-Host "$msg 仍然进 pi 吗？(y/N)"
    return ($ans -match '^[yY]')
}
function Get-Pis {    # 正在运行的 pi（和 start-pi.ps1 的认法一样：启动器进程，加上不经启动器直接跑的）
    $nodes = @(Get-CimInstance Win32_Process -Filter "Name='node.exe'" -ErrorAction SilentlyContinue)
    $launchers = @($nodes | Where-Object { $_.CommandLine -match 'pi-launcher\.js' })
    $ids = @($launchers | ForEach-Object { $_.ProcessId })
    $direct = @($nodes | Where-Object { $_.CommandLine -match 'pi-coding-agent' -and $ids -notcontains $_.ParentProcessId })
    @($launchers) + @($direct)
}

# 0) 云端配置和连通
if ($Off) { & $py $cloud off; return }
if ($Test) { & $py $cloud test; return }
if ($Setup) {
    & $py $cloud setup
    if ($LASTEXITCODE -ne 0 -and -not (Ask-Go '云端测试没通过（上面的输出可以整段发给 Claude 看）。')) { return }
} else {
    Write-Host '[..] 探一下云端模型（最多等 30 秒）'
    & $py $cloud ping
    $rc = $LASTEXITCODE
    if ($rc -eq 2) {
        Write-Host '第一次用：先填地址和密钥。' -ForegroundColor Yellow
        & $py $cloud setup
        if ($LASTEXITCODE -ne 0 -and -not (Ask-Go '云端测试没通过（上面的输出可以整段发给 Claude 看）。')) { return }
    } elseif ($rc -ne 0) {
        if (-not (Ask-Go '云端模型现在用不了：可能是排队太满或网络断了，进去以后每轮都可能报错。')) { return }
    }
}

# 读出模型名和地址（cloud.py 写在 models.json 的 providers.contest 里）
$modelId = $null; $baseUrl = $null
try {
    $mj = Get-Content (Join-Path $agentDir 'models.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $prov = $mj.providers.contest
    $baseUrl = [string]$prov.baseUrl
    $modelId = [string]@($prov.models)[0].id
} catch { }
if (-not $modelId) {
    Write-Warning '没有云端配置。先运行：start-pi-cloud.cmd -Setup'
    return
}

# 设了代理环境变量时，让 pi 直连中转站（赛方中转站在比赛内网，走代理反而连不上）
if ($env:HTTPS_PROXY -or $env:HTTP_PROXY -or $env:ALL_PROXY -or $env:https_proxy -or $env:http_proxy -or $env:all_proxy) {
    try {
        $h = ([Uri]$baseUrl).Host
        foreach ($v in 'NO_PROXY', 'no_proxy') {
            $cur = [Environment]::GetEnvironmentVariable($v, 'Process')
            if (-not $cur) { $cur = '' }
            if ($cur -notmatch [regex]::Escape($h)) { [Environment]::SetEnvironmentVariable($v, (@($cur, $h) | Where-Object { $_ }) -join ',', 'Process') }
        }
        Write-Host "[OK] 设了代理：pi 访问 $h 时直连" -ForegroundColor Green
    } catch { }
}

# 1) 已经有云端窗口在跑：两个云端窗口共用一个交接文件，会互相覆盖
$cloudPis = @(Get-Pis | Where-Object { $_.CommandLine -match '--provider\s+"?contest' })
if ($cloudPis.Count -gt 0) {
    Write-Warning ("已经有云端窗口的 pi 在运行（进程 {0}）。两个云端窗口共用 handoff/当前任务-云端.md，会互相覆盖。" -f (($cloudPis | ForEach-Object { $_.ProcessId }) -join ', '))
    $ans = Read-Host '还要再开一个吗？(y/N)'
    if ($ans -notmatch '^[yY]') { return }
}

# 2) 超级取证大师（MCP 依赖它）
if (Get-Process -Name 'ForensicDesktop' -ErrorAction SilentlyContinue) {
    Write-Host '[OK] 超级取证大师在运行' -ForegroundColor Green
} else {
    Write-Warning '超级取证大师没有运行：MCP 会连不上。请先启动它，然后在 pi 里输入 /mcp 重新连接。'
}

# 3) APK 静态分析服务（JADX，云端窗口自己的实例，端口 8653；本地窗口用 8652，各装各的 APK）
& (Join-Path $ws 'tools\start-jadx.ps1') -Port 8653

Write-Host "云端模型：$modelId（$baseUrl）   交接文件：handoff/当前任务-云端.md"
Write-Host '常用：/skill:forensics-exam 答题流程   /skill:myos-mcp MCP 手册   /mcp 查看连接   Ctrl+C 两次退出'
Write-Host '别在这个窗口里用 /model 换回本地模型：要用本地模型就开 start-pi.cmd。' -ForegroundColor DarkGray
$sessDir = Join-Path $agentDir 'sessions\--D--Forensics--cloud'
$piArgs = @('--provider', 'contest', '--model', $modelId, '--session-dir', $sessDir)
if ($Continue) { $piArgs += '--continue' }
pi @piArgs

# 退出 pi 后，没有别的云端窗口在用时关掉 8653 的 JADX（它最多占 4GB 内存；本地窗口的 8652 由它自己管）
if (@(Get-Pis | Where-Object { $_.CommandLine -match '--provider\s+"?contest' }).Count -eq 0) { & (Join-Path $ws 'tools\start-jadx.ps1') -Port 8653 -Stop }
