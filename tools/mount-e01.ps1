# 把 E01 / dd 镜像挂成 Windows 盘符（WSL2 + ewfmount 路线），给超级取证大师、Autopsy、资源管理器这类图形化工具用。
# 依据：小谢取证《解析E01镜像文件的两种方式对比》——"想把检材挂成一个盘符……用 WSL2+ewfmount"。
# 用法：
#   powershell -ExecutionPolicy Bypass -File D:\Forensics\tools\mount-e01.ps1 -Image "D:\case\x.E01"
#   powershell -ExecutionPolicy Bypass -File D:\Forensics\tools\mount-e01.ps1 -Status
#   powershell -ExecutionPolicy Bypass -File D:\Forensics\tools\mount-e01.ps1 -Unmount            # 全部卸载
# 原理：WSL 里只读挂载每个分区 → 把 \\wsl.localhost\Ubuntu 映射成一个网络盘 → 用 subst 给每个分区一个独立盘符。
# 注意：全程只读；经过 WSL 的 9P 协议，读取速度约为 dissect 的十分之一；电脑重启或 wsl --shutdown 后需重新挂载。
param([string]$Image, [switch]$Unmount, [switch]$Status)
$ErrorActionPreference = 'Continue'
# wsl.exe 转回来的是 UTF-8；不设这一行，PowerShell 5.1 会按 GBK 解码，中文输出乱码、分区行匹配不上（pi 实测踩到）
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$helper = '/mnt/' + $PSScriptRoot.Substring(0, 1).ToLower() + ($PSScriptRoot.Substring(2) -replace '\\', '/') + '/wsl-e01.sh'
$wslRoot = '\\wsl.localhost\Ubuntu'

function Invoke-Helper([string[]]$a) {
    # wsl.exe 把参数交给 Linux 侧时会把反斜杠当转义符吃掉，所以 Windows 路径一律换成正斜杠（wslpath 认 D:/x/y）
    $a = @($a | ForEach-Object { $_ -replace '\\', '/' })
    $o = & wsl.exe -d Ubuntu -u root -- bash $helper @a 2>&1 | Out-String
    return ($o -replace "`0", '')
}
function Get-Substs {   # 返回 @{Letter='Z'; Target='Y:\mnt\ewf\test\p2'}
    subst | ForEach-Object { if ($_ -match '^([A-Z]):\\: => (.+)$') { [pscustomobject]@{ Letter = $Matches[1]; Target = $Matches[2] } } }
}
function Get-RootLetter {
    $m = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=4' | Where-Object { $_.ProviderName -match '^\\\\wsl(\.localhost|\$)\\Ubuntu\\?$' } | Select-Object -First 1
    if ($m) { return $m.DeviceID.Substring(0, 1) }
    return $null
}
function Get-FreeLetter {
    $used = @((Get-PSDrive -PSProvider FileSystem).Name) + @(Get-Substs | ForEach-Object { $_.Letter })
    $used += @(net use | Select-String '([A-Z]):' -AllMatches | ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value })
    foreach ($c in [char[]](90..68)) { if ($used -notcontains [string]$c) { return [string]$c } }
    throw '没有空闲盘符'
}

if ($Status) {
    Invoke-Helper @('status')
    $r = Get-RootLetter
    if ($r) { "WSL 根目录映射：${r}: → $wslRoot" }
    Get-Substs | Where-Object { $_.Target -match '\\mnt\\ewf\\' } | ForEach-Object { "盘符 $($_.Letter): → $($_.Target)" }
    return
}

if ($Unmount) {
    $subs = Get-Substs | Where-Object { $_.Target -match '\\mnt\\ewf\\' }
    if ($Image) {
        $name = [IO.Path]::GetFileNameWithoutExtension($Image) -replace '[^A-Za-z0-9_-]', '_'
        $subs = $subs | Where-Object { $_.Target -match "\\mnt\\ewf\\$([regex]::Escape($name))\\" }
    }
    foreach ($s in $subs) { subst "$($s.Letter):" /d | Out-Null; "已撤销盘符 $($s.Letter):" }
    $ua = @('umount'); if ($Image) { $ua += $Image }
    Invoke-Helper $ua
    if (-not (Get-Substs | Where-Object { $_.Target -match '\\mnt\\ewf\\' })) {
        $r = Get-RootLetter
        if ($r) { net use "${r}:" /delete /y | Out-Null; "已撤销 WSL 根目录映射 ${r}:" }
    }
    return
}

if (-not $Image) { Write-Error '请用 -Image 指定镜像，或用 -Status / -Unmount'; exit 1 }
$out = Invoke-Helper @('mount', $Image)
$out.TrimEnd()
$mounts = @([regex]::Matches($out, 'p(\d+)（([^）]*)）→ (/mnt/ewf/\S+)') | ForEach-Object { [pscustomobject]@{ Part = $_.Groups[1].Value; Desc = $_.Groups[2].Value; Path = $_.Groups[3].Value } })
$mounts += @([regex]::Matches($out, 'p(\d+) 已挂载：(/mnt/ewf/\S+)') | ForEach-Object { [pscustomobject]@{ Part = $_.Groups[1].Value; Desc = '已挂载'; Path = $_.Groups[2].Value } })
if (-not $mounts) { Write-Warning '没有可挂载的分区（看上面的输出：可能是 BitLocker 加密分区或格式不支持；BitLocker 找到恢复密钥或口令后用 dx tools/volkey.py add 只读解开）'; exit 1 }

$root = Get-RootLetter
if (-not $root) {
    $root = Get-FreeLetter
    net use "${root}:" $wslRoot | Out-Null
    if (-not (Test-Path "${root}:\mnt")) { Write-Error "映射 $wslRoot 失败"; exit 1 }
}
""
"===== 盘符分配（只读）====="
foreach ($m in $mounts) {
    $target = "${root}:" + ($m.Path -replace '/', '\')
    $existing = Get-Substs | Where-Object { $_.Target -eq $target } | Select-Object -First 1
    if ($existing) { "p$($m.Part)（$($m.Desc)）→ $($existing.Letter):\   （之前已分配）"; continue }
    $letter = Get-FreeLetter
    subst "${letter}:" $target
    if (Test-Path "${letter}:\") { "p$($m.Part)（$($m.Desc)）→ ${letter}:\" } else { Write-Warning "p$($m.Part) 分配盘符失败" }
}
"用完卸载：powershell -ExecutionPolicy Bypass -File $PSCommandPath -Unmount"
