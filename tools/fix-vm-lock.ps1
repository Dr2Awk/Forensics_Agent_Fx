#Requires -Version 5.1
<#
  fix-vm-lock.ps1 —— 清理 VMware 虚拟机残留的 .lck 目录（"另一个程序已锁定文件的一部分"）
  原理：.lck\<Mxxxxx>.lck 里记录了加锁进程 "<PID>-<创建时间>(vmware-vmx.exe)"。
        虚拟机被强杀/主机掉电后锁文件留下；主机重启后 PID 可能被别的程序（svchost 等）复用，
        VMware 看到"这个 PID 还活着"就一直等锁，4 秒后报错开机失败。
  本脚本只删"锁的持有者已经不是 vmware-vmx / vmware.exe"的 .lck，活的锁一律不动。

  用法：
    fix-vm-lock.ps1                                  处理默认虚拟机（Kali Linux）
    fix-vm-lock.ps1 -Vmx "D:\别的虚拟机\x.vmx"
    fix-vm-lock.ps1 -DryRun                          只看会删什么，不真删
#>
[CmdletBinding()]
param(
    [string]$Vmx = 'D:\Virtual Machines\Kali Linux\Kali Linux.vmx',
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$vmrun = 'D:\VMware\VMware Workstation\vmrun.exe'

if (-not (Test-Path -LiteralPath $Vmx)) { Write-Host "[X] 找不到虚拟机：$Vmx" -ForegroundColor Red; exit 2 }
$Vmx    = (Resolve-Path -LiteralPath $Vmx).Path
$folder = Split-Path -Parent $Vmx
$vmName = [IO.Path]::GetFileNameWithoutExtension($Vmx)

Write-Host ('=' * 62)
Write-Host (" 清理 $vmName 的锁文件   {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host ('=' * 62)

# ---- 虚拟机在运行就拒绝（除非 DryRun）----
$running = $false
if (Test-Path $vmrun) {
    $list = & $vmrun list 2>$null
    if ($list -match [regex]::Escape($Vmx)) { $running = $true }
}
if ($running) {
    if ($DryRun) { Write-Host '[i] 虚拟机正在运行，DryRun 只做检查，不会删除任何东西。' -ForegroundColor Yellow }
    else { Write-Host '[X] 这台虚拟机正在运行，先关机/挂起再清理锁。' -ForegroundColor Red; exit 2 }
}

# ---- 扫描锁 ----
$rows = @()
foreach ($lckDir in Get-ChildItem -LiteralPath $folder -Directory -Force -Filter '*.lck' -ErrorAction SilentlyContinue) {
    $ownerFile = Get-ChildItem -LiteralPath $lckDir.FullName -File -Force -Filter '*.lck' -ErrorAction SilentlyContinue |
                 Select-Object -First 1
    $pidNum = 0; $procName = '?'; $alive = $false
    if ($ownerFile) {
        $bytes = [IO.File]::ReadAllBytes($ownerFile.FullName)
        $text  = [Text.Encoding]::ASCII.GetString($bytes)
        if ($text -match '(\d+)-\d+\(([^)]+)\)') {
            $pidNum   = [int]$Matches[1]
            $procName = $Matches[2]
            $p = Get-Process -Id $pidNum -ErrorAction SilentlyContinue
            $alive = ($null -ne $p) -and ($p.ProcessName -eq [IO.Path]::GetFileNameWithoutExtension($procName))
        }
    } else {
        # 空锁目录（只有目录没有 lck 文件）也算残留
        $alive = $false; $procName = '(空锁目录)'
    }
    $rows += [pscustomobject]@{
        Lock    = $lckDir.Name
        Owner   = if ($procName -eq '(空锁目录)') { $procName } else { "$pidNum ($procName)" }
        Alive   = $alive
        Verdict = if ($alive) { '活的，保留' } else { '残留，删除' }
    }
}

if ($rows.Count -eq 0) {
    Write-Host '[OK] 没有 .lck 目录，锁是干净的。' -ForegroundColor Green
    exit 0
}

$rows | Format-Table -AutoSize | Out-String | Write-Host
$stale = $rows | Where-Object { -not $_.Alive }

if ($stale.Count -eq 0) {
    Write-Host '[OK] 所有锁都属于活着的 VMware 进程，不用清理。' -ForegroundColor Green
    Write-Host '     如果仍然报"已锁定"，说明锁不是残留而是真有进程占用：'
    Write-Host '     关掉所有 VMware 窗口，任务管理器里结束残留的 vmware-vmx.exe 再来一次。'
    exit 0
}

if ($DryRun) {
    Write-Host ("[DryRun] 会删除 {0} 个残留锁目录：" -f $stale.Count) -ForegroundColor Yellow
    $stale | ForEach-Object { Write-Host "         $($_.Lock)" }
    exit 0
}

$fail = 0
foreach ($s in $stale) {
    $path = Join-Path $folder $s.Lock
    try {
        Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
        Write-Host "  已删除 $($s.Lock)" -ForegroundColor Green
    } catch {
        Write-Host "  删除失败 $($s.Lock) : $($_.Exception.Message)" -ForegroundColor Red
        $fail++
    }
}

Write-Host ''
if ($fail -eq 0) {
    Write-Host '[结果] 残留锁已清理，现在去 VMware 里点「开启此虚拟机」即可。' -ForegroundColor Green
    Write-Host '       如果 VMware 提示「指定的虚拟磁盘需要修复」，选“修复”/继续，它会自动修 sparse 磁盘的脏标记。'
} else {
    Write-Host '[结果] 有锁删不掉（文件被占用）。把 VMware Workstation 完全退出后再跑一次。' -ForegroundColor Red
}
exit $fail
