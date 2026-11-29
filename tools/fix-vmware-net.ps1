#Requires -Version 5.1
<#
  fix-vmware-net.ps1 —— VMware Workstation NAT（VMnet8）网络修复 / 自检
  VMnet8 NAT：主机侧 192.168.59.1，NAT 网关 192.168.59.2，Kali 从 DHCP 拿 192.168.59.128

  用法：
    fix-vmware-net.ps1            重启 VMnetDHCP + VMware NAT Service，再自检（需要管理员，自动提权）
    fix-vmware-net.ps1 -Status    只自检，不动服务（普通权限即可）
#>
[CmdletBinding()]
param([switch]$Status)

$ErrorActionPreference = 'Continue'
$vmnetIp = '192.168.59.1'
$natGw   = '192.168.59.2'
$fail    = 0

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not $Status -and -not (Test-Admin)) {
    Write-Host '[i] 需要管理员权限，正在请求提权（会弹 UAC）...' -ForegroundColor Yellow
    $arg = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath
    Start-Process powershell -Verb RunAs -ArgumentList $arg
    exit 0
}

Write-Host ('=' * 62)
Write-Host (' VMware NAT 网络{0}   {1}' -f $(if ($Status) { '自检' } else { '修复' }), (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host ('=' * 62)

if (-not $Status) {
    Write-Host "`n[1/3] 停止服务 ..."
    foreach ($s in 'VMware NAT Service', 'VMnetDHCP') {
        Stop-Service $s -Force -ErrorAction SilentlyContinue
    }
    foreach ($s in 'VMware NAT Service', 'VMnetDHCP') {
        for ($i = 0; $i -lt 20 -and (Get-Service $s).Status -ne 'Stopped'; $i++) { Start-Sleep -Milliseconds 500 }
    }
    Write-Host '[2/3] 启动服务 ...'
    Start-Service 'VMnetDHCP' -ErrorAction SilentlyContinue
    Start-Service 'VMware NAT Service' -ErrorAction SilentlyContinue
    foreach ($s in 'VMnetDHCP', 'VMware NAT Service') {
        for ($i = 0; $i -lt 20 -and (Get-Service $s).Status -ne 'Running'; $i++) { Start-Sleep -Milliseconds 500 }
    }
    Write-Host '      等虚拟网卡重新拿地址 ...'
    Start-Sleep -Seconds 6
}

Write-Host $(if ($Status) { '[1/1] 自检 ...' } else { '[3/3] 自检 ...' })
foreach ($s in 'VMnetDHCP', 'VMware NAT Service') {
    $st = (Get-Service $s -ErrorAction SilentlyContinue).Status
    if ($st -eq 'Running') { Write-Host "  [OK] $s 运行中" -ForegroundColor Green }
    else { Write-Host "  [X]  $s 状态：$st" -ForegroundColor Red; $fail++ }
}

$ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
      Where-Object { $_.IPAddress -eq $vmnetIp } | Select-Object -First 1
if ($ip) { Write-Host "  [OK] VMnet8 主机侧地址 $vmnetIp（$($ip.InterfaceAlias)）" -ForegroundColor Green }
else { Write-Host "  [X]  VMnet8 没有 $vmnetIp" -ForegroundColor Red; $fail++ }

if (Test-Connection $natGw -Count 2 -Quiet -ErrorAction SilentlyContinue) {
    Write-Host "  [OK] NAT 网关 $natGw 可达" -ForegroundColor Green
} else {
    Write-Host "  [!] NAT 网关 $natGw 不回 ICMP（常见，NAT 正常时也可能这样）" -ForegroundColor Yellow
}

try {
    $c = New-Object Net.Sockets.TcpClient
    $c.Connect('223.5.5.5', 443); $c.Close()
    Write-Host '  [OK] 主机外网 443 可达' -ForegroundColor Green
} catch {
    Write-Host '  [!] 主机自己连不上外网 443，先修主机网络' -ForegroundColor Yellow
}

Write-Host ''
if ($fail -eq 0) {
    Write-Host '[结果] 主机侧 VMware NAT 正常。' -ForegroundColor Green
    Write-Host '       Kali 里若仍没网，在 Kali 终端执行：'
    Write-Host '           sudo nmcli con up "Wired connection 1"'
    Write-Host '       验证： curl -I https://www.baidu.com'
} else {
    Write-Host '[结果] 主机侧仍异常，按顺序试：' -ForegroundColor Red
    Write-Host '       1) ipconfig  看 VMnet8 有没有 192.168.59.1'
    Write-Host '       2) VMware - 编辑 - 虚拟网络编辑器 - VMnet8 - "还原默认设置"'
    Write-Host '       3) VMware 安装包 - 修改/修复 - 重装网络组件'
}
exit $fail
