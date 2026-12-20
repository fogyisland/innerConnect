$ErrorActionPreference = 'Continue'

# 清掉这台机器上残留的 InnerConnect 测试安装（需要管理员权限）
#
# 这些是我在验证安装包时留下的：都是「全机器安装」，
# 注册在 HKLM，卸载要管理员权限。它们不是发布版。
#
# 用法：在**管理员** PowerShell 里执行
#     .\cleanup-test-installs.ps1
# （右键这个脚本 ->「使用 PowerShell 运行」也行，但要先选「以管理员身份运行」）

# 我测试时用过的 ProductCode（都是同一个 UpgradeCode 的临时包）
$testCodes = @(
    '{1A2B3C4D-5E6F-7081-9203-A4B5C6D7E8F9}',
    '{2B3C4D5E-6F70-8192-A3B4-C5D6E7F80912}',
    '{52EB2ED8-015F-8ADD-F284-0C6135BC5AB7}',
    '{5E6F7081-92A3-B4C5-D6E7-F80912345678}',
    '{8B9C0D1E-2F30-4152-6374-8596A7B8C9D0}',
    '{9C0D1E2F-3041-5263-7485-96A7B8C9DA1B}',
    '{7E8F9A0B-1C2D-3E4F-5061-728394A5B6C7}',
    '{9A0B1C2D-3E4F-5061-7283-94A5B6C7D8E9}',
    '{3A4B5C6D-7E8F-9A0B-1C2D-3E4F5A6B7C8D}'
)

$uninstallHives = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
)

function Get-RegisteredInnerConnect {
    $found = New-Object System.Collections.ArrayList
    foreach ($hive in $uninstallHives) {
        Get-ChildItem $hive -ErrorAction SilentlyContinue | ForEach-Object {
            $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($prop.DisplayName -like '*InnerConnect*') {
                [void]$found.Add([pscustomobject]@{
                    Code    = $prop.PSChildName
                    Where   = $hive
                    Install = $prop.InstallLocation
                })
            }
        }
    }
    return $found
}

$registered = Get-RegisteredInnerConnect

if ($registered.Count -eq 0) {
    Write-Host '系统里没有登记着 InnerConnect，不需要清理。' -ForegroundColor Green
    return
}

Write-Host ("系统里登记着 {0} 个 InnerConnect：" -f $registered.Count) -ForegroundColor Cyan
foreach ($item in $registered) {
    Write-Host ("  {0}  {1}" -f $item.Code, $item.Install)
}

Write-Host ''
Write-Host '开始卸载（会弹一次提权，请点「是」）……' -ForegroundColor Yellow
foreach ($item in $registered) {
    $process = Start-Process msiexec -ArgumentList @('/x', $item.Code, '/qn') -Wait -PassThru -ErrorAction SilentlyContinue
    Write-Host ("  {0} -> 退出码 {1}" -f $item.Code, $process.ExitCode)
}

Write-Host ''
$left = Get-RegisteredInnerConnect
if ($left.Count -eq 0) {
    Write-Host '清理干净了。' -ForegroundColor Green
} else {
    Write-Host '还剩下这些（多半是「为所有用户」装的那份，需要管理员权限）：' -ForegroundColor Yellow
    foreach ($item in $left) {
        Write-Host ("  {0}  {1}  ({2})" -f $item.Code, $item.Install, $item.Where)
    }
}
