namespace InnerConnect.Services;

/// <summary>
/// 璧勪骇鎵弿鐢ㄧ殑 PowerShell 鑴氭湰锛堝唴宓岋紝涓嶈惤鎴愬閮ㄦ枃浠讹級銆?///
/// ## 涓轰粈涔堢敤 PowerShell 鑰屼笉鏄洿鎺ヨ皟 WMI
///
/// 鐩存帴鐢?WMI 璧扮殑鏄?DCOM/RPC锛屽緢澶氭満鍣ㄧ殑闃茬伀澧欓粯璁ゆ尅鐫€锛?/// 琛ㄧ幇鏄€孯PC 鏈嶅姟鍣ㄤ笉鍙敤銆嶁€斺€旇繛鎺ュ湪璇诲埌浠讳綍鏁版嵁涔嬪墠灏辨柇浜嗐€?///
/// PowerShell 鐨?<c>Get-CimInstance -ComputerName</c> 浼氳嚜宸卞鐞嗗崗璁細
/// 鑳界敤 DCOM 灏辩敤 DCOM锛屼笉琛屽氨璇?WinRM銆備袱鏉¤矾閮借蛋涓嶉€氭椂锛?/// 瀹冪殑鎶ラ敊涔熸瘮瑁?WMI 娓呮寰楀锛堜細鐩存帴璇磋閰?TrustedHosts 杩樻槸寮€杩滅▼绠＄悊锛夈€?///
/// ## 涓ゆ潯璺緞
///
/// - <b>WinRM</b>锛氭暣娈佃剼鏈湪鐩爣鏈轰笂璺戯紝韬唤涓庢敞鍐岃〃璁块棶澶╃劧姝ｇ‘锛?///   宸插畨瑁呯▼搴忔竻鍗曚篃鑳借鍒帮紱
/// - <b>DCOM</b>锛氳剼鏈湪鏈満璺戯紝鐢?<c>-ComputerName</c> 杩炶繃鍘伙紝
///   璇诲緱鍒扮‖浠朵笌绯荤粺锛屼絾璇讳笉鍒扮洰鏍囨満鐨勬敞鍐岃〃鈥斺€旇蒋浠舵竻鍗曠敱璋冪敤鏂瑰彟琛岃ˉ銆?///
/// ## 鍥涗釜蹇呴』璁颁綇鐨勫潙
///
/// 1. <c>return</c> 鍚庨潰璺熷懡浠よ鍔犳嫭鍙凤紝鍚﹀垯 PowerShell 褰撴垚杩斿洖瀛楃涓诧紝鐩存帴瑙ｆ瀽鎶ラ敊锛?/// 2. **娌＄粰璐﹀彿鏃朵笉鑳戒紶 <c>-Credential</c>**锛氫紶绌哄€间細璁?PowerShell 杞幓浜や簰寮?///    璇㈤棶璐﹀彿瀵嗙爜锛屽悗鍙拌窇灏辨案杩滅瓑涓嬪幓锛堣〃鐜颁负銆屾壂鎻忓崱浣忎笉鍔ㄣ€嶏級锛?/// 3. 鑴氭湰鏂囦欢蹇呴』瀛樻垚 **UTF-8 甯?BOM**锛歐indows PowerShell 5.1 鎸?ANSI 璇绘棤 BOM 鐨?///    鏂囦欢锛屼腑鏂囨敞閲婁細鍙樻垚涔辩爜锛岃В鏋愮洿鎺ュけ璐ワ紱
/// 4. <c>Get-CimInstance</c> 杩斿洖鐨勬椂闂?*宸茬粡鏄?DateTime 瀵硅薄**浜嗭紝
///    涓嶆槸 WMI 鐨?DMTF 瀛楃涓测€斺€旀寜 DMTF 瑙ｆ瀽浼氭妸銆屽畨瑁呮椂闂淬€嶃€屾渶杩戝紑鏈恒€嶆暣鏉′涪鎺夈€?/// </summary>
internal static class AssetScanScript
{
    /// <summary>鑴氭湰姝ｆ枃銆傛墽琛屾椂鍐欏叆涓存椂鏂囦欢锛圲TF-8 甯?BOM锛夊啀浜ょ粰 powershell.exe銆?/summary>
    public const string Text = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        
        # 目标机与凭据都从环境变量拿：**不放在命令行里**——
        # 命令行是本机任何进程都能读到的（进程列表会显示完整命令行）。
        $target = $env:IC_SCAN_TARGET
        $user = $env:IC_SCAN_USER
        $pass = $env:IC_SCAN_PASSWORD
        
        $cred = $null
        if (-not [string]::IsNullOrWhiteSpace($user)) {
            $secure = ConvertTo-SecureString -String $pass -AsPlainText -Force
            $cred = New-Object System.Management.Automation.PSCredential($user, $secure)
        }
        
        # ---------- 采集 ----------
        #
        # $remote = $true 时，这段脚本跑在**目标机**上（WinRM）：
        #   取 CIM 类直接 Get-CimInstance；读已安装程序读的是目标机自己的注册表，
        #   身份天然正确（不需要远程注册表服务）。
        # $remote = $false 时，这段脚本跑在本机（DCOM 回退）：
        #   取 CIM 类用 -ComputerName；已安装程序这条路走不通，留给调用方用别的方式补。
        $collect = {
            param($target, $cred, $remote)
        
            $hardware = New-Object System.Collections.ArrayList
            $system = New-Object System.Collections.ArrayList
            $software = New-Object System.Collections.ArrayList
        
            function Add-Item($list, [string]$key, $value, $detail) {
                if ($null -ne $value -and "$value".Trim().Length -gt 0) {
                    [void]$list.Add(@{ key = $key; value = "$value"; detail = $detail })
                }
            }
        
            function Get-CimClass([string]$class) {
                # 注意：return 后面跟命令必须加括号，
                # 否则 PowerShell 会把「return Get-CimInstance」当成返回字符串，解析直接报错。
                if ($remote) {
                    return (Get-CimInstance -ClassName $class)
                }
        
                # 关键：**没给账号时不能传 -Credential**。
                # 传一个空的 -Credential，PowerShell 会以为要交互式输入账号密码，
                # 在后台跑的时候就永远等下去（表现为「扫描卡住不动」）。
                if ($null -ne $cred) {
                    return (Get-CimInstance -ClassName $class -ComputerName $target -Credential $cred)
                }
        
                return (Get-CimInstance -ClassName $class -ComputerName $target)
            }
        
            function Format-Bytes([long]$bytes) {
                if ($bytes -le 0) { return '' }
                $gb = 1GB
                $tb = 1TB
                if ($bytes -ge $tb) { return ('{0:0.##} TB' -f ($bytes / $tb)) }
                if ($bytes -ge $gb) { return ('{0:0.##} GB' -f ($bytes / $gb)) }
                return ('{0:0.##} MB' -f ($bytes / 1MB))
            }
        
            # CIM 的时间：Get-CimInstance 已经把它转成 DateTime 了；
            # 只有走别的路子才可能拿到 DMTF 字符串（20250609000000.000000+000），两种都要认。
            function Format-CimDate($value) {
                if ($null -eq $value) { return $null }
                if ($value -is [datetime]) { return $value.ToString('yyyy-MM-dd HH:mm') }
                $text = "$value"
                if ($text.Length -lt 14) { return $null }
                try {
                    $year = [int]$text.Substring(0, 4)
                    $month = [int]$text.Substring(4, 2)
                    $day = [int]$text.Substring(6, 2)
                    $hour = [int]$text.Substring(8, 2)
                    $minute = [int]$text.Substring(10, 2)
                    $second = [int]$text.Substring(12, 2)
                    $stamp = Get-Date -Year $year -Month $month -Day $day -Hour $hour -Minute $minute -Second $second
                    return $stamp.ToString('yyyy-MM-dd HH:mm')
                } catch { return $null }
            }
        
            # ===== 硬件 =====
            $cs = Get-CimClass 'Win32_ComputerSystem'
            $product = Get-CimClass 'Win32_ComputerSystemProduct'
            $board = Get-CimClass 'Win32_BaseBoard'
            $bios = Get-CimClass 'Win32_BIOS'
            $cpus = @(Get-CimClass 'Win32_Processor')
            $memory = @(Get-CimClass 'Win32_PhysicalMemory')
            $disks = @(Get-CimClass 'Win32_DiskDrive')
            $gpus = @(Get-CimClass 'Win32_VideoController')
        
            Add-Item $hardware 'computer.manufacturer' $cs.Manufacturer $null
            Add-Item $hardware 'computer.model' $cs.Model $null
            Add-Item $hardware 'computer.name' $cs.Name $null
            Add-Item $hardware 'computer.serial' $product.IdentifyingNumber $null
            Add-Item $hardware 'computer.uuid' $product.UUID $null
            Add-Item $hardware 'board.manufacturer' $board.Manufacturer $null
            Add-Item $hardware 'board.model' $board.Product $null
            Add-Item $hardware 'board.serial' $board.SerialNumber $null
            Add-Item $hardware 'bios.vendor' $bios.Manufacturer $null
            Add-Item $hardware 'bios.version' $bios.SMBIOSBIOSVersion $null
            Add-Item $hardware 'bios.serial' $bios.SerialNumber $null
            Add-Item $hardware 'bios.date' (Format-CimDate $bios.ReleaseDate) $null
        
            if ($cpus.Count -gt 0) {
                Add-Item $hardware 'cpu.model' $cpus[0].Name $null
                $cores = 0; $logical = 0; $clock = 0
                foreach ($cpu in $cpus) {
                    $cores += [int]$cpu.NumberOfCores
                    $logical += [int]$cpu.NumberOfLogicalProcessors
                    if ([int]$cpu.MaxClockSpeed -gt $clock) { $clock = [int]$cpu.MaxClockSpeed }
                }
                if ($cores -gt 0) { Add-Item $hardware 'cpu.cores' "$cores / $logical" $null }
                if ($clock -gt 0) { Add-Item $hardware 'cpu.clock' "$clock MHz" $null }
            }
        
            if ($memory.Count -gt 0) {
                $total = 0L; $speed = 0
                $parts = @()
                foreach ($m in $memory) {
                    $total += [long]$m.Capacity
                    if ([int]$m.Speed -gt $speed) { $speed = [int]$m.Speed }
                    if ([long]$m.Capacity -gt 0) { $parts += (Format-Bytes ([long]$m.Capacity)) }
                }
                if ($total -gt 0) { Add-Item $hardware 'memory.total' (Format-Bytes $total) ($parts -join ' / ') }
                if ($speed -gt 0) { Add-Item $hardware 'memory.speed' "$speed MHz" $null }
            }
        
            foreach ($disk in $disks) {
                $parts = @()
                if ([long]$disk.Size -gt 0) { $parts += (Format-Bytes ([long]$disk.Size)) }
                if ($disk.InterfaceType) { $parts += "$($disk.InterfaceType)" }
                Add-Item $hardware 'disk' $disk.Model ($parts -join ' / ')
            }
        
            foreach ($gpu in $gpus) {
                Add-Item $hardware 'gpu' $gpu.Name $gpu.DriverVersion
            }
        
            # ===== 系统 =====
            $os = Get-CimClass 'Win32_OperatingSystem'
            Add-Item $system 'os.name' $os.Caption $null
            Add-Item $system 'os.version' $os.Version $null
            Add-Item $system 'os.build' $os.BuildNumber $null
            Add-Item $system 'os.arch' $os.OSArchitecture $null
            Add-Item $system 'os.installed' (Format-CimDate $os.InstallDate) $null
            Add-Item $system 'os.lastboot' (Format-CimDate $os.LastBootUpTime) $null
            Add-Item $system 'system.hostname' $cs.Name $null
            Add-Item $system 'system.domain' $cs.Domain $null
        
            $hotfixes = @(Get-CimClass 'Win32_QuickFixEngineering')
            $ids = @()
            foreach ($fix in $hotfixes) { if ($fix.HotFixID) { $ids += "$($fix.HotFixID)" } }
            if ($ids.Count -gt 0) {
                $sorted = @($ids | Sort-Object -Unique)
                Add-Item $system 'patch.count' "$($sorted.Count)" ($sorted -join ', ')
            }
        
            # ===== 软件（只有跑在目标机上时才读得到）=====
            if ($remote) {
                $paths = @(
                    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
                )
                foreach ($item in @(Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue)) {
                    if (-not $item.DisplayName) { continue }
                    $detail = @()
                    if ($item.DisplayVersion) { $detail += "$($item.DisplayVersion)" }
                    if ($item.Publisher) { $detail += "$($item.Publisher)" }
                    Add-Item $software 'software' "$($item.DisplayName)" ($detail -join ' / ')
                }
            }
        
            return @{
                hardware = @($hardware)
                system = @($system)
                software = @($software)
            }
        }
        
        # ---------- 两条路径 ----------
        $payload = $null
        $mode = ''
        $errors = @()
        
        try {
            # WinRM：优先。整段脚本在目标机上跑，身份与注册表访问都天然正确。
            #
            # 两个要点：
            # 1. 超时必须显式收紧：WinRM 连不上时默认会等很久，
            #    用户看到的就是「程序卡住了」。
            # 2. **没给账号时不能传 -Credential**：传一个空的 -Credential，
            #    PowerShell 会转去交互式询问账号密码，在后台跑就永远等下去。
            $sessionOption = New-PSSessionOption -OpenTimeout 10000 -OperationTimeout 20000 -CancelTimeout 5000
            $invokeArgs = @{ ComputerName = $target; SessionOption = $sessionOption; ScriptBlock = $collect; ArgumentList = @($target, $cred, $true) }
            if ($null -ne $cred) { $invokeArgs['Credential'] = $cred }
        
            $payload = Invoke-Command @invokeArgs
            $mode = 'winrm'
        }
        catch {
            $errors += "PowerShell 远程（WinRM）：$($_.Exception.Message)"
        }
        
        if ($null -eq $payload) {
            try {
                # 回退：DCOM。Get-CimInstance -ComputerName 会自己处理协议与凭据。
                $payload = & $collect $target $cred $false
                $mode = 'dcom'
            }
            catch {
                $errors += "WMI（DCOM）：$($_.Exception.Message)"
            }
        }
        
        if ($null -eq $payload) {
            $result = @{
                ok = $false
                mode = ''
                errors = $errors
                hardware = @()
                system = @()
                software = @()
            }
        }
        else {
            $result = @{
                ok = $true
                mode = $mode
                errors = @()
                hardware = @($payload.hardware)
                system = @($payload.system)
                software = @($payload.software)
            }
        }
        
        $json = $result | ConvertTo-Json -Depth 6 -Compress
        
        # 结果写进文件：stdout 可能混着 PowerShell 的警告/进度，混在一起会被当成坏 JSON。
        if ($env:IC_SCAN_OUTPUT) {
            [System.IO.File]::WriteAllText($env:IC_SCAN_OUTPUT, $json, (New-Object System.Text.UTF8Encoding($false)))
        }
        else {
            Write-Output $json
        }
""";
}