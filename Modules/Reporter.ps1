#Requires -Version 5.1
<#
.SYNOPSIS
    Модуль полного сбора диагностических логов и упаковки отчёта в .zip.
#>

function New-AmneziaReport {
    param(
        [string]$Reason = "ManualReport",
        [string[]]$AdditionalLogFiles = @()
    )

    Write-FixLog -Level "HEAD" -Message "СБОР ПОЛНОГО ДИАГНОСТИЧЕСКОГО ОТЧЁТА"
    Write-FixLog -Level "INFO" -Message "Причина генерации отчёта: $Reason"

    # Если скан ещё не запускался в этой сессии — делаем быстрый скан без задержек
    if (-not $script:LastScanReport) {
        Write-FixLog -Level "INFO" -Message "Предварительные данные скана отсутствуют — выполняю сбор базовой диагностики..."
        [void](Invoke-AmneziaScan -AdditionalLogFiles $AdditionalLogFiles -SkipSpeedTest)
    }

    $scan = $script:LastScanReport
    $ts = Get-Date -Format "yyyyMMdd-HHmmss"
    $stageDir = Join-Path $script:SessionWorkDir ("ReportStaging_" + $ts)
    $reportsOutDir = Join-Path $script:RootPath "Reports"
    if (-not (Test-Path $reportsOutDir)) {
        New-Item -ItemType Directory -Path $reportsOutDir -Force | Out-Null
    }
    $zipPath = Join-Path $reportsOutDir ("AmneziaFix-Report-" + $ts + ".zip")

    $dirSession  = Join-Path $stageDir "00_Session"
    $dirAmnezia  = Join-Path $stageDir "01_Amnezia_Logs"
    $dirSystem   = Join-Path $stageDir "02_System_Info"
    $dirNetwork  = Join-Path $stageDir "03_Network_Routing_DNS"
    $dirWfp      = Join-Path $stageDir "04_WFP_And_Firewall"
    $dirEvents   = Join-Path $stageDir "05_Windows_EventLogs"
    $dirDiag     = Join-Path $stageDir "06_Active_Diagnostics"

    foreach ($d in @($dirSession, $dirAmnezia, $dirSystem, $dirNetwork, $dirWfp, $dirEvents, $dirDiag)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }

    # --- 00_Session ---
    Write-FixLog -Level "INFO" -Message "[1/6] Сохраняю логи работы скрипта, результаты скана и применённых фиксов..."
    $metaText = @"
AmneziaFix Full Diagnostic Report
GeneratedAt : $(Get-Date -Format "o")
Reason      : $Reason
IsAdmin     : $(Test-IsAdministrator)
PSVersion   : $($PSVersionTable.PSVersion)
Computer    : $env:COMPUTERNAME
User        : $env:USERNAME
OS          : $([System.Environment]::OSVersion.VersionString)
RebootNeeded: $($script:RebootRequired)
"@
    Save-TextArtifact -Directory $dirSession -FileName "REPORT_METADATA.txt" -Content $metaText | Out-Null

    if ($script:ScanFindings) {
        Save-TextArtifact -Directory $dirSession -FileName "scan_findings.json" -Content ($script:ScanFindings | ConvertTo-Json -Depth 5) | Out-Null
    }
    if ($script:FixActions) {
        Save-TextArtifact -Directory $dirSession -FileName "fix_actions.json" -Content ($script:FixActions | ConvertTo-Json -Depth 5) | Out-Null
    }
    if ($scan) {
        $compactScan = [PSCustomObject]@{
            Timestamp      = $scan.Timestamp
            IsAdmin        = $scan.IsAdmin
            VpnConnected   = $scan.VpnConnected
            VpnType        = $scan.VpnType
            PrimaryGateway = $scan.PrimaryGateway
            GatewayPing    = $scan.GatewayPing
            Ping1111       = $scan.Ping1111
            Ping8888       = $scan.Ping8888
            EndpointPings  = $scan.EndpointPings
            DnsHealth      = $scan.DnsHealth
            MtuResult      = $scan.MtuResult
            HttpSpeed      = $scan.HttpSpeed
            TeredoActive   = $scan.TeredoActive
            WfpAmneziaHits = $scan.WfpAmneziaHits
            WfpBlockHits   = $scan.WfpBlockHits
            CriticalCount  = $scan.CriticalCount
            WarningCount   = $scan.WarningCount
            InstallPaths   = $scan.InstallInfo.InstallPaths
            Version        = $scan.InstallInfo.Version
            Services       = $scan.InstallInfo.Services
            LogFiles       = @($scan.InstallInfo.LogFiles | ForEach-Object { "$($_.FullName) ($($_.Length) bytes)" })
            LogSummary     = $scan.LogSummary
        }
        Save-TextArtifact -Directory $dirSession -FileName "scan_summary.json" -Content ($compactScan | ConvertTo-Json -Depth 6) | Out-Null
    }

    # --- 01_Amnezia_Logs ---
    Write-FixLog -Level "INFO" -Message "[2/6] Собираю локальные логи AmneziaVPN/AmneziaWG, бинарники и ветки реестра..."
    $installInfo = if ($scan -and $scan.InstallInfo) { $scan.InstallInfo } else { Get-AmneziaInstallationInfo }

    $copiedLogsCount = 0
    foreach ($lf in $installInfo.LogFiles) {
        try {
            $subName = ($lf.DirectoryName -replace "[:\\\/]", "_")
            $destDir = Join-Path $dirAmnezia ("LocalFiles\" + $subName)
            $destFile = Join-Path $destDir $lf.Name

            if ($lf.Extension -in @(".log", ".txt", ".json", ".ini", ".conf")) {
                $fs = New-Object System.IO.FileStream($lf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                try {
                    $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
                    $rawContent = $sr.ReadToEnd()
                    $sr.Close()
                } finally {
                    $fs.Dispose()
                }
                if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
                $safeContent = Protect-SensitiveText -Text $rawContent
                [System.IO.File]::WriteAllText($destFile, $safeContent, (New-Object System.Text.UTF8Encoding($true)))
                $copiedLogsCount++
            } elseif ($lf.Length -le 20MB) {
                if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
                $fsIn = New-Object System.IO.FileStream($lf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                try {
                    $fsOut = New-Object System.IO.FileStream($destFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                    try { $fsIn.CopyTo($fsOut) } finally { $fsOut.Dispose() }
                } finally {
                    $fsIn.Dispose()
                }
                $copiedLogsCount++
            }
        } catch {}
    }

    foreach ($af in $AdditionalLogFiles) {
        if ($af -and (Test-Path $af)) {
            try {
                $destDir = Join-Path $dirAmnezia "AdditionalInputLogs"
                if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
                $rawAf = Get-Content -Path $af -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
                $safeAf = Protect-SensitiveText -Text $rawAf
                [System.IO.File]::WriteAllText((Join-Path $destDir ([System.IO.Path]::GetFileName($af))), $safeAf, (New-Object System.Text.UTF8Encoding($true)))
                $copiedLogsCount++
            } catch {}
        }
    }

    foreach ($cf in $installInfo.ConfigFiles) {
        try {
            if ($cf.Length -le 2MB) {
                $destDir = Join-Path $dirAmnezia "LocalConfigs"
                if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
                $rawCfg = Get-Content -Path $cf.FullName -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
                $safeCfg = Protect-SensitiveText -Text $rawCfg
                [System.IO.File]::WriteAllText((Join-Path $destDir $cf.Name), $safeCfg, (New-Object System.Text.UTF8Encoding($true)))
            }
        } catch {}
    }

    # Инвентаризация файлов установки Amnezia
    $invSb = New-Object System.Text.StringBuilder
    [void]$invSb.AppendLine("InstallPaths: $($installInfo.InstallPaths -join '; ')")
    [void]$invSb.AppendLine("Version: $($installInfo.Version)")
    [void]$invSb.AppendLine("LogDirectories: $($installInfo.LogDirectories -join '; ')")
    [void]$invSb.AppendLine("CopiedLogFiles: $copiedLogsCount")
    [void]$invSb.AppendLine("")
    foreach ($dir in $installInfo.InstallPaths) {
        [void]$invSb.AppendLine("=== DIR: $dir ===")
        Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
            $sigStatus = ""
            if ($_.Extension -in @(".exe", ".dll", ".sys")) {
                try { $sigStatus = (Get-AuthenticodeSignature $_.FullName -ErrorAction SilentlyContinue).Status.ToString() } catch {}
            }
            [void]$invSb.AppendLine("$($_.FullName) | Size=$($_.Length) | Modified=$($_.LastWriteTime) | Sig=$sigStatus")
        }
    }
    Save-TextArtifact -Directory $dirAmnezia -FileName "amnezia_install_inventory.txt" -Content $invSb.ToString() | Out-Null

    # Реестр Amnezia HKCU (санитизированный)
    if (Test-Path "HKCU:\Software\AmneziaVPN.ORG") {
        $regTmp = Join-Path $script:SessionWorkDir "hkcu_amnezia.reg"
        Invoke-ExternalCommand -FilePath "reg.exe" -Arguments "export `"HKCU\Software\AmneziaVPN.ORG`" `"$regTmp`" /y" -TimeoutMs 5000 | Out-Null
        if (Test-Path $regTmp) {
            $regRaw = Get-Content $regTmp -Raw -Encoding Unicode -ErrorAction SilentlyContinue
            if (-not $regRaw) { $regRaw = Get-Content $regTmp -Raw -ErrorAction SilentlyContinue }
            Save-TextArtifact -Directory $dirAmnezia -FileName "amnezia_registry_hkcu.txt" -Content $regRaw | Out-Null
            Remove-Item -Path $regTmp -Force -ErrorAction SilentlyContinue
        }
    }

    # Реестр и sc query служб Amnezia
    $svcDumpSb = New-Object System.Text.StringBuilder
    foreach ($rs in $installInfo.RegistryServices) {
        [void]$svcDumpSb.AppendLine("=== REGISTRY SERVICE: $($rs.Name) ===")
        [void]$svcDumpSb.AppendLine("ImagePath=$($rs.ImagePath) | Start=$($rs.Start) | DeleteFlag=$($rs.DeleteFlag)")
        $scQc = Invoke-ExternalCommand -FilePath "sc.exe" -Arguments "qc `"$($rs.Name)`"" -TimeoutMs 4000
        $scQx = Invoke-ExternalCommand -FilePath "sc.exe" -Arguments "queryex `"$($rs.Name)`"" -TimeoutMs 4000
        [void]$svcDumpSb.AppendLine($scQc.StdOut)
        [void]$svcDumpSb.AppendLine($scQx.StdOut)
    }
    Save-TextArtifact -Directory $dirAmnezia -FileName "amnezia_services_detail.txt" -Content $svcDumpSb.ToString() | Out-Null

    # --- 02_System_Info ---
    Write-FixLog -Level "INFO" -Message "[3/6] Собираю сведения о системе, службах, драйверах, PnP-устройствах и антивирусах..."
    $osCim = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $pendingReboot = (
        (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") -or
        (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
    )
    $w32tmStat = (Invoke-ExternalCommand -FilePath "w32tm.exe" -Arguments "/query /status" -TimeoutMs 4000).StdOut
    $osText = @"
Caption     : $($osCim.Caption)
Version     : $($osCim.Version)
BuildNumber : $($osCim.BuildNumber)
OSArch      : $($osCim.OSArchitecture)
LastBoot    : $($osCim.LastBootUpTime)
Locale      : $($osCim.OSLanguage)
PendingReb  : $pendingReboot
TimeZone    : $((Get-TimeZone -ErrorAction SilentlyContinue).Id)

=== W32TM STATUS ===
$w32tmStat
"@
    Save-TextArtifact -Directory $dirSystem -FileName "os_and_time.txt" -Content $osText | Out-Null

    $allSvcsTxt = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, State, StartMode, ExitCode, PathName |
        Sort-Object Name | Format-Table -AutoSize | Out-String -Width 300
    Save-TextArtifact -Directory $dirSystem -FileName "services_full.txt" -Content $allSvcsTxt | Out-Null

    $drvOut = (Invoke-ExternalCommand -FilePath "driverquery.exe" -Arguments "/v" -TimeoutMs 10000).StdOut
    Save-TextArtifact -Directory $dirSystem -FileName "drivers_list.txt" -Content $drvOut | Out-Null

    $pnpNet = Get-PnpDevice -Class Net -ErrorAction SilentlyContinue |
        Select-Object Status, Class, FriendlyName, Present, InstanceId |
        Format-Table -AutoSize | Out-String -Width 300
    $pnpEnum = (Invoke-ExternalCommand -FilePath "pnputil.exe" -Arguments "/enum-devices /class Net" -TimeoutMs 8000).StdOut
    Save-TextArtifact -Directory $dirSystem -FileName "pnp_net_devices.txt" -Content ($pnpNet + "`n=== PNPUTIL ===`n" + $pnpEnum) | Out-Null

    $procsTxt = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine |
        Sort-Object Name | Format-Table -AutoSize | Out-String -Width 400
    Save-TextArtifact -Directory $dirSystem -FileName "processes_running.txt" -Content $procsTxt | Out-Null

    $secSb = New-Object System.Text.StringBuilder
    try {
        $avs = Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction SilentlyContinue
        [void]$secSb.AppendLine("=== AntiVirusProduct ===")
        [void]$secSb.AppendLine(($avs | Select-Object displayName, productState, pathToSignedProductExe | Format-Table -AutoSize | Out-String -Width 250))
        $fws = Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName FirewallProduct -ErrorAction SilentlyContinue
        [void]$secSb.AppendLine("=== FirewallProduct ===")
        [void]$secSb.AppendLine(($fws | Select-Object displayName, productState, pathToSignedProductExe | Format-Table -AutoSize | Out-String -Width 250))
    } catch {}
    [void]$secSb.AppendLine("=== Installed Network/VPN/Security Software ===")
    $uninst = @()
    foreach ($r in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
        $uninst += Get-ItemProperty $r -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher
    }
    [void]$secSb.AppendLine(($uninst | Sort-Object DisplayName -Unique | Format-Table -AutoSize | Out-String -Width 250))
    Save-TextArtifact -Directory $dirSystem -FileName "security_and_installed_software.txt" -Content $secSb.ToString() | Out-Null

    # --- 03_Network_Routing_DNS ---
    Write-FixLog -Level "INFO" -Message "[4/6] Собираю конфигурацию сети, маршруты, DNS, MTU, Teredo и прокси..."
    $ipAll = (Invoke-ExternalCommand -FilePath "ipconfig.exe" -Arguments "/all" -TimeoutMs 6000).StdOut
    Save-TextArtifact -Directory $dirNetwork -FileName "ipconfig_all.txt" -Content $ipAll | Out-Null

    $netAdTxt = (Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Select-Object ifIndex, Name, InterfaceDescription, Status, LinkSpeed, MacAddress, DriverVersion, DriverDate | Format-Table -AutoSize | Out-String -Width 320)
    $netIfTxt = (Get-NetIPInterface -ErrorAction SilentlyContinue | Select-Object ifIndex, InterfaceAlias, AddressFamily, NlMtu, InterfaceMetric, Dhcp, ConnectionState | Format-Table -AutoSize | Out-String -Width 250)
    $netIpTxt = (Get-NetIPAddress -ErrorAction SilentlyContinue | Select-Object ifIndex, InterfaceAlias, AddressFamily, IPAddress, PrefixLength, PrefixOrigin | Format-Table -AutoSize | Out-String -Width 250)
    Save-TextArtifact -Directory $dirNetwork -FileName "net_adapters_and_ip.txt" -Content ("=== NetAdapter ===`n$netAdTxt`n=== NetIPInterface ===`n$netIfTxt`n=== NetIPAddress ===`n$netIpTxt") | Out-Null

    $routePrint = (Invoke-ExternalCommand -FilePath "route.exe" -Arguments "print" -TimeoutMs 6000).StdOut
    $netRoute4  = (Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Format-Table -AutoSize | Out-String -Width 260)
    $netRoute6  = (Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Format-Table -AutoSize | Out-String -Width 260)
    Save-TextArtifact -Directory $dirNetwork -FileName "routing_table.txt" -Content ("=== route print ===`n$routePrint`n=== Get-NetRoute IPv4 ===`n$netRoute4`n=== Get-NetRoute IPv6 ===`n$netRoute6") | Out-Null

    $dnsServers = (Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String -Width 240)
    $dnsGlobal  = (Get-DnsClientGlobalSetting -ErrorAction SilentlyContinue | Format-List | Out-String)
    $dnsNrpt    = (Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String -Width 240)
    $dnsCache   = (Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -First 300 Entry, Name, Type, Status, TimeToLive, Data | Format-Table -AutoSize | Out-String -Width 260)
    Save-TextArtifact -Directory $dirNetwork -FileName "dns_and_nrpt.txt" -Content ("=== DnsClientServerAddress ===`n$dnsServers`n=== Global ===`n$dnsGlobal`n=== NRPT ===`n$dnsNrpt`n=== Cache (top 300) ===`n$dnsCache") | Out-Null

    $teredo = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface teredo show state" -TimeoutMs 4000).StdOut
    $s6to4  = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface 6to4 show state" -TimeoutMs 4000).StdOut
    $isatap = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface isatap show state" -TimeoutMs 4000).StdOut
    $sub4   = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface ipv4 show subinterfaces" -TimeoutMs 4000).StdOut
    $sub6   = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface ipv6 show subinterfaces" -TimeoutMs 4000).StdOut
    $tcpGl  = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "int tcp show global" -TimeoutMs 4000).StdOut
    $arpOut = (Invoke-ExternalCommand -FilePath "arp.exe" -Arguments "-a" -TimeoutMs 4000).StdOut
    $tcpParams = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -ErrorAction SilentlyContinue | Out-String)
    Save-TextArtifact -Directory $dirNetwork -FileName "tunnel_transitions_mtu_tcp.txt" -Content ("=== Teredo ===`n$teredo`n=== 6to4 ===`n$s6to4`n=== ISATAP ===`n$isatap`n=== Subinterfaces v4 ===`n$sub4`n=== Subinterfaces v6 ===`n$sub6`n=== TCP Global ===`n$tcpGl`n=== Tcpip Parameters ===`n$tcpParams`n=== ARP ===`n$arpOut") | Out-Null

    $winhttp = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "winhttp show proxy" -TimeoutMs 4000).StdOut
    $inetP   = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue | Select-Object ProxyEnable, ProxyServer, ProxyOverride, AutoConfigURL | Out-String)
    $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    $hostsTxt = if (Test-Path $hostsPath) { Get-Content $hostsPath -Raw -ErrorAction SilentlyContinue } else { "Not found" }
    if ($hostsTxt.Length -gt 200000) { $hostsTxt = $hostsTxt.Substring(0, 200000) + "`n... [truncated large hosts file]" }
    Save-TextArtifact -Directory $dirNetwork -FileName "proxy_and_hosts.txt" -Content ("=== WinHTTP ===`n$winhttp`n=== Internet Settings ===`n$inetP`n=== hosts ===`n$hostsTxt") | Out-Null

    $tcpConn = (Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.State -eq "Listen" -or $_.RemotePort -in @(443, 80, 1194, 51820) } | Select-Object -First 200 LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | Format-Table -AutoSize | Out-String -Width 240)
    $udpEp   = (Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object -First 200 LocalAddress, LocalPort, OwningProcess | Format-Table -AutoSize | Out-String -Width 200)
    Save-TextArtifact -Directory $dirNetwork -FileName "tcp_udp_ports.txt" -Content ("=== TCP ===`n$tcpConn`n=== UDP ===`n$udpEp") | Out-Null

    # --- 04_WFP_And_Firewall ---
    Write-FixLog -Level "INFO" -Message "[5/6] Собираю состояние WFP (Windows Filtering Platform) и Windows Firewall..."
    $wfpFiltersOut = Join-Path $dirWfp "wfp_filters.xml"
    $wfpStateOut   = Join-Path $dirWfp "wfp_state.xml"
    $wf1 = Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "wfp show filters file=`"$wfpFiltersOut`"" -TimeoutMs 10000
    $wf2 = Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "wfp show state file=`"$wfpStateOut`"" -TimeoutMs 10000

    $wfpExcerptSb = New-Object System.Text.StringBuilder
    [void]$wfpExcerptSb.AppendLine("wfp show filters exit=$($wf1.ExitCode) $($wf1.StdErr)")
    [void]$wfpExcerptSb.AppendLine("wfp show state exit=$($wf2.ExitCode) $($wf2.StdErr)")
    if (Test-Path $wfpFiltersOut) {
        $matches = Select-String -Path $wfpFiltersOut -Pattern "Amnezia|Mullvad|WinDivert|Block Internet|Block all DNS|Allow usage of VPN Adapter|Allow Ecxlude route|Allow Exclude route|Allow DNS-Server|SplitTunnel|WireGuard" -Context 2, 2 -ErrorAction SilentlyContinue
        foreach ($m in $matches) {
            [void]$wfpExcerptSb.AppendLine("Line $($m.LineNumber): $($m.Line.Trim())")
        }
    }
    Save-TextArtifact -Directory $dirWfp -FileName "wfp_amnezia_excerpt.txt" -Content $wfpExcerptSb.ToString() | Out-Null

    $advFw = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "advfirewall show allprofiles" -TimeoutMs 5000).StdOut
    Save-TextArtifact -Directory $dirWfp -FileName "advfirewall_profiles.txt" -Content $advFw | Out-Null

    # --- 05_Windows_EventLogs ---
    Write-FixLog -Level "INFO" -Message "[6/6] Собираю события Windows Event Log и активные сетевые трассировки..."
    $since = (Get-Date).AddHours(-48)
    try {
        $sysEvents = Get-WinEvent -FilterHashtable @{ LogName = "System"; StartTime = $since } -MaxEvents 400 -ErrorAction SilentlyContinue |
            Where-Object {
                $_.ProviderName -match "Service Control Manager|Tcpip|DNS|BFE|WFP|NetBT|Dhcp|Wintun|mpssvc" -or
                $_.Message -match "Amnezia|Wintun|SplitTunnel|1072|7000|7001|7023|7024|7031|7034"
            } | Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message | Format-List | Out-String -Width 300
        Save-TextArtifact -Directory $dirEvents -FileName "events_system_48h.txt" -Content $sysEvents | Out-Null
    } catch {
        Save-TextArtifact -Directory $dirEvents -FileName "events_system_48h.txt" -Content "Ошибка чтения System EventLog: $($_.Exception.Message)" | Out-Null
    }

    try {
        $appEvents = Get-WinEvent -FilterHashtable @{ LogName = "Application"; StartTime = (Get-Date).AddDays(-7); Id = 1000, 1001, 1002 } -MaxEvents 150 -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Id, ProviderName, Message | Format-List | Out-String -Width 300
        Save-TextArtifact -Directory $dirEvents -FileName "events_application_crashes.txt" -Content $appEvents | Out-Null
    } catch {
        Save-TextArtifact -Directory $dirEvents -FileName "events_application_crashes.txt" -Content "Ошибка чтения Application EventLog: $($_.Exception.Message)" | Out-Null
    }

    # --- 06_Active_Diagnostics ---
    if ($scan) {
        $diagTxt = @"
Timestamp      : $($scan.Timestamp)
VpnConnected   : $($scan.VpnConnected) ($($scan.VpnType))
PrimaryGateway : $($scan.PrimaryGateway)
TeredoActive   : $($scan.TeredoActive)
WfpAmneziaHits : $($scan.WfpAmneziaHits)
WfpBlockHits   : $($scan.WfpBlockHits)

=== Gateway Ping ===
$($scan.GatewayPing | Format-List | Out-String)
=== Ping 1.1.1.1 ===
$($scan.Ping1111 | Format-List | Out-String)
=== Ping 8.8.8.8 ===
$($scan.Ping8888 | Format-List | Out-String)
=== Endpoint Pings ===
$($scan.EndpointPings | Format-List | Out-String)
=== DNS Health ===
$($scan.DnsHealth | Format-List | Out-String)
=== Path MTU ===
$($scan.MtuResult | Format-List | Out-String)
=== HTTP & Speed ===
$($scan.HttpSpeed | Format-List | Out-String)
"@
        Save-TextArtifact -Directory $dirDiag -FileName "ping_speed_mtu_summary.txt" -Content $diagTxt | Out-Null
    }

    $tr1 = Invoke-ExternalCommand -FilePath "tracert.exe" -Arguments "-d -w 700 -h 15 1.1.1.1" -TimeoutMs 15000
    Save-TextArtifact -Directory $dirDiag -FileName "tracert_1_1_1_1.txt" -Content ($tr1.StdOut + "`n" + $tr1.StdErr) | Out-Null

    if ($scan -and $scan.LogSummary -and $scan.LogSummary.EndpointIPs.Count -gt 0) {
        $ep = $scan.LogSummary.EndpointIPs[0]
        $trEp = Invoke-ExternalCommand -FilePath "tracert.exe" -Arguments "-d -w 700 -h 15 $ep" -TimeoutMs 15000
        Save-TextArtifact -Directory $dirDiag -FileName ("tracert_endpoint_" + $ep + ".txt") -Content ($trEp.StdOut + "`n" + $trEp.StdErr) | Out-Null
    }

    # Копируем сам лог текущей сессии последним, чтобы в архиве были все шаги сбора отчёта!
    if ($script:SessionLogFile -and (Test-Path $script:SessionLogFile)) {
        Copy-Item -Path $script:SessionLogFile -Destination (Join-Path $dirSession "amneziafix_session.log") -Force -ErrorAction SilentlyContinue
    }

    # Упаковка в .zip
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
        [System.IO.Compression.ZipFile]::CreateFromDirectory($stageDir, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)

        # Чистим staging папку, оставляя zip
        Remove-Item -Path $stageDir -Recurse -Force -ErrorAction SilentlyContinue

        $zipItem = Get-Item $zipPath
        $sizeKb = [math]::Round($zipItem.Length / 1KB, 1)
        Write-FixLog -Level "OK" -Message "Отчёт успешно создан: $zipPath ($sizeKb КБ)"
        return $zipPath
    } catch {
        Write-FixLog -Level "ERR" -Message "Не удалось упаковать отчёт в .zip: $($_.Exception.Message)"
        return $null
    }
}
