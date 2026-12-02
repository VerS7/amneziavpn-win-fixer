#Requires -Version 5.1
<#
.SYNOPSIS
    Поиск установки AmneziaVPN/AmneziaWG, служб, логов и разбор ошибок из локальных логов.
#>

function Get-AmneziaInstallationInfo {
    $info = [PSCustomObject]@{
        IsInstalled         = $false
        InstallPaths        = @()
        Version             = $null
        Binaries            = @()
        RunningProcesses    = @()
        Services            = @()
        RegistryServices    = @()
        LogDirectories      = @()
        LogFiles            = @()
        ConfigFiles         = @()
        RegistryAppPresent  = $false
        AppConf             = $null
    }

    $candidateDirs = @(
        (Join-Path $env:ProgramFiles "AmneziaVPN"),
        (Join-Path $env:ProgramFiles "AmneziaWG"),
        (Join-Path $env:LOCALAPPDATA "Programs\AmneziaVPN")
    )
    if (${env:ProgramFiles(x86)}) {
        $candidateDirs += (Join-Path ${env:ProgramFiles(x86)} "AmneziaVPN")
        $candidateDirs += (Join-Path ${env:ProgramFiles(x86)} "AmneziaWG")
    }

    # Поиск через реестр Uninstall
    $uninstallRoots = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    foreach ($root in $uninstallRoots) {
        try {
            $apps = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue | Where-Object {
                $_.DisplayName -like "*Amnezia*"
            }
            foreach ($app in $apps) {
                if ($app.DisplayVersion -and -not $info.Version) {
                    $info.Version = $app.DisplayVersion
                }
                if ($app.InstallLocation -and (Test-Path $app.InstallLocation)) {
                    $candidateDirs += $app.InstallLocation.TrimEnd('\')
                }
            }
        } catch {}
    }

    $validDirs = @($candidateDirs | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)
    $info.InstallPaths = $validDirs
    if ($validDirs.Count -gt 0) {
        $info.IsInstalled = $true
    }

    # Проверка ключевых бинарников
    $keyBinNames = @(
        "AmneziaVPN.exe", "AmneziaVPN-service.exe", "AmneziaWG.exe",
        "wintun.dll", "tunnel.dll", "xray.exe", "openvpn.exe",
        "tun2socks.exe", "ck-client.exe"
    )
    $binList = New-Object System.Collections.ArrayList
    foreach ($dir in $validDirs) {
        foreach ($bin in $keyBinNames) {
            $full = Join-Path $dir $bin
            if (Test-Path $full) {
                $item = Get-Item $full -ErrorAction SilentlyContinue
                $hasZoneId = $false
                try {
                    $stream = Get-Item -Path $full -Stream "Zone.Identifier" -ErrorAction SilentlyContinue
                    if ($stream) { $hasZoneId = $true }
                } catch {}

                $ver = $null
                try { $ver = $item.VersionInfo.FileVersion } catch {}
                if ($bin -eq "AmneziaVPN.exe" -and $ver -and -not $info.Version) {
                    $info.Version = $ver
                }

                [void]$binList.Add([PSCustomObject]@{
                    Name               = $bin
                    Path               = $full
                    Version            = $ver
                    SizeBytes          = $item.Length
                    LastWriteTime      = $item.LastWriteTime
                    HasZoneIdentifier  = $hasZoneId
                })
            }
        }
    }
    $info.Binaries = $binList.ToArray()

    # Проверка процессов
    $procPatterns = @("AmneziaVPN", "AmneziaVPN-service", "AmneziaWG", "xray", "openvpn", "tun2socks", "ck-client")
    $procs = Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $name = $_.ProcessName
        ($procPatterns | Where-Object { $name -like "*$_*" }).Count -gt 0
    }
    $info.RunningProcesses = @($procs | Select-Object ProcessName, Id, Path, StartTime)

    # Проверка служб Windows (Get-Service + реестр на предмет DeleteFlag / Error 1072)
    $svcList = New-Object System.Collections.ArrayList
    $svcs = Get-Service -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -like "*Amnezia*" -or $_.DisplayName -like "*Amnezia*" -or $_.Name -like "*WireGuardTunnel*Amnezia*"
    }
    foreach ($s in $svcs) {
        $cimSvc = $null
        try {
            $cimSvc = Get-CimInstance Win32_Service -Filter "Name='$($s.Name)'" -ErrorAction SilentlyContinue
        } catch {}

        [void]$svcList.Add([PSCustomObject]@{
            Name        = $s.Name
            DisplayName = $s.DisplayName
            Status      = $s.Status.ToString()
            StartType   = if ($cimSvc) { $cimSvc.StartMode } else { $s.StartType.ToString() }
            PathName    = if ($cimSvc) { $cimSvc.PathName } else { "" }
            ExitCode    = if ($cimSvc) { $cimSvc.ExitCode } else { 0 }
        })
    }
    $info.Services = $svcList.ToArray()

    # Проверка веток служб в реестре (включая DeleteFlag для ошибки 1072)
    $regSvcList = New-Object System.Collections.ArrayList
    $svcRegBase = "HKLM:\SYSTEM\CurrentControlSet\Services"
    try {
        Get-ChildItem $svcRegBase -ErrorAction SilentlyContinue | Where-Object {
            $_.PSChildName -like "*Amnezia*" -or $_.PSChildName -like "*mullvad-split-tunnel*"
        } | ForEach-Object {
            $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            $delFlag = $false
            if ($null -ne $props.DeleteFlag -and [int]$props.DeleteFlag -ne 0) {
                $delFlag = $true
            }
            [void]$regSvcList.Add([PSCustomObject]@{
                Name       = $_.PSChildName
                RegPath    = $_.PSPath
                ImagePath  = $props.ImagePath
                Start      = $props.Start
                DeleteFlag = $delFlag
            })
        }
    } catch {}
    $info.RegistryServices = $regSvcList.ToArray()

    # Проверка реестра приложения и настроек маршрутизации (без секретов)
    if (Test-Path "HKCU:\Software\AmneziaVPN.ORG\AmneziaVPN") {
        $info.RegistryAppPresent = $true
        $confPath = "HKCU:\Software\AmneziaVPN.ORG\AmneziaVPN\Conf"
        if (Test-Path $confPath) {
            try {
                $cp = Get-ItemProperty $confPath -ErrorAction SilentlyContinue
                $info.AppConf = [PSCustomObject]@{
                    RouteMode                  = $cp.routeMode
                    SitesSplitTunnelingEnabled = $cp.sitesSplitTunnelingEnabled
                    AppsRouteMode              = $cp.appsRouteMode
                    AppsSplitTunnelingEnabled  = $cp.appsSplitTunnelingEnabled
                    AppLanguage                = $cp.appLanguage
                }
            } catch {}
        }
    }

    # Поиск папок с логами (учитывая текущего пользователя и все профили в C:\Users при работе от админа)
    $logCandidates = New-Object System.Collections.ArrayList
    [void]$logCandidates.Add((Join-Path $env:APPDATA "AmneziaVPN.ORG\AmneziaVPN\log"))
    [void]$logCandidates.Add((Join-Path $env:LOCALAPPDATA "AmneziaVPN"))
    [void]$logCandidates.Add((Join-Path $env:ProgramData "AmneziaVPN\log"))
    [void]$logCandidates.Add((Join-Path $env:ProgramData "AmneziaWG\Data"))

    if (Test-Path "C:\Users") {
        Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $roamingLog = Join-Path $_.FullName "AppData\Roaming\AmneziaVPN.ORG\AmneziaVPN\log"
            $localApp = Join-Path $_.FullName "AppData\Local\AmneziaVPN"
            [void]$logCandidates.Add($roamingLog)
            [void]$logCandidates.Add($localApp)
        }
    }

    $validLogDirs = @($logCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)
    $info.LogDirectories = $validLogDirs

    $foundLogs = New-Object System.Collections.ArrayList
    $foundConfigs = New-Object System.Collections.ArrayList
    foreach ($ld in $validLogDirs) {
        Get-ChildItem -Path $ld -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Extension -in @(".log", ".txt", ".bin", ".dmp")) {
                [void]$foundLogs.Add($_)
            } elseif ($_.Extension -in @(".conf", ".json", ".ini")) {
                [void]$foundConfigs.Add($_)
            }
        }
    }

    $info.LogFiles = @($foundLogs | Sort-Object LastWriteTime -Descending)
    $info.ConfigFiles = @($foundConfigs | Sort-Object LastWriteTime -Descending)

    return $info
}

function Invoke-AmneziaLogAnalysis {
    param(
        [Parameter(Mandatory = $true)]
        $InstallInfo,
        [string[]]$AdditionalLogFiles = @(),
        [Nullable[DateTime]]$SinceUtc = $null
    )

    if ($null -eq $SinceUtc) {
        $SinceUtc = Get-LastFixTimestampUtc
    }

    $summary = [PSCustomObject]@{
        FilesAnalyzed         = @()
        LastFixUtcFilter      = if ($SinceUtc) { $SinceUtc.ToString("o") } else { $null }
        AppVersionFromLogs    = $null
        ContainersSeen        = @()
        RouteModesSeen        = @()
        EndpointIPs           = @()
        LastMTU               = $null
        KillswitchObserved    = $false
        SplitTunnelDisabled   = $null
        TeredoCaptured        = $false
        HandshakeSuccessCount = 0
        HandshakeAwaitLoops   = 0
        FreshHandshakeAwait   = 0
        ErrorLineCount        = 0
        FreshErrorLineCount   = 0
        WarningLineCount      = 0
        PatternHits           = @{}
        FreshPatternHits      = @{}
        RecentErrorLines      = @()
    }

    $patternDefs = @(
        @{ Key = "ROUTE_ERR_87";          Regex = "Failed to update route:\s*87|Adding exclusion route for\s*/999999|Failed to delete route to\s*/999999" },
        @{ Key = "ROUTE_ERR_5010";        Regex = "Failed to update route:\s*5010" },
        @{ Key = "SPLIT_TUNNEL_STOP_FAIL";Regex = "Stopping Split tunnel not successfull|WindowsSplitTunnel.*(Error|Failed)" },
        @{ Key = "SERVICE_MARKED_DELETE"; Regex = "Failed to delete the service|marked for deletion|отмечена для удаления|1072" },
        @{ Key = "SERVICE_WRONG_STATUS";  Regex = "The service is not in the right status yet" },
        @{ Key = "WINTUN_CREATE_FAIL";    Regex = "Error while creating a WinTun device|Failed to create.*Wintun|Service-specific error code 3" },
        @{ Key = "WFP_COLLISION";         Regex = "0x80320009|Amnezia-SplitTunnel-Sublayer.*exists" },
        @{ Key = "NO_DEFAULT_GATEWAY";    Regex = "No default gateway available" },
        @{ Key = "TEREDO_CAPTURED";       Regex = "Capturing route to 2001::/32" },
        @{ Key = "HANDSHAKE_TIMEOUT";     Regex = "Handshake did not complete|Retrying handshake" },
        @{ Key = "XRAY_ERROR";            Regex = "xray.*(failed|error|timeout|EOF)|context deadline exceeded" },
        @{ Key = "OPENVPN_ERROR";         Regex = "OpenVpnManagementServerError|AUTH_FAILED|TLS Error" },
        @{ Key = "DNS_ERROR";             Regex = "DnsUtilsWindows.*(Error|Failed)|Could not configure DNS" },
        @{ Key = "HEX_SLICE_ERROR";       Regex = "hex string does not fit the slice" }
    )

    $hits = @{}
    $freshHits = @{}
    foreach ($p in $patternDefs) {
        $hits[$p.Key] = 0
        $freshHits[$p.Key] = 0
    }

    $filesToRead = New-Object System.Collections.ArrayList
    foreach ($lf in $InstallInfo.LogFiles) {
        if ($lf.Extension -in @(".log", ".txt") -and $lf.Length -gt 0) {
            [void]$filesToRead.Add($lf.FullName)
        }
    }
    foreach ($af in $AdditionalLogFiles) {
        if ($af -and (Test-Path $af)) {
            [void]$filesToRead.Add($af)
        }
    }
    $uniqueFiles = @($filesToRead | Select-Object -Unique)
    $summary.FilesAnalyzed = $uniqueFiles

    $containers = New-Object System.Collections.Generic.HashSet[string]
    $routeModes = New-Object System.Collections.Generic.HashSet[string]
    $endpoints  = New-Object System.Collections.Generic.HashSet[string]
    $errLines   = New-Object System.Collections.Generic.List[string]

    foreach ($file in $uniqueFiles) {
        try {
            # Читаем файл с FileShare.ReadWrite на случай, если его держит AmneziaVPN-service
            $allLines = New-Object System.Collections.Generic.List[string]
            $fs = New-Object System.IO.FileStream($file, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            try {
                $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
                while (($l = $sr.ReadLine()) -ne $null) {
                    $allLines.Add($l)
                }
                $sr.Close()
            } finally {
                $fs.Dispose()
            }
            if ($allLines.Count -eq 0) { continue }
            $startIdx = [math]::Max(0, $allLines.Count - 5000)

            $consecutiveAwait = 0
            $maxAwaitBurst = 0
            $freshConsecutiveAwait = 0
            $freshMaxAwaitBurst = 0

            for ($idx = $startIdx; $idx -lt $allLines.Count; $idx++) {
                $line = $allLines[$idx]
                if ([string]::IsNullOrWhiteSpace($line)) { continue }

                $isFresh = $true
                if ($null -ne $SinceUtc -and ($line -match '^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\]')) {
                    try {
                        $lineTime = [DateTimeOffset]::Parse($Matches[1]).UtcDateTime
                        $isFresh = ($lineTime -gt $SinceUtc)
                    } catch {}
                }

                if ($line -match 'Started AmneziaVPN version\s+([^\r\n]+)') {
                    $summary.AppVersionFromLogs = $Matches[1].Trim()
                }
                if ($line -match 'container is\s+([a-zA-Z0-9_-]+)') {
                    [void]$containers.Add($Matches[1])
                }
                if ($line -match 'route mode is"?\s+([a-zA-Z0-9_:]+)') {
                    [void]$routeModes.Add($Matches[1])
                }
                if ($line -match 'Site split tunneling is disabled.*App split tunneling is disabled') {
                    $summary.SplitTunnelDisabled = $true
                } elseif ($line -match 'Site split tunneling is disabled') {
                    if ($null -eq $summary.SplitTunnelDisabled) { $summary.SplitTunnelDisabled = $true }
                }
                if ($line -match '(?:routes to "|Adding exclusion route for |via )(\d{1,3}(?:\.\d{1,3}){3})') {
                    $ip = $Matches[1]
                    if ($ip -ne "0.0.0.0" -and $ip -ne "127.0.0.1") {
                        [void]$endpoints.Add($ip)
                    }
                }
                if ($line -match 'MTU updated:\s*(\d+)') {
                    $summary.LastMTU = [int]$Matches[1]
                }
                if ($line -match 'Enabling Killswitch|Killswitch on!') {
                    $summary.KillswitchObserved = $true
                }
                if ($line -match 'Handshake completed with|Received handshake response') {
                    $summary.HandshakeSuccessCount++
                    $consecutiveAwait = 0
                    $freshConsecutiveAwait = 0
                }
                if ($line -match 'Checking for handshake\.\.\.|Sending handshake initiation') {
                    $consecutiveAwait++
                    if ($consecutiveAwait -gt $maxAwaitBurst) { $maxAwaitBurst = $consecutiveAwait }
                    if ($isFresh) {
                        $freshConsecutiveAwait++
                        if ($freshConsecutiveAwait -gt $freshMaxAwaitBurst) { $freshMaxAwaitBurst = $freshConsecutiveAwait }
                    }
                }
                if ($line -match '\[ERROR\]') {
                    $summary.ErrorLineCount++
                    if ($isFresh) { $summary.FreshErrorLineCount++ }
                    if ($errLines.Count -lt 100) {
                        $errLines.Add("$([System.IO.Path]::GetFileName($file)): $line")
                    }
                }
                if ($line -match '\[WARNING\]') {
                    $summary.WarningLineCount++
                }

                foreach ($p in $patternDefs) {
                    if ($line -match $p.Regex) {
                        $hits[$p.Key] = $hits[$p.Key] + 1
                        if ($isFresh) {
                            $freshHits[$p.Key] = $freshHits[$p.Key] + 1
                        }
                    }
                }
            }

            if ($maxAwaitBurst -ge 15) {
                $summary.HandshakeAwaitLoops++
            }
            if ($freshMaxAwaitBurst -ge 15) {
                $summary.FreshHandshakeAwait++
            }
        } catch {
            Write-FixLog -Level "WARN" -Message "Ошибка чтения лога ${file}: $($_.Exception.Message)" -Silent
        }
    }

    if ($hits["TEREDO_CAPTURED"] -gt 0) { $summary.TeredoCaptured = $true }
    $summary.ContainersSeen   = @($containers)
    $summary.RouteModesSeen   = @($routeModes)
    $summary.EndpointIPs      = @($endpoints)
    $summary.PatternHits      = $hits
    $summary.FreshPatternHits = $freshHits
    $summary.RecentErrorLines = @($errLines | Select-Object -Unique | Select-Object -Last 25)

    return $summary
}
