#Requires -Version 5.1
<#
.SYNOPSIS
    Комплексный сканер AmneziaVPN, сети, потерь пакетов, скорости, DNS, MTU, WFP и конфликтов.
#>

function Test-PingTarget {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Target,
        [int]$Count = 6,
        [int]$TimeoutMs = 1000
    )

    $result = [PSCustomObject]@{
        Target      = $Target
        Sent        = $Count
        Received    = 0
        LossPercent = 100
        MinMs       = $null
        AvgMs       = $null
        MaxMs       = $null
        JitterMs    = $null
        Reachable   = $false
        RawOutput   = ""
    }

    $latencies = New-Object System.Collections.ArrayList
    $pingSender = New-Object System.Net.NetworkInformation.Ping

    try {
        $buffer = [System.Text.Encoding]::ASCII.GetBytes("amneziafix-ping-test-payload-32b")
        $opts = New-Object System.Net.NetworkInformation.PingOptions
        $opts.DontFragment = $false

        for ($i = 0; $i -lt $Count; $i++) {
            try {
                $reply = $pingSender.Send($Target, $TimeoutMs, $buffer, $opts)
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $result.Received++
                    [void]$latencies.Add([double]$reply.RoundtripTime)
                }
            } catch {
                # Таймаут или ошибка сокета (например, WFP block)
            }
            if ($i -lt ($Count - 1)) { Start-Sleep -Milliseconds 120 }
        }
    } finally {
        $pingSender.Dispose()
    }

    if ($result.Sent -gt 0) {
        $result.LossPercent = [math]::Round((($result.Sent - $result.Received) / $result.Sent) * 100, 1)
    }

    if ($latencies.Count -gt 0) {
        $result.Reachable = $true
        $stats = $latencies | Measure-Object -Minimum -Maximum -Average
        $result.MinMs = [math]::Round($stats.Minimum, 1)
        $result.MaxMs = [math]::Round($stats.Maximum, 1)
        $result.AvgMs = [math]::Round($stats.Average, 1)
        $result.JitterMs = [math]::Round(($stats.Maximum - $stats.Minimum), 1)
    }

    return $result
}

function Test-PathMTU {
    param(
        [string]$Target = "1.1.1.1"
    )

    # Полезная нагрузка ICMP + 28 байт заголовка (IP 20 + ICMP 8) = MTU
    $payloadSizes = @(1472, 1440, 1392, 1360, 1320, 1280, 1252, 1200)
    $maxWorkingPayload = $null
    $details = New-Object System.Collections.ArrayList

    $pingSender = New-Object System.Net.NetworkInformation.Ping
    try {
        $opts = New-Object System.Net.NetworkInformation.PingOptions
        $opts.DontFragment = $true

        foreach ($size in $payloadSizes) {
            $buf = New-Object byte[] $size
            $ok = $false
            $statusStr = "Error"
            try {
                $reply = $pingSender.Send($Target, 1200, $buf, $opts)
                $statusStr = $reply.Status.ToString()
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $ok = $true
                }
            } catch {
                $statusStr = $_.Exception.Message
            }

            [void]$details.Add([PSCustomObject]@{
                PayloadBytes = $size
                MtuBytes     = ($size + 28)
                Success      = $ok
                Status       = $statusStr
            })

            if ($ok -and $null -eq $maxWorkingPayload) {
                $maxWorkingPayload = $size
                break
            }
        }
    } finally {
        $pingSender.Dispose()
    }

    return [PSCustomObject]@{
        Target         = $Target
        MaxPayload     = $maxWorkingPayload
        EffectiveMTU   = if ($null -ne $maxWorkingPayload) { $maxWorkingPayload + 28 } else { $null }
        Probes         = $details.ToArray()
    }
}

function Test-DnsHealth {
    $res = [PSCustomObject]@{
        SystemDnsWorks = $false
        SystemDnsMs    = $null
        DirectDnsWorks = $false
        DirectDnsMs    = $null
        TestDomain     = "cloudflare.com"
        ResolvedIPs    = @()
        Error          = $null
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($res.TestDomain)
        $sw.Stop()
        if ($addrs -and $addrs.Count -gt 0) {
            $res.SystemDnsWorks = $true
            $res.SystemDnsMs = $sw.ElapsedMilliseconds
            $res.ResolvedIPs = @($addrs | ForEach-Object { $_.IPAddressToString })
        }
    } catch {
        $sw.Stop()
        $res.Error = $_.Exception.Message
    }

    # Проверка прямого DNS-запроса к 1.1.1.1 через nslookup (с таймаутом 4 сек)
    $sw2 = [System.Diagnostics.Stopwatch]::StartNew()
    $nsOut = Invoke-ExternalCommand -FilePath "nslookup.exe" -Arguments "cloudflare.com 1.1.1.1" -TimeoutMs 4500
    $sw2.Stop()
    if (-not $nsOut.TimedOut -and $nsOut.ExitCode -eq 0 -and ($nsOut.StdOut -match "\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")) {
        $res.DirectDnsWorks = $true
        $res.DirectDnsMs = $sw2.ElapsedMilliseconds
    }

    return $res
}

function Test-InternetSpeedAndHttp {
    $res = [PSCustomObject]@{
        HttpReachable    = $false
        StatusCode       = $null
        EndpointUsed     = $null
        SpeedMbps        = $null
        BytesDownloaded  = 0
        DurationMs       = $null
        ServerDateUtc    = $null
        ClockSkewSeconds = $null
        PublicIP         = $null
        PublicOrg        = $null
        Error            = $null
    }

    # Узнаем внешний IP и проверяем смещение часов по HTTP Date
    $ipEndpoints = @("https://ipinfo.io/json", "https://api.ipify.org?format=json")
    foreach ($ep in $ipEndpoints) {
        try {
            $req = [System.Net.HttpWebRequest]::Create($ep)
            $req.Timeout = 4500
            $req.ReadWriteTimeout = 4500
            $req.UserAgent = "AmneziaFix/1.0"
            $resp = $req.GetResponse()
            try {
                $res.HttpReachable = $true
                $res.StatusCode = [int]$resp.StatusCode
                $dateHeader = $resp.Headers["Date"]
                if ($dateHeader) {
                    $dt = [DateTimeOffset]::Parse($dateHeader).UtcDateTime
                    $res.ServerDateUtc = $dt
                    $res.ClockSkewSeconds = [math]::Round([math]::Abs(([DateTime]::UtcNow - $dt).TotalSeconds), 1)
                }
                $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
                $body = $sr.ReadToEnd()
                $sr.Close()
                $json = $body | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($json.ip) { $res.PublicIP = $json.ip }
                if ($json.org) { $res.PublicOrg = "$($json.country) / $($json.org)" }
                break
            } finally {
                $resp.Close()
            }
        } catch {
            $res.Error = $_.Exception.Message
        }
    }

    # Мини-спидтест (2 МБ с Cloudflare, затем fallback 1 МБ)
    $speedUrls = @(
        "https://speed.cloudflare.com/__down?bytes=2000000",
        "https://proof.ovh.net/files/1Mb.dat"
    )

    foreach ($url in $speedUrls) {
        try {
            $req = [System.Net.HttpWebRequest]::Create($url)
            $req.Timeout = 7000
            $req.ReadWriteTimeout = 7000
            $req.UserAgent = "AmneziaFix/1.0"

            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $resp = $req.GetResponse()
            $totalBytes = 0
            try {
                $stream = $resp.GetResponseStream()
                $buf = New-Object byte[] 32768
                while (($read = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
                    $totalBytes += $read
                    if ($sw.ElapsedMilliseconds -gt 9000) { break }
                }
                $sw.Stop()
                $res.HttpReachable = $true
                $res.EndpointUsed = $url
                $res.BytesDownloaded = $totalBytes
                $res.DurationMs = $sw.ElapsedMilliseconds
                if ($sw.Elapsed.TotalSeconds -gt 0.05 -and $totalBytes -gt 0) {
                    $mbps = ($totalBytes * 8.0) / ($sw.Elapsed.TotalSeconds * 1000000.0)
                    $res.SpeedMbps = [math]::Round($mbps, 2)
                }
                break
            } finally {
                $resp.Close()
            }
        } catch {
            if (-not $res.Error) { $res.Error = $_.Exception.Message }
        }
    }

    return $res
}

function Invoke-AmneziaScan {
    param(
        [string[]]$AdditionalLogFiles = @(),
        [switch]$SkipSpeedTest
    )

    $script:ScanFindings = New-Object System.Collections.ArrayList
    Write-FixLog -Level "HEAD" -Message "ЗАПУСК ДИАГНОСТИКИ (СКАН)"

    # 1. Поиск AmneziaVPN
    Write-FixLog -Level "INFO" -Message "Поиск установленного AmneziaVPN / AmneziaWG, служб и логов..."
    $installInfo = Get-AmneziaInstallationInfo

    if ($installInfo.IsInstalled) {
        $verTxt = if ($installInfo.Version) { $installInfo.Version } else { "неизвестна" }
        Write-FixLog -Level "OK" -Message "Amnezia обнаружен (версия: $verTxt). Пути: $($installInfo.InstallPaths -join '; ')"
    } else {
        Write-FixLog -Level "WARN" -Message "Установка AmneziaVPN/AmneziaWG в стандартных путях и реестре не найдена."
        Add-ScanFinding -Id "AMNEZIA_NOT_FOUND" -Category "Installation" -Severity "Warning" `
            -Title "AmneziaVPN не обнаружен на этом ПК" `
            -Details "Проверены Program Files, LocalAppData и реестр Uninstall."
    }

    # Проверка Zone.Identifier у бинарников (особенно wintun.dll)
    $blockedBins = @($installInfo.Binaries | Where-Object { $_.HasZoneIdentifier })
    if ($blockedBins.Count -gt 0) {
        $names = ($blockedBins | ForEach-Object { $_.Name }) -join ", "
        Write-FixLog -Level "WARN" -Message "Файлы помечены меткой безопасности (Zone.Identifier): $names"
        Add-ScanFinding -Id "BLOCKED_BINARIES_ZONE" -Category "Installation" -Severity "Warning" `
            -Title "Файлы Amnezia заблокированы меткой Zone.Identifier ($names)" `
            -Details ($blockedBins | ForEach-Object { $_.Path } | Out-String) `
            -FixId "FIX_UNBLOCK_BINARIES" -AutoFixable $true
    }

    # Проверка служб Amnezia
    foreach ($svc in $installInfo.Services) {
        Write-FixLog -Level "DETAIL" -Message "Служба: $($svc.Name) | Статус: $($svc.Status) | Запуск: $($svc.StartType)"
        if ($svc.Name -eq "AmneziaVPN-service" -and $svc.Status -ne "Running") {
            Add-ScanFinding -Id "AMNEZIA_SVC_NOT_RUNNING" -Category "Service" -Severity "Critical" `
                -Title "Служба AmneziaVPN-service не запущена (статус: $($svc.Status))" `
                -Details "Без AmneziaVPN-service клиент не сможет поднять туннель и настроить маршруты." `
                -FixId "FIX_AMNEZIA_SERVICES" -AutoFixable $true
        }
        if ($svc.Status -in @("StopPending", "StartPending")) {
            Add-ScanFinding -Id "AMNEZIA_SVC_STUCK" -Category "Service" -Severity "Critical" `
                -Title "Служба $($svc.Name) зависла в состоянии $($svc.Status)" `
                -FixId "FIX_AMNEZIA_SERVICES" -AutoFixable $true
        }
    }

    # Проверка DeleteFlag (Error 1072 - отмечена для удаления)
    $markedDelete = @($installInfo.RegistryServices | Where-Object { $_.DeleteFlag })
    if ($markedDelete.Count -gt 0) {
        $names = ($markedDelete | ForEach-Object { $_.Name }) -join ", "
        Write-FixLog -Level "ERR" -Message "Обнаружены службы с DeleteFlag (Error 1072 - отмечены для удаления): $names"
        Add-ScanFinding -Id "SVC_MARKED_FOR_DELETE" -Category "Service" -Severity "Critical" `
            -Title "Служба зависла в статусе 'Отмечена для удаления' (Error 1072): $names" `
            -Details "Windows блокирует пересоздание службы туннеля из-за открытых дескрипторов или сбоя деинсталляции." `
            -FixId "FIX_AMNEZIA_SERVICES" -AutoFixable $true
    }

    # 2. Анализ локальных логов AmneziaVPN
    Write-FixLog -Level "INFO" -Message "Анализ локальных логов AmneziaVPN (найдено файлов: $($installInfo.LogFiles.Count))..."
    $logSummary = Invoke-AmneziaLogAnalysis -InstallInfo $installInfo -AdditionalLogFiles $AdditionalLogFiles

    if ($logSummary.FilesAnalyzed.Count -gt 0) {
        $freshInfo = if ($logSummary.LastFixUtcFilter) { " (новых после последнего фикса: $($logSummary.FreshErrorLineCount))" } else { "" }
        Write-FixLog -Level "OK" -Message "Проанализировано логов: $($logSummary.FilesAnalyzed.Count). Ошибок [ERROR]: $($logSummary.ErrorLineCount)$freshInfo, предупреждений: $($logSummary.WarningLineCount)"
        if ($logSummary.ContainersSeen.Count -gt 0) {
            Write-FixLog -Level "DETAIL" -Message "Протокол/контейнер: $($logSummary.ContainersSeen -join ', ') | Endpoint: $($logSummary.EndpointIPs -join ', ') | MTU: $($logSummary.LastMTU)"
        }
    } else {
        Write-FixLog -Level "WARN" -Message "Текстовые логи AmneziaVPN не найдены (возможно, логирование отключено в настройках приложения)."
    }

    if ($installInfo.AppConf -and $installInfo.AppConf.RouteMode -eq 1 -and $installInfo.AppConf.SitesSplitTunnelingEnabled -eq "false") {
        Write-FixLog -Level "DETAIL" -Message "Реестр Conf: routeMode=1 (VpnOnlyForwardSites) при выключенном sitesSplitTunnelingEnabled (типичная причина Error 87 '/999999')."
    }

    $hits = $logSummary.FreshPatternHits
    $allHits = $logSummary.PatternHits
    if ($logSummary.LastFixUtcFilter -and $logSummary.ErrorLineCount -gt 0 -and $logSummary.FreshErrorLineCount -eq 0) {
        Write-FixLog -Level "INFO" -Message "Все ошибки в логах AmneziaVPN относятся ко времени ДО последнего фикса — повторно не применяются."
    }

    if ($hits["ROUTE_ERR_87"] -gt 0) {
        Write-FixLog -Level "WARN" -Message "В логах найдена ошибка маршрутизации WindowsRouteMonitor (Error 87 / '/999999') x$($hits['ROUTE_ERR_87'])"
        Add-ScanFinding -Id "LOG_ROUTE_87" -Category "Logs/Routing" -Severity "Warning" `
            -Title "Ошибка таблицы маршрутов Error 87 / '/999999' в логах Amnezia" `
            -Details "Возникает при пустом адресе исключения или конфликте шлюза по умолчанию." `
            -FixId "FIX_ROUTES_AND_NIC" -AutoFixable $true
    }
    if ($hits["ROUTE_ERR_5010"] -gt 0) {
        Write-FixLog -Level "WARN" -Message "В логах найдена ошибка маршрутизации Error 5010 (маршрут уже существует) x$($hits['ROUTE_ERR_5010'])"
        Add-ScanFinding -Id "LOG_ROUTE_5010" -Category "Logs/Routing" -Severity "Warning" `
            -Title "Конфликт существующих маршрутов (Error 5010) в логах Amnezia" `
            -Details "Дублирующиеся или зависшие маршруты на интерфейсах." `
            -FixId "FIX_ROUTES_AND_NIC" -AutoFixable $true
    }
    if ($hits["SPLIT_TUNNEL_STOP_FAIL"] -gt 0) {
        Write-FixLog -Level "ERR" -Message "В логах ошибка драйвера Split Tunnel ('Stopping Split tunnel not successfull') x$($hits['SPLIT_TUNNEL_STOP_FAIL'])"
        Add-ScanFinding -Id "LOG_SPLIT_TUNNEL_FAIL" -Category "Logs/Driver" -Severity "Critical" `
            -Title "Сбой остановки драйвера Split Tunnel (AmneziaVPNSplitTunnel)" `
            -Details "Даже при выключенном раздельном туннелировании драйвер может залипать и вызывать утечку/сбой соединений." `
            -FixId "FIX_AMNEZIA_SERVICES" -AutoFixable $true
    }
    if ($hits["SERVICE_MARKED_DELETE"] -gt 0) {
        Write-FixLog -Level "ERR" -Message "В логах ошибка удаления службы туннеля (Error 1072 / marked for deletion) x$($hits['SERVICE_MARKED_DELETE'])"
        Add-ScanFinding -Id "LOG_SVC_DELETE_1072" -Category "Logs/Service" -Severity "Critical" `
            -Title "В логах Amnezia сбой пересоздания службы туннеля (отмечена для удаления)" `
            -FixId "FIX_AMNEZIA_SERVICES" -AutoFixable $true
    }
    if ($hits["WINTUN_CREATE_FAIL"] -gt 0) {
        Write-FixLog -Level "ERR" -Message "В логах ошибка создания адаптера WinTun x$($hits['WINTUN_CREATE_FAIL'])"
        Add-ScanFinding -Id "LOG_WINTUN_FAIL" -Category "Logs/Driver" -Severity "Critical" `
            -Title "Сбой создания виртуального адаптера WinTun" `
            -FixId "FIX_WINTUN_ADAPTERS" -AutoFixable $true
    }
    if ($hits["WFP_COLLISION"] -gt 0) {
        Write-FixLog -Level "ERR" -Message "В логах коллизия WFP Sublayer (0x80320009) x$($hits['WFP_COLLISION'])"
        Add-ScanFinding -Id "LOG_WFP_COLLISION" -Category "Logs/WFP" -Severity "Critical" `
            -Title "Конфликт подслоёв WFP (0x80320009)" `
            -FixId "FIX_WFP_AND_BFE" -AutoFixable $true
    }
    if ($hits["TEREDO_CAPTURED"] -gt 0) {
        Write-FixLog -Level "WARN" -Message "В логах обнаружен захват туннельного интерфейса Teredo (2001::/32) x$($hits['TEREDO_CAPTURED'])"
        Add-ScanFinding -Id "LOG_TEREDO_CAPTURED" -Category "Logs/IPv6" -Severity "Warning" `
            -Title "Туннель Teredo (2001::/32) вмешивается в маршрутизацию IPv6 AmneziaVPN" `
            -FixId "FIX_DISABLE_TUNNEL_TRANSITIONS" -AutoFixable $true
    }
    if ($hits["HANDSHAKE_TIMEOUT"] -gt 0 -or $logSummary.FreshHandshakeAwait -gt 0) {
        Write-FixLog -Level "WARN" -Message "В логах обнаружены таймауты/зависания handshake (таймауты: $($hits['HANDSHAKE_TIMEOUT']), циклы ожидания: $($logSummary.FreshHandshakeAwait))"
        Add-ScanFinding -Id "LOG_HANDSHAKE_TIMEOUT" -Category "Logs/Protocol" -Severity "Warning" `
            -Title "Таймауты рукопожатия (Handshake) с VPN-сервером" `
            -Details "Возможные причины: DPI-блокировка ISP, конфликт с GoodbyeDPI/Zapret, сбитое время ПК, неверный MTU или недоступность VPS."
    }
    if ($hits["XRAY_ERROR"] -gt 0) {
        Write-FixLog -Level "WARN" -Message "В логах найдены ошибки Xray (timeout/EOF) x$($hits['XRAY_ERROR'])"
        Add-ScanFinding -Id "LOG_XRAY_ERROR" -Category "Logs/Protocol" -Severity "Warning" `
            -Title "Ошибки Xray/VLESS в логах (timeout/EOF)"
    }
    if ($hits["OPENVPN_ERROR"] -gt 0) {
        Write-FixLog -Level "WARN" -Message "В логах найдены ошибки OpenVPN/Cloak x$($hits['OPENVPN_ERROR'])"
        Add-ScanFinding -Id "LOG_OPENVPN_ERROR" -Category "Logs/Protocol" -Severity "Warning" `
            -Title "Ошибки OpenVPN / Management Server в логах"
    }

    # 3. Состояние сетевых адаптеров, VPN-подключения и конфликты
    Write-FixLog -Level "INFO" -Message "Проверка сетевых адаптеров, маршрутов и текущего состояния VPN..."
    $allAdapters = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)
    $activeAdapters = @($allAdapters | Where-Object { $_.Status -eq "Up" })
    $amneziaAdapters = @($allAdapters | Where-Object {
        $_.Name -like "*Amnezia*" -or $_.InterfaceDescription -like "*Amnezia*" -or $_.InterfaceDescription -like "*Wintun*"
    })

    $vpnConnected = $false
    $vpnType = "Не подключен"
    $vpnAdapterActive = $amneziaAdapters | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1

    $routesV4 = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $defaultRoutes = @($routesV4 | Where-Object { $_.DestinationPrefix -eq "0.0.0.0/0" })
    $splitCaptureRoutes = @($routesV4 | Where-Object { $_.DestinationPrefix -in @("0.0.0.0/1", "128.0.0.0/1") })

    if ($vpnAdapterActive) {
        $vpnConnected = $true
        $protoHint = if ($logSummary.ContainersSeen.Count -gt 0) { $logSummary.ContainersSeen[-1] } else { "WireGuard/AmneziaWG/TUN" }
        if ($splitCaptureRoutes.Count -gt 0 -or ($defaultRoutes | Where-Object { $_.InterfaceIndex -eq $vpnAdapterActive.ifIndex })) {
            $vpnType = "Подключен ($($vpnAdapterActive.Name), полный туннель / $protoHint)"
        } else {
            $vpnType = "Подключен ($($vpnAdapterActive.Name), Split-Tunnel / $protoHint)"
        }
        Write-FixLog -Level "OK" -Message "VPN-подключение активно: $vpnType"
    } elseif ($installInfo.RunningProcesses | Where-Object { $_.ProcessName -match "xray|openvpn|tun2socks" }) {
        $vpnConnected = $true
        $vpnType = "Активен прокси/туннель процесс (xray/openvpn/tun2socks)"
        Write-FixLog -Level "OK" -Message "VPN-подключение: $vpnType"
    } else {
        Write-FixLog -Level "INFO" -Message "VPN сейчас отключен (активный адаптер Amnezia/Wintun не обнаружен)."
    }

    # Проверка "призрачных" (ghost/error) Wintun устройств в PnP
    $pnpNet = @(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue)
    $brokenWintun = @($pnpNet | Where-Object {
        ($_.FriendlyName -like "*Wintun*" -or $_.FriendlyName -like "*Amnezia*") -and
        ($_.Status -ne "OK" -or ($_.Present -eq $false))
    })
    if ($brokenWintun.Count -gt 0) {
        Write-FixLog -Level "WARN" -Message "Найдены сбойные/призрачные устройства WinTun ($($brokenWintun.Count) шт.)"
        Add-ScanFinding -Id "GHOST_WINTUN_DEVICES" -Category "Adapters" -Severity "Warning" `
            -Title "Обнаружены зависшие/сбойные устройства WinTun ($($brokenWintun.Count) шт.)" `
            -Details ($brokenWintun | ForEach-Object { "$($_.FriendlyName) [$($_.Status) / Present=$($_.Present)] $($_.InstanceId)" } | Out-String) `
            -FixId "FIX_WINTUN_ADAPTERS" -AutoFixable $true
    }

    # Проверка сиротских маршрутов 0.0.0.0/1 или 128.0.0.0/1 когда VPN выключен
    if (-not $vpnConnected -and $splitCaptureRoutes.Count -gt 0) {
        Write-FixLog -Level "ERR" -Message "Найдены зависшие маршруты перехвата трафика (0.0.0.0/1 или 128.0.0.0/1) при выключенном VPN!"
        Add-ScanFinding -Id "STALE_VPN_ROUTES" -Category "Routing" -Severity "Critical" `
            -Title "Зависшие маршруты VPN (0.0.0.0/1, 128.0.0.0/1) при отключенном AmneziaVPN" `
            -FixId "FIX_ROUTES_AND_NIC" -AutoFixable $true
    }

    # Проверка Multi-NIC (несколько шлюзов по умолчанию, баг #3534)
    $uniqueGwIfs = @($defaultRoutes | Select-Object -ExpandProperty InterfaceIndex -Unique)
    if (-not $vpnConnected -and $uniqueGwIfs.Count -gt 1) {
        $ifNames = ($uniqueGwIfs | ForEach-Object {
            $idx = $_
            $ad = $allAdapters | Where-Object { $_.ifIndex -eq $idx } | Select-Object -First 1
            if ($ad) { "$($ad.Name) (ifIndex=$idx)" } else { "ifIndex=$idx" }
        }) -join ", "
        Write-FixLog -Level "WARN" -Message "Обнаружено несколько адаптеров со шлюзом по умолчанию: $ifNames"
        Add-ScanFinding -Id "MULTI_NIC_GATEWAY" -Category "Routing" -Severity "Warning" `
            -Title "Несколько активных шлюзов по умолчанию ($ifNames)" `
            -Details "WindowsRouteMonitor может выбрать нерабочий вторичный интерфейс для маршрута к VPN-серверу (GitHub issue #3534)." `
            -FixId "FIX_ROUTES_AND_NIC" -AutoFixable $true
    }

    # 4. Проверка Teredo / 6to4 / ISATAP
    $teredoState = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface teredo show state" -TimeoutMs 4000).StdOut
    $teredoActive = ($teredoState -match "Type\s*:\s*(?!disabled)" -or $teredoState -match "Тип\s*:\s*(?!disabled|отключен)")
    $teredoAdapter = $allAdapters | Where-Object { $_.InterfaceDescription -like "*Teredo*" -and $_.Status -eq "Up" }
    if ($teredoActive -or $teredoAdapter) {
        Write-FixLog -Level "WARN" -Message "Адаптер/туннель Teredo активен — может ломать IPv6 маршрутизацию AmneziaVPN."
        Add-ScanFinding -Id "TEREDO_ENABLED" -Category "IPv6" -Severity "Warning" `
            -Title "Активен туннель Teredo (может вызывать утечки и ошибки маршрутизации)" `
            -FixId "FIX_DISABLE_TUNNEL_TRANSITIONS" -AutoFixable $true
    }

    # 5. Проверка системных служб Windows (BFE, Firewall, DNS, DHCP)
    $coreSvcs = @("BFE", "mpssvc", "Dnscache", "Dhcp")
    foreach ($cs in $coreSvcs) {
        $sObj = Get-Service -Name $cs -ErrorAction SilentlyContinue
        if (-not $sObj -or $sObj.Status -ne "Running") {
            $st = if ($sObj) { $sObj.Status } else { "Не найдена" }
            Write-FixLog -Level "ERR" -Message "Критическая служба Windows $cs не запущена ($st)!"
            Add-ScanFinding -Id "CORE_SVC_$cs" -Category "WindowsServices" -Severity "Critical" `
                -Title "Служба Windows '$cs' не запущена ($st)" `
                -Details "Без BFE/mpssvc/Dnscache/Dhcp не работает WFP Killswitch и сеть." `
                -FixId "FIX_WFP_AND_BFE" -AutoFixable $true
        }
    }

    # 6. Проверка реальных зависших WFP-фильтров KillSwitch/SplitTunnel (не путать с обычными правилами Windows Firewall для .exe!)
    $wfpAmneziaCount = 0
    $wfpBlockInternetCount = 0
    $wfpXmlPath = Join-Path $script:SessionWorkDir "wfp_scan_filters.xml"
    $wfpCmd = Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "wfp show filters file=`"$wfpXmlPath`"" -TimeoutMs 8000
    if ($wfpCmd.ExitCode -eq 0 -and (Test-Path $wfpXmlPath)) {
        try {
            $wfpRaw = Get-Content -Path $wfpXmlPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
            if ($wfpRaw) {
                $wfpBlockInternetCount = ([regex]::Matches($wfpRaw, "Block Internet|Block all DNS", "IgnoreCase")).Count
                $wfpAmneziaCount = ([regex]::Matches($wfpRaw, "Allow usage of VPN Adapter|Allow Ecxlude route|Allow Exclude route|Allow DNS-Server|Amnezia-SplitTunnel-Sublayer|AmneziaVPN WindowsFirewall", "IgnoreCase")).Count
            }
        } catch {}
        Remove-Item -Path $wfpXmlPath -Force -ErrorAction SilentlyContinue
    }
    if (-not $vpnConnected -and $wfpBlockInternetCount -gt 0) {
        Write-FixLog -Level "ERR" -Message "ОБНАРУЖЕНО ЗАЛИПАНИЕ KILLSWITCH! В WFP остались блокирующие фильтры ($wfpBlockInternetCount совпадений) при выключенном VPN!"
        Add-ScanFinding -Id "STALE_WFP_KILLSWITCH" -Category "WFP/Firewall" -Severity "Critical" `
            -Title "Залипшие фильтры KillSwitch в WFP блокируют интернет при выключенном VPN" `
            -FixId "FIX_WFP_AND_BFE" -AutoFixable $true
    } elseif (-not $vpnConnected -and $wfpAmneziaCount -gt 0) {
        Write-FixLog -Level "WARN" -Message "В WFP присутствуют остаточные фильтры/подслои туннеля Amnezia ($wfpAmneziaCount совпадений) при выключенном VPN."
        Add-ScanFinding -Id "STALE_WFP_AMNEZIA" -Category "WFP/Firewall" -Severity "Warning" `
            -Title "Остаточные фильтры туннеля Amnezia в Windows Filtering Platform ($wfpAmneziaCount)" `
            -FixId "FIX_WFP_AND_BFE" -AutoFixable $true
    }

    # 7. Проверка конфликтующих DPI-обходов / других VPN / WinDivert / Прокси
    $conflictProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessName -match "goodbyedpi|winws|zapret|warp-svc|Cloudflare WARP|mullvad|openvpn|wireguard|nekobox|v2rayN|hiddify"
    })
    $conflictDrivers = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -match "WinDivert|GoodbyeDPI|zapret|CloudflareWARP|MullvadVPN") -and $_.Status -eq "Running"
    })
    if ($conflictProcs.Count -gt 0 -or $conflictDrivers.Count -gt 0) {
        $pNames = ($conflictProcs | ForEach-Object { $_.ProcessName }) -join ", "
        $dNames = ($conflictDrivers | ForEach-Object { $_.Name }) -join ", "
        Write-FixLog -Level "WARN" -Message "Обнаружены конфликтующие DPI/VPN компоненты. Процессы: [$pNames] | Драйверы/службы: [$dNames]"
        Add-ScanFinding -Id "CONFLICTING_VPN_OR_DPI" -Category "Conflicts" -Severity "Warning" `
            -Title "Обнаружены конфликтующие средства (GoodbyeDPI / Zapret / WinDivert / другой VPN)" `
            -Details "Процессы: $pNames | Службы: $dNames. Они перехватывают пакеты/WFP и ломают AmneziaVPN." `
            -FixId "FIX_STOP_CONFLICTS" -AutoFixable $true
    }

    # Проверка системного/WinHTTP прокси
    $inetSettings = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    $winhttpProxy = (Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "winhttp show proxy" -TimeoutMs 4000).StdOut
    if ($inetSettings.ProxyEnable -eq 1 -and $inetSettings.ProxyServer -match "127\.0\.0\.1|localhost") {
        Write-FixLog -Level "WARN" -Message "Включен локальный системный прокси: $($inetSettings.ProxyServer)"
        # Проверим слушает ли порт
        if ($inetSettings.ProxyServer -match ":(\d+)") {
            $port = [int]$Matches[1]
            $listening = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
            if (-not $listening) {
                Add-ScanFinding -Id "DEAD_LOCAL_PROXY" -Category "Proxy" -Severity "Critical" `
                    -Title "Системный прокси указывает на мёртвый локальный порт ($($inetSettings.ProxyServer))" `
                    -FixId "FIX_DEAD_PROXY" -AutoFixable $true
            }
        }
    }

    # Проверка DNS серверов на адаптерах (залипший 127.0.0.1 или пустой)
    $dnsAddrs = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $badLocalDns = @($dnsAddrs | Where-Object {
        $_.ServerAddresses -contains "127.0.0.1" -and $_.InterfaceAlias -notlike "*Loopback*"
    })
    if (-not $vpnConnected -and $badLocalDns.Count -gt 0) {
        $ifAliases = ($badLocalDns | ForEach-Object { $_.InterfaceAlias }) -join ", "
        Write-FixLog -Level "WARN" -Message "На физических интерфейсах прописан локальный DNS 127.0.0.1: $ifAliases"
        Add-ScanFinding -Id "STALE_LOOPBACK_DNS" -Category "DNS" -Severity "Warning" `
            -Title "На адаптере прописан DNS 127.0.0.1 при выключенном VPN ($ifAliases)" `
            -FixId "FIX_DNS" -AutoFixable $true
    }

    # 8. Проверка качества сети: пинг, потери пакетов, таймауты, DNS, MTU, скорость
    Write-FixLog -Level "INFO" -Message "Тестирование сети: пинг шлюза, 1.1.1.1, 8.8.8.8, потери пакетов и таймауты..."

    $pingCloudflare = Test-PingTarget -Target "1.1.1.1" -Count 6 -TimeoutMs 1000
    $pingGoogle     = Test-PingTarget -Target "8.8.8.8" -Count 6 -TimeoutMs 1000

    $primaryGw = $defaultRoutes | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop
    $gwPing = $null
    if ($primaryGw -and $primaryGw -ne "0.0.0.0") {
        $gwPing = Test-PingTarget -Target $primaryGw -Count 5 -TimeoutMs 1000
        $gwBlockedByKillswitch = ($vpnConnected -and $pingCloudflare.Reachable -and (-not $gwPing.Reachable))
        if ($gwBlockedByKillswitch) {
            Write-FixLog -Level "INFO" -Message "Шлюз ($primaryGw): ICMP недоступен (ожидаемо при активном KillSwitch), но туннель работает."
        } else {
            Write-FixLog -Level $(if ($gwPing.Reachable) { "OK" } else { "ERR" }) `
                -Message "Шлюз ($primaryGw): потери=$($gwPing.LossPercent)%, задержка avg=$($gwPing.AvgMs)мс (min=$($gwPing.MinMs)/max=$($gwPing.MaxMs))"
            if ($gwPing.LossPercent -ge 20) {
                Add-ScanFinding -Id "GATEWAY_PACKET_LOSS" -Category "Network" -Severity "Critical" `
                    -Title "Высокая потеря пакетов до локального шлюза ($primaryGw): $($gwPing.LossPercent)%"
            }
        }
    }

    Write-FixLog -Level $(if ($pingCloudflare.Reachable -and $pingCloudflare.LossPercent -lt 20) { "OK" } else { "ERR" }) `
        -Message "Пинг 1.1.1.1: потери=$($pingCloudflare.LossPercent)%, avg=$($pingCloudflare.AvgMs)мс, jitter=$($pingCloudflare.JitterMs)мс"
    Write-FixLog -Level $(if ($pingGoogle.Reachable -and $pingGoogle.LossPercent -lt 20) { "OK" } else { "ERR" }) `
        -Message "Пинг 8.8.8.8: потери=$($pingGoogle.LossPercent)%, avg=$($pingGoogle.AvgMs)мс, jitter=$($pingGoogle.JitterMs)мс"

    if (-not $pingCloudflare.Reachable -and -not $pingGoogle.Reachable) {
        Add-ScanFinding -Id "NO_RAW_INTERNET_PING" -Category "Network" -Severity "Critical" `
            -Title "Нет связи по IP (1.1.1.1 и 8.8.8.8 не отвечают - 100% потерь/таймаут)" `
            -FixId "FIX_NETWORK_STACK" -AutoFixable $true
    } elseif ($pingCloudflare.LossPercent -ge 20 -or $pingGoogle.LossPercent -ge 20) {
        Add-ScanFinding -Id "HIGH_PACKET_LOSS" -Category "Network" -Severity "Warning" `
            -Title "Потери пакетов/таймауты в интернете (1.1.1.1: $($pingCloudflare.LossPercent)%, 8.8.8.8: $($pingGoogle.LossPercent)%)"
    }

    # Пинг последнего известного VPN endpoint из логов
    $endpointPings = @()
    foreach ($ep in ($logSummary.EndpointIPs | Select-Object -First 2)) {
        $epPing = Test-PingTarget -Target $ep -Count 4 -TimeoutMs 1200
        $endpointPings += $epPing
        Write-FixLog -Level $(if ($epPing.Reachable) { "INFO" } else { "WARN" }) `
            -Message "VPN-сервер ($ep): потери=$($epPing.LossPercent)%, avg=$($epPing.AvgMs)мс"
    }

    # Проверка DNS
    Write-FixLog -Level "INFO" -Message "Проверка DNS-разрешения..."
    $dnsHealth = Test-DnsHealth
    if ($dnsHealth.SystemDnsWorks) {
        Write-FixLog -Level "OK" -Message "Системный DNS работает ($($dnsHealth.TestDomain) -> $($dnsHealth.ResolvedIPs -join ', '), $($dnsHealth.SystemDnsMs)мс)"
    } else {
        Write-FixLog -Level "ERR" -Message "Системный DNS НЕ работает! ($($dnsHealth.Error)). Прямой запрос 1.1.1.1: $($dnsHealth.DirectDnsWorks)"
        Add-ScanFinding -Id "SYSTEM_DNS_FAILED" -Category "DNS" -Severity "Critical" `
            -Title "Не работает разрешение доменных имён (DNS)" `
            -Details "SystemDns=$($dnsHealth.SystemDnsWorks), Direct1.1.1.1=$($dnsHealth.DirectDnsWorks). Error: $($dnsHealth.Error)" `
            -FixId "FIX_DNS" -AutoFixable $true
    }

    # Проверка Path MTU
    Write-FixLog -Level "INFO" -Message "Проверка Path MTU (поиск фрагментации и MTU blackhole)..."
    $mtuResult = Test-PathMTU -Target "1.1.1.1"
    if ($mtuResult.EffectiveMTU) {
        Write-FixLog -Level $(if ($mtuResult.EffectiveMTU -ge 1280) { "OK" } else { "WARN" }) `
            -Message "Эффективный Path MTU до 1.1.1.1: $($mtuResult.EffectiveMTU) байт (payload $($mtuResult.MaxPayload))"
        if ($mtuResult.EffectiveMTU -lt 1280) {
            Add-ScanFinding -Id "LOW_PATH_MTU" -Category "MTU" -Severity "Warning" `
                -Title "Низкий Path MTU ($($mtuResult.EffectiveMTU) байт) — возможны таймауты сайтов в туннеле" `
                -FixId "FIX_MTU" -AutoFixable $true
        }
    } else {
        Write-FixLog -Level "WARN" -Message "Не удалось определить Path MTU (ICMP с DF=1 не прошёл)."
    }

    # Проверка HTTP/HTTPS, скорости и смещения часов
    $httpSpeed = $null
    if (-not $SkipSpeedTest) {
        Write-FixLog -Level "INFO" -Message "Проверка HTTPS-доступа, внешнего IP, времени и скорости интернета..."
        $httpSpeed = Test-InternetSpeedAndHttp
        if ($httpSpeed.HttpReachable) {
            $spdStr = if ($httpSpeed.SpeedMbps) { "$($httpSpeed.SpeedMbps) Мбит/с" } else { "н/д" }
            $ipStr  = if ($httpSpeed.PublicIP) { "$($httpSpeed.PublicIP) ($($httpSpeed.PublicOrg))" } else { "н/д" }
            Write-FixLog -Level "OK" -Message "HTTPS доступен | Скорость загрузки: $spdStr | Внешний IP: $ipStr"

            if ($null -ne $httpSpeed.ClockSkewSeconds -and $httpSpeed.ClockSkewSeconds -gt 30) {
                Write-FixLog -Level "WARN" -Message "Сбито системное время! Отклонение от UTC: $($httpSpeed.ClockSkewSeconds) сек (ломает handshake WireGuard/Xray)."
                Add-ScanFinding -Id "CLOCK_SKEW" -Category "System" -Severity "Warning" `
                    -Title "Системное время отстаёт/спешит на $($httpSpeed.ClockSkewSeconds) сек" `
                    -FixId "FIX_TIME_SYNC" -AutoFixable $true
            }
        } else {
            Write-FixLog -Level "ERR" -Message "HTTPS-соединение не удалось: $($httpSpeed.Error)"
            if ($pingCloudflare.Reachable) {
                Add-ScanFinding -Id "HTTP_BLOCKED_PING_OK" -Category "Network/Proxy" -Severity "Critical" `
                    -Title "Пинг работает, но HTTPS/браузер не открывает сайты (DNS, прокси, Winsock или MTU)" `
                    -Details $httpSpeed.Error `
                    -FixId "FIX_NETWORK_STACK" -AutoFixable $true
            }
        }
    }

    # Итоговый отчёт сканирования
    $critCount = @($script:ScanFindings | Where-Object { $_.Severity -eq "Critical" }).Count
    $warnCount = @($script:ScanFindings | Where-Object { $_.Severity -eq "Warning" }).Count

    Write-FixLog -Level "HEAD" -Message "ИТОГИ СКАНИРОВАНИЯ"
    if ($critCount -eq 0 -and $warnCount -eq 0) {
        Write-FixLog -Level "OK" -Message "Критических проблем и предупреждений не обнаружено."
    } else {
        Write-FixLog -Level "WARN" -Message "Найдено: Критических = $critCount | Предупреждений = $warnCount"
        foreach ($f in $script:ScanFindings) {
            $lvl = if ($f.Severity -eq "Critical") { "ERR" } else { "WARN" }
            Write-FixLog -Level $lvl -Message "[$($f.Category)] $($f.Title)"
        }
    }

    $report = [PSCustomObject]@{
        Timestamp         = (Get-Date -Format "o")
        IsAdmin           = (Test-IsAdministrator)
        InstallInfo       = $installInfo
        LogSummary        = $logSummary
        VpnConnected      = $vpnConnected
        VpnType           = $vpnType
        PrimaryGateway    = $primaryGw
        GatewayPing       = $gwPing
        Ping1111          = $pingCloudflare
        Ping8888          = $pingGoogle
        EndpointPings     = $endpointPings
        DnsHealth         = $dnsHealth
        MtuResult         = $mtuResult
        HttpSpeed         = $httpSpeed
        TeredoActive      = [bool]($teredoActive -or $teredoAdapter)
        WfpAmneziaHits    = $wfpAmneziaCount
        WfpBlockHits      = $wfpBlockInternetCount
        Findings          = @($script:ScanFindings)
        CriticalCount     = $critCount
        WarningCount      = $warnCount
    }

    $script:LastScanReport = $report
    return $report
}
