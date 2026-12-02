#Requires -Version 5.1
<#
.SYNOPSIS
    Модуль автоматического исправления проблем AmneziaVPN и сетевого стека Windows.
#>

function Invoke-AmneziaFix {
    param(
        [string[]]$AdditionalLogFiles = @()
    )

    if (-not (Test-IsAdministrator)) {
        Write-FixLog -Level "ERR" -Message "Для выполнения исправлений требуются права администратора!"
        Write-FixLog -Level "INFO" -Message "Запустите Start-AmneziaFix.bat или PowerShell от имени администратора."
        Add-FixActionRecord -FixId "ADMIN_CHECK" -Title "Проверка прав администратора" -Status "Failed" -Details "Нет прав администратора"
        return [PSCustomObject]@{
            Success        = $false
            ReportZipPath  = $null
            RebootRequired = $false
        }
    }

    # Шаг 1: Всегда сначала запускаем СКАН
    Write-FixLog -Level "HEAD" -Message "ЭТАП 1: ПРЕДВАРИТЕЛЬНОЕ СКАНИРОВАНИЕ"
    $scan = Invoke-AmneziaScan -AdditionalLogFiles $AdditionalLogFiles

    Write-FixLog -Level "HEAD" -Message "ЭТАП 2: ПРИМЕНЕНИЕ ИСПРАВЛЕНИЙ"

    $findingIds = @($scan.Findings | ForEach-Object { $_.Id })
    $fixIds     = @($scan.Findings | Where-Object { $_.FixId } | ForEach-Object { $_.FixId } | Select-Object -Unique)

    $unresolvedExternalOnly = $false
    foreach ($fid in $findingIds) {
        if ($fid -in @("LOG_XRAY_ERROR", "LOG_OPENVPN_ERROR", "AMNEZIA_NOT_FOUND", "HIGH_PACKET_LOSS", "GATEWAY_PACKET_LOSS")) {
            $unresolvedExternalOnly = $true
        }
        if ($fid -eq "LOG_HANDSHAKE_TIMEOUT") {
            # Только если реально были таймауты или не было ни одного успешного handshake
            if ($scan.LogSummary.FreshPatternHits["HANDSHAKE_TIMEOUT"] -gt 0 -or $scan.LogSummary.HandshakeSuccessCount -eq 0) {
                $unresolvedExternalOnly = $true
            }
        }
    }

    if ($fixIds.Count -eq 0 -and -not $unresolvedExternalOnly) {
        Write-FixLog -Level "OK" -Message "Автоматических исправлений не требуется — серьёзных системных проблем не выявлено."
        Write-FixLog -Level "INFO" -Message "Выполняю профилактическую очистку DNS/ARP кэша и проверку службы AmneziaVPN..."
        Invoke-ExternalCommand -FilePath "ipconfig.exe" -Arguments "/flushdns" -TimeoutMs 5000 | Out-Null
        Add-FixActionRecord -FixId "PREVENTIVE_DNS_FLUSH" -Title "Профилактическая очистка DNS-кэша" -Status "Applied"
        return [PSCustomObject]@{
            Success        = $true
            ReportZipPath  = $null
            RebootRequired = $false
        }
    }

    # 1. Разблокировка бинарников (Zone.Identifier)
    if ($fixIds -contains "FIX_UNBLOCK_BINARIES") {
        Write-FixLog -Level "FIX" -Message "Снимаю блокировку Zone.Identifier с файлов AmneziaVPN (wintun.dll и др.)..."
        try {
            foreach ($bin in ($scan.InstallInfo.Binaries | Where-Object { $_.HasZoneIdentifier })) {
                Unblock-File -Path $bin.Path -ErrorAction Stop
                Write-FixLog -Level "OK" -Message "Разблокирован: $($bin.Path)"
            }
            Add-FixActionRecord -FixId "FIX_UNBLOCK_BINARIES" -Title "Разблокировка файлов Amnezia (Zone.Identifier)" -Status "Applied"
        } catch {
            Write-FixLog -Level "ERR" -Message "Ошибка разблокировки файлов: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_UNBLOCK_BINARIES" -Title "Разблокировка файлов Amnezia" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 2. Остановка конфликтующих DPI/WinDivert инструментов
    if ($fixIds -contains "FIX_STOP_CONFLICTS") {
        Write-FixLog -Level "FIX" -Message "Останавливаю конфликтующие DPI-обходы (GoodbyeDPI / Zapret / WinDivert)..."
        $stoppedList = New-Object System.Collections.ArrayList
        try {
            Get-Process -ErrorAction SilentlyContinue | Where-Object {
                $_.ProcessName -match "^(goodbyedpi|winws|zapret)$"
            } | ForEach-Object {
                Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
                [void]$stoppedList.Add("Proc:$($_.ProcessName)")
            }

            foreach ($drv in @("GoodbyeDPI", "zapret", "WinDivert", "WinDivert14")) {
                $s = Get-Service -Name $drv -ErrorAction SilentlyContinue
                if ($s -and $s.Status -eq "Running") {
                    Invoke-ExternalCommand -FilePath "sc.exe" -Arguments "stop `"$drv`"" -TimeoutMs 6000 | Out-Null
                    [void]$stoppedList.Add("Svc:$drv")
                    try {
                        $cim = Get-CimInstance Win32_Service -Filter "Name='$drv'" -ErrorAction SilentlyContinue
                        if ($cim -and $cim.StartMode -eq "Auto") {
                            Write-FixLog -Level "WARN" -Message "Служба $drv стоит в автозапуске (Auto) и может запуститься снова после перезагрузки."
                        }
                    } catch {}
                }
            }
            if ($stoppedList.Count -gt 0) {
                Write-FixLog -Level "OK" -Message "Остановлены конфликтующие компоненты: $($stoppedList -join ', ')"
                Add-FixActionRecord -FixId "FIX_STOP_CONFLICTS" -Title "Остановка конфликтующих DPI/WinDivert" -Status "Applied" -Details ($stoppedList -join ", ")
            } else {
                Write-FixLog -Level "INFO" -Message "Обнаружен сторонний VPN-клиент (WARP/Mullvad/и др.) — не останавливаю принудительно, закройте его вручную перед запуском AmneziaVPN."
                Add-FixActionRecord -FixId "FIX_STOP_CONFLICTS" -Title "Предупреждение о стороннем VPN" -Status "Skipped" -Details "Требуется ручное закрытие стороннего VPN"
            }
        } catch {
            Write-FixLog -Level "ERR" -Message "Не удалось остановить конфликтные процессы: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_STOP_CONFLICTS" -Title "Остановка конфликтов" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 3. Ремонт служб AmneziaVPN, SplitTunnel и зависших DeleteFlag (Error 1072)
    if ($fixIds -contains "FIX_AMNEZIA_SERVICES") {
        Write-FixLog -Level "FIX" -Message "Восстанавливаю службы AmneziaVPN (AmneziaVPN-service, SplitTunnel, очистка DeleteFlag/1072)..."
        try {
            # Останавливаем клиентский UI и дочерние процессы, если служба зависла или отмечена на удаление
            $uiProcs = Get-Process -ErrorAction SilentlyContinue | Where-Object {
                $_.ProcessName -match "^(AmneziaVPN|AmneziaWG|xray|openvpn|tun2socks|ck-client)$"
            }
            foreach ($p in $uiProcs) {
                Write-FixLog -Level "DETAIL" -Message "Завершаю процесс $($p.ProcessName) (PID $($p.Id)) для чистого перезапуска службы..."
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            }
            Start-Sleep -Milliseconds 600

            # Если есть DeleteFlag (ошибка 1072 - отмечена для удаления), закрываем возможные блокировщики SCM (mmc/taskmgr) и чистим сиротские ключи
            $marked = @($scan.InstallInfo.RegistryServices | Where-Object { $_.DeleteFlag })
            if ($marked.Count -gt 0) {
                Write-FixLog -Level "WARN" -Message "Обнаружен DeleteFlag (Error 1072). Службы с флагом удаления: $(($marked | ForEach-Object { $_.Name }) -join ', ')"
                foreach ($m in $marked) {
                    Invoke-ExternalCommand -FilePath "sc.exe" -Arguments "stop `"$($m.Name)`"" -TimeoutMs 5000 | Out-Null
                    Invoke-ExternalCommand -FilePath "sc.exe" -Arguments "delete `"$($m.Name)`"" -TimeoutMs 5000 | Out-Null
                    # Удаляем залипший ключ только у динамических туннельных служб, а не у основной AmneziaVPN-service
                    if ($m.Name -ne "AmneziaVPN-service" -and (Test-Path $m.RegPath)) {
                        Remove-Item -Path $m.RegPath -Recurse -Force -ErrorAction SilentlyContinue
                        Write-FixLog -Level "OK" -Message "Удалена залипшая ветка туннельной службы: $($m.Name)"
                    }
                }
            }

            # Перезапуск драйвера/службы SplitTunnel (исправляет 'Stopping Split tunnel not successfull')
            foreach ($stName in @("AmneziaVPNSplitTunnel", "mullvad-split-tunnel")) {
                $stSvc = Get-Service -Name $stName -ErrorAction SilentlyContinue
                if ($stSvc) {
                    Write-FixLog -Level "DETAIL" -Message "Перезапуск драйвера Split Tunnel: $stName..."
                    [void](Restart-ServiceSafely -Name $stName -WaitSeconds 6)
                }
            }

            # Перезапуск основной службы AmneziaVPN-service
            $mainSvc = Get-Service -Name "AmneziaVPN-service" -ErrorAction SilentlyContinue
            if ($mainSvc) {
                Invoke-ExternalCommand -FilePath "sc.exe" -Arguments "config AmneziaVPN-service start= auto" -TimeoutMs 4000 | Out-Null
                $svcRes = Restart-ServiceSafely -Name "AmneziaVPN-service" -ProcessNameToKillIfHung "AmneziaVPN-service" -WaitSeconds 8
                if ($svcRes.Running) {
                    Write-FixLog -Level "OK" -Message "Служба AmneziaVPN-service успешно запущена."
                    Add-FixActionRecord -FixId "FIX_AMNEZIA_SERVICES" -Title "Восстановление и перезапуск служб AmneziaVPN" -Status "Applied"
                } else {
                    Write-FixLog -Level "ERR" -Message $svcRes.Message
                    Add-FixActionRecord -FixId "FIX_AMNEZIA_SERVICES" -Title "Перезапуск AmneziaVPN-service" -Status "Failed" -Details $svcRes.Message
                }
            } else {
                Write-FixLog -Level "WARN" -Message "Служба AmneziaVPN-service не зарегистрирована в системе."
                Add-FixActionRecord -FixId "FIX_AMNEZIA_SERVICES" -Title "Служба AmneziaVPN-service не найдена" -Status "Failed" -Details "Требуется переустановка AmneziaVPN"
            }
        } catch {
            Write-FixLog -Level "ERR" -Message "Сбой при восстановлении служб: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_AMNEZIA_SERVICES" -Title "Восстановление служб Amnezia" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 4. Очистка сбойных / призрачных WinTun-адаптеров
    if ($fixIds -contains "FIX_WINTUN_ADAPTERS") {
        Write-FixLog -Level "FIX" -Message "Очищаю сбойные и призрачные устройства WinTun (pnputil)..."
        try {
            $pnpNet = @(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue)
            $badWintun = @($pnpNet | Where-Object {
                ($_.FriendlyName -like "*Wintun*" -or $_.FriendlyName -like "*Amnezia*") -and
                ($_.Status -ne "OK" -or ($_.Present -eq $false))
            })
            $removed = 0
            foreach ($dev in $badWintun) {
                $r = Invoke-ExternalCommand -FilePath "pnputil.exe" -Arguments "/remove-device `"$($dev.InstanceId)`"" -TimeoutMs 8000
                if ($r.ExitCode -eq 0) {
                    $removed++
                    Write-FixLog -Level "OK" -Message "Удалено зависшее устройство: $($dev.FriendlyName) ($($dev.InstanceId))"
                } else {
                    Write-FixLog -Level "WARN" -Message "pnputil вернул код $($r.ExitCode) для $($dev.InstanceId): $($r.StdOut)"
                }
            }
            Add-FixActionRecord -FixId "FIX_WINTUN_ADAPTERS" -Title "Очистка сбойных устройств WinTun" -Status "Applied" -Details "Удалено устройств: $removed"
        } catch {
            Write-FixLog -Level "ERR" -Message "Ошибка очистки WinTun: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_WINTUN_ADAPTERS" -Title "Очистка WinTun" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 5. Восстановление BFE, Windows Firewall и очистка залипшего WFP KillSwitch
    if ($fixIds -contains "FIX_WFP_AND_BFE") {
        Write-FixLog -Level "FIX" -Message "Проверяю и восстанавливаю BFE, Firewall и очищаю залипшие WFP-фильтры KillSwitch..."
        $needRebootWfp = $false
        try {
            foreach ($cs in @("BFE", "mpssvc", "Dnscache", "Dhcp")) {
                $s = Get-Service -Name $cs -ErrorAction SilentlyContinue
                if ($s -and $s.Status -ne "Running") {
                    Invoke-ExternalCommand -FilePath "sc.exe" -Arguments "config `"$cs`" start= auto" -TimeoutMs 4000 | Out-Null
                    Start-Service -Name $cs -ErrorAction SilentlyContinue
                    Write-FixLog -Level "OK" -Message "Запущена базовая служба: $cs"
                }
            }

            if ($findingIds -contains "STALE_WFP_KILLSWITCH" -or $findingIds -contains "STALE_WFP_AMNEZIA" -or $findingIds -contains "LOG_WFP_COLLISION") {
                # Перезапуск mpssvc (Windows Firewall) с аккуратным восстановлением AmneziaVPN-service
                Restart-Service -Name "mpssvc" -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 600

                $amz = Get-Service -Name "AmneziaVPN-service" -ErrorAction SilentlyContinue
                if ($amz -and $amz.Status -ne "Running") {
                    $amzRes = Restart-ServiceSafely -Name "AmneziaVPN-service" -ProcessNameToKillIfHung "AmneziaVPN-service" -WaitSeconds 8
                    if (-not $amzRes.Running) {
                        Write-FixLog -Level "WARN" -Message "После перезапуска Firewall служба AmneziaVPN-service не поднялась: $($amzRes.Message)"
                    }
                }

                # Повторно проверяем WFP на наличие реальных фильтров KillSwitch
                Start-Sleep -Milliseconds 800
                $wfpCheckXml = Join-Path $script:SessionWorkDir "wfp_postfix_check.xml"
                Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "wfp show filters file=`"$wfpCheckXml`"" -TimeoutMs 7000 | Out-Null
                if (Test-Path $wfpCheckXml) {
                    $raw = Get-Content $wfpCheckXml -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
                    Remove-Item -Path $wfpCheckXml -Force -ErrorAction SilentlyContinue
                    if ($raw -match "Block Internet|Block all DNS") {
                        Write-FixLog -Level "WARN" -Message "WFP-фильтры KillSwitch всё ещё активны в ядре (обычно BFE блокирует удаление без перезагрузки)."
                        $needRebootWfp = $true
                    } else {
                        Write-FixLog -Level "OK" -Message "Залипшие WFP-фильтры KillSwitch успешно сняты."
                    }
                }
            }
            Add-FixActionRecord -FixId "FIX_WFP_AND_BFE" -Title "Восстановление BFE/Firewall и WFP-фильтров" -Status "Applied" -NeedsReboot $needRebootWfp
        } catch {
            Write-FixLog -Level "ERR" -Message "Ошибка восстановления BFE/WFP: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_WFP_AND_BFE" -Title "Восстановление BFE/WFP" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 6. Отключение Teredo / 6to4 / ISATAP (обнаружено в tunnel.log!)
    if ($fixIds -contains "FIX_DISABLE_TUNNEL_TRANSITIONS") {
        Write-FixLog -Level "FIX" -Message "Отключаю Teredo, 6to4 и ISATAP (мешают IPv6-маршрутизации AmneziaVPN)..."
        try {
            Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface teredo set state disabled" -TimeoutMs 5000 | Out-Null
            Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface 6to4 set state disabled" -TimeoutMs 5000 | Out-Null
            Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface isatap set state disabled" -TimeoutMs 5000 | Out-Null
            Write-FixLog -Level "OK" -Message "Teredo, 6to4 и ISATAP отключены."
            Add-FixActionRecord -FixId "FIX_DISABLE_TUNNEL_TRANSITIONS" -Title "Отключение Teredo / 6to4 / ISATAP" -Status "Applied"
        } catch {
            Write-FixLog -Level "ERR" -Message "Ошибка отключения Teredo/IPv6-переходников: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_DISABLE_TUNNEL_TRANSITIONS" -Title "Отключение Teredo/6to4/ISATAP" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 7. Очистка зависших маршрутов и правка метрик Multi-NIC
    if ($fixIds -contains "FIX_ROUTES_AND_NIC") {
        Write-FixLog -Level "FIX" -Message "Чищу зависшие маршруты VPN и оптимизирую метрики сетевых интерфейсов..."
        try {
            if (-not $scan.VpnConnected) {
                $staleSplit = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
                    $_.DestinationPrefix -in @("0.0.0.0/1", "128.0.0.0/1")
                })
                foreach ($rt in $staleSplit) {
                    Remove-NetRoute -InterfaceIndex $rt.InterfaceIndex -DestinationPrefix $rt.DestinationPrefix -Confirm:$false -ErrorAction SilentlyContinue
                    Write-FixLog -Level "OK" -Message "Удалён сиротский маршрут $($rt.DestinationPrefix) на ifIndex=$($rt.InterfaceIndex)"
                }

                # Удаление зависших /32 маршрутов исключения к известным VPN endpoint из логов
                foreach ($ep in $scan.LogSummary.EndpointIPs) {
                    $epRoutes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
                        $_.DestinationPrefix -eq "$ep/32"
                    })
                    foreach ($er in $epRoutes) {
                        Remove-NetRoute -InterfaceIndex $er.InterfaceIndex -DestinationPrefix $er.DestinationPrefix -Confirm:$false -ErrorAction SilentlyContinue
                        Write-FixLog -Level "OK" -Message "Удалён остаточный маршрут исключения $ep/32 (ifIndex=$($er.InterfaceIndex))"
                    }
                }
            }

            # Балансировка метрик при нескольких шлюзах по умолчанию (Multi-NIC issue #3534)
            $defRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue)
            $ifIndexes = @($defRoutes | Select-Object -ExpandProperty InterfaceIndex -Unique)
            if ($ifIndexes.Count -gt 1) {
                $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)
                foreach ($idx in $ifIndexes) {
                    $ad = $adapters | Where-Object { $_.ifIndex -eq $idx } | Select-Object -First 1
                    if (-not $ad) { continue }
                    $isVirtual = ($ad.InterfaceDescription -match "VirtualBox|VMware|Hyper-V|WSL|vEthernet|Loopback|TAP|VPN|Wintun")
                    if ($isVirtual) {
                        Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -InterfaceMetric 500 -ErrorAction SilentlyContinue
                        Write-FixLog -Level "OK" -Message "Понижен приоритет (metric=500) для виртуального адаптера $($ad.Name)"
                    }
                }
            }
            Add-FixActionRecord -FixId "FIX_ROUTES_AND_NIC" -Title "Очистка маршрутов и метрик Multi-NIC" -Status "Applied"
        } catch {
            Write-FixLog -Level "ERR" -Message "Ошибка исправления маршрутов/метрик: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_ROUTES_AND_NIC" -Title "Очистка маршрутов" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 8. Сброс мёртвого локального прокси
    if ($fixIds -contains "FIX_DEAD_PROXY") {
        Write-FixLog -Level "FIX" -Message "Отключаю зависший локальный системный прокси и сбрасываю WinHTTP proxy..."
        try {
            Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyEnable" -Value 0 -ErrorAction Stop
            Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "winhttp reset proxy" -TimeoutMs 5000 | Out-Null
            Write-FixLog -Level "OK" -Message "Системный прокси отключён."
            Add-FixActionRecord -FixId "FIX_DEAD_PROXY" -Title "Сброс мёртвого локального прокси" -Status "Applied"
        } catch {
            Write-FixLog -Level "ERR" -Message "Не удалось сбросить прокси: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_DEAD_PROXY" -Title "Сброс прокси" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 9. Исправление DNS
    if ($fixIds -contains "FIX_DNS" -or $fixIds -contains "FIX_NETWORK_STACK") {
        Write-FixLog -Level "FIX" -Message "Очищаю DNS/ARP-кэш и проверяю DNS на активных адаптерах..."
        try {
            Invoke-ExternalCommand -FilePath "ipconfig.exe" -Arguments "/flushdns" -TimeoutMs 5000 | Out-Null
            Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface ip delete arpcache" -TimeoutMs 5000 | Out-Null

            # Сброс залипшего 127.0.0.1 DNS или установка 1.1.1.1/8.8.8.8 если системный DNS сломан
            $activePhys = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
                $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback|Wintun|Amnezia|Hyper-V|VMware|VirtualBox"
            })
            foreach ($ad in $activePhys) {
                $curDns = (Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
                if (($curDns -contains "127.0.0.1") -or ($findingIds -contains "SYSTEM_DNS_FAILED" -and $scan.DnsHealth.DirectDnsWorks)) {
                    Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @("1.1.1.1", "8.8.8.8") -ErrorAction SilentlyContinue
                    Write-FixLog -Level "OK" -Message "Установлен надёжный DNS (1.1.1.1, 8.8.8.8) на адаптер $($ad.Name)"
                }
            }
            Add-FixActionRecord -FixId "FIX_DNS" -Title "Очистка кэша и восстановление DNS" -Status "Applied"
        } catch {
            Write-FixLog -Level "ERR" -Message "Ошибка исправления DNS: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_DNS" -Title "Восстановление DNS" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 10. Исправление MTU / PMTUD
    if ($fixIds -contains "FIX_MTU") {
        Write-FixLog -Level "FIX" -Message "Включаю Path MTU Discovery и корректирую MTU..."
        try {
            $tcpParams = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
            Set-ItemProperty -Path $tcpParams -Name "EnablePMTUDiscovery" -Value 1 -Type DWord -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $tcpParams -Name "EnablePMTUBHDetect" -Value 1 -Type DWord -ErrorAction SilentlyContinue

            $amzAd = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
                ($_.Name -like "*Amnezia*" -or $_.InterfaceDescription -like "*Wintun*") -and $_.Status -eq "Up"
            } | Select-Object -First 1
            if ($amzAd) {
                $targetMtu = if ($scan.MtuResult.EffectiveMTU -and $scan.MtuResult.EffectiveMTU -lt 1280) {
                    [math]::Max(1200, $scan.MtuResult.EffectiveMTU - 40)
                } else { 1280 }
                Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "interface ipv4 set subinterface `"$($amzAd.Name)`" mtu=$targetMtu store=active" -TimeoutMs 5000 | Out-Null
                Write-FixLog -Level "OK" -Message "Установлен MTU=$targetMtu на интерфейс $($amzAd.Name)"
            }
            Add-FixActionRecord -FixId "FIX_MTU" -Title "Включение PMTUD и коррекция MTU" -Status "Applied"
        } catch {
            Write-FixLog -Level "ERR" -Message "Ошибка коррекции MTU: $($_.Exception.Message)"
            Add-FixActionRecord -FixId "FIX_MTU" -Title "Коррекция MTU" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 11. Синхронизация системного времени
    if ($fixIds -contains "FIX_TIME_SYNC") {
        Write-FixLog -Level "FIX" -Message "Синхронизирую системные часы (W32Time)..."
        try {
            Start-Service -Name "W32Time" -ErrorAction SilentlyContinue
            $tmRes = Invoke-ExternalCommand -FilePath "w32tm.exe" -Arguments "/resync /force" -TimeoutMs 8000
            if ($tmRes.ExitCode -eq 0) {
                Write-FixLog -Level "OK" -Message "Время успешно синхронизировано."
                Add-FixActionRecord -FixId "FIX_TIME_SYNC" -Title "Синхронизация времени Windows" -Status "Applied"
            } else {
                Write-FixLog -Level "WARN" -Message "w32tm вернул код $($tmRes.ExitCode): $($tmRes.StdOut) $($tmRes.StdErr)"
                Add-FixActionRecord -FixId "FIX_TIME_SYNC" -Title "Синхронизация времени" -Status "Failed" -Details $tmRes.StdOut
            }
        } catch {
            Add-FixActionRecord -FixId "FIX_TIME_SYNC" -Title "Синхронизация времени" -Status "Failed" -Details $_.Exception.Message
        }
    }

    # 12. Если сырой интернет/сокеты всё ещё не работают — сброс Winsock и TCP/IP стека
    $needStackReset = ($fixIds -contains "FIX_NETWORK_STACK")
    if ($needStackReset) {
        Write-FixLog -Level "INFO" -Message "Проверяю, восстановилась ли базовая связь перед тяжёлым сбросом стека..."
        $midPing = Test-PingTarget -Target "1.1.1.1" -Count 3 -TimeoutMs 1000
        if (-not $midPing.Reachable) {
            Write-FixLog -Level "FIX" -Message "Связь всё ещё отсутствует — выполняю сброс Winsock и TCP/IP (netsh winsock reset / int ip reset)..."
            $r1 = Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "winsock reset" -TimeoutMs 10000
            $r2 = Invoke-ExternalCommand -FilePath "netsh.exe" -Arguments "int ip reset" -TimeoutMs 10000
            Write-FixLog -Level "OK" -Message "Сброс Winsock/IP выполнен. Для полного применения требуется перезагрузка ПК."
            Add-FixActionRecord -FixId "FIX_NETWORK_STACK" -Title "Сброс Winsock и TCP/IP стека" -Status "Applied" -NeedsReboot $true -Details "winsock=$($r1.ExitCode), ip=$($r2.ExitCode)"
        }
    }

    # Сохраняем метку времени последнего прогона фикса, чтобы старые строки логов Amnezia не вызывали ложный повтор
    Set-LastFixTimestampUtc

    # Этап 3: Повторная проверка после исправлений
    Write-FixLog -Level "HEAD" -Message "ЭТАП 3: ПРОВЕРКА ПОСЛЕ ИСПРАВЛЕНИЙ"
    $postPing = Test-PingTarget -Target "1.1.1.1" -Count 4 -TimeoutMs 1000
    $postDns  = Test-DnsHealth
    $postSvc  = Get-Service -Name "AmneziaVPN-service" -ErrorAction SilentlyContinue
    if ($postSvc -and $postSvc.Status -ne "Running") {
        Write-FixLog -Level "WARN" -Message "AmneziaVPN-service в статусе $($postSvc.Status) — выполняю контрольный запуск..."
        [void](Restart-ServiceSafely -Name "AmneziaVPN-service" -ProcessNameToKillIfHung "AmneziaVPN-service" -WaitSeconds 8)
        $postSvc = Get-Service -Name "AmneziaVPN-service" -ErrorAction SilentlyContinue
    }

    Write-FixLog -Level $(if ($postPing.Reachable -and $postPing.LossPercent -lt 20) { "OK" } else { "ERR" }) `
        -Message "Пост-проверка 1.1.1.1: потери=$($postPing.LossPercent)%, avg=$($postPing.AvgMs)мс"
    Write-FixLog -Level $(if ($postDns.SystemDnsWorks) { "OK" } else { "ERR" }) `
        -Message "Пост-проверка DNS: работает=$($postDns.SystemDnsWorks)"
    if ($postSvc) {
        Write-FixLog -Level $(if ($postSvc.Status -eq "Running") { "OK" } else { "ERR" }) `
            -Message "Пост-проверка AmneziaVPN-service: статус=$($postSvc.Status)"
    }

    $failedFixes = @($script:FixActions | Where-Object { $_.Status -eq "Failed" })
    $stillBroken = (
        (-not $postPing.Reachable) -or
        ($postPing.LossPercent -ge 25) -or
        (-not $postDns.SystemDnsWorks) -or
        ($postSvc -and $postSvc.Status -ne "Running") -or
        ($failedFixes.Count -gt 0) -or
        $script:RebootRequired -or
        $unresolvedExternalOnly
    )

    $zipPath = $null
    if ($stillBroken) {
        Write-FixLog -Level "WARN" -Message "Обнаружены нерешённые проблемы, ошибки протокола в логах или необходимость перезагрузки."
        Write-FixLog -Level "FIX" -Message "Автоматически генерирую полный диагностический отчёт (.zip)..."
        $zipPath = New-AmneziaReport -Reason "AutoAfterFixUnresolved" -AdditionalLogFiles $AdditionalLogFiles
    } else {
        Write-FixLog -Level "OK" -Message "Все обнаруженные проблемы успешно устранены! Попробуйте подключиться в AmneziaVPN."
    }

    return [PSCustomObject]@{
        Success        = (-not $stillBroken)
        ReportZipPath  = $zipPath
        RebootRequired = $script:RebootRequired
    }
}
