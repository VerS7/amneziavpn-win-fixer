#Requires -Version 5.1
<#
.SYNOPSIS
    AmneziaFix — диагностика, автоматическое исправление и сбор диагностических логов для AmneziaVPN на Windows.
#>
[CmdletBinding()]
param(
    [ValidateSet("Menu", "Scan", "Fix", "Report")]
    [string]$Mode = "Menu",
    [string[]]$AdditionalLogFiles = @(),
    [switch]$NoElevate
)

$ErrorActionPreference = "Continue"
$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

# Подключаем модули
. (Join-Path $ScriptRoot "Modules\Common.ps1")
. (Join-Path $ScriptRoot "Modules\AmneziaDiscovery.ps1")
. (Join-Path $ScriptRoot "Modules\Scanner.ps1")
. (Join-Path $ScriptRoot "Modules\Reporter.ps1")
. (Join-Path $ScriptRoot "Modules\Fixer.ps1")

# Автоподъём прав администратора при интерактивном запуске или режиме Fix
if (-not $NoElevate -and -not (Test-IsAdministrator) -and ($Mode -in @("Menu", "Fix"))) {
    Write-Host "Для полного доступа к службам, WFP-фильтрам, маршрутам и драйверам WinTun требуются права администратора." -ForegroundColor Yellow
    Write-Host "Запрашиваю повышение прав (UAC)..." -ForegroundColor Cyan
    try {
        $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$($MyInvocation.MyCommand.Path)`" -Mode $Mode -NoElevate"
        Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs
        exit 0
    } catch {
        Write-Host "Не удалось повысить права (возможно, отменён UAC). Продолжаю в ограниченном режиме (Скан и Отчёт доступны)." -ForegroundColor Yellow
        Start-Sleep -Seconds 2
    }
}

Initialize-AmneziaFixSession -RootPath $ScriptRoot

function Show-Banner {
    Clear-Host
    $isAdm = Test-IsAdministrator
    $admTxt = if ($isAdm) { "Администратор (полный доступ)" } else { "Обычный пользователь (Фикс ограничен)" }
    $admClr = if ($isAdm) { "Green" } else { "Yellow" }

    Write-Host "======================================================================" -ForegroundColor Cyan
    Write-Host "                 AmneziaFix — Диагностика и ремонт AmneziaVPN         " -ForegroundColor Cyan
    Write-Host "======================================================================" -ForegroundColor Cyan
    Write-Host "Инструмент проверяет установку и локальные логи AmneziaVPN/AmneziaWG," -ForegroundColor Gray
    Write-Host "тестирует сеть (потери пакетов, таймауты, скорость, DNS, MTU, WFP)," -ForegroundColor Gray
    Write-Host "устраняет типовые сбои Windows и собирает подробный .zip отчёт." -ForegroundColor Gray
    Write-Host -NoNewline "Режим прав: "
    Write-Host $admTxt -ForegroundColor $admClr
    Write-Host "----------------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  [1] Скан   — поиск Amnezia, разбор логов, тест сети, потерь, скорости" -ForegroundColor White
    Write-Host "  [2] Фикс   — скан + автоисправление проблем (авто-отчёт при сбое)" -ForegroundColor White
    Write-Host "  [3] Отчёт  — подробный сбор всех логов системы и Amnezia в .zip" -ForegroundColor White
    Write-Host "  [4] Выход  — завершить работу" -ForegroundColor White
    Write-Host ""
}

switch ($Mode) {
    "Scan" {
        [void](Invoke-AmneziaScan -AdditionalLogFiles $AdditionalLogFiles)
        exit 0
    }
    "Fix" {
        $res = Invoke-AmneziaFix -AdditionalLogFiles $AdditionalLogFiles
        if ($res.RebootRequired) {
            Write-Host "`n[!] ВНИМАНИЕ: Для полного применения изменений рекомендуется перезагрузить компьютер." -ForegroundColor Yellow
        }
        if ($res.ReportZipPath) {
            Write-Host "`n[!] Создан архив с отчётом: $($res.ReportZipPath)" -ForegroundColor Cyan
        }
        exit 0
    }
    "Report" {
        $zip = New-AmneziaReport -Reason "ManualCLI" -AdditionalLogFiles $AdditionalLogFiles
        if ($zip) {
            Write-Host "`n[OK] Архив с отчётом сохранён: $zip" -ForegroundColor Green
        }
        exit 0
    }
    "Menu" {
        while ($true) {
            Show-Banner
            $choice = Read-Host "Выберите действие (1-4)"
            switch ($choice.Trim()) {
                "1" {
                    [void](Invoke-AmneziaScan -AdditionalLogFiles $AdditionalLogFiles)
                    Write-Host ""
                    [void](Read-Host "Нажмите Enter для возврата в меню")
                }
                "2" {
                    $res = Invoke-AmneziaFix -AdditionalLogFiles $AdditionalLogFiles
                    if ($res.RebootRequired) {
                        Write-Host "`n[!] ВАЖНО: Рекомендуется перезагрузить ПК для полного сброса WFP/Winsock/драйверов." -ForegroundColor Yellow
                    }
                    if ($res.ReportZipPath) {
                        Write-Host "`n[!] Сгенерирован отчёт для анализа: $($res.ReportZipPath)" -ForegroundColor Cyan
                    }
                    Write-Host ""
                    [void](Read-Host "Нажмите Enter для возврата в меню")
                }
                "3" {
                    $zip = New-AmneziaReport -Reason "UserMenu" -AdditionalLogFiles $AdditionalLogFiles
                    if ($zip) {
                        Write-Host "`n[OK] Готово! Передайте этот файл разработчику: $zip" -ForegroundColor Green
                    }
                    Write-Host ""
                    [void](Read-Host "Нажмите Enter для возврата в меню")
                }
                "4" {
                    Write-Host "Выход из AmneziaFix." -ForegroundColor Gray
                    exit 0
                }
                default {
                    Write-Host "Неверный выбор. Введите цифру от 1 до 4." -ForegroundColor Yellow
                    Start-Sleep -Seconds 1
                }
            }
        }
    }
}
