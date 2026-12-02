# AmneziaFix — PowerShell-утилита диагностики и ремонта AmneziaVPN

Набор PowerShell-скриптов для диагностики, автоматического исправления проблем AmneziaVPN/AmneziaWG на Windows 10/11 и полного сбора системных и сетевых логов в `.zip`.

## Запуск

- Запустите **`Start-AmneziaFix.bat`** (рекомендуется — сам запускает PowerShell с `-ExecutionPolicy Bypass` и запрашивает права администратора)
- Или из PowerShell: `.\AmneziaFix.ps1`

После запуска откроется меню с 4 пунктами:

1. **Скан** — проверяет наличие AmneziaVPN/AmneziaWG, службы и драйверы (`AmneziaVPN-service`, `AmneziaWGTunnel$AmneziaVPN`, `AmneziaVPNSplitTunnel`, `Wintun`), анализирует локальные логи (`%AppData%\AmneziaVPN.ORG\AmneziaVPN\log`, `%ProgramData%\AmneziaVPN\log`, `%ProgramData%\AmneziaWG\Data`), определяет текущее подключение, измеряет задержки, потери пакетов, таймауты, DNS, Path MTU, скорость интернета, WFP-фильтры, Teredo и конфликтующие программы (GoodbyeDPI, Zapret, WinDivert, сторонние VPN, прокси).
2. **Фикс** — сначала запускает **Скан**, затем по шагам устраняет найденные проблемы (с выводом логов пользователю). Если проблема не решается полностью, требуется перезагрузка или выявлены внешние/протокольные ошибки — автоматически генерирует `.zip` отчёт.
3. **Отчёт** — принудительно собирает полный диагностический архив `Reports\AmneziaFix-Report-YYYYMMDD-HHmmss.zip`.
4. **Выход**.

## Структура

- `Start-AmneziaFix.bat` — быстрый запуск.
- `AmneziaFix.ps1` — главный скрипт и меню (`-Mode Menu|Scan|Fix|Report`).
- `Modules\Common.ps1` — логирование, таймаут-обёртка для системных утилит, санитизация ключей.
- `Modules\AmneziaDiscovery.ps1` — поиск установки, служб, реестра (включая `DeleteFlag` / Error 1072) и парсер логов AmneziaVPN.
- `Modules\Scanner.ps1` — сетевые тесты, Path MTU, DNS, скорость, WFP, Teredo, Multi-NIC, конфликты.
- `Modules\Fixer.ps1` — автоматическое исправление и пост-проверка с автогенерацией отчёта.
- `Modules\Reporter.ps1` — сборщик расширенной диагностики (логи Amnezia, `wfpstate`/`wfp filters`, маршруты, адаптеры, PnP-устройства, службы, драйверы, Event Log, трассировки) и упаковка в `.zip`.
