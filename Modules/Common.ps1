#Requires -Version 5.1
<#
.SYNOPSIS
    Общие утилиты, логирование и безопасный запуск команд для AmneziaFix.
#>

function Initialize-AmneziaFixSession {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootPath
    )

    try {
        [Console]::InputEncoding = [System.Text.Encoding]::UTF8
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        $OutputEncoding = [System.Text.Encoding]::UTF8
    } catch {
        # Игнорируем в неинтерактивных хостах
    }

    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls11 -bor [System.Net.SecurityProtocolType]::Tls
    } catch {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    }

    $script:RootPath = $RootPath
    $script:SessionTimestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $script:SessionWorkDir = Join-Path $RootPath ("Logs\Session_" + $script:SessionTimestamp)
    if (-not (Test-Path $script:SessionWorkDir)) {
        New-Item -ItemType Directory -Path $script:SessionWorkDir -Force | Out-Null
    }

    $script:SessionLogFile = Join-Path $script:SessionWorkDir "amneziafix_session.log"
    $script:ScanFindings = New-Object System.Collections.ArrayList
    $script:FixActions = New-Object System.Collections.ArrayList
    $script:LastScanReport = $null
    $script:RebootRequired = $false

    Write-FixLog -Level "INFO" -Message "Инициализация сессии AmneziaFix. Корень: $RootPath | PS: $($PSVersionTable.PSVersion)" -Silent
}

function Write-FixLog {
    param(
        [ValidateSet("INFO", "OK", "WARN", "ERR", "FIX", "HEAD", "DETAIL")]
        [string]$Level = "INFO",
        [Parameter(Mandatory = $true)]
        [string]$Message,
        [switch]$Silent
    )

    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"
    $line = "[$ts] [$Level] $Message"

    if ($script:SessionLogFile) {
        try {
            Add-Content -Path $script:SessionLogFile -Value $line -Encoding UTF8
        } catch {
            # Не падаем из-за блокировки файла
        }
    }

    if ($Silent) { return }

    switch ($Level) {
        "HEAD"   { Write-Host "`n=== $Message ===" -ForegroundColor Cyan }
        "OK"     { Write-Host "[OK]   $Message" -ForegroundColor Green }
        "WARN"   { Write-Host "[WARN] $Message" -ForegroundColor Yellow }
        "ERR"    { Write-Host "[ERR]  $Message" -ForegroundColor Red }
        "FIX"    { Write-Host "[FIX]  $Message" -ForegroundColor Magenta }
        "DETAIL" { Write-Host "       $Message" -ForegroundColor DarkGray }
        default  { Write-Host "[INFO] $Message" -ForegroundColor Gray }
    }
}

function Add-ScanFinding {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id,
        [Parameter(Mandatory = $true)]
        [string]$Category,
        [ValidateSet("Critical", "Warning", "Info")]
        [string]$Severity = "Warning",
        [Parameter(Mandatory = $true)]
        [string]$Title,
        [string]$Details = "",
        [string]$FixId = "",
        [bool]$AutoFixable = $false
    )

    $existing = $script:ScanFindings | Where-Object { $_.Id -eq $Id } | Select-Object -First 1
    if ($existing) {
        if ($Details -and ($existing.Details -notlike "*$Details*")) {
            $existing.Details = ($existing.Details + "`n" + $Details).Trim()
        }
        return
    }

    $obj = [PSCustomObject]@{
        Id          = $Id
        Category    = $Category
        Severity    = $Severity
        Title       = $Title
        Details     = $Details
        FixId       = $FixId
        AutoFixable = $AutoFixable
        Resolved    = $false
        Timestamp   = (Get-Date -Format "o")
    }
    [void]$script:ScanFindings.Add($obj)
}

function Add-FixActionRecord {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FixId,
        [Parameter(Mandatory = $true)]
        [string]$Title,
        [ValidateSet("Applied", "Skipped", "Failed", "NoChange")]
        [string]$Status,
        [string]$Details = "",
        [bool]$NeedsReboot = $false
    )

    if ($NeedsReboot) {
        $script:RebootRequired = $true
    }

    $rec = [PSCustomObject]@{
        FixId       = $FixId
        Title       = $Title
        Status      = $Status
        Details     = $Details
        NeedsReboot = $NeedsReboot
        Timestamp   = (Get-Date -Format "o")
    }
    [void]$script:FixActions.Add($rec)
    Write-FixLog -Level "INFO" -Message "FIX_RECORD [$FixId] [$Status] $Title :: $Details" -Silent
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Invoke-ExternalCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [string]$Arguments = "",
        [int]$TimeoutMs = 15000
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    try {
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    } catch {}

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    $outSb = New-Object System.Text.StringBuilder
    $errSb = New-Object System.Text.StringBuilder

    try {
        if (-not $proc.Start()) {
            return [PSCustomObject]@{
                ExitCode = -1
                StdOut   = ""
                StdErr   = "Не удалось запустить процесс: $FilePath"
                TimedOut = $false
            }
        }

        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()

        $exited = $proc.WaitForExit($TimeoutMs)
        if (-not $exited) {
            try { $proc.Kill() } catch {}
            return [PSCustomObject]@{
                ExitCode = -2
                StdOut   = ""
                StdErr   = "Таймаут выполнения ($TimeoutMs мс): $FilePath $Arguments"
                TimedOut = $true
            }
        }

        [void]$outTask.Wait(2000)
        [void]$errTask.Wait(2000)

        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $outTask.Result
            StdErr   = $errTask.Result
            TimedOut = $false
        }
    } catch {
        return [PSCustomObject]@{
            ExitCode = -3
            StdOut   = ""
            StdErr   = $_.Exception.Message
            TimedOut = $false
        }
    } finally {
        try { $proc.Dispose() } catch {}
    }
}

function Protect-SensitiveText {
    param(
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return $Text }

    $masked = $Text
    $masked = [regex]::Replace($masked, '(?im)(PrivateKey\s*=\s*)([^\r\n]+)', '$1***REDACTED***')
    $masked = [regex]::Replace($masked, '(?im)(PresharedKey\s*=\s*)([^\r\n]+)', '$1***REDACTED***')
    $masked = [regex]::Replace($masked, '(?im)("privateKey"\s*:\s*")([^"]+)(")', '$1***REDACTED***$3')
    $masked = [regex]::Replace($masked, '(?im)("presharedKey"\s*:\s*")([^"]+)(")', '$1***REDACTED***$3')
    $masked = [regex]::Replace($masked, '(?im)("password"\s*:\s*")([^"]+)(")', '$1***REDACTED***$3')
    $masked = [regex]::Replace($masked, '(?im)("secret"\s*:\s*")([^"]+)(")', '$1***REDACTED***$3')
    # Защита значений реестра (reg export, включая многострочные hex: значения)
    $masked = [regex]::Replace($masked, '(?ims)^("(?:serversList|installationUuid|clientId|wg_key|auth|token)"=)(?:hex(?:\(\d+\))?:(?:[0-9a-f,\\\r\n\s]+)|"[^"]*")', '$1"***REDACTED***"')
    return $masked
}

function Get-LastFixTimestampUtc {
    if (-not $script:RootPath) { return $null }
    $markerPath = Join-Path $script:RootPath "Logs\last_fix_utc.txt"
    if (Test-Path $markerPath) {
        try {
            $raw = (Get-Content -Path $markerPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue).Trim()
            if ($raw) {
                return [DateTimeOffset]::Parse($raw).UtcDateTime
            }
        } catch {}
    }
    return $null
}

function Set-LastFixTimestampUtc {
    if (-not $script:RootPath) { return }
    $logsDir = Join-Path $script:RootPath "Logs"
    if (-not (Test-Path $logsDir)) {
        New-Item -ItemType Directory -Path $logsDir -Force | Out-Null
    }
    $markerPath = Join-Path $logsDir "last_fix_utc.txt"
    try {
        [System.IO.File]::WriteAllText($markerPath, ([DateTime]::UtcNow.ToString("o")), (New-Object System.Text.UTF8Encoding($false)))
    } catch {}
}

function Restart-ServiceSafely {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,
        [string]$ProcessNameToKillIfHung = "",
        [int]$WaitSeconds = 8,
        [switch]$StopOnly
    )

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        return [PSCustomObject]@{ Exists = $false; Running = $false; Message = "Служба $Name не найдена" }
    }

    if ($svc.Status -ne "Stopped") {
        [void](Invoke-ExternalCommand -FilePath "sc.exe" -Arguments "stop `"$Name`"" -TimeoutMs ($WaitSeconds * 1000))
        $deadline = (Get-Date).AddSeconds($WaitSeconds)
        while ((Get-Date) -lt $deadline) {
            $svc.Refresh()
            if ($svc.Status -eq "Stopped") { break }
            Start-Sleep -Milliseconds 300
        }
        $svc.Refresh()
        if ($svc.Status -ne "Stopped" -and $ProcessNameToKillIfHung) {
            Get-Process -Name $ProcessNameToKillIfHung -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 600
        }
    }

    if ($StopOnly) {
        $svc.Refresh()
        return [PSCustomObject]@{ Exists = $true; Running = ($svc.Status -eq "Running"); Message = "Статус ${Name}: $($svc.Status)" }
    }

    Start-Sleep -Milliseconds 500
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $startOut = Invoke-ExternalCommand -FilePath "sc.exe" -Arguments "start `"$Name`"" -TimeoutMs ($WaitSeconds * 1000)
        $deadline = (Get-Date).AddSeconds($WaitSeconds)
        while ((Get-Date) -lt $deadline) {
            $svc.Refresh()
            if ($svc.Status -eq "Running") {
                return [PSCustomObject]@{ Exists = $true; Running = $true; Message = "Служба $Name запущена" }
            }
            Start-Sleep -Milliseconds 300
        }
        Start-Sleep -Milliseconds 700
    }

    $svc.Refresh()
    return [PSCustomObject]@{
        Exists  = $true
        Running = ($svc.Status -eq "Running")
        Message = "Не удалось запустить ${Name} (статус: $($svc.Status)). $($startOut.StdOut) $($startOut.StdErr)".Trim()
    }
}

function Save-TextArtifact {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Directory,
        [Parameter(Mandatory = $true)]
        [string]$FileName,
        [AllowEmptyString()]
        [string]$Content
    )

    try {
        if (-not (Test-Path $Directory)) {
            New-Item -ItemType Directory -Path $Directory -Force | Out-Null
        }
        $target = Join-Path $Directory $FileName
        $safe = Protect-SensitiveText -Text $Content
        [System.IO.File]::WriteAllText($target, $safe, (New-Object System.Text.UTF8Encoding($true)))
        return $target
    } catch {
        Write-FixLog -Level "WARN" -Message "Не удалось сохранить артефакт ${FileName}: $($_.Exception.Message)" -Silent
        return $null
    }
}
