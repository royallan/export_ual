<#
.SYNOPSIS
Eksporter aktiviteter fra Unified Audit Log (UAL) til CSV for et gitt tidsrom.

.DESCRIPTION
Bruker Search-UnifiedAuditLog i tidsintervaller (default 12 timer) for å hente ut
hendelser for en gitt periode. Scriptet er ment brukt ad-hoc ved hendelser/
undersøkelser, ikke som en kontinuerlig innsamler.

DATOFORMAT
Anbefalt format er: YYYY-MM-DD (åååå-mm-dd), f.eks.:
- 2025-01-01
- 2025-11-18

PowerShell godtar også andre formater så lenge de kan parses som [datetime],
men YYYY-MM-DD er det tryggeste og mest entydige.

FORUTSETNINGER
- ExchangeOnlineManagement-modulen må være installert:
    Install-Module ExchangeOnlineManagement -Scope CurrentUser
- Brukeren som kjører scriptet må ha rettigheter til Unified Audit Log.

EKSEMPLER
# Alle brukere, hele perioden
.\export-ual.ps1 -StartDate "2025-01-01" -EndDate "2025-01-31" -AdminUPN "admin@contoso.com"

# Kun én bruker
.\export-ual.ps1 -StartDate "2025-01-01" -EndDate "2025-01-31" -UserIds "bruker@tenant.no"

# Flere brukere
.\export-ual.ps1 -StartDate "2025-01-01" -EndDate "2025-01-31" -UserIds "bruker1@tenant.no","bruker2@tenant.no"
#>

[CmdletBinding()]
param(
    # Starttid (lokal tid – anbefalt format: YYYY-MM-DD)
    [Parameter(Mandatory = $true)]
    [DateTime]$StartDate,

    # Slutttid (lokal tid – anbefalt format: YYYY-MM-DD)
    [Parameter(Mandatory = $true)]
    [DateTime]$EndDate,

    # Valgfri RecordType-filter (navn eller ENUM-verdi). La stå tomt for alle typer.
    [Parameter(Mandatory = $false)]
    [string]$RecordType,

    # Valgfri filtrering på én eller flere brukere (UPN / e-post).
    # Hvis tomt, hentes hendelser for alle brukere.
    [Parameter(Mandatory = $false)]
    [string[]]$UserIds,

    # Antall minutter per intervall. Default 12 timer (720 minutter).
    [Parameter(Mandatory = $false)]
    [int]$IntervalMinutes = 720,

    # Maks antall resultater per kall (5 000 er maks for Search-UnifiedAuditLog).
    [Parameter(Mandatory = $false)]
    [int]$ResultSize = 5000,

    # Sti til CSV-fil. Default: .\UAL-Export-YYYYMMDD-HHMMSS.csv
    [Parameter(Mandatory = $false)]
    [string]$OutputFile = $(Join-Path -Path (Get-Location) -ChildPath ("UAL-Export-{0}.csv" -f (Get-Date -Format "yyyyMMdd-HHmmss"))),

    # Sti til loggfil. Default: .\UAL-Export-YYYYMMDD-HHMMSS.log
    [Parameter(Mandatory = $false)]
    [string]$LogFile = $(Join-Path -Path (Get-Location) -ChildPath ("UAL-Export-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))),

    # Valgfri UPN som brukes til Connect-ExchangeOnline. Hvis tom, blir du bedt om å logge inn interaktivt.
    [Parameter(Mandatory = $false)]
    [string]$AdminUPN
)

#region Helper functions

function Write-LogFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $timestamp = [DateTime]::UtcNow.ToString("s")
    $final = "$timestamp : $Message"
    $final | Out-File -FilePath $LogFile -Append -Encoding UTF8
}

#endregion Helper functions

#region Load module and connect to Exchange Online

try {
    Import-Module ExchangeOnlineManagement -ErrorAction Stop
}
catch {
    Write-Error "ExchangeOnlineManagement-modulen er ikke installert eller kunne ikke lastes.
Installer den med:
    Install-Module ExchangeOnlineManagement -Scope CurrentUser
og kjør skriptet på nytt."
    return
}

$exoConnected = $false
try {
    $connectionInfo = Get-ConnectionInformation -ErrorAction SilentlyContinue
    if ($connectionInfo -and $connectionInfo.Count -gt 0) {
        $exoConnected = $true
    }
}
catch {
    $exoConnected = $false
}

if (-not $exoConnected) {
    Write-Host "Kobler til Exchange Online..." -ForegroundColor Cyan
    try {
        if ($AdminUPN) {
            Connect-ExchangeOnline -UserPrincipalName $AdminUPN -ShowBanner:$false
        }
        else {
            Connect-ExchangeOnline -ShowBanner:$false
        }
        $exoConnected = $true
    }
    catch {
        Write-Error "Kunne ikke koble til Exchange Online. Sjekk legitimasjon og nettverk, og prøv igjen.
Detaljer: $_"
        return
    }
}

if (-not (Get-Command -Name Search-UnifiedAuditLog -ErrorAction SilentlyContinue)) {
    Write-Error "Cmdlet 'Search-UnifiedAuditLog' er fortsatt ikke tilgjengelig, selv etter tilkobling.
Sjekk at ExchangeOnlineManagement er riktig installert og at du kjører i riktig PowerShell (ikke ISE)."
    return
}

#endregion Load module and connect to Exchange Online

#region Pre-checks

if ($EndDate -le $StartDate) {
    Write-Error "EndDate må være senere enn StartDate. Bruk format YYYY-MM-DD, f.eks. -StartDate '2025-01-01' -EndDate '2025-11-18'."
    return
}

if ($ResultSize -gt 5000) {
    Write-Warning "ResultSize kan ikke være større enn 5000. Setter ResultSize til 5000."
    $ResultSize = 5000
}

if ($IntervalMinutes -le 0) {
    Write-Warning "IntervalMinutes må være > 0. Setter til 720 (12 timer)."
    $IntervalMinutes = 720
}

#endregion Pre-checks

#region Normalize to UTC

[DateTime]$start = $StartDate.ToUniversalTime()
[DateTime]$end   = $EndDate.ToUniversalTime()

#endregion Normalize to UTC

#region Start

$usersText = if ($UserIds -and $UserIds.Count -gt 0) { ($UserIds -join ", ") } else { "alle brukere" }

Write-LogFile "BEGIN: Retrieving audit records between $start and $end, RecordType='$RecordType', Users='$usersText', PageSize=$ResultSize."
Write-Host "Exporting Unified Audit Log from $start to $end (UTC)..." -ForegroundColor Cyan
Write-Host "Datoformat brukt: StartDate=$StartDate, EndDate=$EndDate (lokal tid, anbefalt format: YYYY-MM-DD)" -ForegroundColor Cyan
Write-Host "RecordType: '$RecordType' (la stå tomt for alle), Users: $usersText" -ForegroundColor Cyan
Write-Host "Interval: $IntervalMinutes minutter, ResultSize: $ResultSize" -ForegroundColor Cyan
Write-Host "Output CSV : $OutputFile" -ForegroundColor Cyan
Write-Host "Log file   : $LogFile" -ForegroundColor Cyan
""

if (Test-Path -Path $OutputFile) {
    Remove-Item -Path $OutputFile -Force
}

$totalCount = 0
[DateTime]$currentStart = $start
[DateTime]$currentEnd   = $end

$totalMinutes = ($end - $start).TotalMinutes
$totalIntervals = [Math]::Ceiling($totalMinutes / $IntervalMinutes)
$currentIntervalNumber = 0
$scriptStartTime = Get-Date

while ($true) {

    $currentEnd = $currentStart.AddMinutes($IntervalMinutes)
    if ($currentEnd -gt $end) {
        $currentEnd = $end
    }

    if ($currentStart -eq $currentEnd) {
        break
    }

    $currentIntervalNumber++

    $percent = [Math]::Round(($currentIntervalNumber / $totalIntervals) * 100, 1)

    $elapsed = (Get-Date) - $scriptStartTime
    if ($currentIntervalNumber -gt 0 -and $elapsed.TotalSeconds -gt 0) {
        $estimatedTotal   = ($elapsed.TotalSeconds / $currentIntervalNumber) * $totalIntervals
        $remainingSeconds = [Math]::Max(0, $estimatedTotal - $elapsed.TotalSeconds)
        $remainingTime    = [TimeSpan]::FromSeconds($remainingSeconds)
    }
    else {
        $remainingTime = [TimeSpan]::FromSeconds(0)
    }

    $sessionId = [Guid]::NewGuid().ToString() + "_UALExport_" + (Get-Date -Format "yyyyMMddHHmmssfff")

    Write-Host "-----" -ForegroundColor DarkGray
    Write-Host "Intervall $currentIntervalNumber av $totalIntervals ($percent % fullført)" -ForegroundColor Cyan
    Write-Host "Tid: $currentStart → $currentEnd (UTC)" -ForegroundColor Yellow
    Write-Host ("Estimert gjenstående tid: {0:hh\:mm\:ss}" -f $remainingTime) -ForegroundColor Yellow
    Write-Host ("Total hentet så langt: {0}" -f $totalCount) -ForegroundColor Green
    Write-Host "SessionId: $sessionId" -ForegroundColor DarkGray
    Write-Host ""

    Write-Progress -Activity "UAL eksport" -Status "Intervall $currentIntervalNumber av $totalIntervals" -PercentComplete $percent

    Write-LogFile ("INFO: Interval {0}/{1}: {2} - {3} (SessionId={4})" -f $currentIntervalNumber, $totalIntervals, $currentStart, $currentEnd, $sessionId)
    
    $currentCount = 0
    $results = @()

    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    do {
        try {
            $searchParams = @{
                StartDate      = $currentStart
                EndDate        = $currentEnd
                SessionId      = $sessionId
                SessionCommand = 'ReturnLargeSet'
                ResultSize     = $ResultSize
                ErrorAction    = 'Stop'
            }

            if ($RecordType -and $RecordType.Trim().Length -gt 0) {
                $searchParams.RecordType = $RecordType
            }

            if ($UserIds -and $UserIds.Count -gt 0) {
                $searchParams.UserIds = $UserIds
            }

            $results = Search-UnifiedAuditLog @searchParams
        }
        catch {
            Write-LogFile "ERROR: Search-UnifiedAuditLog failed for $currentStart - $currentEnd. $_"
            Write-Warning "Search-UnifiedAuditLog feilet for intervallet $currentStart - $currentEnd. Se loggfil for detaljer."
            break
        }

        if (($results | Measure-Object).Count -ne 0) {

            if (-not (Test-Path -Path $OutputFile)) {
                $results | Export-Csv -Path $OutputFile -NoTypeInformation -Encoding UTF8
            }
            else {
                $results | Export-Csv -Path $OutputFile -NoTypeInformation -Encoding UTF8 -Append
            }

            $currentTotal = $results[0].ResultCount
            $chunkCount   = $results.Count
            $totalCount  += $chunkCount
            $currentCount += $chunkCount

            Write-LogFile "INFO: Retrieved $currentCount audit records out of total $currentTotal for current interval."

            if ($currentTotal -eq $results[$results.Count - 1].ResultIndex) {
                Write-Host "Ferdig med intervallet ($currentCount treff)" -ForegroundColor Green
                ""
                break
            }
        }

    } while (($results | Measure-Object).Count -ne 0)

    $stopwatch.Stop()
    Write-LogFile ("INFO: Interval {0}/{1} completed in {2} sec. Retrieved {3} records." -f $currentIntervalNumber, $totalIntervals, [int]$stopwatch.Elapsed.TotalSeconds, $currentCount)

    $currentStart = $currentEnd
}

Write-Progress -Activity "UAL eksport" -Completed -Status "Ferdig"

Write-LogFile "END: Retrieved audit records between $start and $end, RecordType='$RecordType', Users='$usersText', PageSize=$ResultSize, total count: $totalCount."
Write-Host "Script complete. Total UAL records retrieved: $totalCount" -ForegroundColor Cyan
Write-Host "CSV: $OutputFile" -ForegroundColor Cyan
Write-Host "Log: $LogFile" -ForegroundColor Cyan

#endregion Start
