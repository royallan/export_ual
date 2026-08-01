<#
.SYNOPSIS
Exports the Unified Audit Log (UAL) for one or more users via the Microsoft Purview
Audit Search Graph API, and seals the export for use as digital evidence in a
suspected account-compromise investigation.

.DESCRIPTION
Uses the Graph audit query API, which runs the search asynchronously on the backend.
It is more reliable than the Search-UnifiedAuditLog cmdlet and returns beyond that
cmdlet's 50,000-record limit. Flow: create a query, poll until status = succeeded,
then retrieve all records with paging.

Authentication goes through the Microsoft Graph PowerShell SDK (Connect-MgGraph), so
you do NOT need to register your own Entra app to get started:

  Interactive (default): sign in with username / password / MFA in the browser. Uses
      Microsoft's pre-consented "Microsoft Graph Command Line Tools" app.
  App-only (optional): certificate + your own app registration, for automated use
      in a platform. Enabled by supplying -ClientId together with a certificate.

Large date ranges are handled automatically. The audit query API enforces an upper
bound per query (typically 180 days). If the requested range exceeds -MaxQueryDays,
the script splits it into chunks under the hood and still delivers a single combined
dataset for the whole period. So a full year of UAL retrieval "just works".

The script writes to a dedicated run folder that never overwrites anything:
  records.jsonl   raw auditLogRecord objects, one per line, auditData intact (primary evidence)
  records.csv     derived, de-duplicated and sorted by createdDateTime (timeline)
  manifest.json   provenance + metadata
  SHA256SUMS.txt  seal (SHA-256 of the evidence files)
  <run>.log       run log in UTC

.NOTES
Requirements:
  - PowerShell 7 or later.
  - The Microsoft.Graph.Authentication module:
        Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
  - A role with read access to the audit log (Global Administrator, Compliance
    Administrator, or a role group holding View-Only Audit Logs).
  - The first interactive run in a tenant may require admin consent for the
    admin-restricted delegated scope AuditLogsQuery.Read.All.

API version: Microsoft moved the AuditLogQuery API from v1.0 back to beta in April
2025. The default is therefore 'beta'. Switch with -GraphApiVersion when v1.0 is
republished. The schema is identical on both.

Author:  (fill in)
Version: 1.2.0
License: (fill in, e.g. MIT)

.EXAMPLE
# Interactive sign-in with MFA, one user, one period
.\export-ual-graph.ps1 -StartDate "2025-07-01" -EndDate "2025-07-31" -UserIds "user@tenant.com"

.EXAMPLE
# Full year. The range is auto-split under the hood and delivered as one dataset.
.\export-ual-graph.ps1 -StartDate "2025-08-01" -EndDate "2026-08-01" -UserIds "user@tenant.com"

.EXAMPLE
# Filter on persistence-relevant operations
.\export-ual-graph.ps1 -StartDate "2025-07-01" -EndDate "2025-07-31" `
    -UserIds "user@tenant.com" -Operations "New-InboxRule","Set-Mailbox","Add-MailboxPermission","UserLoggedIn"

.EXAMPLE
# App-only with a certificate (for automated / platform use)
.\export-ual-graph.ps1 -TenantId <guid> -ClientId <guid> -CertificateThumbprint <thumbprint> `
    -StartDate "2025-07-01" -EndDate "2025-07-31" -UserIds "user@tenant.com"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [DateTime]$StartDate,

    [Parameter(Mandatory = $true)]
    [DateTime]$EndDate,

    # Tenant. Optional for interactive sign-in, required for app-only.
    [Parameter(Mandatory = $false)]
    [string]$TenantId,

    # App-only: supply ClientId + a certificate to use your own app registration.
    # Leave empty for interactive sign-in with MFA.
    [Parameter(Mandatory = $false)]
    [string]$ClientId,

    [Parameter(Mandatory = $false)]
    [string]$CertificateThumbprint,

    [Parameter(Mandatory = $false)]
    [string]$CertificatePath,

    [Parameter(Mandatory = $false)]
    [string]$CertificatePassword,

    # One or more users (UPN) to collect for. Mandatory by design: the script never
    # collects for all users. Separate multiple with commas.
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string[]]$UserIds,

    # Filter on RecordType (name). Empty = all types.
    [Parameter(Mandatory = $false)]
    [string[]]$RecordType,

    # Filter on operations. Empty = all.
    [Parameter(Mandatory = $false)]
    [string[]]$Operations,

    # Free-text search across non-indexed properties.
    [Parameter(Mandatory = $false)]
    [string]$FreeText,

    # Filter on IP addresses.
    [Parameter(Mandatory = $false)]
    [string[]]$IPAddresses,

    # Graph API version: 'beta' (default) or 'v1.0'.
    [Parameter(Mandatory = $false)]
    [ValidateSet('beta','v1.0')]
    [string]$GraphApiVersion = 'beta',

    # Manually override chunk length (hours). 0 = automatic: the script splits by
    # itself when the range exceeds -MaxQueryDays, otherwise a single query.
    [Parameter(Mandatory = $false)]
    [int]$ChunkHours = 0,

    # Maximum days per query. The audit API has an upper bound (typically 180 days).
    # Ranges above this are auto-split into chunks and merged into one dataset.
    [Parameter(Mandatory = $false)]
    [int]$MaxQueryDays = 180,

    # Seconds between each poll of the query status.
    [Parameter(Mandatory = $false)]
    [int]$PollIntervalSeconds = 10,

    # Maximum minutes to wait for a single query to finish.
    [Parameter(Mandatory = $false)]
    [int]$TimeoutMinutes = 60,

    # Root folder for output. Default: current folder.
    [Parameter(Mandatory = $false)]
    [string]$OutputDirectory = (Get-Location).Path
)

$ScriptVersion = "1.2.0"

#region Pre-checks

if ($PSVersionTable.PSVersion.Major -lt 7) {
    Write-Error "Requires PowerShell 7 or later."
    return
}

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Error @"
The Microsoft.Graph.Authentication module is missing. Install it with:
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
and run the script again.
"@
    return
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

if ($EndDate -le $StartDate) {
    Write-Error "EndDate must be later than StartDate."
    return
}

# Auth mode: app-only if ClientId + certificate are supplied, otherwise interactive.
$useAppOnly = [bool]$ClientId -and ($CertificateThumbprint -or $CertificatePath)
if ([bool]$ClientId -and -not ($CertificateThumbprint -or $CertificatePath)) {
    Write-Error "App-only requires both -ClientId and a certificate (-CertificateThumbprint or -CertificatePath). For interactive sign-in, omit -ClientId."
    return
}
if ($useAppOnly -and -not $TenantId) {
    Write-Error "App-only requires -TenantId."
    return
}

[DateTime]$startUtc = $StartDate.ToUniversalTime()
[DateTime]$endUtc   = $EndDate.ToUniversalTime()

$rangeDays = ($endUtc - $startUtc).TotalDays

# Decide chunk length. A manual -ChunkHours wins. Otherwise auto-split when the range
# exceeds the maximum, so that e.g. a full year is delivered as one combined dataset.
if ($ChunkHours -gt 0) {
    $chunkSpan   = [TimeSpan]::FromHours($ChunkHours)
    $chunkReason = "manual -ChunkHours ($ChunkHours h)"
}
elseif ($rangeDays -gt $MaxQueryDays) {
    $chunkSpan   = [TimeSpan]::FromDays($MaxQueryDays)
    $chunkReason = "auto-split (range $([int]$rangeDays) days > max $MaxQueryDays)"
}
else {
    $chunkSpan   = ($endUtc - $startUtc)
    $chunkReason = "single query"
}

# Dedicated run folder that never overwrites anything.
$runStamp = Get-Date -Format "yyyyMMdd-HHmmss"
$runDir   = Join-Path $OutputDirectory ("UAL-Export-{0}" -f $runStamp)
if (Test-Path $runDir) {
    Write-Error "Run folder already exists: $runDir"
    return
}
New-Item -ItemType Directory -Path $runDir | Out-Null

$LogFile   = Join-Path $runDir ("UAL-Export-{0}.log" -f $runStamp)
$jsonlPath = Join-Path $runDir "records.jsonl"
$csvPath   = Join-Path $runDir "records.csv"

#endregion Pre-checks

#region Helpers

function Write-LogFile {
    param([Parameter(Mandatory = $true)][string]$Message)
    $ts = [DateTime]::UtcNow.ToString("o")
    "$ts : $Message" | Out-File -FilePath $LogFile -Append -Encoding UTF8
}

function Get-AuthCertificate {
    param([string]$Thumbprint, [string]$Path, [string]$Password)
    if ($Path) {
        if (-not (Test-Path $Path)) { throw "Certificate file not found: $Path" }
        $pw = if ($Password) { $Password } else { "" }
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
        return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Path, $pw, $flags)
    }
    $tp = ($Thumbprint -replace '\s','').ToUpper()
    foreach ($store in @('Cert:\CurrentUser\My','Cert:\LocalMachine\My')) {
        $c = Get-ChildItem $store -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $tp }
        if ($c) { return $c }
    }
    throw "Certificate with thumbprint $tp not found in CurrentUser or LocalMachine."
}

function Invoke-GraphApi {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [string]$Method = 'GET',
        $Body,
        [int]$MaxRetries = 5
    )
    $attempt = 0
    while ($true) {
        $attempt++
        try {
            $params = @{ Uri = $Uri; Method = $Method; OutputType = 'PSObject'; ErrorAction = 'Stop' }
            if ($Body) {
                # Pass a hashtable, not a JSON string. The SDK serializes it itself and
                # handles arrays correctly. A pre-serialized string gets wrapped wrongly.
                $params.Body        = $Body
                $params.ContentType = 'application/json'
            }
            return Invoke-MgGraphRequest @params
        }
        catch {
            $statusCode = 0
            try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}

            # Graph often puts the useful error message in ErrorDetails.Message
            $errBody = $null
            try { $errBody = $_.ErrorDetails.Message } catch {}
            if (-not $errBody) { $errBody = $_.Exception.Message }

            if (($statusCode -in 429,500,502,503,504) -and $attempt -le $MaxRetries) {
                $retryAfter = 0
                try {
                    $ra = $_.Exception.Response.Headers.RetryAfter
                    if ($ra -and $ra.Delta) { $retryAfter = [int]$ra.Delta.TotalSeconds }
                } catch {}
                if ($retryAfter -le 0) { $retryAfter = [Math]::Min(60, [int][Math]::Pow(2, $attempt)) }
                Write-LogFile "WARN: HTTP $statusCode on $Method $Uri. Attempt $attempt/$MaxRetries, waiting $retryAfter s. $errBody"
                Start-Sleep -Seconds $retryAfter
                continue
            }
            Write-LogFile "ERROR: HTTP $statusCode on $Method $Uri. $errBody"
            throw "HTTP $statusCode on $Method $Uri. $errBody"
        }
    }
}

function Get-FileHashSha256 {
    param([string]$Path)
    (Get-FileHash -Path $Path -Algorithm SHA256).Hash
}

#endregion Helpers

#region Connect

$existing = Get-MgContext -ErrorAction SilentlyContinue

if ($useAppOnly) {
    $cert = Get-AuthCertificate -Thumbprint $CertificateThumbprint -Path $CertificatePath -Password $CertificatePassword
    if (-not ($existing -and $existing.AuthType -eq 'AppOnly' -and $existing.ClientId -eq $ClientId)) {
        Write-Host "Connecting to Graph (app-only, certificate)..." -ForegroundColor Cyan
        Connect-MgGraph -TenantId $TenantId -ClientId $ClientId -Certificate $cert -NoWelcome -ErrorAction Stop
    }
}
else {
    $needConnect = $true
    if ($existing -and $existing.AuthType -eq 'Delegated' -and ($existing.Scopes -contains 'AuditLogsQuery.Read.All')) {
        $needConnect = $false
    }
    if ($needConnect) {
        Write-Host "Connecting to Graph (interactive, MFA in browser)..." -ForegroundColor Cyan
        $connectParams = @{ Scopes = 'AuditLogsQuery.Read.All'; NoWelcome = $true; ErrorAction = 'Stop' }
        if ($TenantId) { $connectParams.TenantId = $TenantId }
        Connect-MgGraph @connectParams
    }
}

$ctx = Get-MgContext -ErrorAction Stop
$authIdentity = if ($ctx.Account) { $ctx.Account } elseif ($ctx.ClientId) { "app:$($ctx.ClientId)" } else { "unknown" }
Write-Host "Connected as: $authIdentity (AuthType: $($ctx.AuthType), Tenant: $($ctx.TenantId))" -ForegroundColor Green

#endregion Connect

#region Query function

function Invoke-AuditQuery {
    param([DateTime]$RangeStart, [DateTime]$RangeEnd)

    $base = "https://graph.microsoft.com/$GraphApiVersion/security/auditLog/queries"

    $body = [ordered]@{
        displayName         = "UAL-Export-$runStamp"
        filterStartDateTime = $RangeStart.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        filterEndDateTime   = $RangeEnd.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    }
    if ($UserIds)     { $body.userPrincipalNameFilters = @($UserIds) }
    if ($RecordType)  { $body.recordTypeFilters        = @($RecordType) }
    if ($Operations)  { $body.operationFilters         = @($Operations) }
    if ($FreeText)    { $body.keywordFilter            = $FreeText }
    if ($IPAddresses) { $body.ipAddressFilters         = @($IPAddresses) }

    $created = Invoke-GraphApi -Uri $base -Method POST -Body $body
    $queryId = $created.id
    Write-LogFile "INFO: Created query $queryId for $($RangeStart.ToString('o')) - $($RangeEnd.ToString('o'))."
    Write-Host "  Query created: $queryId" -ForegroundColor DarkGray

    # Poll until done
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $status = $null
    do {
        Start-Sleep -Seconds $PollIntervalSeconds
        $status = Invoke-GraphApi -Uri "$base/$queryId" -Method GET
        Write-Host "  Status: $($status.status)" -ForegroundColor DarkGray
        if ((Get-Date) -gt $deadline) {
            throw "Timed out after $TimeoutMinutes min waiting for query $queryId (last status: $($status.status))."
        }
    } while ($status.status -in 'notStarted','running')

    if ($status.status -ne 'succeeded') {
        throw "Query $queryId ended with status $($status.status)."
    }

    # Retrieve records with paging
    $records = [System.Collections.Generic.List[object]]::new()
    $uri = "$base/$queryId/records?`$top=999"
    do {
        $page = Invoke-GraphApi -Uri $uri -Method GET
        if ($page.value) { foreach ($r in $page.value) { $records.Add($r) } }
        $uri = $page.'@odata.nextLink'
        Write-Host "  Retrieved $($records.Count) records..." -ForegroundColor DarkGray
    } while ($uri)

    Write-LogFile "INFO: Query $queryId done. Retrieved $($records.Count) records."
    return $records
}

#endregion Query function

#region Run

$usersText = ($UserIds -join ", ")

Write-Host "Purview Audit Search Graph API export" -ForegroundColor Cyan
Write-Host "Period (UTC): $($startUtc.ToString('o')) - $($endUtc.ToString('o'))" -ForegroundColor Cyan
Write-Host "Users       : $usersText" -ForegroundColor Cyan
Write-Host "API version : $GraphApiVersion" -ForegroundColor Cyan
Write-Host "Auth        : $($ctx.AuthType)" -ForegroundColor Cyan
Write-Host "Chunking    : $chunkReason" -ForegroundColor Cyan
Write-Host "Run folder  : $runDir" -ForegroundColor Cyan
Write-Host ""

Write-LogFile "BEGIN: export-ual-graph.ps1 v$ScriptVersion. Period $($startUtc.ToString('o')) - $($endUtc.ToString('o')), users='$usersText', API=$GraphApiVersion, auth=$($ctx.AuthType), identity=$authIdentity, chunking='$chunkReason'."

$all        = [System.Collections.Generic.List[object]]::new()
$gaps       = [System.Collections.Generic.List[string]]::new()
$chunkCount = 0

# One unified loop. When splitting is not needed, a single chunk covers the whole period.
$cursor = $startUtc
while ($cursor -lt $endUtc) {
    $chunkEnd = $cursor.Add($chunkSpan)
    if ($chunkEnd -gt $endUtc) { $chunkEnd = $endUtc }
    $chunkCount++
    Write-Host "Chunk $chunkCount : $($cursor.ToString('o')) - $($chunkEnd.ToString('o'))" -ForegroundColor Yellow
    try {
        $recs = Invoke-AuditQuery -RangeStart $cursor -RangeEnd $chunkEnd
        foreach ($r in $recs) { $all.Add($r) }
    }
    catch {
        $gapMsg = "$($cursor.ToString('o')) - $($chunkEnd.ToString('o')) : $($_.Exception.Message)"
        $gaps.Add($gapMsg)
        Write-LogFile "GAP: $gapMsg"
        Write-Warning "Chunk $chunkCount failed, recorded as a gap. $($_.Exception.Message)"
    }
    $cursor = $chunkEnd
}

# De-duplicate on id (keep records without an id)
$withId    = $all | Where-Object { $_.id }
$withoutId = @($all | Where-Object { -not $_.id })
$unique    = @($withId | Sort-Object id -Unique) + $withoutId

Write-Host ""
Write-Host "Total retrieved: $($all.Count). Unique after dedup: $($unique.Count)." -ForegroundColor Green

# Write raw JSONL (primary evidence)
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$sw = [System.IO.StreamWriter]::new($jsonlPath, $false, $utf8NoBom)
try {
    foreach ($r in $unique) {
        $sw.WriteLine(($r | ConvertTo-Json -Depth 25 -Compress))
    }
}
finally {
    $sw.Close()
}

# Write derived CSV, sorted by createdDateTime
if ($unique.Count -gt 0) {
    $unique |
        Sort-Object { try { [datetime]$_.createdDateTime } catch { [datetime]::MinValue } } |
        Select-Object `
            createdDateTime, userPrincipalName, operation, auditLogRecordType, service, `
            clientIp, objectId, id, `
            @{ Name = 'auditData'; Expression = { if ($_.auditData) { $_.auditData | ConvertTo-Json -Depth 25 -Compress } else { $null } } } |
        Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
}
else {
    "" | Out-File -FilePath $csvPath -Encoding UTF8
}

Write-LogFile "INFO: Wrote $($unique.Count) records to records.jsonl and records.csv."
Write-LogFile "END: Done. Gaps recorded: $($gaps.Count)."

# Manifest with provenance
$manifest = [ordered]@{
    tool               = "export-ual-graph.ps1"
    toolVersion        = $ScriptVersion
    generatedUtc       = [DateTime]::UtcNow.ToString("o")
    operator           = $authIdentity
    hostName           = $env:COMPUTERNAME
    powerShellVersion  = $PSVersionTable.PSVersion.ToString()
    tenantId           = $ctx.TenantId
    authType           = $ctx.AuthType
    clientId           = $ctx.ClientId
    graphEndpoint      = "https://graph.microsoft.com/$GraphApiVersion/security/auditLog/queries"
    query              = [ordered]@{
        startUtc                 = $startUtc.ToString("o")
        endUtc                   = $endUtc.ToString("o")
        userPrincipalNameFilters = $UserIds
        recordTypeFilters        = $RecordType
        operationFilters         = $Operations
        keywordFilter            = $FreeText
        ipAddressFilters         = $IPAddresses
        chunkHours               = $ChunkHours
        maxQueryDays             = $MaxQueryDays
        chunkStrategy            = $chunkReason
        chunkCount               = $chunkCount
    }
    rawRecordCount     = $all.Count
    uniqueRecordCount  = $unique.Count
    gaps               = $gaps
}
$manifestPath = Join-Path $runDir "manifest.json"
$manifest | ConvertTo-Json -Depth 12 | Out-File -FilePath $manifestPath -Encoding UTF8

# Seal: SHA-256 of the evidence files. SHA256SUMS.txt is the seal and is not hashed itself.
$sealTargets = @($jsonlPath, $csvPath, $manifestPath, $LogFile)
$sumsPath = Join-Path $runDir "SHA256SUMS.txt"
$sumsLines = foreach ($f in $sealTargets) {
    if (Test-Path $f) { "{0}  {1}" -f (Get-FileHashSha256 $f), (Split-Path $f -Leaf) }
}
$sumsLines | Out-File -FilePath $sumsPath -Encoding UTF8

Write-Host ""
Write-Host "Done." -ForegroundColor Cyan
Write-Host "Folder    : $runDir" -ForegroundColor Cyan
Write-Host "JSONL     : records.jsonl ($($unique.Count) records, primary evidence)" -ForegroundColor Cyan
Write-Host "CSV       : records.csv (sorted timeline)" -ForegroundColor Cyan
Write-Host "Manifest  : manifest.json" -ForegroundColor Cyan
Write-Host "Seal      : SHA256SUMS.txt" -ForegroundColor Cyan
if ($gaps.Count -gt 0) {
    Write-Host "WARNING   : $($gaps.Count) gap(s) recorded. See manifest.json and the log." -ForegroundColor Red
}

#endregion Run
