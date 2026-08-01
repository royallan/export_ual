# export-ual-graph

Export the Microsoft 365 **Unified Audit Log (UAL)** for one or more users via the
**Microsoft Purview Audit Search Graph API**, and seal the result for use as digital
evidence in a suspected account-compromise investigation.

This is a single self-contained PowerShell script. It is built for incident response:
correctness, completeness and integrity over convenience.

## Why the Graph API instead of Search-UnifiedAuditLog

The classic `Search-UnifiedAuditLog` cmdlet returns unsorted data with duplicates,
caps a session at 50,000 records, and has a long history of reliability issues. The
Purview Audit Search Graph API runs the search asynchronously on the backend, is more
reliable, and returns beyond the 50,000-record limit. This script creates a query,
polls until it succeeds, then retrieves every record with paging.

> Note: Microsoft moved the AuditLogQuery API from `v1.0` back to `beta` in April 2025
> to address issues. The default endpoint is therefore `beta`. Switch with
> `-GraphApiVersion v1.0` once Microsoft republishes it. The schema is identical.

## What you get

Each run writes to its own timestamped folder that never overwrites anything:

| File | Purpose |
|------|---------|
| `records.jsonl` | Raw `auditLogRecord` objects, one per line, with `auditData` intact. **This is the primary evidence.** |
| `records.csv` | Derived, de-duplicated, sorted by `createdDateTime`. A readable timeline. |
| `manifest.json` | Provenance: operator, host, tenant, auth type, query parameters, record counts, and any gaps. |
| `SHA256SUMS.txt` | SHA-256 of the evidence files. The seal. |
| `UAL-Export-*.log` | Run log in UTC. |

The primary evidence is the JSONL. The CSV is for human review, not the source of
truth.

## Requirements

- **PowerShell 7 or later.**
- The **Microsoft.Graph.Authentication** module:
  ```powershell
  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
  ```
- A role with read access to the audit log: **Global Administrator**,
  **Compliance Administrator**, or a role group holding **View-Only Audit Logs**.
- Auditing must be enabled in the tenant (it is on by default for most modern SKUs).

No custom Entra app registration is required to get started. Interactive sign-in uses
Microsoft's pre-consented "Microsoft Graph Command Line Tools" app.

> The first interactive run in a tenant may prompt for **admin consent** to the
> admin-restricted delegated scope `AuditLogsQuery.Read.All`. An administrator needs to
> approve this once.

## Usage

Interactive sign-in with MFA, one user, one period:

```powershell
.\export-ual-graph.ps1 -StartDate "2025-07-01" -EndDate "2025-07-31" -UserIds "user@tenant.com"
```

A full year. The range is auto-split under the hood and delivered as one dataset:

```powershell
.\export-ual-graph.ps1 -StartDate "2025-08-01" -EndDate "2026-08-01" -UserIds "user@tenant.com"
```

Filter on persistence-relevant operations:

```powershell
.\export-ual-graph.ps1 -StartDate "2025-07-01" -EndDate "2025-07-31" `
    -UserIds "user@tenant.com" `
    -Operations "New-InboxRule","Set-Mailbox","Add-MailboxPermission","UserLoggedIn"
```

App-only with a certificate, for automated or platform use:

```powershell
.\export-ual-graph.ps1 -TenantId <guid> -ClientId <guid> -CertificateThumbprint <thumbprint> `
    -StartDate "2025-07-01" -EndDate "2025-07-31" -UserIds "user@tenant.com"
```

## Parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `-StartDate` | yes | | Start of the range. Use `YYYY-MM-DD` to avoid locale ambiguity. |
| `-EndDate` | yes | | End of the range (exclusive at the given instant). |
| `-UserIds` | yes | | One or more UPNs. The script never collects for all users. |
| `-TenantId` | no | | Optional for interactive, required for app-only. |
| `-ClientId` | no | | Supply with a certificate to use app-only auth. |
| `-CertificateThumbprint` | no | | Certificate from `Cert:\CurrentUser\My` or `LocalMachine\My`. |
| `-CertificatePath` / `-CertificatePassword` | no | | Alternatively load a `.pfx`. |
| `-RecordType` | no | all | Filter on record type name(s). |
| `-Operations` | no | all | Filter on operation name(s). |
| `-FreeText` | no | | Free-text search across non-indexed properties. |
| `-IPAddresses` | no | | Filter on IP address(es). |
| `-GraphApiVersion` | no | `beta` | `beta` or `v1.0`. |
| `-ChunkHours` | no | `0` | Manual chunk length in hours. `0` = automatic. |
| `-MaxQueryDays` | no | `180` | Auto-split threshold. Ranges above this are chunked and merged. |
| `-PollIntervalSeconds` | no | `10` | Seconds between status polls. |
| `-TimeoutMinutes` | no | `60` | Max wait for a single query. |
| `-OutputDirectory` | no | current | Root folder for the run folder. |

## Date handling

Dates are parsed as `[DateTime]` using the host's culture. Use ISO format
(`"2026-01-01"`) to stay unambiguous across machines. A bare date is local midnight,
which the script converts to UTC. To include a full day, set `-EndDate` to the next
day (the end instant is the boundary). All timestamps in the output and log are UTC.

## Verifying the seal

`SHA256SUMS.txt` contains the SHA-256 of each evidence file. To verify integrity later:

```powershell
Get-FileHash .\records.jsonl -Algorithm SHA256
```

Compare the hash against the matching line in `SHA256SUMS.txt`. On Linux/macOS you can
also run `sha256sum -c SHA256SUMS.txt` from inside the run folder.

## Notes and caveats

- **The API is asynchronous and can be slow.** A query may sit in `notStarted` or
  `running` for a while before it succeeds, even for a small range. This is expected.
- **Large ranges are chunked automatically.** If the range exceeds `-MaxQueryDays`
  (default 180), the script splits it, runs a query per chunk, and merges everything
  into one de-duplicated dataset. If a single chunk fails, that period is recorded as a
  gap in the manifest and the rest still completes, so you always know what is missing.
- **Ingestion latency.** Very recent events may not have landed yet. For an active case,
  re-run later to catch late-arriving records; duplicates are removed on merge.
- **Scope of the user filter.** Filtering by UPN captures what the user's account *did*.
  It does not necessarily capture what was done *to* the account by another identity, for
  example an attacker reading the mailbox via a granted delegate, or a newly added guest.
  For a full compromise picture, combine this with Entra sign-in logs, Identity
  Protection, and delegate/permission-change collection.

## Disclaimer

Provided as-is, without warranty. Verify results independently before relying on them in
any formal investigation. You are responsible for complying with applicable law and your
organization's authorization requirements when collecting audit data.

## License

Released under the MIT License. Free to use, modify and distribute.
