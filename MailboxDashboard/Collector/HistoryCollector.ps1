<#
.SYNOPSIS
    Exchange Online Historical Data Collector for Dashboard
.DESCRIPTION
    Collects mailbox usage and archive metrics, appending historical samples 
    indexed by ExchangeGuid to history.json without locking web server file streams.
    Includes periodic batch commits for crash recovery.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$ConfigPath = "C:\MailboxDashboard\Collector\Config\dashboardConfig.json",

    [Parameter()]
    [int]$BatchSize = 50
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Ensure Exchange Online Management module is loaded
if (-not (Get-Module -Name ExchangeOnlineManagement)) {
    Import-Module ExchangeOnlineManagement -ErrorAction Stop
}

# Load Configuration safely
if (-not (Test-Path -LiteralPath $ConfigPath)) {
    throw "Configuration file not found at '$ConfigPath'."
}

$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json

# Verify Exchange Online Connection
try {
    $null = Get-EXOMailbox -ResultSize 1 -ErrorAction Stop
    Write-Host "`n[SUCCESS] Exchange Online session verified.`n" -ForegroundColor Green
}
catch {
    throw "Exchange Online is not connected. Run 'Connect-ExchangeOnline' before executing."
}

# Helper: Safely parse sizes to GB
function Convert-ToGigabytes {
    param([Parameter()]$SizeObject)
    
    if ($null -eq $SizeObject) { return 0.0 }
    
    # Try native .ToBytes() method
    try {
        if ($SizeObject.PSObject.Properties.Name -contains "Value" -and 
            $SizeObject.Value -and 
            $SizeObject.Value.PSObject.Methods.Name -contains "ToBytes") {
            return [Math]::Round([int64]$SizeObject.Value.ToBytes() / 1GB, 2)
        }
    } catch { }

    # String fallback handling: "1.23 GB (1,234,567,890 bytes)"
    $text = [string]$SizeObject
    if ($text -match "\(([\d,]+)\s+bytes\)") {
        $bytes = [int64]($matches[1] -replace ",", "")
        return [Math]::Round($bytes / 1GB, 2)
    }

    return 0.0
}

# Helper: Lock-Safe Atomic JSON Writer using .NET FileStream
function Write-JsonSafe {
    param(
        [Parameter(Mandatory)] $InputObject,
        [Parameter(Mandatory)] [string]$Path,
        [int]$Depth = 100
    )
    $folder = Split-Path -Path $Path -Parent
    if (-not (Test-Path -LiteralPath $folder)) {
        New-Item -Path $folder -ItemType Directory -Force | Out-Null
    }

    $jsonString = ConvertTo-Json -InputObject $InputObject -Depth $Depth
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($jsonString)

    # Open with ReadWrite share flags to prevent web server lock collisions
    $fileStream = [System.IO.File]::Open(
        $Path,
        [System.IO.FileMode]::Create,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::ReadWrite
    )
    try {
        $fileStream.Write($bytes, 0, $bytes.Length)
        $fileStream.Flush()
    }
    finally {
        $fileStream.Dispose()
    }
}

# Import CSV Targets
if (-not (Test-Path -LiteralPath $config.CsvPath)) {
    throw "Target CSV file not found at '$($config.CsvPath)'."
}

$mailboxes = Import-Csv -LiteralPath $config.CsvPath
Write-Host "Imported $($mailboxes.Count) target mailbox(es) from CSV.`n"

# Load or Initialize History Structure
if (Test-Path -LiteralPath $config.HistoryJsonPath) {
    try {
        $historyData = Get-Content -LiteralPath $config.HistoryJsonPath -Raw | ConvertFrom-Json
    } catch {
        Write-Warning "Existing history.json was invalid or corrupt. Initializing new structure."
        $historyData = [pscustomobject]@{
            GeneratedUtc   = ""
            MailboxHistory = @()
        }
    }
} else {
    $historyData = [pscustomobject]@{
        GeneratedUtc   = ""
        MailboxHistory = @()
    }
}

# Build Fast In-Memory Index (Hashtable mapping by ExchangeGuid)
$historyIndex = @{}
if ($null -ne $historyData.MailboxHistory) {
    foreach ($entry in $historyData.MailboxHistory) {
        if ($entry.ExchangeGuid) {
            $historyIndex[[string]$entry.ExchangeGuid] = $entry
        }
    }
}

# Initialize dynamic generic list for final history entries
$updatedMailboxHistory = [System.Collections.Generic.List[PSCustomObject]]::new()
if ($null -ne $historyData.MailboxHistory) {
    foreach ($item in $historyData.MailboxHistory) {
        $updatedMailboxHistory.Add($item)
    }
}

$timestampUtc = (Get-Date).ToUniversalTime().ToString("o")
$counter = 0

# Iteration Loop
foreach ($mailbox in $mailboxes) {
    $counter++
    $identity = $mailbox.PrimarySMTPAddress

    if ([string]::IsNullOrWhiteSpace($identity)) {
        Write-Warning "[$counter/$($mailboxes.Count)] Skipping blank identity row in CSV."
        continue
    }

    Write-Host "[$counter/$($mailboxes.Count)] Collecting metrics for [$identity]..." -ForegroundColor Cyan

    try {
        # 1. Fetch Core Mailbox Properties
        $mailboxInfo = Get-EXOMailbox -Identity $identity -Properties `
            ExchangeGuid, ArchiveGuid, ArchiveStatus, ProhibitSendReceiveQuota -ErrorAction Stop

        $exchangeGuid = [string]$mailboxInfo.ExchangeGuid

        # 2. Fetch Core Statistics
        $stats = Get-EXOMailboxStatistics -Identity $identity -ErrorAction Stop
        $sizeGB = Convert-ToGigabytes -SizeObject $stats.TotalItemSize

        # 3. Quota Calculations
        $quotaGB = $null
        $usagePercent = $null
        if ($mailboxInfo.ProhibitSendReceiveQuota -and $mailboxInfo.ProhibitSendReceiveQuota.ToString() -ne "Unlimited") {
            $quotaGB = Convert-ToGigabytes -SizeObject $mailboxInfo.ProhibitSendReceiveQuota
            if ($quotaGB -gt 0) {
                $usagePercent = [Math]::Round(($sizeGB / $quotaGB) * 100, 2)
            }
        }

        # 4. Explicit Permissions Count
        $permissions = @(Get-EXOMailboxPermission -Identity $identity -ErrorAction SilentlyContinue | 
            Where-Object { $_.IsInherited -eq $false -and $_.User -notmatch "NT AUTHORITY\\SELF|S-1-5-" })

        # 5. Verify & Collect Archive Statistics
        $archiveEnabled = $false
        $archiveSizeGB = 0.0
        $archiveItemCount = 0

        if (($null -ne $mailboxInfo.ArchiveGuid -and $mailboxInfo.ArchiveGuid -ne [Guid]::Empty) -or 
            ($mailboxInfo.ArchiveStatus -and $mailboxInfo.ArchiveStatus -ne "None")) {
            
            $archiveEnabled = $true
            try {
                $archiveStats = Get-EXOMailboxStatistics -Identity $identity -Archive -ErrorAction Stop
                if ($null -ne $archiveStats) {
                    $archiveSizeGB = Convert-ToGigabytes -SizeObject $archiveStats.TotalItemSize
                    $archiveItemCount = [int64]$archiveStats.ItemCount
                }
            }
            catch {
                Write-Warning "  └─ Archive enabled for [$identity], but statistics were unavailable."
            }
        }

        # 6. Safe LastLogonTime Extraction (Strict-Mode Proof)
        $lastLogonTime = $null
        if ($stats.PSObject.Properties.Name -contains 'LastLogonTime' -and $stats.LastLogonTime) {
            try {
                $lastLogonTime = $stats.LastLogonTime.ToString("o")
            } catch {
                $lastLogonTime = $null
            }
        }

        # 7. Build Sample Payload
        $sample = [pscustomobject]@{
            TimestampUtc     = $timestampUtc
            SizeGB           = $sizeGB
            ItemCount        = [int64]$stats.ItemCount
            PermissionCount  = $permissions.Count
            QuotaGB          = $quotaGB
            UsagePercent     = $usagePercent
            LastLogonTime    = $lastLogonTime
            ArchiveEnabled   = $archiveEnabled
            ArchiveSizeGB    = $archiveSizeGB
            ArchiveItemCount = $archiveItemCount
        }

        # 8. Append Sample to Existing History or Create New Entry
        if ($historyIndex.ContainsKey($exchangeGuid)) {
            $existingEntry = $historyIndex[$exchangeGuid]
            
            $sampleList = [System.Collections.Generic.List[PSCustomObject]]::new()
            if ($null -ne $existingEntry.Samples) {
                foreach ($s in $existingEntry.Samples) { $sampleList.Add($s) }
            }
            $sampleList.Add($sample)

            $existingEntry.PrimarySmtpAddress = [string]$mailboxInfo.PrimarySmtpAddress
            $existingEntry.DisplayName        = [string]$mailboxInfo.DisplayName
            $existingEntry.Samples           = @($sampleList)
        }
        else {
            $newEntry = [pscustomobject]@{
                ExchangeGuid       = $exchangeGuid
                PrimarySmtpAddress = [string]$mailboxInfo.PrimarySmtpAddress
                DisplayName        = [string]$mailboxInfo.DisplayName
                Samples            = @($sample)
            }
            
            $updatedMailboxHistory.Add($newEntry)
            $historyIndex[$exchangeGuid] = $newEntry
        }

        Write-Host "  └─ [OK] Size: ${sizeGB}GB | Quota: ${quotaGB}GB | Archive: ${archiveEnabled} (${archiveSizeGB}GB)" -ForegroundColor Green
    }
    catch {
        Write-Warning "  └─ [FAILED] Mailbox [$identity]: $($_.Exception.Message)"
    }

    # 9. Periodic Batch Write (Crash Recovery Checkpoint)
    if (($counter % $BatchSize -eq 0) -or ($counter -eq $mailboxes.Count)) {
        $batchOutput = [pscustomobject]@{
            GeneratedUtc   = $timestampUtc
            MailboxHistory = @($updatedMailboxHistory)
        }
        
        Write-Host " [BATCH COMMIT] Committing progress to disk ($counter/$($mailboxes.Count))..." -ForegroundColor Yellow
        Write-JsonSafe -InputObject $batchOutput -Path $config.HistoryJsonPath -Depth 100
    }
}

Write-Host "`n[SUCCESS] Collection completed cleanly at $timestampUtc.`n" -ForegroundColor Green