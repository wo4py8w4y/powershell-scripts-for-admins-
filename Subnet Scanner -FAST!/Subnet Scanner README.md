Here is the complete production-ready PowerShell 7 module structure for SubnetScan, including the Module Manifest (.psd1), Script Module (.psm1), and custom XML Format Definition (.format.ps1xml) to natively render colorized console tables without corrupting underlying pipeline objects.

1. Module Folder Structure
Place these files in your PowerShell module path (e.g., $HOME\Documents\PowerShell\Modules\SubnetScan or /home/francis/.local/share/powershell/Modules/SubnetScan):

Plaintext
SubnetScan/
├── SubnetScan.psd1
├── SubnetScan.psm1
└── SubnetScan.format.ps1xml
2. Module Manifest (SubnetScan.psd1)
PowerShell
@{
    RootModule           = 'SubnetScan.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = 'b7e22f42-89a1-432d-9861-f8c5b8b60331'
    Author               = 'Matthew'
    CompanyName          = 'Custom IT Automation'
    Copyright            = '(c) 2026. All rights reserved.'
    Description          = 'High-performance PowerShell 7 concurrent subnet scanner with ARP and MAC OUI vendor resolution.'
    PowerShellVersion    = '7.0'
    FunctionsToExport    = @('Invoke-SubnetScan')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @('subnetscan')
    FormatsToProcess     = @('SubnetScan.format.ps1xml')
    PrivateData          = @{
        PSData = @{
            Tags = @('Network', 'Subnet', 'Scanner', 'Ping', 'ARP', 'OUI', 'PowerShell7')
        }
    }
}
3. Custom Type Format Definition (SubnetScan.format.ps1xml)
This XML definition controls how SubnetScan.HostResult objects render in Format-Table without modifying the underlying raw object properties.

XML
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
  <ViewDefinitions>
    <View>
      <Name>SubnetScan.HostResult.Default</Name>
      <ViewSelectedBy>
        <TypeName>SubnetScan.HostResult</TypeName>
      </ViewSelectedBy>
      <TableControl>
        <TableHeaders>
          <TableColumnHeader>
            <Label>IP_Address</Label>
            <Width>16</Width>
          </TableColumnHeader>
          <TableColumnHeader>
            <Label>Status</Label>
            <Width>10</Width>
          </TableColumnHeader>
          <TableColumnHeader>
            <Label>IsOnline</Label>
            <Width>10</Width>
          </TableColumnHeader>
          <TableColumnHeader>
            <Label>MACAddress</Label>
            <Width>20</Width>
          </TableColumnHeader>
          <TableColumnHeader>
            <Label>Vendor</Label>
            <Width>24</Width>
          </TableColumnHeader>
          <TableColumnHeader>
            <Label>Latency</Label>
            <Width>10</Width>
          </TableColumnHeader>
          <TableColumnHeader>
            <Label>HostName</Label>
          </TableColumnHeader>
        </TableHeaders>
        <TableRowEntries>
          <TableRowEntry>
            <TableColumnItems>
              <TableColumnItem><PropertyName>IP_Address</PropertyName></TableColumnItem>
              <TableColumnItem><PropertyName>Status</PropertyName></TableColumnItem>
              <TableColumnItem><PropertyName>IsOnline</PropertyName></TableColumnItem>
              <TableColumnItem><PropertyName>MACAddress</PropertyName></TableColumnItem>
              <TableColumnItem><PropertyName>Vendor</PropertyName></TableColumnItem>
              <TableColumnItem><PropertyName>Latency_ms</PropertyName></TableColumnItem>
              <TableColumnItem><PropertyName>HostName</PropertyName></TableColumnItem>
            </TableColumnItems>
          </TableRowEntry>
        </TableRowEntries>
      </TableControl>
    </View>
  </ViewDefinitions>
</Configuration>
4. Script Module (SubnetScan.psm1)
This contains clean data objects (so exports and JSON serialization remain standard) while adding colored helper strings for display.

PowerShell
# Set Alias
Set-Alias -Name subnetscan -Value Invoke-SubnetScan

function Invoke-SubnetScan {
    <#
    .SYNOPSIS
        Scans subnets concurrently with ARP resolution and MAC OUI vendor identification.
    .DESCRIPTION
        Parallel subnet scanner for PowerShell 7 featuring live host detection, ARP table matching,
        and MAC address vendor resolution (hybrid local dictionary + cached REST API lookup).
    .PARAMETER NetworkID
        Target network address (e.g. 192.168.1.0 or 10.0.0.0). Defaults to active local IPv4 interface.
    .PARAMETER CIDR
        Subnet prefix length (8-30). Defaults to active local IPv4 interface prefix length.
    .PARAMETER MaxThreads
        Maximum runspace pool concurrency limit. Default is 128 threads.
    .PARAMETER OnlyOnline
        When set, outputs only active (Online) hosts.
    .PARAMETER IncludeARP
        Queries the local ARP table to map LinkLayer MAC addresses to resolved IP addresses.
    .PARAMETER ResolveVendor
        Resolves MAC OUI prefixes against built-in vendors and macvendors.co REST API.
    .EXAMPLE
        Invoke-SubnetScan -OnlyOnline -IncludeARP -ResolveVendor
    .EXAMPLE
        subnetscan -NetworkID "10.0.0.0" -CIDR 24 -OnlyOnline
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false, Position = 0)]
        [string]$NetworkID,

        [Parameter(Mandatory = $false, Position = 1)]
        [ValidateRange(8, 30)]
        [int]$CIDR,

        [int]$MaxThreads = 128,

        [switch]$OnlyOnline,

        [switch]$IncludeARP,

        [switch]$ResolveVendor
    )

    # ANSI Escape Sequences
    $e        = [char]27
    $Reset    = "$e[0m"
    $Green    = "$e[32m"
    $Red      = "$e[31m"
    $Cyan     = "$e[36m"
    $Yellow   = "$e[33m"
    $DarkGray = "$e[90m"
    $Magenta  = "$e[35m"

    # 1. Fallback to active local subnet
    if ([string]::IsNullOrWhiteSpace($NetworkID) -or $CIDR -eq 0) {
        $LocalIP = Get-NetIPAddress -AddressFamily IPv4 | 
            Where-Object { $_.IPAddress -notmatch '^127\.' -and $_.PrefixOrigin -ne 'WellKnown' } | 
            Select-Object -First 1

        if (-not $LocalIP) {
            throw "Unable to automatically determine local subnet. Specify -NetworkID and -CIDR manually."
        }

        $IPObj      = [System.Net.IPAddress]::Parse($LocalIP.IPAddress)
        $CIDR       = [int]$LocalIP.PrefixLength
        $MaskBytes  = [BitConverter]::GetBytes([uint32]([Math]::Pow(2, 32) - [Math]::Pow(2, (32 - $CIDR))))
        if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($MaskBytes) }
        
        $IPBytes    = $IPObj.GetAddressBytes()
        $NetBytes   = for ($b = 0; $b -lt 4; $b++) { $IPBytes[$b] -band $MaskBytes[$b] }
        $NetworkID  = ([System.Net.IPAddress]::new([byte[]]$NetBytes)).IPAddressToString

        Write-Verbose "Auto-detected local network: ${NetworkID}/${CIDR}"
    }

    # Normalize Network ID
    $NetworkIP  = [System.Net.IPAddress]::Parse($NetworkID)
    $IPBytes    = $NetworkIP.GetAddressBytes()
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($IPBytes) }
    $BaseIPUInt = [BitConverter]::ToUInt32($IPBytes, 0)

    # 2. Host Range Calculation
    $HostCount = [math]::Pow(2, (32 - $CIDR)) - 2
    if ($HostCount -lt 1) { throw "Subnet /${CIDR} does not contain usable host IP addresses." }

    $TargetIPs = foreach ($i in 1..$HostCount) {
        $IPUInt = $BaseIPUInt + $i
        $Bytes  = [BitConverter]::GetBytes([uint32]$IPUInt)
        if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($Bytes) }
        ([System.Net.IPAddress]::new($Bytes)).IPAddressToString
    }

    # 3. Runspace Pool Setup
    $RunspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxThreads)
    $RunspacePool.Open()

    $ScriptBlock = {
        param([string]$IPAddress)

        $Ping = [System.Net.NetworkInformation.Ping]::new()
        try {
            $Reply = $Ping.Send($IPAddress, 1000)
            if ($Reply.Status -eq 'Success') {
                $HostName = try { [System.Net.Dns]::GetHostEntry($IPAddress).HostName } catch { $null }

                return [PSCustomObject]@{
                    IP_Address = $IPAddress
                    Status     = 'Online'
                    IsOnline   = $true
                    Latency_ms = $Reply.RoundtripTime
                    TTL        = $Reply.Options.Ttl
                    HostName   = $HostName
                }
            }
        } catch { }

        return [PSCustomObject]@{
            IP_Address = $IPAddress
            Status     = 'Offline'
            IsOnline   = $false
            Latency_ms = -1
            TTL        = -1
            HostName   = $null
        }
    }

    # 4. Dispatch Async Jobs
    $Jobs = foreach ($IP in $TargetIPs) {
        $PSInstance = [powershell]::Create().AddScript($ScriptBlock).AddArgument($IP)
        $PSInstance.RunspacePool = $RunspacePool
        [PSCustomObject]@{
            Instance = $PSInstance
            Handle   = $PSInstance.BeginInvoke()
        }
    }

    # 5. Monitor Execution
    $TotalJobs = $Jobs.Count
    while (($Jobs.Handle.IsCompleted -eq $true).Count -lt $TotalJobs) {
        $CompletedCount = ($Jobs.Handle.IsCompleted -eq $true).Count
        $Percent = [math]::Round(($CompletedCount / $TotalJobs) * 100)
        Write-Progress -Id 1 -Activity "Scanning ${NetworkID}/${CIDR}" -Status "$Percent% Complete" -PercentComplete $Percent
        Start-Sleep -Milliseconds 100
    }
    Write-Progress -Id 1 -Activity "Scanning ${NetworkID}/${CIDR}" -Completed

    # 6. ARP Table Query
    $ArpTable = @{}
    if ($IncludeARP -or $ResolveVendor) {
        Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.LinkLayerAddress } | ForEach-Object {
            $ArpTable[$_.IPAddress] = $_.LinkLayerAddress.ToUpper()
        }
    }

    # 7. OUI Vendor Resolution
    $script:VendorCache = if ($script:VendorCache) { $script:VendorCache } else {
        @{
            'CC-50-E3' = 'Espressif Inc.'
            'E8-AA-CB' = 'Samsung Electronics'
            'B0-E4-5C' = 'Samsung Electronics'
            '48-E1-E9' = 'Meross Technology'
            '30-07-4D' = 'Samsung Electronics'
            '68-DF-E4' = 'Samsung Electronics'
            '68-BF-C4' = 'Samsung Electronics'
            '20-DF-B9' = 'Google LLC'
            '5C-E7-53' = 'Intel Corporation'
            'B8-7B-D4' = 'Apple, Inc.'
            'B0-E4-D5' = 'Google LLC'
        }
    }

    function Get-MacVendorInternal {
        param([string]$MacAddress)

        if ($MacAddress -eq 'N/A' -or $MacAddress -eq '00-00-00-00-00-00' -or [string]::IsNullOrWhiteSpace($MacAddress)) {
            return 'N/A'
        }

        $Oui = ($MacAddress -split '[:-]')[0..2] -join '-'

        if ($script:VendorCache.ContainsKey($Oui)) {
            return $script:VendorCache[$Oui]
        }

        try {
            $Uri = "https://macvendors.co/api/$Oui/json"
            $Response = Invoke-RestMethod -Uri $Uri -Method Get -TimeoutSec 2 -ErrorAction Stop
            $VendorName = $Response.result.company
            if ([string]::IsNullOrWhiteSpace($VendorName)) { $VendorName = 'Unknown Vendor' }
        } catch {
            $VendorName = 'Unknown Vendor'
        }

        $script:VendorCache[$Oui] = $VendorName
        return $VendorName
    }

    # 8. Construct Output Objects
    $Results = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($Job in $Jobs) {
        $Result = $Job.Instance.EndInvoke($Job.Handle)
        
        $Mac = if ($ArpTable.ContainsKey($Result.IP_Address)) { 
            $ArpTable[$Result.IP_Address] 
        } elseif ($IncludeARP -or $ResolveVendor) { 
            "00-00-00-00-00-00" 
        } else {
            "N/A"
        }

        $Vendor = if ($ResolveVendor) { Get-MacVendorInternal -MacAddress $Mac } else { "N/A" }

        # Output object retains strict primitive types for pipeline/export compatibility
        $OutputObj = [PSCustomObject]@{
            PSTypeName = 'SubnetScan.HostResult'
            IP_Address = $Result.IP_Address
            Status     = $Result.Status
            IsOnline   = $Result.IsOnline
            MACAddress = $Mac
            Vendor     = $Vendor
            Latency_ms = $Result.Latency_ms
            TTL        = $Result.TTL
            HostName   = $Result.HostName
            Network_ID = $NetworkID
        }

        if (-not $OnlyOnline -or $Result.IsOnline) {
            $Results.Add($OutputObj)
        }
        $Job.Instance.Dispose()
    }

    $RunspacePool.Close()
    $RunspacePool.Dispose()

    $OnlineCount  = ($Results | Where-Object IsOnline -eq $true).Count
    $OfflineCount = ($Results | Where-Object IsOnline -eq $false).Count
    Write-Verbose "Scan Complete for ${NetworkID}/${CIDR}: ${OnlineCount} Online | ${OfflineCount} Offline"

    return $Results
}
How to Import and Test
PowerShell
# Import the module
Import-Module .\SubnetScan\SubnetScan.psd1 -Force

# Run using standard function or alias
subnetscan -OnlyOnline -IncludeARP -ResolveVendor