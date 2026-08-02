# Get-EntraGroupTreeView

PowerShell function to display an upstream tree of group membership for:

- Entra ID users and groups (via Microsoft Graph)
- On-premises Active Directory users and groups (via RSAT ActiveDirectory module)

It can also list recursive user members for any group node.

## What This Script Does

`Get-EntraGroupTreeView` starts from a user or group and walks upward through parent group memberships (`memberOf`) to print a tree.

Key behavior:

- Supports both cloud (`Entra ID`) and on-prem (`-OnPremAD`)
- Accepts either `-User` or `-Group`
- Handles nested memberships recursively
- Detects loops and skips already-visited groups
- Optionally includes recursive user members of groups (`-IncludeMembers`)
- Uses caching for group and member lookups to reduce repeated API/AD calls

## Script Location

- `GroupMember Tree display/Get-entragrouptree.ps1`

## Prerequisites

### Entra ID Mode (default)

Required modules:

- `Microsoft.Graph.Users`
- `Microsoft.Graph.Groups`
- `Microsoft.Graph.Authentication`

Example install:

```powershell
Install-Module Microsoft.Graph.Users -Scope CurrentUser
Install-Module Microsoft.Graph.Groups -Scope CurrentUser
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

Required Graph scopes when prompted:

- `Group.Read.All`
- `User.Read.All`

### On-Prem AD Mode (`-OnPremAD`)

Required module:

- `ActiveDirectory` (from RSAT)

Example:

```powershell
Get-Module -ListAvailable ActiveDirectory
```

If missing, install RSAT Active Directory tools on the host.

## How To Use

1. Dot-source the script so the function is loaded into your session:

```powershell
. ".\GroupMember Tree display\Get-entragrouptree.ps1"
```

2. Run the function with a user or group.

### Basic examples

Entra user:

```powershell
Get-EntraGroupTreeView -User user@contoso.com
```

Entra group by display name:

```powershell
Get-EntraGroupTreeView -Group "Finance - Managers"
```

Entra group by object ID:

```powershell
Get-EntraGroupTreeView -Group "11111111-2222-3333-4444-555555555555"
```

On-prem AD user:

```powershell
Get-EntraGroupTreeView -User jdoe -OnPremAD
```

On-prem AD group:

```powershell
Get-EntraGroupTreeView -Group "GG-FileShare-Read" -OnPremAD
```

Include recursive user members for group nodes:

```powershell
Get-EntraGroupTreeView -Group "Finance - Managers" -IncludeMembers
Get-EntraGroupTreeView -Group "GG-FileShare-Read" -OnPremAD -IncludeMembers
```

Limit recursion depth:

```powershell
Get-EntraGroupTreeView -User user@contoso.com -UpperValue 8
```

## Parameters

- `-User` string
- `-Group` string
- `-OnPremAD` switch
- `-IncludeMembers` switch
- `-UpperValue` int (default: `Int32.MaxValue`)
- `-LowerValue` int (internal recursion counter; default: `2`)

## Output

Tree-style text output in the console using `└─` prefixes.

Example shape:

```text
└─Jane Doe
  └─Finance - Staff
    └─All Employees
      └─Company Global
```

With `-IncludeMembers` on groups, member users are printed under that group.

## Notes and Limits

- Group name lookup for Entra uses exact `displayName` equality.
- If multiple Entra groups share the same display name, the first returned group is used.
- Loop detection prevents infinite recursion and records skip messages.
- For large tenants/forests, output can be extensive.
- If the Group name is specified the module with initally try to resolve an entra object, then fall back to an AD group object lookup on failure. You don't have to know where the group is created from.

## Troubleshooting

### "Microsoft.Graph modules not found"

Install required Graph modules (see prerequisites), then reopen PowerShell.

### "Failed to connect to Microsoft Graph"

Check sign-in, consent, Conditional Access requirements, and internet access.

### "ActiveDirectory module not found"

Install RSAT Active Directory tools on the machine running the script.

### "User or Group not found"

- Verify spelling/UPN/SAM account name
- For Entra group names, confirm exact display name
- Prefer object ID for unambiguous Entra group targeting

## Quick Start Copy/Paste

```powershell
. ".\GroupMember Tree display\Get-entragrouptree.ps1"
Get-EntraGroupTreeView -User user@contoso.com
Get-EntraGroupTreeView -Group "Finance - Managers" -IncludeMembers
Get-EntraGroupTreeView -User jdoe -OnPremAD
```
