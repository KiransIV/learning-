<#!
.SYNOPSIS
Create or update an Active Directory user account with optional group membership.

.DESCRIPTION
Idempotently creates an AD user if it does not exist, or updates key attributes if it does.
Supports secure password input, password never expires flag, enable/disable, and group adds.
Includes -WhatIf and -Confirm support. Requires RSAT ActiveDirectory module and domain connectivity.

.PARAMETER SamAccountName
sAMAccountName (pre-Windows 2000 logon name). Required and used as key identity.

.PARAMETER GivenName
User's given/first name.

.PARAMETER Surname
User's surname/last name.

.PARAMETER DisplayName
Optional display name. Defaults to "<GivenName> <Surname>" if not provided.

.PARAMETER UserPrincipalName
UPN in the form user@domain.tld. If omitted, generated as "<SamAccountName>@<DefaultNC DNS>".

.PARAMETER OU
Distinguished Name of the OU to create the account in, e.g. "OU=Users,OU=Corp,DC=contoso,DC=com".
If omitted, defaults to the domain's Users container.

.PARAMETER Email
User's mail attribute.

.PARAMETER Department
User's department attribute.

.PARAMETER Title
User's title attribute.

.PARAMETER Password
SecureString password. If not supplied and -Create (default) is used, you will be prompted.

.PARAMETER PasswordNeverExpires
Set PasswordNeverExpires flag on the account.

.PARAMETER Enabled
Enable the account after creation/update. Default: $true on create if password provided.

.PARAMETER Groups
One or more group names (sAMAccountName or DN) to add the user to. Skips groups that do not exist.

.PARAMETER CreateOnly
If set, will only create; will not update existing users. Default: $false.

.PARAMETER UpdateOnly
If set, will only update existing users; will not create new users. Default: $false.

.EXAMPLE
PS> .\Create-AdUserAccount.ps1 -SamAccountName jdoe -GivenName John -Surname Doe -OU "OU=Users,DC=contoso,DC=com" -Groups "Domain Users","Developers" -WhatIf

.EXAMPLE
PS> $sec = Read-Host -AsSecureString "Enter password"
PS> .\Create-AdUserAccount.ps1 -SamAccountName jdoe -GivenName John -Surname Doe -Password $sec -Enabled $true
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SamAccountName,

    [Parameter(Mandatory = $false)]
    [string]$GivenName,

    [Parameter(Mandatory = $false)]
    [string]$Surname,

    [Parameter(Mandatory = $false)]
    [string]$DisplayName,

    [Parameter(Mandatory = $false)]
    [ValidatePattern('^.+@.+\..+$')]
    [string]$UserPrincipalName,

    [Parameter(Mandatory = $false)]
    [string]$OU,

    [Parameter(Mandatory = $false)]
    [string]$Email,

    [Parameter(Mandatory = $false)]
    [string]$Department,

    [Parameter(Mandatory = $false)]
    [string]$Title,

    [Parameter(Mandatory = $false)]
    [SecureString]$Password,

    [Parameter(Mandatory = $false)]
    [bool]$PasswordNeverExpires = $false,

    [Parameter(Mandatory = $false)]
    [bool]$Enabled = $true,

    [Parameter(Mandatory = $false)]
    [string[]]$Groups,

    [Parameter(Mandatory = $false)]
    [bool]$CreateOnly = $false,

    [Parameter(Mandatory = $false)]
    [bool]$UpdateOnly = $false
)

function Ensure-ActiveDirectoryModule {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw "ActiveDirectory module not found. Install RSAT or run on a domain-joined host with RSAT."
    }
    Import-Module ActiveDirectory -ErrorAction Stop
}

function Get-DefaultUpnSuffix {
    try {
        $rootDse = Get-ADRootDSE
        $defaultNc = $rootDse.defaultNamingContext
        $domain = ($defaultNc -split ',') | ForEach-Object { $_ -replace '^DC=', '' } | -join '.'
        return $domain
    } catch {
        throw "Unable to determine default UPN suffix: $($_.Exception.Message)"
    }
}

function Resolve-GroupIdentity {
    param(
        [Parameter(Mandatory)] [string]$Group
    )
    try {
        $grp = Get-ADGroup -LDAPFilter "(|(sAMAccountName=$Group)(distinguishedName=$Group)(cn=$Group))" -ErrorAction Stop
        return $grp.DistinguishedName
    } catch {
        Write-Warning "Group not found or ambiguous: $Group"
        return $null
    }
}

function NewOrUpdate-AdUser {
    param(
        [Parameter(Mandatory)] [string]$Sam,
        [hashtable]$CreateProps,
        [hashtable]$UpdateProps,
        [SecureString]$Pwd,
        [bool]$PwdNeverExpires,
        [bool]$EnableAfter,
        [bool]$UpdateOnlyFlag,
        [bool]$CreateOnlyFlag
    )

    $existing = Get-ADUser -Filter "sAMAccountName -eq '$Sam'" -Properties * -ErrorAction SilentlyContinue

    if (-not $existing) {
        if ($UpdateOnlyFlag) {
            Write-Verbose "User $Sam does not exist and -UpdateOnly is set. Skipping create."
            return $null
        }
        if (-not $Pwd) {
            $Pwd = Read-Host -AsSecureString "Enter password for $Sam"
        }

        if (-not $CreateProps['Name']) {
            $CreateProps['Name'] = if ($DisplayName) { $DisplayName } elseif ($GivenName -or $Surname) { ("$GivenName $Surname").Trim() } else { $Sam }
        }
        if (-not $CreateProps['UserPrincipalName']) {
            $suffix = Get-DefaultUpnSuffix
            $CreateProps['UserPrincipalName'] = "$Sam@$suffix"
        }

        if ($PSCmdlet.ShouldProcess("User $Sam", "Create")) {
            New-ADUser @CreateProps -SamAccountName $Sam -AccountPassword $Pwd -Enabled:$EnableAfter -ErrorAction Stop
            if ($PwdNeverExpires) {
                Set-ADUser -Identity $Sam -PasswordNeverExpires $true -ErrorAction Stop
            }
            return Get-ADUser -Identity $Sam -Properties *
        }
    } else {
        if ($CreateOnlyFlag) {
            Write-Verbose "User $Sam exists and -CreateOnly is set. Skipping update."
            return $existing
        }
        $changed = $false
        if ($UpdateProps.Keys.Count -gt 0 -and $PSCmdlet.ShouldProcess("User $Sam", "Update attributes")) {
            Set-ADUser -Identity $Sam @UpdateProps -ErrorAction Stop
            $changed = $true
        }
        if ($null -ne $Pwd -and $PSCmdlet.ShouldProcess("User $Sam", "Set password")) {
            Set-ADAccountPassword -Identity $Sam -NewPassword $Pwd -Reset -ErrorAction Stop
            $changed = $true
        }
        if ($PSCmdlet.ShouldProcess("User $Sam", ($EnableAfter ? 'Enable' : 'Disable'))) {
            if ($EnableAfter) { Enable-ADAccount -Identity $Sam -ErrorAction Stop } else { Disable-ADAccount -Identity $Sam -ErrorAction Stop }
            $changed = $true
        }
        if ($PSCmdlet.ShouldProcess("User $Sam", "Set PasswordNeverExpires: $PwdNeverExpires")) {
            Set-ADUser -Identity $Sam -PasswordNeverExpires:$PwdNeverExpires -ErrorAction Stop
            $changed = $true
        }
        if ($changed) { return Get-ADUser -Identity $Sam -Properties * } else { return $existing }
    }
}

try {
    Ensure-ActiveDirectoryModule

    if ($CreateOnly -and $UpdateOnly) {
        throw "-CreateOnly and -UpdateOnly cannot both be set. Choose one."
    }

    $createParams = @{}
    if ($OU) { $createParams['Path'] = $OU }
    if ($GivenName) { $createParams['GivenName'] = $GivenName }
    if ($Surname) { $createParams['Surname'] = $Surname }
    if ($DisplayName) { $createParams['DisplayName'] = $DisplayName }
    if ($Email) { $createParams['EmailAddress'] = $Email }
    if ($Department) { $createParams['Department'] = $Department }
    if ($Title) { $createParams['Title'] = $Title }

    $updateParams = @{}
    if ($DisplayName) { $updateParams['DisplayName'] = $DisplayName }
    if ($Email) { $updateParams['EmailAddress'] = $Email }
    if ($Department) { $updateParams['Department'] = $Department }
    if ($Title) { $updateParams['Title'] = $Title }
    if ($UserPrincipalName) { $updateParams['UserPrincipalName'] = $UserPrincipalName }

    if ($UserPrincipalName) { $createParams['UserPrincipalName'] = $UserPrincipalName }

    $user = NewOrUpdate-AdUser \
        -Sam $SamAccountName \
        -CreateProps $createParams \
        -UpdateProps $updateParams \
        -Pwd $Password \
        -PwdNeverExpires $PasswordNeverExpires \
        -EnableAfter $Enabled \
        -UpdateOnlyFlag:$UpdateOnly \
        -CreateOnlyFlag:$CreateOnly

    if ($user -and $Groups -and $Groups.Count -gt 0) {
        $resolvedDns = @()
        foreach ($g in $Groups) {
            $dn = Resolve-GroupIdentity -Group $g
            if ($dn) { $resolvedDns += $dn }
        }
        if ($resolvedDns.Count -gt 0 -and $PSCmdlet.ShouldProcess("User $SamAccountName", "Add to groups: $($resolvedDns -join ', ')")) {
            foreach ($dn in $resolvedDns) {
                try {
                    Add-ADGroupMember -Identity $dn -Members $user -ErrorAction Stop
                } catch {
                    Write-Warning "Failed to add $SamAccountName to group $dn: $($_.Exception.Message)"
                }
            }
        }
    }

} catch {
    Write-Error $_
    exit 1
}