#requires -Version 5.1
<#
.SYNOPSIS
  Recovery for a failed or unavailable helper teardown. Remove the application's fixed firewall
  rules and restore each saved DNS family that is still configured with the application's exact
  loopback pin. The helper remains responsible for its other reversible settings.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Get-TrustedDnsBackup {
    $common = [IO.Path]::GetFullPath([Environment]::GetFolderPath('CommonApplicationData'))
    $data = Join-Path $common 'DnsCryptControl'
    $state = Join-Path $data 'state'
    $backupPath = Join-Path $state 'backup.json'
    if ([IO.Path]::GetPathRoot($common) -notmatch '^[A-Za-z]:\\$') { throw 'The backup is not on a local path.' }

    $ancestors = [System.Collections.Generic.Stack[string]]::new()
    for ($part = $backupPath; $part; $part = [IO.Path]::GetDirectoryName($part)) { $ancestors.Push($part) }
    $readOnly = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [System.Security.AccessControl.FileSystemRights]::Synchronize
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    foreach ($part in $ancestors) {
        $item = Get-Item -LiteralPath $part -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($item.PSIsContainer -ne ($part -ne $backupPath))) {
            throw 'The saved DNS configuration path is invalid.'
        }
        if ($part -notin @($data, $state, $backupPath)) { continue }
        $acl = $item.GetAccessControl()
        if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw 'The DNS backup path has an unexpected owner.' }
        $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
        if ($null -eq $descriptor.DiscretionaryAcl) { throw 'The DNS backup path has no discretionary access policy.' }
        foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and ($rule.FileSystemRights -band (-bnot $readOnly))) {
                throw 'The DNS backup path grants control to an unexpected principal.'
            }
        }
    }

    $file = [IO.File]::Open($backupPath, 'Open', 'Read', 'Read')
    try {
        if ($file.Length -gt 1MB) { throw 'The DNS backup exceeds the supported size.' }
        $reader = [IO.StreamReader]::new($file, [Text.UTF8Encoding]::new($false, $true), $true)
        try { return ConvertFrom-Json -InputObject $reader.ReadToEnd() }
        finally { $reader.Dispose() }
    }
    finally { $file.Dispose() }
}

function Get-SavedDnsRestores($Backup) {
    if ($null -eq $Backup -or $Backup.schemaVersion -isnot [int] -or $Backup.schemaVersion -ne 1 -or $Backup.interfaces -isnot [array]) {
        throw 'The DNS backup schema is unsupported.'
    }
    $seen = [System.Collections.Generic.HashSet[guid]]::new()
    $restores = [System.Collections.Generic.List[object]]::new()
    foreach ($saved in $Backup.interfaces) {
        $id = [guid]::Empty
        if ($null -eq $saved -or ![guid]::TryParse($saved.interfaceGuid, [ref]$id) -or $id -eq [guid]::Empty -or !$seen.Add($id)) {
            throw 'The DNS backup contains an invalid or duplicate interface identity.'
        }
        $families = @(
            @{ Ipv6 = $false; Static = $saved.wasIpv4Static; Servers = $saved.ipv4Servers; Family = 'InterNetwork'; Pin = '127.0.0.1' },
            @{ Ipv6 = $true; Static = $saved.wasIpv6Static; Servers = $saved.ipv6Servers; Family = 'InterNetworkV6'; Pin = '::1' }
        )
        foreach ($family in $families) {
            if ($family.Static -isnot [bool] -or ($null -ne $family.Servers -and $family.Servers -isnot [array])) {
                throw 'The DNS backup contains an invalid family configuration.'
            }
            $servers = @($family.Servers | Where-Object { $null -ne $_ })
            if ($servers.Count -ne $family.Servers.Count -or $family.Static -ne ($servers.Count -gt 0)) {
                throw 'The saved static DNS state does not match its address list.'
            }
            $normalized = foreach ($server in $servers) {
                $address = $null
                if ($server -isnot [string] -or ![Net.IPAddress]::TryParse($server, [ref]$address) -or $address.AddressFamily -ne $family.Family) {
                    throw 'The DNS backup contains an invalid server for its address family.'
                }
                $address.ToString()
            }
            $restores.Add([pscustomobject]@{ InterfaceId = $id; Ipv6 = $family.Ipv6; Pin = $family.Pin; Servers = [string[]]@($normalized | Where-Object { $null -ne $_ }) })
        }
    }
    return $restores.ToArray()
}

function ConvertFrom-ConfiguredDnsValue([string]$Raw, [bool]$Ipv6) {
    $family = if ($Ipv6) { 'InterNetworkV6' } else { 'InterNetwork' }
    foreach ($entry in ($Raw -split '[,\s]+' -ne '')) {
        $address = $null
        if (![Net.IPAddress]::TryParse($entry, [ref]$address) -or $address.AddressFamily -ne $family) {
            throw 'A configured DNS address does not match the expected address family.'
        }
        $address.ToString()
    }
}

function Get-ConfiguredDnsServers([guid]$InterfaceId, [bool]$Ipv6) {
    $service = if ($Ipv6) { 'Tcpip6' } else { 'Tcpip' }
    $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $root.OpenSubKey("SYSTEM\CurrentControlSet\Services\$service\Parameters\Interfaces\$($InterfaceId.ToString('B'))", $false)
        if ($null -eq $key) { throw 'The saved interface is unavailable for this address family.' }
        try {
            # Only an existing key with no static override represents a verified automatic setting.
            if ($key.GetValueNames() -notcontains 'NameServer') { return }
            if ($key.GetValueKind('NameServer') -ne 'String') { throw 'The current configured DNS value has an unsupported type.' }
            $raw = $key.GetValue('NameServer', $null, 'DoNotExpandEnvironmentNames')
            if ($raw -isnot [string]) { throw 'The configured DNS value could not be read.' }
            ConvertFrom-ConfiguredDnsValue $raw $Ipv6
        }
        finally { $key.Dispose() }
    }
    finally { $root.Dispose() }
}

function Set-SavedDnsServers([guid]$InterfaceId, [bool]$Ipv6, [string[]]$Servers) {
    # Use the same per-family Windows IP Helper operation as the service. An interface-index reset
    # alone would also risk disturbing DNS on the other stack after the helper had restored it.
    if (-not ('DnsCryptControl.Setup.DnsFallback' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace DnsCryptControl.Setup
{
    public static class DnsFallback
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct DnsInterfaceSettings
        {
            public uint Version;
            public ulong Flags;
            public IntPtr Domain;
            public IntPtr NameServer;
            public IntPtr SearchList;
            public uint RegistrationEnabled;
            public uint RegisterAdapterName;
            public uint EnableLLMNR;
            public uint QueryAdapterName;
            public IntPtr ProfileNameServer;
        }

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint SetInterfaceDnsSettings(Guid interfaceId, ref DnsInterfaceSettings settings);

        public static uint Restore(Guid interfaceId, bool ipv6, string servers)
        {
            const ulong NameServerFlag = 0x0002;
            const ulong Ipv6Flag = 0x0001;
            var settings = new DnsInterfaceSettings();
            settings.Version = 1;
            settings.Flags = NameServerFlag | (ipv6 ? Ipv6Flag : 0);
            if (!String.IsNullOrEmpty(servers)) settings.NameServer = Marshal.StringToHGlobalUni(servers);
            try { return SetInterfaceDnsSettings(interfaceId, ref settings); }
            finally { if (settings.NameServer != IntPtr.Zero) Marshal.FreeHGlobal(settings.NameServer); }
        }
    }
}
'@
    }
    $result = [DnsCryptControl.Setup.DnsFallback]::Restore($InterfaceId, $Ipv6, ($Servers -join ','))
    if ($result -ne 0) { throw "Windows returned $result while restoring a saved DNS family." }
}

function Invoke-SavedDnsRestores([object[]]$Restores) {
    $complete = $true
    foreach ($restore in $Restores) {
        try {
            $stage = 'registry read'
            $current = @(Get-ConfiguredDnsServers $restore.InterfaceId $restore.Ipv6)
            $expected = $restore.Servers -join ','
            if (($current -join ',') -ceq $expected) { continue }
            # Different current DNS can be an independent policy. Only an exact app pin is ours to restore.
            if ($current.Count -ne 1 -or $current[0] -ne $restore.Pin) { continue }
            $stage = 'DNS write'
            Set-SavedDnsServers $restore.InterfaceId $restore.Ipv6 $restore.Servers
            $stage = 'DNS readback'
            $readback = @(Get-ConfiguredDnsServers $restore.InterfaceId $restore.Ipv6)
            if (($readback -join ',') -cne $expected) { throw 'The saved DNS addresses did not match readback.' }
        }
        catch {
            $family = if ($restore.Ipv6) { 'IPv6' } else { 'IPv4' }
            Write-Warning "DNS fallback failed during $stage for $family on $($restore.InterfaceId): $($_.Exception.Message)"
            $complete = $false
        }
    }
    return $complete
}

# Exit bits distinguish firewall teardown, saved-state validation, and family restoration.
$failures = 0
try {
    $ownedNames = @('DnsCryptControl KillSwitch UDP53', 'DnsCryptControl KillSwitch TCP53', 'DnsCryptControl KillSwitch TCP853')
    # The provider can report a literal filtered query with no matches as an error.
    # An empty result after the helper already cleared the rules is a successful no-op.
    $ownedRules = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop |
        Where-Object { $_.DisplayName -cin $ownedNames -and $_.Direction -eq 'Outbound' -and $_.Action -eq 'Block' })
    if ($ownedRules.Count) { $ownedRules | Remove-NetFirewallRule -ErrorAction Stop }
}
catch { Write-Warning "Could not remove application firewall rules: $($_.Exception.Message)"; $failures = $failures -bor 1 }

try {
    $backup = Get-TrustedDnsBackup
    $restores = @(Get-SavedDnsRestores $backup)
    if (!(Invoke-SavedDnsRestores $restores)) { $failures = $failures -bor 4 }
}
catch { Write-Warning "Saved DNS settings could not be verified: $($_.Exception.Message)"; $failures = $failures -bor 2 }

exit $failures
