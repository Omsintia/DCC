#requires -Version 5.1
<#
.SYNOPSIS
  MSI install custom action (runs deferred, as SYSTEM): the imperative install steps that WiX can't do
  declaratively as cleanly - the exact proven commands from the dev Setup script.
    1. ACL %ProgramData%\DnsCryptControl (+state): SYSTEM+Admins Full (OI)(CI), Users Read (the helper
       verifies these on boot).
    2. Import the public release cert into LocalMachine Root + TrustedPublisher (so the caller-gate's
       WinVerifyTrust reads a trusted chain -> the helper accepts the signed UI, no "unknown publisher").
    3. Register the dnscrypt-proxy service and force DEMAND_START (the SCM must never launch the proxy
       ahead of the helper's BinaryIntegrityGate).
  -ProbeRuntimeOnly checks the installed helper apphost before the normal native side effects.
  -Upgrade verifies the existing protected permissions, publisher trust and proxy service
  registration, leaving all of them unchanged so MSI can roll back the upgrade.
  Self-locating: $PSScriptRoot is <InstallDir>\scripts, so InstallDir = its parent. Exits NON-ZERO on a
  load-bearing failure so the MSI custom action (Return=check) fails the install fail-closed rather than
  leaving a broken install.
#>
[CmdletBinding()]
param([switch]$ProbeRuntimeOnly, [switch]$Upgrade)

$ErrorActionPreference = 'Continue'
$installDir = Split-Path $PSScriptRoot
$cer        = Join-Path $installDir 'DnsCryptControl-Release.cer'
$data       = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'DnsCryptControl'
$state      = Join-Path $data 'state'
$proxyExe   = Join-Path $data 'dnscrypt-proxy.exe'
$systemDir  = [Environment]::SystemDirectory
$fail       = $false

function Note([string]$m) { Write-Host $m }
function Run([string]$exe, [string[]]$a) {
    $global:LASTEXITCODE = $null
    & $exe @a 2>&1 | ForEach-Object { Note "  $_" }
    return $LASTEXITCODE
}

function Get-LocalItem([string]$Path) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    if ([IO.Path]::GetPathRoot($fullPath) -notmatch '^[A-Za-z]:\\$') { throw 'Expected a local installer path.' }
    $ancestors = [System.Collections.Generic.Stack[string]]::new()
    for ($part = $fullPath; $part; $part = [IO.Path]::GetDirectoryName($part)) { $ancestors.Push($part) }
    foreach ($part in $ancestors) {
        $item = Get-Item -LiteralPath $part -Force -ErrorAction Stop
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($part -ne $fullPath -and !$item.PSIsContainer)) {
            throw "Unexpected filesystem object at $part."
        }
    }
    return $item
}

function Get-TrustedOwnerSids([switch]$AllowTrustedInstaller) {
    'S-1-5-18', 'S-1-5-32-544'
    if ($AllowTrustedInstaller) { 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' } # Windows Modules Installer
}

function Assert-TrustedOwner([System.Security.AccessControl.FileSystemSecurity]$Acl, [switch]$AllowTrustedInstaller) {
    $owner = $Acl.GetOwner([System.Security.Principal.SecurityIdentifier])
    if ($owner.Value -notin (Get-TrustedOwnerSids -AllowTrustedInstaller:$AllowTrustedInstaller)) { throw 'Expected a privileged Windows owner.' }
}

function New-ManagedDirectoryAcl {
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $children = [System.Security.AccessControl.InheritanceFlags]::ObjectInherit -bor [System.Security.AccessControl.InheritanceFlags]::ContainerInherit
    foreach ($entry in @(@{ Sid = 'S-1-5-18'; Rights = 'FullControl' }, @{ Sid = 'S-1-5-32-544'; Rights = 'FullControl' }, @{ Sid = 'S-1-5-32-545'; Rights = 'Read' })) {
        $identity = [System.Security.Principal.SecurityIdentifier]::new($entry.Sid)
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($identity, $entry.Rights, $children, 'None', 'Allow'))
    }
    return $acl
}

function Assert-ManagedDirectoryAcl([System.Security.AccessControl.DirectorySecurity]$Acl) {
    Assert-TrustedOwner $Acl
    $access = [System.Security.AccessControl.AccessControlSections]::Access
    $expected = (New-ManagedDirectoryAcl).GetSecurityDescriptorSddlForm($access)
    # NTFS can mark automatic inheritance complete when persisting the ACL.
    # Compare the exact protected DACL with only that status bit removed.
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(), 0)
    $autoInherited = [System.Security.AccessControl.ControlFlags]::DiscretionaryAclAutoInherited
    $descriptor.SetFlags($descriptor.ControlFlags -band (-bnot $autoInherited))
    if (!$Acl.AreAccessRulesProtected -or $descriptor.GetSddlForm($access) -cne $expected) {
        throw 'Managed directory permissions did not match the required policy.'
    }
}

function Assert-LegacyManagedDirectoryAcl([System.Security.AccessControl.DirectorySecurity]$Acl) {
    Assert-TrustedOwner $Acl
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(), 0)
    if (!$Acl.AreAccessRulesProtected -or $null -eq $descriptor.DiscretionaryAcl) {
        throw 'The legacy directory requires an explicit protected access policy.'
    }

    $fullControl = [int][System.Security.AccessControl.FileSystemRights]::FullControl
    $read = [int][System.Security.AccessControl.FileSystemRights]::Read
    $readOnly = $read -bor [int][System.Security.AccessControl.FileSystemRights]::Synchronize
    $required = @{ 'S-1-5-18' = $fullControl; 'S-1-5-32-544' = $fullControl; 'S-1-5-32-545' = $read }
    $directory = @{}
    $childDirectories = @{}
    $childFiles = @{}

    # Compare the effective local and inherited grants instead of the order and metadata in SDDL.
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace -isnot [System.Security.AccessControl.CommonAce] -or $ace.IsCallback -or
            $ace.AceQualifier -ne 'AccessAllowed') {
            throw 'The legacy directory has an unsupported or denying access rule.'
        }
        $sid = $ace.SecurityIdentifier.Value
        if ($sid -notin @('S-1-5-18', 'S-1-5-32-544') -and ($ace.AccessMask -band (-bnot $readOnly))) {
            throw 'The legacy directory gives write or control access to an untrusted principal.'
        }
        if (!$required.ContainsKey($sid)) { continue }

        $flags = [int]$ace.AceFlags
        if (!($flags -band [System.Security.AccessControl.AceFlags]::InheritOnly)) {
            $directory[$sid] = [int]$directory[$sid] -bor $ace.AccessMask
        }
        if ($flags -band [System.Security.AccessControl.AceFlags]::NoPropagateInherit) { continue }
        if ($flags -band [System.Security.AccessControl.AceFlags]::ContainerInherit) {
            $childDirectories[$sid] = [int]$childDirectories[$sid] -bor $ace.AccessMask
        }
        if ($flags -band [System.Security.AccessControl.AceFlags]::ObjectInherit) {
            $childFiles[$sid] = [int]$childFiles[$sid] -bor $ace.AccessMask
        }
    }

    foreach ($grants in $directory, $childDirectories, $childFiles) {
        foreach ($sid in $required.Keys) {
            if (([int]$grants[$sid] -band $required[$sid]) -ne $required[$sid]) {
                throw 'The legacy directory lacks required local or inherited permissions.'
            }
        }
    }
}

function Assert-TrustedAccess(
    [System.Security.AccessControl.FileSystemSecurity]$Acl,
    [int]$Disallowed,
    [string]$Path = 'installation object',
    [switch]$AllowTrustedInstaller
) {
    Assert-TrustedOwner $Acl -AllowTrustedInstaller:$AllowTrustedInstaller
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $descriptor.DiscretionaryAcl) { throw "No discretionary access policy at $Path." }
    $trusted = Get-TrustedOwnerSids -AllowTrustedInstaller:$AllowTrustedInstaller
    foreach ($rule in $Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and ($rule.FileSystemRights -band $Disallowed)) {
            throw "Unexpected permissions at $Path."
        }
    }
}

function Assert-TrustedFile([string]$Path) {
    $item = Get-LocalItem $Path
    if ($item.PSIsContainer) { throw "Expected a file at $Path." }
    $readOnly = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [System.Security.AccessControl.FileSystemRights]::Synchronize
    Assert-TrustedAccess ($item.GetAccessControl()) (-bnot $readOnly) $Path
}

function Get-TrustedRuntimeProbe([string]$InstallDirectory) {
    $folder = [IO.Path]::GetFullPath($InstallDirectory)
    $helperFolder = Join-Path $folder 'helper'
    $helper = Get-LocalItem (Join-Path $helperFolder 'DnsCryptControl.Service.exe')
    if ($helper.PSIsContainer) { throw 'Expected the installed helper executable.' }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($helper.FullName))
    if ($drive.DriveType -ne 'Fixed') { throw 'The runtime check requires a fixed local installation drive.' }

    $readOnly = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [System.Security.AccessControl.FileSystemRights]::Synchronize
    $replacementRights = [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    for ($dir = $helper.Directory; $null -ne $dir; $dir = $dir.Parent) {
        $denied = if ($dir.FullName -in @($folder, $helperFolder)) { -bnot $readOnly } else { $replacementRights }
        Assert-TrustedAccess ($dir.GetAccessControl()) $denied $dir.FullName -AllowTrustedInstaller
    }

    # The executable loads its self-contained runtime and managed entry point from this tree.
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push($helperFolder)
    while ($pending.Count) {
        foreach ($item in Get-ChildItem -LiteralPath $pending.Pop() -Force -ErrorAction Stop) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected filesystem object at $($item.FullName)." }
            Assert-TrustedAccess ($item.GetAccessControl()) (-bnot $readOnly) $item.FullName -AllowTrustedInstaller
            if ($item.PSIsContainer) { $pending.Push($item.FullName) }
        }
    }
    return $helper.FullName
}

function New-RuntimeProbeStartInfo([string]$Path) {
    $info = [Diagnostics.ProcessStartInfo]::new($Path, '--runtime-preflight')
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($Path)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WindowStyle = 'Hidden'
    $info.ErrorDialog = $false
    $info.EnvironmentVariables['DOTNET_DISABLE_GUI_ERRORS'] = '1'
    return $info
}

function Invoke-RuntimeProbe([string]$Path) {
    $process = [Diagnostics.Process]::new()
    try {
        $process.StartInfo = New-RuntimeProbeStartInfo $Path
        if (!$process.Start()) { throw 'The helper runtime check could not launch.' }
        if (!$process.WaitForExit(30000)) {
            if (!$process.HasExited) {
                try { $process.Kill() }
                catch { if (!$process.HasExited) { throw } }
                [void]$process.WaitForExit(5000)
            }
            throw 'The helper runtime check timed out.'
        }
        return $process.ExitCode
    }
    finally { $process.Dispose() }
}

function Invoke-InstallerRuntimeCheck([string]$InstallDirectory) {
    try {
        $helper = Get-TrustedRuntimeProbe $InstallDirectory
        $code = Invoke-RuntimeProbe $helper
        if ($code -ne 0) { throw "The helper runtime check returned $code." }
    }
    catch {
        Note "install-actions: runtime check failed. Install current Windows updates before trying again. $($_.Exception.Message)"
        return 1
    }
    Note 'install-actions: helper runtime check passed'
    return 0
}

function Assert-InstalledProxyIntegrity([string]$ProxyPath, [string]$ManifestPath) {
    $record = Get-Content -Raw -LiteralPath $ManifestPath -Encoding UTF8 -ErrorAction Stop |
        ConvertFrom-Json -ErrorAction Stop
    $expected = $record.sha256Hex
    if ($expected -isnot [string] -or $expected -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'The installed proxy integrity record has an invalid SHA-256 digest.'
    }
    $actual = (Get-FileHash -LiteralPath $ProxyPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if (![string]::Equals($actual, $expected, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The installed proxy does not match its integrity record.'
    }
}

function Assert-ReleaseCertificateTrust([string]$CertificatePath) {
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($CertificatePath)
    try {
        $expected = [Convert]::ToBase64String($certificate.RawData)
        foreach ($name in 'Root', 'TrustedPublisher') {
            $store = [Security.Cryptography.X509Certificates.X509Store]::new($name, 'LocalMachine')
            try {
                $flags = [Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor
                    [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
                $store.Open($flags)
                $matches = $store.Certificates.Find('FindByThumbprint', $certificate.Thumbprint, $false)
                $trusted = $false
                foreach ($match in $matches) {
                    if ([Convert]::ToBase64String($match.RawData) -ceq $expected) { $trusted = $true }
                }
                if (!$trusted) { throw "The existing LocalMachine $name store lacks the release certificate." }
            }
            finally { $store.Dispose() }
        }
    }
    finally { $certificate.Dispose() }
}

function Test-ProxyServiceOwnership($Service, [string]$ProxyPath) {
    if ($null -eq $Service -or $Service.StartName -notin @('LocalSystem', 'NT AUTHORITY\SYSTEM')) {
        return $false
    }

    # The released installer registers the executable with the relative config filename.
    $forms = @([regex]::Escape('"' + $ProxyPath + '"'))
    if ($ProxyPath -notmatch '[ \t]') { $forms += [regex]::Escape($ProxyPath) }
    $command = '\A(?i:' + ($forms -join '|') + ')[ \t]+-config[ \t]+(?i:"dnscrypt-proxy\.toml"|dnscrypt-proxy\.toml)[ \t]*\z'
    return [regex]::IsMatch([string]$Service.PathName, $command, 'CultureInvariant')
}

function Assert-ProxyServiceRegistration($Service, [string]$ProxyPath, [switch]$AllowNonManual) {
    if (!(Test-ProxyServiceOwnership $Service $ProxyPath)) {
        throw 'The proxy service does not use the expected executable, configuration and LocalSystem account.'
    }
    if (!$AllowNonManual -and $Service.StartMode -ne 'Manual') {
        throw 'The proxy service must use manual start.'
    }
}

function Assert-FreshProxyServiceAbsent {
    $service = Get-CimInstance Win32_Service -Filter "Name='dnscrypt-proxy'" -ErrorAction Stop
    if ($null -ne $service) {
        throw 'A dnscrypt-proxy service is already registered. Setup will leave the existing service in place.'
    }
}

function Invoke-UpgradeVerification([string]$DataDirectory, [string]$StateDirectory, [string]$CertificatePath, [string]$ProxyPath) {
    try {
        foreach ($path in $DataDirectory, $StateDirectory) {
            $directory = Get-LocalItem $path
            if (!$directory.PSIsContainer) { throw "Expected a managed directory at $path." }
            Assert-LegacyManagedDirectoryAcl $directory.GetAccessControl()
        }
        $manifest = Join-Path $StateDirectory 'installed-binary.json'
        Assert-TrustedFile $CertificatePath
        Assert-TrustedFile $ProxyPath
        Assert-TrustedFile $manifest
        Assert-TrustedFile (Join-Path $DataDirectory 'dnscrypt-proxy.toml')
        Assert-InstalledProxyIntegrity $ProxyPath $manifest
        Assert-ReleaseCertificateTrust $CertificatePath
        $service = Get-CimInstance Win32_Service -Filter "Name='dnscrypt-proxy'" -ErrorAction Stop
        Assert-ProxyServiceRegistration $service $ProxyPath
    }
    catch {
        Note "install-actions: upgrade verification failed. Repair the existing installation before retrying. $($_.Exception.Message)"
        return 1
    }
    Note 'install-actions: existing installation verified for upgrade'
    return 0
}

if ($ProbeRuntimeOnly) { exit (Invoke-InstallerRuntimeCheck $installDir) }
if ($Upgrade) { exit (Invoke-UpgradeVerification $data $state $cer $proxyExe) }

# The files have already been laid down by MSI. Validate existing objects before changing permissions,
# and apply each complete directory DACL in one checked operation rather than a series of grants.
try {
    Assert-FreshProxyServiceAbsent
    $directories = @(Get-LocalItem $data; Get-LocalItem $state)
    foreach ($directory in $directories) {
        if (!$directory.PSIsContainer) { throw "Expected a managed directory at $($directory.FullName)." }
        Assert-TrustedOwner $directory.GetAccessControl()
    }
    foreach ($directory in $directories) {
        $directory.SetAccessControl((New-ManagedDirectoryAcl))
        Assert-ManagedDirectoryAcl (Get-LocalItem $directory.FullName).GetAccessControl()
    }
    Assert-TrustedFile $cer
    Assert-TrustedFile $proxyExe
    $manifest = Join-Path $state 'installed-binary.json'
    Assert-TrustedFile $manifest
    Assert-TrustedFile (Join-Path $data 'dnscrypt-proxy.toml')
    Assert-InstalledProxyIntegrity $proxyExe $manifest
}
catch {
    Note "install-actions: cannot verify protected installation paths: $($_.Exception.Message)"
    exit 1
}
Note "install-actions: InstallDir=$installDir Data=$data"

# 2. Cert -> machine trust stores (load-bearing: without it the caller-gate rejects the UI).
if (-not (Test-Path $cer)) { Note "cert MISSING: $cer"; $fail = $true }
else {
    foreach ($store in @('Root', 'TrustedPublisher')) {
        $rc = Run (Join-Path $systemDir 'certutil.exe') @('-addstore', '-f', $store, $cer)
        if ($rc -ne 0) { Note "certutil -addstore $store FAILED (exit $rc)"; $fail = $true }
    }
}

# 3. dnscrypt-proxy service: register (from the data dir so it picks up the toml) then force DEMAND_START.
if ($fail) { Note 'install-actions: release certificate import failed'; exit 1 }
try {
    Push-Location $data
    try {
        $rc = Run $proxyExe @('-service', 'install')
        if ($rc -ne 0) { throw "dnscrypt-proxy service registration failed (exit $rc)." }
    }
    finally { Pop-Location }
    $service = Get-CimInstance Win32_Service -Filter "Name='dnscrypt-proxy'" -ErrorAction Stop
    Assert-ProxyServiceRegistration $service $proxyExe -AllowNonManual
    # DEMAND_START is load-bearing: the SCM must never launch the proxy ahead of the helper's
    # BinaryIntegrityGate. Fail installation if it cannot be verified.
    $rcDemand = Run (Join-Path $systemDir 'sc.exe') @('config', 'dnscrypt-proxy', 'start=', 'demand')
    if ($rcDemand -ne 0) { throw "Setting the proxy service to manual start failed (exit $rcDemand)." }
    $service = Get-CimInstance Win32_Service -Filter "Name='dnscrypt-proxy'" -ErrorAction Stop
    Assert-ProxyServiceRegistration $service $proxyExe
}
catch {
    Note "install-actions: proxy service setup failed. $($_.Exception.Message)"
    exit 1
}
Note 'install-actions: OK'
exit 0
