#requires -Version 5.1
<#
.SYNOPSIS
  MSI uninstall custom action (runs deferred, as SYSTEM, before files are removed).
  If neither teardown path confirms DNS recovery, a normal uninstall stops so that the
  proxy, installed files, and saved settings remain available for retry. Fresh-install
  rollback still attempts native cleanup and does not schedule a ProgramData purge.
  The installer launcher skips each recovery path independently when it cannot verify it.
  An unrelated proxy service is left in place. Its presence also prevents helper teardown,
  since the helper stops the proxy by service name.

  Order:
    1. `helper.exe --teardown` - reverts protection via the helper's own tested code (DNS restore from
       backup, kill-switch rules, registry leak-mitigation + browser-DoH exact-revert, proxy stop).
    2. On helper failure, uninstall-fallback.ps1 removes the app's firewall rules and recovers only
       saved DNS settings where the adapter still has the app's pin for that address family.
    3. After confirmed recovery (or during fresh-install rollback), remove dnscrypt-proxy
       and the release cert from LocalMachine Root + TrustedPublisher (by thumbprint).
  The MSI stops the helper service (ServiceControl Stop=both) BEFORE this runs, so the --teardown process
  has exclusive access to the state stores.
#>
[CmdletBinding()]
param(
    [switch]$InstallRollback,
    [switch]$SkipHelper,
    [switch]$SkipFallback
)

$ErrorActionPreference = 'Continue'
$installDir = Split-Path $PSScriptRoot
$helperExe  = Join-Path $installDir 'helper\DnsCryptControl.Service.exe'
$fallback   = Join-Path $PSScriptRoot 'uninstall-fallback.ps1'
$cer        = Join-Path $installDir 'DnsCryptControl-Release.cer'
$proxyExe   = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'DnsCryptControl\dnscrypt-proxy.exe'
$systemDir  = [Environment]::SystemDirectory

function Note([string]$m) { Write-Host $m }

Note "uninstall-actions: InstallDir=$installDir"

function Invoke-HelperTeardown([string]$Path) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        Note '  The helper executable is missing. DNS recovery is unverified.'
        return $false
    }
    try {
        $global:LASTEXITCODE = $null
        & $Path --teardown 2>&1 | ForEach-Object { Note "  teardown: $_" }
        $code = $LASTEXITCODE
        Note "  teardown exit=$code"
        return ($code -eq 0)
    }
    catch { Note "  teardown threw: $($_.Exception.Message)"; return $false }
}

function Invoke-FallbackTeardown([string]$Path) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        Note '  fallback script missing; DNS cleanup is unverified'
        return $false
    }
    try {
        $global:LASTEXITCODE = $null
        & (Join-Path $PSHOME 'powershell.exe') -ExecutionPolicy Bypass -NonInteractive -NoProfile -File $Path 2>&1 3>&1 |
            ForEach-Object { Note "  fallback: $_" }
        $code = $LASTEXITCODE
        Note "  fallback exit=$code"
        return ($code -eq 0)
    }
    catch { Note "  fallback threw: $($_.Exception.Message)"; return $false }
}

function Invoke-UninstallDnsCleanup(
    [string]$HelperPath,
    [string]$FallbackPath,
    [switch]$SkipHelper,
    [switch]$SkipFallback
) {
    if ($SkipHelper) { Note '  Skipping helper teardown because the helper could not be verified.' }
    elseif (Invoke-HelperTeardown $HelperPath) { return $true }

    if ($SkipFallback) {
        Note '  Skipping fallback teardown because the fallback script could not be verified.'
        return $false
    }
    return (Invoke-FallbackTeardown $FallbackPath)
}

function Test-ProxyServiceOwnership($Service, [string]$ProxyPath) {
    if ($null -eq $Service -or $Service.StartName -notin @('LocalSystem', 'NT AUTHORITY\SYSTEM')) {
        return $false
    }

    # Match the configuration created by the released installer. Fresh rollback can
    # encounter an owned service before setup has switched it to manual start.
    $forms = @([regex]::Escape('"' + $ProxyPath + '"'))
    if ($ProxyPath -notmatch '[ \t]') { $forms += [regex]::Escape($ProxyPath) }
    $command = '\A(?i:' + ($forms -join '|') + ')[ \t]+-config[ \t]+(?i:"dnscrypt-proxy\.toml"|dnscrypt-proxy\.toml)[ \t]*\z'
    return [regex]::IsMatch([string]$Service.PathName, $command, 'CultureInvariant')
}

function Remove-NativeInstallArtifacts([string]$CertificatePath) {
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='dnscrypt-proxy'" -ErrorAction Stop
        if (Test-ProxyServiceOwnership $service $proxyExe) {
            $sc = Join-Path $systemDir 'sc.exe'
            & $sc stop dnscrypt-proxy 2>&1 | Out-Null
            Start-Sleep -Milliseconds 500
            & $sc delete dnscrypt-proxy 2>&1 | ForEach-Object { Note "  sc: $_" }
        }
        elseif ($null -ne $service) {
            Note '  Leaving the unrelated proxy service in place.'
        }
    }
    catch { Note "  proxy service removal threw: $($_.Exception.Message)" }

    try {
        if (Test-Path -LiteralPath $CertificatePath -PathType Leaf) {
            $thumb = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $CertificatePath).Thumbprint
            $certutil = Join-Path $systemDir 'certutil.exe'
            foreach ($store in @('Root', 'TrustedPublisher')) {
                & $certutil -delstore $store $thumb 2>&1 | ForEach-Object { Note "  certutil -delstore ${store}: $_" }
            }
        }
        else { Note '  cert file missing; skipping cert removal' }
    }
    catch { Note "  cert removal threw: $($_.Exception.Message)" }
}

function Invoke-UninstallActions(
    [string]$HelperPath,
    [string]$FallbackPath,
    [string]$CertificatePath,
    [switch]$InstallRollback,
    [switch]$SkipHelper,
    [switch]$SkipFallback
) {
    if (!$SkipHelper) {
        try {
            $service = Get-CimInstance Win32_Service -Filter "Name='dnscrypt-proxy'" -ErrorAction Stop
            if ($null -ne $service -and !(Test-ProxyServiceOwnership $service $proxyExe)) {
                Note '  The registered proxy belongs to another installation.'
                $SkipHelper = $true
            }
        }
        catch {
            Note "  Proxy ownership could not be verified. $($_.Exception.Message)"
            $SkipHelper = $true
        }
    }
    $recovered = Invoke-UninstallDnsCleanup $HelperPath $FallbackPath -SkipHelper:$SkipHelper -SkipFallback:$SkipFallback
    if (!$recovered -and !$InstallRollback) {
        Note 'uninstall-actions: DNS recovery could not be confirmed. The installed files and saved settings are needed to retry.'
        return 1
    }
    Remove-NativeInstallArtifacts $CertificatePath
    Note 'uninstall-actions: cleanup finished'
    return 0
}

exit (Invoke-UninstallActions $helperExe $fallback $cer -InstallRollback:$InstallRollback -SkipHelper:$SkipHelper -SkipFallback:$SkipFallback)
