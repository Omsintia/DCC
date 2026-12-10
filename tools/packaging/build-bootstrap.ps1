#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputPath,
    [Parameter(Mandatory)][string]$CertificatePath,
    [Parameter(Mandatory)][string]$ManifestPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$compiler = Join-Path ([Environment]::GetFolderPath('Windows')) 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) {
    throw 'The Windows x64 .NET Framework compiler is required to build the MSI bootstrap.'
}

$inputs = [ordered]@{
    'install-actions.ps1' = Join-Path $PSScriptRoot 'install-actions.ps1'
    'uninstall-actions.ps1' = Join-Path $PSScriptRoot 'uninstall-actions.ps1'
    'uninstall-fallback.ps1' = Join-Path $PSScriptRoot 'uninstall-fallback.ps1'
    'DnsCryptControl-Release.cer' = $CertificatePath
    'installed-binary.json' = $ManifestPath
}

$output = [IO.Path]::GetFullPath($OutputPath)
$arguments = @('/nologo', '/target:exe', '/platform:x64', '/optimize+', '/warnaserror+', "/out:$output")
foreach ($entry in $inputs.GetEnumerator()) {
    $path = (Resolve-Path -LiteralPath $entry.Value -ErrorAction Stop).Path
    $arguments += "/resource:$path,$($entry.Key),private"
}
$arguments += Join-Path $PSScriptRoot 'InstallerBootstrap.cs'

& $compiler @arguments
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $output -PathType Leaf)) {
    throw "The MSI bootstrap compiler failed (exit $LASTEXITCODE)."
}
