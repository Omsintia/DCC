[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputPath,
    [string]$SourceArchive,
    [string]$WorkDirectory = (Join-Path ([System.IO.Path]::GetTempPath()) 'DnsCryptControl-EasyCrypt'),
    [string]$GoExecutable = 'go.exe'
)

$ErrorActionPreference = 'Stop'
$commit = '4e175a12a9a5b5cdc43ad455c8530ba5646b2976'
$archiveHash = 'aa3f418244c0d68a600110629c6455d18770345cd22f50cda97074c25198a3ac'
$toolchain = 'go1.27.4'
$workRoot = [System.IO.Path]::GetFullPath($WorkDirectory)
$output = [System.IO.Path]::GetFullPath($OutputPath)

New-Item -ItemType Directory -Path $workRoot -Force | Out-Null
if ([string]::IsNullOrWhiteSpace($SourceArchive)) {
    $SourceArchive = Join-Path $workRoot "dnscrypt-proxy-$commit.tar.gz"
    if (-not (Test-Path -LiteralPath $SourceArchive -PathType Leaf)) {
        $download = "$SourceArchive-$([Guid]::NewGuid().ToString('N')).download"
        try {
            $uri = "https://codeload.github.com/DNSCrypt/dnscrypt-proxy/tar.gz/$commit"
            Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $download -TimeoutSec 120
            if ((Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash -ine $archiveHash) {
                throw 'Upstream archive SHA-256 does not match the reviewed pin.'
            }
            Move-Item -LiteralPath $download -Destination $SourceArchive
        } finally {
            if (Test-Path -LiteralPath $download) {
                Remove-Item -LiteralPath $download
            }
        }
    }
}
$archive = (Resolve-Path -LiteralPath $SourceArchive).Path
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $archiveHash) {
    throw 'Upstream archive SHA-256 does not match the reviewed pin.'
}

$extraction = Join-Path $workRoot ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $extraction | Out-Null
$buildDir = Join-Path $extraction "dnscrypt-proxy-$commit"
$buildEnvironment = @{
    GOTOOLCHAIN = $toolchain
    GOPATH = (Join-Path $workRoot 'tool-gopath')
    GOMODCACHE = (Join-Path $workRoot 'tool-modcache')
    GOCACHE = (Join-Path $workRoot 'tool-gocache')
    GOWORK = 'off'
    GOENV = 'off'
    GOFLAGS = ''
    GOPROXY = 'https://proxy.golang.org'
    GOSUMDB = 'sum.golang.org'
    GOOS = 'windows'
    GOARCH = 'amd64'
    GOAMD64 = 'v1'
    CGO_ENABLED = '0'
}
$originalEnvironment = @{}
try {
    & tar.exe -xzf $archive -C $extraction
    if ($LASTEXITCODE -ne 0) { throw 'Could not extract the verified source archive.' }

    $patch = Join-Path $PSScriptRoot 'upstream.patch'
    & git.exe -C $buildDir init --quiet
    if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the private patch directory.' }
    & git.exe -C $buildDir apply --check --whitespace=error $patch
    if ($LASTEXITCODE -ne 0) { throw 'The Easy Crypt patch does not apply to the pinned source.' }
    & git.exe -C $buildDir apply --whitespace=error $patch
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply the Easy Crypt patch.' }
    foreach ($name in 'easy_crypt.go', 'easy_crypt_test.go') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $buildDir "dnscrypt-proxy/$name")
    }

    foreach ($name in $buildEnvironment.Keys) {
        $originalEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        [Environment]::SetEnvironmentVariable($name, $buildEnvironment[$name], 'Process')
    }
    Push-Location -LiteralPath $buildDir
    try {
        $actualGo = & $GoExecutable env GOVERSION
        if ($LASTEXITCODE -ne 0 -or $actualGo -ne $toolchain) {
            throw "Build requires the checksum-verified $toolchain toolchain."
        }
        & $GoExecutable test -mod=vendor -count=1 ./...
        if ($LASTEXITCODE -ne 0) { throw 'Go tests failed.' }
        $candidate = Join-Path $extraction 'dnscrypt-proxy.exe'
        & $GoExecutable build -mod=vendor -buildvcs=false -trimpath '-ldflags=-s -w -buildid=' -o $candidate ./dnscrypt-proxy
        if ($LASTEXITCODE -ne 0) { throw 'Go build failed.' }
        $capability = & $candidate -easy-crypt-capability
        if ($LASTEXITCODE -ne 0 -or $capability -cne 'easy-crypt-v1') {
            throw 'The built proxy did not report the expected capability.'
        }
    } finally {
        Pop-Location
    }

    $destination = Split-Path -Parent $output
    New-Item -ItemType Directory -Path $destination -Force | Out-Null
    Copy-Item -LiteralPath $candidate -Destination $output
    Get-FileHash -LiteralPath $output -Algorithm SHA256
} finally {
    foreach ($name in $originalEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $originalEnvironment[$name], 'Process')
    }
    $resolvedExtraction = (Resolve-Path -LiteralPath $extraction).Path
    if ((Split-Path -Parent $resolvedExtraction) -eq (Resolve-Path -LiteralPath $workRoot).Path) {
        Remove-Item -LiteralPath $resolvedExtraction -Recurse -Force
    }
}
