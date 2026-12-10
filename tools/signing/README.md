# Signing — zero-cost self-signed release signing

Phase 6 formalizes DnsCryptControl's code signing into a repeatable **release** step, decoupled from the
throwaway-VM dev script. It is **self-signed** (zero cost) and **SHA-256**.

## What the release signature does

The LocalSystem helper checks the UI's Authenticode signature and requires a
signer thumbprint on its allow-list (`SignerAllowList` and
`WinVerifyTrustCallerVerifier`). The MSI uses the same self-signed release
certificate and adds it to the machine's Trusted Root and Trusted Publishers
stores during installation. A clean Windows machine may show a publisher or
SmartScreen warning when opening the downloaded MSI.

The private key lives only on the maintainer's machine (`Cert:\CurrentUser\My`, DPAPI-protected). Only the
**public** cert (`DnsCryptControl-Release.cer`) and its `DnsCryptControl-Release.thumbprint.txt` are
committed — a public cert is safe to share and lets anyone verify a release was signed by this exact key.

## Design: inject the thumbprint at release time

The committed `ServiceComposition.cs` keeps a neutral placeholder
(`REPLACE_WITH_OUR_AUTHENTICODE_THUMBPRINT`); a plain source build warns at startup and rejects callers by
design. `build-release.ps1` bakes the **real** thumbprint into the helper's allow-list only for the
release — from a disposable `git archive` export, so the working tree is never mutated. This keeps the
public repo environment-neutral (not hard-wired to one machine's cert).

## Cut a release (maintainer)

```powershell
# One-time: create the stable release cert (10-yr self-signed SHA-256). -Trust makes signatures read
# 'Valid' on THIS machine (adds it to your user trust stores; may need an elevated shell for the Root store).
pwsh tools/signing/new-signing-cert.ps1 -Trust
#   optional key backup (keep OUT of the repo):  -ExportPfx C:\keys\dnscc.pfx

# Cut the signed release (self-contained win-x64 by default) into tools/signing/release/:
pwsh tools/signing/build-release.ps1

# Verify what you just built:
pwsh tools/signing/verify-release.ps1 -Path tools/signing/release
```

`build-release.ps1` publishes the UI and helper, signs both apphosts and the
managed UI entry DLL with SHA-256, copies the public `.cer`, and writes
`SHA256SUMS` for the publish directory. Useful switches include
`-FrameworkDependent` (requires .NET 10 on the target), `-Runtime`,
`-FromWorkingTree`, and `-TimestampUrl`.

The [packaging step](../packaging/README.md#build-a-release-msi) builds the
Easy Crypt proxy from the hash-pinned upstream dnscrypt-proxy 2.1.21 source
and the local Easy Crypt patch. It bundles that proxy and the default
configuration, signs the MSI, and writes SHA-256 checksums for the MSI and
standalone public certificate.

## Verify the MSI download

Download the MSI and its `SHA256SUMS` from the same GitHub release. In
PowerShell, use the downloaded filename in place of `DnsCryptControl-x.y.z.msi`.

```powershell
$msi = '.\DnsCryptControl-x.y.z.msi'
Get-FileHash -LiteralPath $msi -Algorithm SHA256
$signature = Get-AuthenticodeSignature -LiteralPath $msi
$signature.Status
$signature.StatusMessage
$signature.SignerCertificate.Thumbprint
```

Compare the hash against the line for the MSI in `SHA256SUMS` and compare
the signer's thumbprint against the published release signer. Windows may
report an untrusted certificate chain on a machine that has yet to trust the
self-signed certificate. If either value differs or Windows reports a
signature error other than an untrusted chain, get a fresh copy from the
release page before opening the installer.
[Published signer thumbprint](DnsCryptControl-Release.thumbprint.txt)

The MSI imports its bundled release certificate during setup. The earlier
maintainer example for `verify-release.ps1` checks the application publish
directory with its own manifest.

## What this protects — and what packaging must add

- **Authenticode** binds the MSI, the two apphosts, and the managed UI entry
  DLL to the release key. The helper verifies the caller's signed UI images.
- **`SHA256SUMS` is not itself cryptographically signed** (we chose plain SHA256SUMS); its origin trust comes
  from GitHub (HTTPS + the release page). `verify-release.ps1` treats the manifest as an **exact whitelist** —
  every shipped file must be listed and the manifest may not be empty — so a shrunk or planted manifest
  **fails** rather than passing vacuously.
- **The protected install directory** keeps the app binaries and their
  dependencies writable only by trusted administrators and system accounts.
  The MSI adds the release certificate to the machine trust stores for
  the caller check.
- **Signatures are not timestamped by default** (`-TimestampUrl` countersigns): they become invalid when the
  10-year cert expires, which also breaks the caller-gate — re-cut releases before then, or timestamp.

## Build from source (contributor)

A plain `dotnet build` produces an **unsigned** UI, which the committed helper (placeholder allow-list)
will reject — by design. To get a working local build, mint your own dev cert and cut a dev release:

```powershell
pwsh tools/signing/new-signing-cert.ps1 -Subject "CN=YourName Dev" -Trust
pwsh tools/signing/build-release.ps1 -Subject "CN=YourName Dev" -FrameworkDependent
```

(The throwaway-VM script `tools/dev-install/Setup-Phase5aVM.ps1` does the same thing end-to-end for a full
VM install.)

## Rotating / backing up the key

- **Backup:** `new-signing-cert.ps1 -ExportPfx <path> ` writes a password-protected `.pfx` (gitignored).
  Store it safely; it's the only copy of your release identity.
- **Rotate:** `new-signing-cert.ps1 -Force` mints a new cert (new thumbprint). You must then re-cut every
  release so the shipped helper trusts the shipped UI, and re-publish the new `.cer` / `SHA256SUMS`.

## Files

| File | Purpose |
|------|---------|
| `new-signing-cert.ps1` | create/reuse the stable self-signed SHA-256 cert; export public `.cer` + thumbprint |
| `build-release.ps1` | inject thumbprint → publish → SHA-256 sign → `SHA256SUMS` (from a clean `git archive`) |
| `make-sha256sums.ps1` | write a `sha256sum`-format manifest over a directory (reused by packaging) |
| `verify-release.ps1` | check `SHA256SUMS` + assert each exe is signed by the expected cert |
| `DnsCryptControl-Release.cer` | the committed **public** release cert (safe to share) |
| `DnsCryptControl-Release.thumbprint.txt` | the committed thumbprint reference |
| `.gitignore` | never commit `*.pfx`/key material or `release/` output |
