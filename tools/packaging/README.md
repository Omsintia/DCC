# Packaging — the DnsCryptControl MSI

A per-machine `.msi` (WiX v5) that installs the signed UI + LocalSystem helper + staged dnscrypt-proxy.

Use a fully updated Windows x64 release supported by .NET 10 and meeting build
19041 or later. The MSI includes the .NET 10 Desktop runtime.
[Supported Windows versions](https://learn.microsoft.com/en-us/dotnet/core/install/windows#supported-versions)

## Build a release MSI

Use the .NET 10 SDK selected by [global.json](../../global.json). The bundled
proxy build needs Git, `tar.exe`, and `go.exe` with access to the pinned
Go 1.27.4 toolchain for Windows amd64.

```powershell
dotnet tool restore                        # WiX v5.0.2, pinned in .config/dotnet-tools.json
dotnet wix extension add -g WixToolset.Util.wixext/5.0.2
dotnet wix extension add -g WixToolset.UI.wixext/5.0.2
pwsh tools/packaging/build-package.ps1 -Version 1.4.1
# tools/packaging/dist/ contains the MSI, public certificate, and SHA256SUMS.
```

`build-package.ps1` signs the UI and helper, then verifies and builds the
hash-pinned upstream dnscrypt-proxy 2.1.21 source with the Easy Crypt patch and
vendored dependencies. It checks the proxy's `easy-crypt-v1` capability and
records the binary hash and `2.1.21-easy-crypt.1` tag in
`installed-binary.json`. WiX builds the MSI, which the script signs before
writing `SHA256SUMS` for the MSI and public certificate.

`-FrameworkDependent` requires .NET 10 on the target. `-SkipBuildRelease` reuses
a verified signed publish whose source-tree receipt matches the current HEAD.
`-Subject` selects the signing certificate.

> Cut releases from a clean commit: `build-release.ps1` builds from `git archive HEAD`, so the packaged
> helper reflects **committed** source (incl. the `--teardown` mode). Commit first, then package.

## WiX v5, not v7 (deliberate)

WiX v7 requires accepting the paid **Open Source Maintenance Fee** EULA (`WIX7015`). v5 is the last
fully-free major and does everything here; pinning it keeps the zero-cost posture. Revisit if the project
adopts the OSMF later.

## What the MSI does

| Area | How |
|------|-----|
| Files | Signed UI apphost and entry DLL → `%ProgramFiles%\DnsCryptControl\ui`; signed helper apphost → `\helper`. Scripts, the public `.cer` and `THIRD-PARTY-NOTICES.md` also live under the protected install directory. Proxy + default `dnscrypt-proxy.toml` → `%ProgramData%\DnsCryptControl`; `installed-binary.json` → `\state`. |
| Helper service | WiX `ServiceInstall`/`ServiceControl` — `DnsCryptControlHelper`, LocalSystem, auto-start; stopped + removed on uninstall. |
| Cert trust | `install-actions.ps1` imports the release `.cer` into LocalMachine **Root + TrustedPublisher** for the helper's caller-signature check. |
| Installer trust | The MSI embeds an x64 bootstrap built with the Windows .NET Framework compiler. It checks local target paths and permissions before file operations and verifies the packaged scripts, certificate, and proxy manifest before privileged use. |
| ProgramData ACLs | Fresh setup creates and checks protected data directories (SYSTEM and Administrators full control, Users read). Upgrades verify and retain the existing permissions. |
| Proxy service | Fresh setup requires the service name to be available. It registers the verified proxy with **DEMAND_START**. Upgrades verify and retain the existing registration. |
| Uninstall safety | The helper restores saved settings. If it fails, the fallback removes app-owned firewall rules and checks restoration of saved DNS settings on each address family still using the app's loopback address. When neither path confirms DNS recovery, the uninstaller stops and keeps the recovery files for retry. |
| Data | Purged at commit after successful DNS recovery on a true uninstall (`REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE`). A major upgrade keeps the user's config. |

## Acceptance — throwaway VM ONLY

Use a disposable VM for installer acceptance. The MSI registers a LocalSystem
service, imports the release certificate, and sets file permissions. Enabling
protection changes firewall and adapter DNS settings.

1. Verify the MSI, then open it and approve the installation when prompted.
2. Launch **DnsCryptControl** from the Start Menu as a **normal** user → the UI comes up and the helper is
   reachable (cert trusted → caller-gate passes).
3. Toggle protection **on** → green end-to-end (proxy passes the integrity gate; DNS via `127.0.0.1`);
   arm the kill switch (3 `DnsCryptControl KillSwitch*` rules).
4. **Uninstall from Add/Remove Programs WHILE protection is ON.**
5. Confirm: DNS resolves; **zero** `DnsCryptControl KillSwitch*` rules; `DnsCryptControlHelper` +
   `dnscrypt-proxy` services gone; `%ProgramData%\DnsCryptControl` purged; cert removed from the machine
   stores; `%ProgramFiles%\DnsCryptControl` gone.
6. Install public v1.3.0, enable protection, and save a custom rule. Upgrade through the normal v1.4.1 installer. Verify the new helper and UI, active rule, saved DNS settings, and working protected DNS.
7. Verify separately that a rejected runtime preflight rolls back to the previous installation, with the previous profile and protected DNS restored.

## SmartScreen

The MSI uses a self-signed release certificate. Windows may show a publisher or
SmartScreen warning when you open the download. Verify the MSI hash and signer
before opening it.
[MSI verification steps](../signing/README.md#verify-the-msi-download)
