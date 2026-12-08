# DnsCryptControl

A Windows desktop app for running **encrypted DNS** through
[dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy) — with a real
**kill switch**, DNS-leak protection, anonymized DNS relays, and a clear GUI
for everything dnscrypt-proxy can do.

I’d like to thank everyone involved in the open-source projects I’ve used in the past and will use in the future, as well as everyone who supports these projects. With Claude’s help, I wanted to create a GUI that I could easily use in my daily life, and I’m sharing it with you; I welcome your feedback and criticism.

DnsCryptControl routes Windows DNS through an encrypted proxy. While armed, its
kill switch blocks direct DNS on UDP and TCP port 53 and TCP port 853. The
default resolver is Quad9 DoH.

![DnsCryptControl dashboard — protected](docs/images/dashboard.png)

> **Status:** beta. The installer uses a self-signed release certificate.
> See [Installing](#installing) for verification and setup.

## Features

- **One-switch protection** — turn encrypted Windows DNS on or off. The
  Dashboard checks that Windows DNS points to the local proxy and the proxy
  answers a local self-check. Resolver identity in a browser is a separate
  check. [Browser verification steps](docs/SETUP-GUIDE.md#verify-dns-in-your-browser)
- **Kill switch (fail-closed)** — blocks direct DNS on UDP and TCP port 53 and
  TCP port 853 while armed.
- **DNS-leak mitigations** — applies a Windows policy for Smart Multi-Homed
  Name Resolution and can block built-in DoH in Chrome, Edge, and Firefox.
- **Resolvers** — browse and pick from the public DNSCrypt / DoH / ODoH lists.
  Optional latency tests contact selected resolvers or relays directly.
  Optional post-quantum checks contact selected DNSCrypt servers directly.
  The contacted servers can see your IP address.
- **Anonymized DNS** — route DNSCrypt or ODoH through relays. For relayed
  lookups, the relay sees your IP and the resolver receives the query.
- **Filtering** — block / allow / cloak / forward rules with live validation.
- **Query monitor & diagnostics** — opt-in capture shows live lookups and
  blocked or cached counts. Use **Stop & clear** to clear app-owned query
  history and log files. The app displays a warning if cleanup needs attention.
- **System-tray status** — the shield reflects the app's protection and alert
  states.

## Easy Crypt presets

Open **Dashboard → Easy Crypt** and click **Encrypted DNS**, **Anonymized DNSCrypt**,
**Oblivious DoH**, or **Anonymized DNS + Post-Quantum** to apply that configuration.
Turn Windows DNS protection on or off with the main Dashboard switch.

**Anonymized DNS + Post-Quantum** tests a small set of resolver and relay pairs and
requires a working X-Wing route by default. DNS through the proxy pauses during a
route outage. Select **Allow standard DNSCrypt through a relay if post-quantum DNS
is unavailable** and click the preset to allow encrypted, relayed fallback. The proxy
returns to X-Wing when a verified route recovers.

## Manual setup options

The app supports direct encrypted DNS, Anonymized DNSCrypt, and ODoH.
Relay-based modes use separate relay and resolver endpoints.

> **📖 Full step-by-step setup guide, with a screenshot for every click:**
> **[docs/SETUP-GUIDE.md](docs/SETUP-GUIDE.md)** — or read it as a web page at
> **[omsintia.github.io/DCC](https://omsintia.github.io/DCC/)**.
> For a settings reference, see [docs/RECOMMENDED-SETTINGS.md](docs/RECOMMENDED-SETTINGS.md).

**1 · Encrypted DNS, direct** *(default)* — a DoH or DNSCrypt resolver used
directly (shipped default: **Quad9 DoH**). Nobody in between can read your
lookups; the resolver you chose sees them. *(Shown above.)*

**2 · Anonymized DNSCrypt** — a DNSCrypt server (here `quad9-dnscrypt`, note the
**DNSCrypt** protocol on port 8443) routed through a **relay**, so no single
party sees both who you are and what you asked.

![Anonymized DNSCrypt — a DNSCrypt resolver active, routed through a relay](docs/images/dashboard-anonymized.png)

**3 · ODoH (Oblivious DoH)** — an ODoH target paired with an **ODoH relay**, the
DoH-era version of the same split. Keep one plain DNSCrypt server unrouted in the
pool to bootstrap it.

![ODoH — an ODoH target routed through an ODoH relay](docs/images/route-odoh.png)

## Security model

DnsCryptControl is **split-privilege** by design:

- An **unprivileged WPF UI** that you run as a normal user.
- A **LocalSystem helper service** that performs the privileged work — adapter
  DNS pinning, the Windows Firewall kill switch, service control, and config
  writes to a protected directory.
- The two talk over an **authenticated named-pipe** (the helper verifies the
  UI's Authenticode signer, and the UI verifies the helper runs as SYSTEM),
  so an unprivileged process can't drive the privileged one.

The helper saves protection intent before changing Windows DNS or firewall
settings and uses it to reconcile protection on the next boot. Turning
protection off restores saved adapter DNS as part of the app's teardown.

## Installing

Use a fully updated Windows x64 release supported by .NET 10 and meeting
Windows build 19041 or later. The MSI includes its own .NET 10 runtime.
[Supported Windows versions](https://learn.microsoft.com/dotnet/core/install/windows#supported-versions)

Download the signed `DnsCryptControl-x.y.z.msi` from [Releases](../../releases).
Before running it, compare the MSI's SHA-256 with that release's checksum and
check its signer. [MSI verification steps](tools/signing/README.md#verify-the-msi-download)

The release uses a self-signed certificate. Windows may show a publisher or
SmartScreen warning when you open the downloaded MSI. Setup requires
administrator approval and installs the helper service and release certificate
for the whole machine.

To upgrade from v1.3.0 or v1.4.0, run the new MSI over the existing installation. On a
fresh install, the MSI requires the `dnscrypt-proxy` service name to be available.
Open **DnsCryptControl** from Start as a standard user and turn on the main
switch to enable protection.

## Building from source

Build with the **.NET 10 SDK** on Windows.

```powershell
# build + run the full test suite
dotnet build DnsCryptControl.sln -c Release
dotnet test  DnsCryptControl.sln -c Debug --filter "Category!=ManualIntegration"

# run the app (UI)
dotnet run --project src/DnsCryptControl.UI
```

Packaging (signed release build + MSI) lives under `tools/`:

```powershell
tools/signing/new-signing-cert.ps1     # one-time: create a local signing cert
tools/packaging/build-package.ps1 -Version 1.4.1
```

See the [packaging guide](tools/packaging/README.md#build-a-release-msi) for
the toolchain required to build the bundled Easy Crypt proxy.

See `tools/ci/README.md` for the per-PR and nightly gates (strict 0-warning
build, the full test suite including fuzz smoke + crash replay, and the perf
and soak checks).

## How it works with dnscrypt-proxy

DnsCryptControl doesn't reimplement DNS — it drives a bundled, pinned
`dnscrypt-proxy` binary, generating and validating its TOML config, seeding
signed resolver lists so a fresh install always has a working resolver, and
managing the OS-level plumbing (adapter DNS, firewall, service) around it.

## Acknowledgements

Built on **[dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy)** by
Frank Denis and the DNSCrypt project — the encryption engine this app is a
front-end for — and the DNSCrypt public resolver lists. Thanks also to the
authors of WPF-UI, CommunityToolkit.Mvvm, BouncyCastle, and Tomlyn.

## License

[ISC](LICENSE). Third-party components and their notices are listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
