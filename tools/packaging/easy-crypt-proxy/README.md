# Easy Crypt proxy build

This Windows x64 build uses the signed upstream dnscrypt-proxy 2.1.21 tag at commit `4e175a12a9a5b5cdc43ad455c8530ba5646b2976`. The build verifies the SHA-256 of GitHub's archive for that commit, applies `upstream.patch`, copies the two local Go files, runs the vendored Go tests, and checks the unsigned executable's capability. [Upstream source](https://github.com/DNSCrypt/dnscrypt-proxy/tree/4e175a12a9a5b5cdc43ad455c8530ba5646b2976)

The archive SHA-256 is `aa3f418244c0d68a600110629c6455d18770345cd22f50cda97074c25198a3ac`. The build needs Go 1.27.4, Git, and tar. Go verifies the toolchain download against its checksum database if the local toolchain does not match.

```powershell
& .\tools\packaging\easy-crypt-proxy\build.ps1 -OutputPath C:\path\to\dnscrypt-proxy.exe
```

Provide `-SourceArchive` to reuse the verified archive and `-WorkDirectory` to choose where to download the archive, cache the toolchain, and extract the source. The build returns the executable's SHA-256 and reports its capability as `easy-crypt-v1`. Its standard version remains `2.1.21`.

The managed modes, `require_xwing` and `prefer_xwing`, use one pinned DNSCrypt relay per explicitly listed resolver alias. Both suspend the proxy response cache and runtime catalog loading for the duration of the managed mode. The configuration retains the existing cache and catalog preferences for other modes. The engine writes `easy-crypt-state.json` beside its TOML and refreshes the timestamp while idle. The sidecar includes a config digest, process ID, mode, state, and optional resolver alias. It records no client queries.

An authenticated X-Wing reply makes its pair available immediately. At startup, any verified classic pair waits until the initial checks finish or the three-second discovery window elapses. An X-Wing pair that answers later takes priority as soon as its reply is authenticated.

The standard relayed DNSCrypt profile uses an explicitly selected static resolver under an Easy Crypt alias. Catalog refresh preserves its stamp while the alias has one literal DNSCrypt relay and strict relay settings. Refresh continues to update the other configured resolver entries.

`easy_crypt_no_system_dns` provides protected bootstrap for an isolated ODoH check. Its explicit bootstrap endpoints must be numeric loopback addresses. The transport requires HTTPS, refuses redirects, and fails if it lacks an IP for a hostname. This option is independent of the managed DNSCrypt mode.

The Go fixtures use the loopback interface and cover real certificate and authenticated query exchanges, including a newer classic certificate, explicit fallback, a failed relay, X-Wing recovery, and network generation changes. Two upstream ODoH cooldown tests use explicit past timestamps so the full suite verifies the same cooldown cases on Windows, where successive clock reads can be equal.
