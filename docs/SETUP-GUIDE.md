# DnsCryptControl — Setup Guide

**Dashboard presets and manual setup, with every step shown.**

Each setup below is fully encrypted and works behind the kill switch. They differ
only in *how much the resolver learns about you*. Start with the two‑minute first
run, then pick a setup — every step comes with a real screenshot of the app, and
the **amber ring** marks exactly where to click.

> Prefer this as a designed web page (with the diagrams in your browser's theme)?
> Read the **[online setup guide](https://omsintia.github.io/DCC/)**. This markdown
> version has the same content and renders right here on GitHub.

> Each setup uses an encrypted upstream. While armed, the kill switch blocks
> direct DNS on UDP and TCP port 53 and TCP port 853. Browser DoH policies
> cover the built-in encrypted DNS features of Chrome, Edge and Firefox.

---

## What encrypted DNS does — and doesn't — do

The most important part, so it's up top.

| ✓ It protects your DNS lookups | ✗ It does not hide your traffic |
|---|---|
| Encryption hides the contents of DNS lookups sent through the proxy from observers on the local network. | Your ISP can still see the **IP addresses** you connect to and may infer the site from those addresses. |
| Encryption helps prevent tracking based on reading DNS traffic on your network. | Downloads, streams, game sessions, and uploads still carry their usual network identifiers. |
| Encryption helps prevent your network from tampering with DNS answers in transit. | Torrent peers and trackers can still see your IP address. |
| You can **block ads and trackers** at the DNS level for apps that use the protected DNS path. | |

> **Need your traffic private, not just your DNS?** That takes a VPN or Tor.
> Encrypted DNS and a VPN solve *different* problems and work well **together**: the
> VPN encrypts traffic routed through its tunnel, and DnsCryptControl protects
> lookups routed through its DNS proxy.

---

## First run — two minutes after installing

[Install the Windows x64 MSI](../README.md#installing), then enable direct
encrypted Windows DNS (Setup 1).

**Open DnsCryptControl from the Start menu** — it opens on the Dashboard. (If no
window appears, it started minimised to the system tray: click the shield icon near
the clock, bottom‑right.) The **kill switch is on by default** (recommended — it's
fail‑closed), so first run is just two clicks:

1. **Turn the main switch On.** This sends Windows DNS through the encrypted proxy.
   With the kill switch armed, direct DNS on the standard ports is blocked if the
   proxy stops. The green *"You're protected"* badge confirms that Windows DNS
   points to the local proxy and the proxy answers a local self-check.
   You may briefly see *Verifying…* first. The
   **first time**, Windows recommends a **one‑time reboot** to finish a related leak fix
   (Smart Multi‑Homed Name Resolution) — that reboot comes from enabling protection, and
   your encrypted DNS is already active before you reboot.
2. **Set Browser DoH to blocked.** This applies policies that disable built-in
   DNS-over-HTTPS in Chrome, Edge and Firefox. Check your browser's actual route
   after setup, especially with a VPN or browser proxy.
   [Browser verification steps](#verify-dns-in-your-browser)

![The Dashboard with the main switch (1) and Browser DoH (2) highlighted; the kill switch in the middle is on by default](images/guide/firstrun-dashboard.jpg)

*The numbers on the screenshot match the steps above: **1** main switch · **2** browser DoH. The **kill switch** (middle) is **on by default**.*

---

## Apply a preset from the Dashboard

Open **Easy Crypt**, then click a preset to save and apply it. The main switch
controls Windows DNS protection. If you apply a preset while protection is off,
the Dashboard shows that the settings are saved and protection is off.

| Preset | Configuration |
|---|---|
| **Encrypted DNS** | Connects directly to Quad9 over DNS-over-HTTPS. |
| **Anonymized DNSCrypt** | Pins a tested Quad9 endpoint and a relay run by a separate operator. Uses TCP when the route needs it. |
| **Oblivious DoH** | Sends DNS questions to the ODoH target through a relay. A separate direct DNSCrypt resolver helps start ODoH and can also handle normal lookups. During setup, the proxy requests the target's public keys over HTTPS directly from the target. |
| **Anonymized DNS + Post-Quantum** | Tests a small set of resolver and relay pairs and uses X-Wing post-quantum key exchange by default. |

If the combined preset loses all usable X-Wing routes, DNS through the proxy
pauses and the Dashboard and tray show a warning. To allow continued resolution
through a verified relay, select **Allow standard DNSCrypt through a relay if
post-quantum DNS is unavailable** and click **Anonymized DNS + Post-Quantum**
again. The proxy returns to X-Wing automatically when a verified route recovers.
The choice survives restarts while the preset is active. After applying another
preset, the next combined setup starts with the fallback option off.

Applying a relayed preset can send test DNS queries. Opening the menu performs
no lookups. If no qualifying route works during setup, the app keeps the previous
configuration. Use **Cancel check** or close the menu to keep your current
settings while the check is running. Once applying starts, the app finishes the save.

To leave the managed post-quantum profile, open **Switch to manual relay settings**
in Easy Crypt and choose **Apply manual relay settings**. The app tests Quad9
through a relay and uses that configuration for manual editing. This permits
standard DNSCrypt through the relay. The main protection switch keeps its current setting.

Use the [browser verification steps](#verify-dns-in-your-browser) to check your
browser's DNS path separately.

## Pick a manual setup

More privacy = a little more setup. All three are shown step by step below.

| Setup | | Privacy | Effort |
|---|---|:---:|---|
| **Setup 1 · Baseline** | Encrypted DNS, direct — a DoH or DNSCrypt resolver, used directly. This is the default (Quad9 DoH); if you did First run, you already have it. | ●●○○ | Easy |
| **Setup 2 · Anonymized** | DNSCrypt through a relay — no single party sees both who you are and what you asked. The sweet spot. | ●●●○ | Moderate (~5 min) |
| **Setup 3 · Oblivious DoH** | ODoH through a relay — the same who/what split, rebuilt on ordinary HTTPS so it blends into normal web traffic. Most moving parts. | ●●●○ | Advanced (~10 min) |

---

## Setup 1 · Encrypted DNS, direct

*Easy · the default*

![Setup 1 flow: your PC sends an encrypted DNS query to the resolver and the encrypted answer comes back over the same tunnel](images/guide/setup1-flow.png)

DNS is always a **round trip** — the question goes out and the answer comes back, both
inside the same encrypted connection. Anyone watching the network sees only that your PC
talked to `9.9.9.9` over an encrypted channel — never *what* you asked or what came back.

There are no extra steps: **First run above *is* Setup 1**, using the default
`quad9-doh-ip4-port443-filter-pri`. Prefer a different resolver? Use the moves shown in
Setup 2, steps 1–3 (**Resolvers** tab → search → select → **Use only this server** →
**Save & apply**) and skip the relay part — used directly like this, **any protocol is
fine** (the "must be a DNSCrypt server" note in Setup 2 only applies when you route
through a relay).

---

## Setup 2 · DNSCrypt through a relay

*Moderate · ~5 minutes*

![Setup 2 flow: the query travels PC to relay to resolver, and the answer returns resolver to relay to PC; the relay cannot read either direction](images/guide/setup2-flow.png)

Both directions pass through the relay, and **the relay can read neither**: the question
is encrypted end‑to‑end for the resolver, and the answer is encrypted end‑to‑end for you.
The resolver answers a question that arrives from the relay's address — it never learns
yours. For this to mean anything, the **relay and resolver should be run by different
operators**.

> 🔶 The amber ring in each screenshot marks exactly where to click.

**1. Resolvers tab → search.** Type a DNSCrypt server's name — here
`quad9-dnscrypt-ip4-filter-pri`. It must be a **DNSCrypt** server (or an ODoH one,
Setup 3): plain DoH can't travel through these relays.

![Resolvers tab with the search box highlighted and quad9-dnscrypt-ip4-filter-pri typed into it](images/guide/s2-01-search.jpg)

*The search box filters the 800+ public servers as you type.*

**2. Select the server, then click "Use only this server"** in the detail pane on the
right. (Or "Add to pool" if you want to keep your current servers too.)

![The server detail pane with the Use only this server button highlighted](images/guide/s2-02-use-only.jpg)

*The detail pane shows the server's protocol, DNSSEC / no‑log properties and address before you commit.*

**3. Click "Save & apply"** (top right). The *"only resolver"* notice is expected — it's
just telling you there's no fallback server.

![The Save and apply button highlighted at the top right, with the single-server notice visible](images/guide/s2-03-save-apply.jpg)

Manual resolver edits take effect when you choose **Save & apply**. If the
app reports an unconfirmed save, open **Configuration → Save recovery**
and select **Check result** before retrying. Enter the operation ID shown
with the error if one is available. If recovery offers a restore, confirm
and select **Restore previous configuration**.

**4. Anonymized DNS tab → the "Add a route" bar at the bottom:** pick your server **(1)**,
pick a relay **(2)**, and click **Add route (3)**. Then **Save & apply** once more. For
real anonymity, prefer a **named relay run by a different company** than your resolver
(the relay name carries its operator); `*` picks any compatible relay but can't guarantee
the operators differ.

> **Route applied but nothing resolves?** A few networks (some VMs, NATs and strict
> firewalls) silently drop the larger UDP packets anonymized DNSCrypt uses — the app shows
> an amber *"DNS not resolving through this route"* notice. Fix it with **Always use TCP**
> (`force_tcp`) in **Configuration → Connection**. Leave it **off** for ODoH (Setup 3),
> where it can break the bootstrap anchor.

![The route builder with the server picker, relay picker, and Add route button highlighted and numbered](images/guide/s2-04-route-builder.jpg)

*Only DNSCrypt and ODoH servers appear in the picker — the app won't let you build a route that can't work.*

**5. Check the result.** The **Coverage** bar turns green: every anonymizable server in
your pool now has a route. Use **Edit** / **Remove** on the row to change it later.

![The Anonymized DNS tab showing the green coverage bar and the saved route row](images/guide/s2-05-coverage.jpg)

*"Anonymizing 1 route(s)" shows the configured relay assignment for that server.*

**6. Back on the Dashboard**, **Configured resolver** shows the DNSCrypt server
when the saved settings and local lists identify it as the sole eligible resolver.
The **Listed address** row appears when the catalog identifies one endpoint.
To observe which route a lookup used, check the resolver and relay in **Query Monitor**
while opt-in capture is on.

![Dashboard for the Anonymized DNSCrypt setup](images/guide/s2-06-dashboard.jpg)

*This screenshot uses an earlier Dashboard layout. The current card is labeled **Configured resolver**.*

---

## Setup 3 · ODoH through a relay

*Advanced · ~10 minutes*

![Setup 3 flow: the ODoH query travels PC to relay to target over HTTPS and the encrypted answer returns along the same path](images/guide/setup3-flow.png)

The same who/what split as Setup 2, but the **relayed ODoH queries** ride ordinary HTTPS
(port 443), so they blend in with regular web traffic (the bootstrap anchor's DNSCrypt
traffic on port 8443 doesn't). The round trip happens inside a single HTTPS request: the
relay posts your sealed question to the target and hands you back the sealed answer. As
with Setup 2, this only holds if the **relay and target are run by different operators**.
One plain DNSCrypt server stays **unrouted** in your pool as the **bootstrap anchor** —
the proxy uses it (over the app's own local connection, which the kill switch deliberately
leaves open) to fetch and refresh the ODoH server/relay lists.

> 🔶 The amber ring in each screenshot marks exactly where to click.

**1. Resolvers tab → tick the ODoH filter.** This shows only ODoH‑capable entries.

![The Resolvers tab with the ODoH filter checkbox highlighted](images/guide/s3-01-odoh-filter.jpg)

*The protocol checkboxes only filter the list — they don't change your config.*

**2. First time, the list is empty — click "Add ODoH server lists".** ODoH servers live
in two extra lists that aren't configured out of the box.

![The ODoH empty state with the Add ODoH server lists button highlighted](images/guide/s3-02-empty-add-lists.jpg)

*The empty state explains why the list is empty instead of leaving you guessing.*

**3. Confirm with "Add lists".** The dialog shows the two official DNSCrypt‑project URLs.
This step places bundled, signature‑verified copies on your machine. The
dnscrypt‑proxy service keeps those lists updated from the official source.

![The confirmation dialog listing the two official ODoH list URLs with the Add lists button highlighted](images/guide/s3-03-confirm-lists.jpg)

*Everything the proxy downloads is verified against the DNSCrypt project's minisign signature.*

**4. Search `odoh-cloudflare` → select it → "Add to pool" → Save & apply.**

![The odoh-cloudflare server selected with the Add to pool button highlighted](images/guide/s3-04-add-to-pool.jpg)

*Add — don't "use only": the pool must also keep one plain DNSCrypt server (the bootstrap anchor, see below).*

> **Keep one plain DNSCrypt server in the pool, unrouted.** An ODoH target can't
> bootstrap itself — the proxy needs a working resolver to fetch the relay/target lists.
> - **From Setup 2** (a DNSCrypt server already routed): just **Remove** its route on the Anonymized DNS tab so it becomes the anchor.
> - **From First run / Setup 1** (only a DoH server): a DoH server can't be the anchor — first add a plain DNSCrypt server with Setup 2 steps 1–2, but click **Add to pool** (not "Use only") and give it no route.

**5. Anonymized DNS tab:** pick `odoh-cloudflare` **(1)**, pick an `odohrelay-*` relay
**(2)**, click **Add route (3)**, then **Save & apply**. An ODoH target **only** works
through a relay — without a route it simply stays unused.

![The route builder with odoh-cloudflare, the odohrelay picker, and Add route highlighted and numbered](images/guide/s3-05-route-builder.jpg)

*The relay picker only offers relays whose protocol matches the server — a mismatched pair can't be built.*

**6. Check the result.** The route row shows `odoh-cloudflare` via your relay. The amber
coverage note about one server having no route is **expected** — that's your bootstrap
anchor resolving directly, by design.

![The Anonymized DNS tab showing the odoh-cloudflare route via odohrelay-crypto-sx](images/guide/s3-06-route-row.jpg)

*The app tells you honestly which servers are routed and which resolve directly.*

**7. Check the ODoH target.** With proxy log capture enabled, an `OK (ODoH)`
startup entry in **Logs & Diagnostics** confirms that the target initialized.
The Dashboard may show **No single resolver identified from configuration**
when the pool contains both the ODoH target and the direct DNSCrypt anchor.

![Dashboard showing You're protected after the ODoH setup](images/guide/s3-07-dashboard.jpg)

*This screenshot uses an earlier Dashboard layout. Check Query Monitor for which route handled a captured lookup.*

> **Honest note on privacy.** Day to day the proxy load‑balances across your pool, and it
> tends to favour the faster *direct* anchor over the slower relayed ODoH path — so a share
> of everyday queries is answered directly by the anchor, which sees both your IP and your
> question. So Setup 3 is **not strictly more private than Setup 2** as configured — choose
> it for the HTTPS transport (traffic blending), not for extra anonymity. If you want
> *every* query relayed, Setup 2 is the stronger choice.

---

## Optional: block ads, trackers & malware

*Layers on top of any setup above.*

In the **Filtering** tab, find the **Blocked names** card and:

1. Click **Enable & wire** first — this creates the rule file and points the proxy at it.
   (Without this step the list exists but is never consulted; the card's banner tells you
   which state you're in.)
2. Add your blocklist — one domain pattern per line, in the **wildcard‑domains** format
   shown below — then click **Save**. For a short list, paste it into the editor. For a big
   downloaded list, click **Import file…** on the card and pick the file instead of pasting.

> **Big lists:** a single save can carry up to **16 MiB** — enough for the full official
> DNSCrypt aggregate (~9 MB). Past about 1 MB the editor stops listing the rules line by
> line (that is what kept the window responsive) and shows a size summary instead; the
> list still saves and filters normally. *(v1.2.6 and older: the limit was 1 MiB and there
> was no Import button — use a compact list such as HaGeZi Light or OISD small.)*

These are the widely used, community‑maintained lists the DNSCrypt project points to:

| List | What it is | Source |
|---|---|---|
| **DNSCrypt official blocklist** | The project's own aggregate of ads, trackers & malware. | [download.dnscrypt.info/blacklists/domains/](https://download.dnscrypt.info/blacklists/domains/) |
| **HaGeZi DNS Blocklists** | Popular, tiered (light → ultimate). Use the wildcard format. | [github.com/hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) |
| **OISD** | Set‑and‑forget, tuned to avoid false positives. | [oisd.nl](https://oisd.nl) |
| **Steven Black's hosts** | Classic consolidated list — **hosts format**: strip the leading `0.0.0.0` off each line before pasting (raw hosts lines are silently ignored by Blocked Names). | [github.com/StevenBlack/hosts](https://github.com/StevenBlack/hosts) |
| **Firebog** | A curated "list of lists" — mostly hosts/adblock format, so convert to domains‑only before pasting. | [firebog.net](https://firebog.net) |
| **WindowsSpyBlocker** | Blocks Windows telemetry — has a dnscrypt‑ready set. | [github.com/crazy-max/WindowsSpyBlocker · data/dnscrypt](https://github.com/crazy-max/WindowsSpyBlocker/tree/master/data/dnscrypt) |

**Pattern format:** `example.com` · `=exact.com` · `*keyword*` · `ads.*`

**Blocking IPs?** The DNSCrypt project recommends name‑based blocking; **Blocked IPs** is
only for the rare case you want to null specific resolved addresses.

Reference: the
[DNSCrypt Public‑blocklist wiki](https://github.com/DNSCrypt/dnscrypt-proxy/wiki/Public-blocklist)
and [Cloaking wiki](https://github.com/DNSCrypt/dnscrypt-proxy/wiki/Cloaking).

---

## Tuning by goal

The handful of settings actually worth touching — everything else already ships with good defaults.

### 🔒 Maximum privacy

| Setting | Recommendation | Why |
|---|---|---|
| `require_nolog` | On (default) | Only use resolvers that declare they keep no logs. |
| Browser DoH | Blocked | Applies policies to disable built-in DNS-over-HTTPS in Chrome, Edge and Firefox. |
| Kill switch | On | Blocks direct DNS on UDP and TCP port 53 and TCP port 853 while armed. |
| Anonymized DNS | On + a route | Your query travels through a relay, so no single party sees both who you are and what you asked (Setup 2). |
| ODoH | Optional | The DoH‑era version of the same split, carried on ordinary HTTPS (Setup 3). |

### ⚡ Speed & comfort

| Setting | Recommendation | Why |
|---|---|---|
| `cache` | On (default) | Repeated lookups are answered instantly from memory. |
| `lb_estimator` | On (default) | Keeps re‑measuring server speed so you stay on the fastest one. |
| `require_dnssec` | On (our default) | Every answer is cryptographically validated and forged replies are rejected. It trims the usable pool a little — turn it off if you'd rather keep the widest, fastest set of servers. |
| `block_ipv6` | On *if no IPv6* | Skips slow AAAA lookups that would time out. Leave off if you actually use IPv6. |

### 🧹 Filtering

| Setting | Recommendation | Why |
|---|---|---|
| Blocked names | Enable one | Blocks ad/tracker domains for every app at once — use one of the community lists above. |
| `block_undelegated` | On (default) | Names that can't exist publicly (e.g. `.local`) never leak out. Safe. |
| `block_unqualified` | On (default) | Bare device names (e.g. `printer`) stop leaking to the internet. Safe. |

> **For torrenting / streaming / gaming:** encrypted DNS protects the contents
> of DNS lookups sent through the proxy. Use a **VPN alongside** this app to
> encrypt the traffic routed through the VPN. Keep the kill switch armed to
> block direct DNS on the standard ports if the proxy stops.

---

## Leave the rest alone — and how to confirm it's working

Most of the ~118 settings in the **Configuration** tab are internal `dnscrypt-proxy` knobs
(timeouts, TLS options, cache sizes) that already ship with good defaults. A small
**"(default)"** marker sits next to any setting you haven't changed — if it says
*(default)*, the proxy is already using its recommended value. Don't tweak these without a
specific reason.

**How to confirm it's working**

- **Dashboard** confirms that Windows DNS points to the local proxy and the proxy
  answered a local self-check. **Configured resolver** shows one eligible name
  when it can identify one from the saved settings and local lists.
- **Query Monitor** shows live lookups while opt‑in capture is on. Use **Stop & clear** to end capture and clear app-owned query history and log files. Check for any cleanup warning before closing.
- **Kill-switch test.** With the switch armed, a direct DNS request to a public
  server on port 53 should fail. Check normal browsing separately.

### Verify DNS in your browser

1. Use the browser and VPN or proxy settings you normally use. If you enabled
   **Browser DoH: blocked**, confirm the policy in `edge://policy`,
   `chrome://policy` or `about:policies`, depending on the browser.
2. Open a browser DNS test and compare its reported **DNS resolvers** with the
   expected resolver for your setup. A relay carries the encrypted query to the
   resolver. The test sees the server that contacts its DNS infrastructure.
   The test site can see your browser's public IP and its generated test queries.
   [DNSCheck Tools](https://dnscheck.tools/)
3. If you see an unexpected resolver, compare a fresh browser session with the
   same VPN or proxy settings and a second DNS test. Check the browser's Secure
   DNS and proxy settings and your VPN's DNS settings. Keep investigating if the
   results disagree, even if the Dashboard is green.

**Good to know**

- DnsCryptControl sends no telemetry and makes no update checks. The bundled `dnscrypt-proxy` fetches and verifies its resolver lists.
- Optional latency tests contact selected resolvers or relays directly. Optional post-quantum checks contact selected DNSCrypt servers directly. The contacted servers can see your IP address.
- On a restrictive network (some VMs / NATs), if an anonymized route won't resolve, turn on **Always use TCP** (`force_tcp`) in Configuration → Connection.

---

*All three setups keep the **kill switch on** to block direct DNS on the ports
listed above. Built on [dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy).*
