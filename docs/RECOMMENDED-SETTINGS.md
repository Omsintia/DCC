# Recommended settings for DnsCrypt Control

*A practical setup guide for people who value their privacy and don't want to trade away speed to get it.*

## Who this is for

If you torrent, stream shows and movies, game online, or build and run software — and you'd like your DNS private, un-tracked, and un-censored **without** your connection feeling slower — this guide is for you. It walks through a sensible default setup in about five minutes, then explains the handful of settings actually worth touching.

---

## Read this first: what encrypted DNS does — and does *not* — do

This is the most important part, so it's at the top.

**DnsCrypt Control encrypts and protects your *DNS lookups*** — the step where "example.com" becomes an IP address. That's genuinely valuable:

- ✅ Encryption hides the contents of DNS lookups sent through the proxy from observers on the local network.
- ✅ Encryption helps prevent tracking based on reading DNS traffic on your network.
- ✅ Encryption helps prevent your network from tampering with DNS answers in transit.
- ✅ You can **block ads and trackers** at the DNS level for apps that use the protected DNS path.

**It does *not* hide your actual traffic.** This is the part people get wrong:

- ❌ Your ISP still sees the **IP addresses** you connect to (and can often infer the site from that alone).
- ❌ Your downloads, streams, game sessions, and uploads are **not anonymized** by encrypting DNS.
- ❌ **Torrent traffic is not hidden.** Your IP is still visible to peers and trackers.

> **If you need your *traffic* private — not just your DNS — you need a VPN or Tor.**
> A VPN encrypts traffic routed through its tunnel. DnsCryptControl protects lookups routed through its DNS proxy.

With that honesty out of the way — here's how to set it up well.

---

## The 5-minute recommended setup

The **kill switch ships on by default**. While armed, it blocks direct DNS on UDP and TCP port 53 and TCP port 853. After [installing the Windows x64 MSI](../README.md#installing), open the **Dashboard**.

1. **Turn the main switch ON.** The green **"You're protected"** badge confirms
   Windows DNS points to the local proxy and the proxy answers a local self-check.
   The first time you enable protection, Windows recommends a one-time reboot
   to finish applying the Smart Multi-Homed Name Resolution policy.
2. **Set Browser DoH to blocked.** This applies policies to disable built-in
   DNS-over-HTTPS in Chrome, Edge and Firefox. Verify browser DNS separately,
   using the VPN or proxy settings you normally use.
   [Browser verification steps](SETUP-GUIDE.md#verify-dns-in-your-browser)

> Prefer the kill switch **off**? It's a toggle on the Dashboard — turn it off *before* the main switch. (It arms at the moment protection is enabled, so flipping it after you're already protected takes effect on the next off-then-on cycle.)

That's the core. Everything below is tuning by goal.

To configure a resolver and relay in one step, open **Dashboard → Easy Crypt**.
Choose **Anonymized DNS + Post-Quantum** to require X-Wing through a relay.
The proxy pauses DNS during an X-Wing route outage. If you prefer continued
resolution during an outage, choose **Allow standard DNSCrypt through a relay
if post-quantum DNS is unavailable** and apply the preset again. The proxy
uses a verified encrypted relay path and returns to X-Wing when it recovers.
To edit a managed post-quantum profile manually, use **Switch to manual relay
settings** in Easy Crypt. It tests Quad9 through a relay and allows standard
DNSCrypt on that relay.
[All Easy Crypt presets](SETUP-GUIDE.md#apply-a-preset-from-the-dashboard)

---

## Tuning by goal

### 🔒 Maximum privacy (don't let anyone profile your lookups)

| Setting | Recommendation | Why |
|---|---|---|
| **require_nolog** | On *(default)* | Only use resolvers that declare they keep no logs. |
| **Browser DoH** | Blocked | Applies policies to disable built-in DNS-over-HTTPS in Chrome, Edge and Firefox. |
| **Kill switch** | On | Blocks direct DNS on UDP and TCP port 53 and TCP port 853 while armed. |
| **Anonymized DNS (relays)** | Turn on + add a route | Your query travels through a **relay**, so the DNS server that answers never sees *who* asked — it sees the relay. No single party sees both your identity **and** your queries. Costs a little latency. |
| **ODoH** *(advanced)* | Optional | Oblivious DoH is the DoH-protocol version of the same idea. It needs the ODoH server + relay lists (use the **"Add ODoH server lists"** button in the Resolvers tab) **and** a route pairing a target with a relay — an ODoH target only works *through* a relay. Keep one plain DNSCrypt server in the pool, unrouted, as the bootstrap anchor. |

> **A relay vs. a server:** a *server* (resolver) answers your query and normally sees your IP. A *relay* forwards your encrypted query to the server but can't read it, and the server sees the relay's address instead of yours. That split is the whole point of Anonymized DNS.

> **If a route won't resolve (some VMs / NATs / strict firewalls):** a few networks silently drop the larger UDP packets that anonymized DNSCrypt uses — the route can pass its latency and handshake checks but still never actually resolve (the app shows an amber *"DNS not resolving through this route"* notice when this happens). The fix is **Always use TCP** (`force_tcp`) in **Configuration → Connection**: it sends queries over TCP, which these networks pass fine. Two caveats: (1) it slightly increases latency, and (2) turn it **off** for **ODoH** — ODoH rides HTTPS and doesn't need it, and `force_tcp` can break the direct DNSCrypt *anchor* that ODoH uses to bootstrap. On an ordinary home network you won't need `force_tcp` at all.

### ⚡ Speed & comfort (don't slow anything down)

| Setting | Recommendation | Why |
|---|---|---|
| **cache** | On *(default)* | Repeated lookups are answered instantly from memory. |
| **lb_estimator** | On *(default)* | Keeps re-measuring server speed so you stay on the fastest one. *(In Configuration it shows "on (default)" — that means it's already on; you don't need to touch it.)* |
| **require_dnssec** | On *(our default)* | We ship it **on** so every answer is cryptographically validated and forged replies are rejected. It can trim the usable server pool a little once you switch to the full pool — turn it **off** if you'd rather keep the widest, fastest set of servers. |
| **block_ipv6** | On *if you have no working IPv6* | Skips slow AAAA lookups that would time out. Leave **off** if you actually use IPv6. |

### 🧹 Filtering (fewer ads/trackers = faster, cleaner, more private)

| Setting | Recommendation | Why |
|---|---|---|
| **Blocked names** (a blocklist) | Enable one | Blocks ad/tracker domains for every app at once — less noise, less profiling, slightly faster pages. |
| **block_undelegated** | On *(default)* | Names that can't exist on the public internet (e.g. `.local`) never leak out. Safe. |
| **block_unqualified** | On *(default)* | Bare device names (e.g. `printer`) stop leaking to the internet. Safe. |

### 🎮 For torrenting / streaming / gaming specifically

- Encrypted DNS protects the contents of lookups sent through the proxy.
- Use a **VPN alongside** this app to encrypt traffic routed through the VPN.
- Keep the **kill switch on** to block direct DNS on the standard ports if the proxy stops.

---

## Settings you can safely leave alone

Most of the ~118 settings in the **Configuration** tab are internal `dnscrypt-proxy` knobs (timeouts, TLS options, cache sizes) that already ship with good defaults. The editor shows a small **"(default)"** marker next to any setting you haven't explicitly changed — if it says *(default)*, the proxy is already using its recommended value. Don't tweak these unless you have a specific reason.

## How to confirm it's actually working

- **Configured resolver** on the Dashboard shows the sole eligible resolver
  identified from the saved settings and local lists. Check your actual browser
  DNS separately. [Setup guide](SETUP-GUIDE.md#verify-dns-in-your-browser)
- **Query Monitor** shows live lookups while opt-in capture is on. Use **Stop & clear** to end capture and clear app-owned query history and log files. Check for any cleanup warning before closing.
- **Kill-switch test.** With the switch armed, a direct DNS request to a public
  server on port 53 should fail. Check normal browsing separately.

---

DnsCryptControl sends no telemetry and makes no update checks. The bundled `dnscrypt-proxy` fetches and verifies its resolver lists. Optional latency tests contact selected resolvers or relays directly. Optional post-quantum checks contact selected DNSCrypt servers directly. The contacted servers can see your IP address.
