package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
	"github.com/VividCortex/ewma"
	"github.com/cloudflare/circl/kem/xwing"
	stamps "github.com/jedisct1/go-dnsstamps"
	"github.com/jedisct1/xsecretbox"
	"golang.org/x/crypto/curve25519"
)

func TestEasyCryptLoadsOnlyPinnedRoutes(t *testing.T) {
	tests := []struct {
		name  string
		mode  string
		extra string
		relay string
		want  string
	}{
		{name: "strict", mode: "require_xwing"},
		{name: "prefer", mode: "prefer_xwing"},
		{name: "invalid mode", mode: "always_fallback", want: "unknown Easy Crypt mode"},
		{name: "forwarding prohibited", mode: "require_xwing", extra: "forwarding_rules = 'extra.txt'\n", want: "separate upstream"},
		{name: "missing relay", mode: "require_xwing", relay: "not-an-approved-relay", want: "pinned DNSCrypt relay"},
		{name: "DNS64 resolver prohibited", mode: "require_xwing", extra: "dns64.resolver = ['192.0.2.3']\n", want: "separate upstream"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// ConfigLoad changes the process working directory as part of normal startup.
			t.Chdir(t.TempDir())
			server := stamps.ServerStamp{
				Proto: stamps.StampProtoTypeDNSCrypt, ServerAddrStr: "192.0.2.1:443",
				ServerPk: make([]byte, 32), ProviderName: "2.dnscrypt-cert.fixture",
				Props: stamps.ServerInformalPropertyNoLog | stamps.ServerInformalPropertyDNSSEC,
			}
			relay := stamps.ServerStamp{Proto: stamps.StampProtoTypeDNSCryptRelay, ServerAddrStr: "192.0.2.2:443"}
			relayName := tt.relay
			if relayName == "" {
				relayName = "fixture-relay"
			}
			config := fmt.Sprintf(`easy_crypt_mode = %q
server_names = ['fixture']
listen_addresses = []
netprobe_timeout = 0
dnscrypt_servers = true
doh_servers = false
odoh_servers = false
ignore_system_dns = true
%s
[anonymized_dns]
skip_incompatible = true
direct_cert_fallback = false
routes = [{server_name='fixture', via=[%q]}]
[static.fixture]
stamp = %q
[static.fixture-relay]
stamp = %q
`, tt.mode, tt.extra, relayName, server.String(), relay.String())
			path, err := filepath.Abs("fixture.toml")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			off := false
			proxy := NewProxy()
			err = ConfigLoad(proxy, &ConfigFlags{ConfigFile: &path, Check: &off, Child: &off, ShowCerts: &off, List: &off, ListAll: &off})
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("config validation error = %v, want %q", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("valid Easy Crypt config rejected: %v", err)
			}
			if len(proxy.registeredServers) != 1 || proxy.registeredServers[0].name != "fixture" {
				t.Fatalf("registered resolvers = %#v, want exactly the pinned fixture", proxy.registeredServers)
			}
			if proxy.cache {
				t.Fatal("Easy Crypt admitted the regular response cache")
			}
		})
	}
}

func TestEasyCryptStaticPinWinsCatalogConflictsOnLoadAndRefresh(t *testing.T) {
	const profile = "easy-crypt-1-quad9"
	const unpinned = "easy-crypt-2-unpinned"
	const stock = "regular-resolver"

	dnscryptStamp := func(address string) stamps.ServerStamp {
		return stamps.ServerStamp{
			Proto: stamps.StampProtoTypeDNSCrypt, ServerAddrStr: address, ServerPk: make([]byte, 32),
			ProviderName: "2.dnscrypt-cert.fixture",
		}
	}
	pinnedStamp := dnscryptStamp("192.0.2.1:443")
	startupStamp := dnscryptStamp("192.0.2.2:443")
	refreshStamp := dnscryptStamp("192.0.2.3:443")
	relay := stamps.ServerStamp{Proto: stamps.StampProtoTypeDNSCryptRelay, ServerAddrStr: "192.0.2.4:443"}
	config := newConfig()
	config.ServerNames = []string{profile, unpinned, stock}
	config.StaticsConfig = map[string]StaticConfig{
		profile: {Stamp: pinnedStamp.String()}, unpinned: {Stamp: pinnedStamp.String()}, stock: {Stamp: pinnedStamp.String()},
	}
	config.AnonymizedDNS = AnonymizedDNSConfig{
		SkipIncompatible: true,
		Routes:           []AnonymizedDNSRouteConfig{{ServerName: profile, RelayNames: []string{relay.String()}}},
	}
	proxy := NewProxy()
	proxy.ServerNames = config.ServerNames
	proxy.SourceDNSCrypt = true
	proxy.xTransport = NewXTransport()
	source := &Source{name: "local catalog fixture", format: SourceFormatV2}
	setCatalog := func(stamp stamps.ServerStamp, names ...string) {
		var catalog strings.Builder
		for _, name := range names {
			fmt.Fprintf(&catalog, "## %s\n%s\n\n", name, stamp.String())
		}
		source.bin = []byte(catalog.String())
	}
	assertRegistered := func(testStage string, updated stamps.ServerStamp) {
		t.Helper()
		expected := map[string]string{profile: pinnedStamp.String(), unpinned: updated.String(), stock: updated.String()}
		for _, server := range proxy.serversInfo.registeredServers {
			stamp, present := expected[server.name]
			if !present {
				t.Errorf("%s unexpectedly registered %q", testStage, server.name)
				continue
			}
			if server.stamp.String() != stamp {
				t.Errorf("%s registered %q at %s, expected %s", testStage, server.name, server.stamp.ServerAddrStr, stamp)
			}
			delete(expected, server.name)
		}
		if len(expected) != 0 {
			t.Errorf("%s missing registrations: %v", testStage, expected)
		}
	}

	proxy.sources = []*Source{source}
	setCatalog(startupStamp, profile, unpinned, stock)
	if err := config.loadSources(proxy); err != nil {
		t.Fatal(err)
	}
	assertRegistered("startup", startupStamp)

	setCatalog(refreshStamp, strings.ToUpper(profile), profile, unpinned, stock)
	if err := proxy.updateRegisteredServers(); err != nil {
		t.Fatal(err)
	}
	assertRegistered("refresh", refreshStamp)
}

func TestEasyCryptUsesRelayAndHonorsSelectedCertificateOnRefresh(t *testing.T) {
	tests := []struct {
		mode            string
		whenClassicWins string
	}{
		{easyCryptRequire, "blocked"},
		{easyCryptPrefer, "classic"},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			relay := newEasyCryptTestRelay(t, netip.MustParseAddrPort("127.0.0.2:16444"))
			serverStamp := stamps.ServerStamp{
				Proto: stamps.StampProtoTypeDNSCrypt, ServerAddrStr: relay.target.String(),
				ServerPk: relay.signing.Public().(ed25519.PublicKey), ProviderName: "2.dnscrypt-cert.fixture",
				Props: stamps.ServerInformalPropertyNoLog | stamps.ServerInformalPropertyNoFilter,
			}
			relayStamp := stamps.ServerStamp{Proto: stamps.StampProtoTypeDNSCryptRelay, ServerAddrStr: relay.addr}
			config := newConfig()
			config.EasyCryptMode = tt.mode
			config.SourceDoH = false
			config.ServerNames = []string{"fixture"}
			config.StaticsConfig = map[string]StaticConfig{"fixture": {Stamp: serverStamp.String()}, "relay": {Stamp: relayStamp.String()}}
			config.AnonymizedDNS = AnonymizedDNSConfig{
				SkipIncompatible: true,
				Routes:           []AnonymizedDNSRouteConfig{{ServerName: "fixture", RelayNames: []string{"relay"}}},
			}
			path := filepath.Join(t.TempDir(), "config.toml")
			policy, err := configureEasyCrypt(&config, path, []byte("fixture"))
			if err != nil {
				t.Fatal(err)
			}
			proxy := NewProxy()
			proxy.easyCrypt = policy
			proxy.netMonitor = newNetworkMonitor()
			proxy.xTransport = NewXTransport()
			proxy.xTransport.mainProto = "tcp"
			proxy.timeout = time.Second
			proxy.pqDNSCrypt = true
			proxy.questionSizeEstimator = NewQuestionSizeEstimator()
			if err := proxy.rotateDNSCryptClientKey(); err != nil {
				t.Fatal(err)
			}
			if err := proxy.InitPluginsGlobals(); err != nil {
				t.Fatal(err)
			}
			relay.installCerts(2, 1)
			fixtureInfo, err := fetchDNSCryptServerInfo(proxy, "fixture", serverStamp, true)
			if err != nil {
				t.Fatalf("fetch fixture certificate: %v (invalid packets %d)", err, relay.invalid.Load())
			}
			if !policy.permits(&fixtureInfo, time.Now()) {
				t.Fatalf("permit fixture: addresses %v %v, construction %v, validity %v–%v",
					fixtureInfo.UDPAddr, fixtureInfo.TCPAddr, fixtureInfo.CryptoConstruction,
					fixtureInfo.certNotBefore, fixtureInfo.certNotAfter)
			}
			fixtureInfo.rtt = ewma.NewMovingAverage(RTTEwmaDecay)
			if err := probeEasyCryptPair(proxy, &fixtureInfo); err != nil {
				t.Fatalf("probe fixture: %v (invalid %d PQ %d classic %d)", err,
					relay.invalid.Load(), relay.pqQueries.Load(), relay.classicQueries.Load())
			}
			check := func(want string) {
				policy.checkRoutes(proxy, time.Now(), proxy.networkEpoch(), true)
				raw, err := os.ReadFile(filepath.Join(filepath.Dir(path), "easy-crypt-state.json"))
				if err != nil {
					t.Fatal(err)
				}
				var current easyCryptStatus
				wantResolver := "fixture"
				if want == "blocked" {
					wantResolver = ""
				}
				if err := json.Unmarshal(raw, &current); err != nil || current.State != want ||
					current.PID != os.Getpid() || current.Mode != tt.mode || current.Version != 1 ||
					current.Resolver != wantResolver || current.UpdatedUTC.IsZero() ||
					current.ConfigSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("fixture"))) {
					t.Fatalf("status = %v (%s), want %q", err, raw, want)
				}
			}
			query := func(want uint16) {
				msg := dns.NewMsg(".", dns.TypeNS)
				if err := msg.Pack(); err != nil {
					t.Fatal(err)
				}
				reply := dns.Msg{Data: proxy.processIncomingQuery("tcp", "tcp", msg.Data, nil, nil, time.Now(), false)}
				if err := reply.Unpack(); err != nil || reply.Rcode != want ||
					validateResponseForQuery(msg, &reply) != nil {
					t.Fatalf("query response code = %d, want %d (unpack error %v)", reply.Rcode, want, err)
				}
			}
			check("xwing")
			query(dns.RcodeSuccess)
			if relay.pqQueries.Load() < 2 || relay.classicQueries.Load() != 0 {
				t.Fatalf("expected relayed X-Wing probe and client lookup, received X-Wing=%d classic=%d",
					relay.pqQueries.Load(), relay.classicQueries.Load())
			}
			relay.installCerts(2, 3) // The older, still-valid X-Wing certificate must not win.
			check(tt.whenClassicWins)
			if tt.mode == easyCryptRequire {
				query(dns.RcodeServerFailure)
				if relay.classicQueries.Load() != 0 {
					t.Fatal("strict mode sent a classic lookup")
				}
			} else {
				query(dns.RcodeSuccess)
				if relay.classicQueries.Load() < 2 {
					t.Fatal("expected a classic relay probe and client lookup")
				}
			}
			relay.installCerts(4, 3)
			check("xwing")
			query(dns.RcodeSuccess)

			// A network change withdraws the previous generation immediately.
			proxy.netMonitor.epochValue.Add(1)
			query(dns.RcodeServerFailure)
			check("xwing")
			query(dns.RcodeSuccess)
			policy.mu.Lock()
			policy.health["fixture"].server.certNotAfter = time.Now().Add(-time.Second)
			policy.mu.Unlock()
			query(dns.RcodeServerFailure)
			if relay.invalid.Load() != 0 {
				t.Fatal("fixture received a packet outside the pinned relay path")
			}
		})
	}
}

func TestEasyCryptTriesAnotherXWingPairBeforeClassic(t *testing.T) {
	first := newEasyCryptTestRelay(t, netip.MustParseAddrPort("127.0.0.2:17444"))
	second := newEasyCryptTestRelay(t, netip.MustParseAddrPort("127.0.0.2:18444"))
	classic := newEasyCryptTestRelay(t, netip.MustParseAddrPort("127.0.0.2:19444"))
	first.installCerts(2, 1)
	second.installCerts(2, 1)
	classic.installCerts(1, 2)

	proxy := newEasyCryptTestProxy(t, easyCryptPrefer,
		namedEasyCryptTestRelay{"classic", classic}, namedEasyCryptTestRelay{"first", first},
		namedEasyCryptTestRelay{"second", second})
	policy := proxy.easyCrypt
	policy.checkRoutes(proxy, time.Now(), proxy.networkEpoch(), true)
	classicChecks := classic.classicQueries.Load()
	secondChecks := second.pqQueries.Load()
	first.dropQueries.Store(true)
	message := dns.NewMsg(".", dns.TypeNS)
	if err := message.Pack(); err != nil {
		t.Fatal(err)
	}
	reply := dns.Msg{Data: proxy.processIncomingQuery("tcp", "tcp", message.Data, nil, nil, time.Now(), false)}
	if err := reply.Unpack(); err != nil || reply.Rcode != dns.RcodeSuccess {
		t.Fatalf("failover query failed: %v, DNS response %d", err, reply.Rcode)
	}
	if second.pqQueries.Load() != secondChecks+1 || classic.classicQueries.Load() != classicChecks {
		t.Fatal("client query did not fail over to the second X-Wing pair before classic")
	}
}

func TestEasyCryptStartupPublishesBeforeStalledPeerCompletes(t *testing.T) {
	tests := []struct {
		name          string
		mode          string
		pqSerial      uint32
		classicSerial uint32
		want          string
	}{
		{"strict X-Wing", easyCryptRequire, 2, 1, "xwing"},
		{"prefer X-Wing", easyCryptPrefer, 2, 1, "xwing"},
		{"bounded classic", easyCryptPrefer, 1, 2, "classic"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ready := newEasyCryptTestRelay(t, netip.MustParseAddrPort("127.0.0.2:17444"))
			stalled := newEasyCryptTestRelay(t, netip.MustParseAddrPort("127.0.0.2:18444"))
			ready.installCerts(tt.pqSerial, tt.classicSerial)
			stalled.installCerts(2, 1)
			stall := &easyCryptTestStall{started: make(chan struct{}, 1), release: make(chan struct{})}
			stalled.stall.Store(stall)
			proxy := newEasyCryptTestProxy(t, tt.mode,
				namedEasyCryptTestRelay{"stalled", stalled}, namedEasyCryptTestRelay{"ready", ready})
			proxy.timeout = 6 * time.Second
			policy := proxy.easyCrypt
			done := make(chan struct{})
			released := false
			start := time.Now()
			go func() {
				defer close(done)
				policy.checkRoutes(proxy, start, proxy.networkEpoch(), true)
			}()
			defer func() {
				if !released {
					close(stall.release)
				}
				<-done
			}()
			select {
			case <-stall.started:
			case <-time.After(time.Second):
				t.Fatal("slow peer was never exercised")
			}
			if tt.want == "classic" {
				deadline := start.Add(time.Second)
				for ready.classicQueries.Load() == 0 && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if ready.classicQueries.Load() == 0 {
					t.Fatal("fast classic peer was never exercised")
				}
				if candidates := policy.candidates(time.Now(), proxy.networkEpoch()); len(candidates) != 0 {
					t.Fatal("classic became eligible while an initial X-Wing check still had time")
				}
			}
			limit := 2 * time.Second
			if tt.want == "classic" {
				limit = 4 * time.Second
			}
			for time.Now().Before(start.Add(limit)) {
				raw, err := os.ReadFile(policy.statusPath)
				var status easyCryptStatus
				if err == nil && json.Unmarshal(raw, &status) == nil && status.State == tt.want && status.Resolver == "ready" {
					select {
					case <-done:
						t.Fatal("startup waited for the stalled peer")
					default:
					}
					if tt.want == "classic" && time.Since(start) < 2*time.Second {
						t.Fatal("classic was published before the initial discovery window elapsed")
					}
					if candidates := policy.candidates(time.Now(), proxy.networkEpoch()); len(candidates) != 1 ||
						candidates[0].Name != "ready" {
						t.Fatalf("published route was not dispatchable while peer stalled: %v", candidates)
					}
					if tt.want == "classic" {
						close(stall.release)
						released = true
						select {
						case <-done:
						case <-time.After(2 * time.Second):
							t.Fatal("X-Wing peer did not finish after release")
						}
						raw, err = os.ReadFile(policy.statusPath)
						if err != nil || json.Unmarshal(raw, &status) != nil ||
							status.State != "xwing" || status.Resolver != "stalled" {
							t.Fatalf("late authenticated X-Wing did not replace classic: %s (%v)", raw, err)
						}
					}
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("startup never published %s while a peer was stalled", tt.want)
		})
	}
}

type namedEasyCryptTestRelay struct {
	name    string
	fixture *easyCryptTestRelay
}

func newEasyCryptTestProxy(t *testing.T, mode string, relays ...namedEasyCryptTestRelay) *Proxy {
	t.Helper()
	config := newConfig()
	config.EasyCryptMode = mode
	config.SourceDoH = false
	config.StaticsConfig = map[string]StaticConfig{}
	config.AnonymizedDNS = AnonymizedDNSConfig{SkipIncompatible: true}
	for _, entry := range relays {
		name, fixture := entry.name, entry.fixture
		serverStamp := stamps.ServerStamp{
			Proto: stamps.StampProtoTypeDNSCrypt, ServerAddrStr: fixture.target.String(),
			ServerPk: fixture.signing.Public().(ed25519.PublicKey), ProviderName: "2.dnscrypt-cert.fixture",
		}
		relayStamp := stamps.ServerStamp{Proto: stamps.StampProtoTypeDNSCryptRelay, ServerAddrStr: fixture.addr}
		config.ServerNames = append(config.ServerNames, name)
		config.StaticsConfig[name] = StaticConfig{Stamp: serverStamp.String()}
		config.AnonymizedDNS.Routes = append(config.AnonymizedDNS.Routes,
			AnonymizedDNSRouteConfig{ServerName: name, RelayNames: []string{relayStamp.String()}})
	}
	policy, err := configureEasyCrypt(&config, filepath.Join(t.TempDir(), "config.toml"), []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := NewProxy()
	proxy.easyCrypt = policy
	proxy.netMonitor = newNetworkMonitor()
	proxy.xTransport = NewXTransport()
	proxy.xTransport.mainProto = "tcp"
	proxy.timeout = time.Second
	proxy.pqDNSCrypt = true
	proxy.questionSizeEstimator = NewQuestionSizeEstimator()
	if err := proxy.rotateDNSCryptClientKey(); err != nil {
		t.Fatal(err)
	}
	if err := proxy.InitPluginsGlobals(); err != nil {
		t.Fatal(err)
	}
	return proxy
}

func TestEasyCryptProtectedBootstrapNeverFallsBackToHostnameDial(t *testing.T) {
	config := newConfig()
	config.EasyCryptNoSystemDNS = true
	if err := configureEasyCryptBootstrap(&config); err == nil {
		t.Fatal("protected bootstrap accepted the stock public bootstrap")
	}
	config.BootstrapResolvers = nil
	if err := configureEasyCryptBootstrap(&config); err != nil {
		t.Fatal(err)
	}
	proxy := NewProxy()
	proxy.xTransport = NewXTransport()
	if err := configureXTransport(proxy, &config); err != nil {
		t.Fatal(err)
	}
	if _, _, err := proxy.xTransport.resolveUsingSystem("localhost", true, false); err == nil {
		t.Fatal("protected bootstrap used the local system resolver")
	}
	conn, err := proxy.xTransport.transport.DialContext(context.Background(), "tcp", "localhost:1")
	if conn != nil {
		conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "no resolved IP") {
		t.Fatalf("protected bootstrap fell through to hostname dialing: %v", err)
	}
	endpoint := &url.URL{Scheme: "http", Host: "127.0.0.1:1"}
	if _, _, _, _, err := proxy.xTransport.Fetch("GET", endpoint, "", "", nil, time.Second, false); err == nil ||
		!strings.Contains(err.Error(), "requires HTTPS") {
		t.Fatalf("protected bootstrap accepted plaintext HTTP: %v", err)
	}
}

type easyCryptTestRelay struct {
	addr           string
	target         netip.AddrPort
	signing        ed25519.PrivateKey
	pqPrivate      []byte
	pqPublic       []byte
	classicPrivate [32]byte
	classicPublic  [32]byte
	certificates   atomic.Pointer[[][]byte]
	pqQueries      atomic.Int32
	classicQueries atomic.Int32
	invalid        atomic.Int32
	dropQueries    atomic.Bool
	stall          atomic.Pointer[easyCryptTestStall]
}

type easyCryptTestStall struct {
	started chan struct{}
	release chan struct{}
}

var easyCryptTestPQMagic = [8]byte{0x71, 2, 3, 4, 5, 6, 7, 8}
var easyCryptTestClassicMagic = [8]byte{0x63, 2, 3, 4, 5, 6, 7, 8}

func newEasyCryptTestRelay(t *testing.T, target netip.AddrPort) *easyCryptTestRelay {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqPrivate, pqPublic := xwing.DeriveKeyPairPacked(iotaBytes(32, 0x31))
	fixture := &easyCryptTestRelay{
		addr: listener.Addr().String(), target: target,
		signing: signing, pqPrivate: pqPrivate, pqPublic: pqPublic,
	}
	copy(fixture.classicPrivate[:], iotaBytes(32, 0x52))
	curve25519.ScalarBaseMult(&fixture.classicPublic, &fixture.classicPrivate)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serveEasyCryptTestConn(fixture, conn)
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	return fixture
}

func serveEasyCryptTestConn(fixture *easyCryptTestRelay, conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	var prefix [2]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		fixture.invalid.Add(1)
		return
	}
	size := int(binary.BigEndian.Uint16(prefix[:]))
	if size > MaxDNSPacketSize+anonymizedDNSHeaderSize {
		fixture.invalid.Add(1)
		return
	}
	packet := make([]byte, size)
	if _, err := io.ReadFull(conn, packet); err != nil {
		fixture.invalid.Add(1)
		return
	}
	expectedHeader := []byte{}
	new(Proxy).prepareForRelay(fixture.target.Addr().AsSlice(), int(fixture.target.Port()), &expectedHeader)
	if !bytes.HasPrefix(packet, expectedHeader) {
		fixture.invalid.Add(1)
		return
	}
	if stall := fixture.stall.Load(); stall != nil {
		select {
		case stall.started <- struct{}{}:
		default:
		}
		<-stall.release
	}
	body := packet[len(expectedHeader):]
	if fixture.dropQueries.Load() && (bytes.HasPrefix(body, easyCryptTestPQMagic[:]) ||
		bytes.HasPrefix(body, easyCryptTestClassicMagic[:])) {
		return
	}
	response, err := fixture.respond(body)
	if err != nil {
		fixture.invalid.Add(1)
		return
	}
	response, err = PrefixWithSize(response)
	if err == nil {
		conn.Write(response)
	}
}

func (fixture *easyCryptTestRelay) installCerts(pqSerial, classicSerial uint32) {
	now := time.Now()
	makeCert := func(size, version int, serial uint32, profile []byte, stampsOffset int) []byte {
		cert := make([]byte, size)
		copy(cert, CertMagic[:])
		binary.BigEndian.PutUint16(cert[4:6], uint16(version))
		binary.BigEndian.PutUint32(cert[stampsOffset:stampsOffset+4], serial)
		binary.BigEndian.PutUint32(cert[stampsOffset+4:stampsOffset+8], uint32(now.Add(-time.Hour).Unix()))
		binary.BigEndian.PutUint32(cert[stampsOffset+8:stampsOffset+12], uint32(now.Add(time.Hour).Unix()))
		copy(cert[stampsOffset+12:], profile)
		return cert
	}
	pq := makeCert(1320, 3, pqSerial, pqProfileExtension(), 1296)
	copy(pq[72:1288], fixture.pqPublic)
	copy(pq[1288:1296], easyCryptTestPQMagic[:])
	copy(pq[8:72], ed25519.Sign(fixture.signing, pq[72:]))
	classic := makeCert(124, 2, classicSerial, nil, 112)
	copy(classic[72:104], fixture.classicPublic[:])
	copy(classic[104:112], easyCryptTestClassicMagic[:])
	copy(classic[8:72], ed25519.Sign(fixture.signing, classic[72:]))
	fixture.certificates.Store(&[][]byte{pq, classic})
}

func (fixture *easyCryptTestRelay) respond(packet []byte) ([]byte, error) {
	certificates := *fixture.certificates.Load()
	var key [32]byte
	var nonce [NonceSize]byte
	isPQ := bytes.HasPrefix(packet, easyCryptTestPQMagic[:])
	isClassic := bytes.HasPrefix(packet, easyCryptTestClassicMagic[:])
	var body []byte
	switch {
	case isPQ && len(packet) >= PQQueryOverhead:
		ct := packet[PQClientMagicLen : PQClientMagicLen+PQXWingCiphertextSize]
		shared := xwing.Decapsulate(ct, fixture.pqPrivate)
		key = pqDeriveSharedKey(shared, easyCryptTestPQMagic, pqCertContext(certificates[0]), ct)
		offset := PQClientMagicLen + PQXWingCiphertextSize
		copy(nonce[:HalfNonceSize], packet[offset:offset+HalfNonceSize])
		body = packet[offset+HalfNonceSize:]
		fixture.pqQueries.Add(1)
	case isClassic && len(packet) >= QueryOverhead:
		var clientPublic [32]byte
		copy(clientPublic[:], packet[8:40])
		var err error
		key, err = xsecretbox.SharedKey(fixture.classicPrivate, clientPublic)
		if err != nil {
			return nil, err
		}
		copy(nonce[:HalfNonceSize], packet[40:52])
		body = packet[52:]
		fixture.classicQueries.Add(1)
	default:
		question := &dns.Msg{Data: packet}
		if err := question.Unpack(); err != nil || len(question.Question) != 1 ||
			dns.RRToType(question.Question[0]) != dns.TypeTXT ||
			question.Question[0].Header().Name != "2.dnscrypt-cert.fixture." {
			return nil, fmt.Errorf("invalid certificate lookup")
		}
		reply := EmptyResponseFromMessage(question)
		for _, cert := range certificates {
			var encoded []string
			for chunk := range slices.Chunk(cert, 230) {
				var text strings.Builder
				for _, item := range chunk {
					fmt.Fprintf(&text, "\\%03d", item)
				}
				encoded = append(encoded, text.String())
			}
			reply.Answer = append(reply.Answer, &dns.TXT{
				Hdr: dns.Header{Name: question.Question[0].Header().Name, Class: dns.ClassINET, TTL: 60},
				TXT: rdata.TXT{Txt: encoded},
			})
		}
		err := reply.Pack()
		return reply.Data, err
	}

	clear, err := xsecretbox.Open(nil, nonce[:], body, key[:])
	if err != nil {
		return nil, err
	}
	unpadded, err := unpad(clear)
	if err != nil {
		return nil, err
	}
	request := &dns.Msg{Data: unpadded}
	if err = request.Unpack(); err != nil || len(request.Question) != 1 {
		return nil, fmt.Errorf("invalid encrypted test query")
	}
	reply := EmptyResponseFromMessage(request)
	reply.Answer = append(reply.Answer, &dns.NS{
		Hdr: dns.Header{Name: ".", Class: dns.ClassINET, TTL: 60},
		NS:  rdata.NS{Ns: "ns.fixture."},
	})
	if err := reply.Pack(); err != nil {
		return nil, err
	}
	padded := pad(reply.Data, len(reply.Data)+1)
	if isPQ {
		padded = append([]byte{0, 0}, padded...)
	}
	if _, err := rand.Read(nonce[HalfNonceSize:]); err != nil {
		return nil, err
	}
	header := append(append([]byte{}, ServerMagic[:]...), nonce[:]...)
	return xsecretbox.Seal(header, nonce[:], padded, key[:]), nil
}
