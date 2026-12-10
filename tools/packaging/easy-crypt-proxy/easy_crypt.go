package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/VividCortex/ewma"
	"github.com/jedisct1/dlog"
	stamps "github.com/jedisct1/go-dnsstamps"
)

const (
	easyCryptCapability     = "easy-crypt-v1"
	easyCryptRequire        = "require_xwing"
	easyCryptPrefer         = "prefer_xwing"
	easyCryptMaxPairs       = 8
	easyCryptHeartbeat      = 3 * time.Second
	easyCryptInitialWindow  = 3 * time.Second
	easyCryptRetry          = 5 * time.Second
	easyCryptHealthyFor     = 45 * time.Second
	easyCryptClassicRefresh = 30 * time.Second
)

type easyCryptPair struct {
	name   string
	stamp  stamps.ServerStamp
	target netip.AddrPort
	relay  *Relay
}

type easyCryptHealth struct {
	server     *ServerInfo
	epoch      uint64
	verifiedAt time.Time
}

type easyCryptStatus struct {
	Version      int       `json:"version"`
	PID          int       `json:"pid"`
	ConfigSHA256 string    `json:"configSha256"`
	Mode         string    `json:"mode"`
	State        string    `json:"state"`
	UpdatedUTC   time.Time `json:"updatedUtc"`
	Resolver     string    `json:"resolver,omitempty"`
}

type easyCryptPolicy struct {
	mode       string
	configHash string
	statusPath string
	pairs      []easyCryptPair
	byName     map[string]easyCryptPair
	recheck    chan struct{}

	mu       sync.Mutex
	health   map[string]easyCryptHealth
	checked  bool
	last     easyCryptStatus
	writeErr bool
}

func configureEasyCrypt(config *Config, configPath string, contents []byte) (*easyCryptPolicy, error) {
	mode := config.EasyCryptMode
	if mode == "" {
		return nil, nil
	}
	if mode != easyCryptRequire && mode != easyCryptPrefer {
		return nil, fmt.Errorf("unknown Easy Crypt mode %q", mode)
	}
	if !config.SourceDNSCrypt || config.SourceDoH || config.SourceODoH || !config.PQDNSCrypt ||
		config.CertIgnoreTimestamp || config.OfflineMode || !config.AnonymizedDNS.SkipIncompatible ||
		config.AnonymizedDNS.DirectCertFallback {
		return nil, errors.New("Easy Crypt requires DNSCrypt with X-Wing enabled, strict relay routing, and valid certificate timestamps")
	}
	if config.ForwardFile != "" || config.Proxy != "" || config.HTTPProxyURL != "" ||
		config.CaptivePortals.MapFile != "" || len(config.DNS64.Resolvers) != 0 {
		return nil, errors.New("Easy Crypt does not allow a separate upstream")
	}
	for _, listen := range append(append([]string(nil), config.ListenAddresses...), config.LocalDoH.ListenAddresses...) {
		address, err := netip.ParseAddrPort(listen)
		if err != nil || !address.Addr().IsLoopback() {
			return nil, errors.New("Easy Crypt requires literal loopback listeners")
		}
	}
	if len(config.ServerNames) == 0 || len(config.ServerNames) > easyCryptMaxPairs {
		return nil, fmt.Errorf("Easy Crypt requires one to %d pinned DNSCrypt pairs", easyCryptMaxPairs)
	}
	routeNames := make(map[string]string, len(config.AnonymizedDNS.Routes))
	for _, route := range config.AnonymizedDNS.Routes {
		if route.ServerName == "*" || routeNames[route.ServerName] != "" || len(route.RelayNames) != 1 ||
			route.RelayNames[0] == "" || route.RelayNames[0] == "*" {
			return nil, errors.New("Easy Crypt requires exactly one explicit relay for each configured pair")
		}
		routeNames[route.ServerName] = route.RelayNames[0]
	}
	if len(routeNames) != len(config.ServerNames) {
		return nil, errors.New("Easy Crypt route names must match the pinned resolver aliases")
	}
	policy := &easyCryptPolicy{
		mode: mode, statusPath: filepath.Join(filepath.Dir(configPath), "easy-crypt-state.json"),
		byName: make(map[string]easyCryptPair), health: make(map[string]easyCryptHealth),
		recheck: make(chan struct{}, 1),
	}
	digest := sha256.Sum256(contents)
	policy.configHash = hex.EncodeToString(digest[:])
	type pairEndpoint struct {
		target netip.AddrPort
		relay  netip.AddrPort
	}
	seen := make(map[pairEndpoint]bool)
	for _, name := range config.ServerNames {
		if !easyCryptAlias(name) || policy.byName[name].name != "" {
			return nil, errors.New("Easy Crypt resolver aliases must be distinct ASCII names")
		}
		for _, disabled := range config.DisabledServerNames {
			if name == disabled {
				return nil, fmt.Errorf("Easy Crypt resolver %q is disabled", name)
			}
		}
		serverStamp, err := stamps.NewServerStampFromString(config.StaticsConfig[name].Stamp)
		if err != nil || serverStamp.Proto != stamps.StampProtoTypeDNSCrypt ||
			len(serverStamp.ServerPk) != ed25519.PublicKeySize || !strings.HasPrefix(serverStamp.ProviderName, "2.dnscrypt-cert.") {
			return nil, fmt.Errorf("Easy Crypt requires a pinned DNSCrypt resolver for %q", name)
		}
		relayName := routeNames[name]
		relayURL := relayName
		if pinned, ok := config.StaticsConfig[relayName]; ok {
			relayURL = pinned.Stamp
		}
		relayStamp, err := stamps.NewServerStampFromString(relayURL)
		if err != nil || relayStamp.Proto != stamps.StampProtoTypeDNSCryptRelay {
			return nil, fmt.Errorf("Easy Crypt requires a pinned DNSCrypt relay for %q", name)
		}
		target, okTarget := easyCryptAddrPort(serverStamp.ServerAddrStr)
		relayAddr, okRelay := easyCryptAddrPort(relayStamp.ServerAddrStr)
		if !okTarget || !okRelay || target.Addr().Is4() != relayAddr.Addr().Is4() || target.Addr() == relayAddr.Addr() {
			return nil, fmt.Errorf("Easy Crypt requires separate same-family literal resolver and relay addresses for %q", name)
		}
		if target.Addr().Is4() && !config.SourceIPv4 || target.Addr().Is6() && !config.SourceIPv6 {
			return nil, fmt.Errorf("Easy Crypt resolver %q uses a disabled address family", name)
		}
		ident := pairEndpoint{target, relayAddr}
		if seen[ident] {
			return nil, errors.New("Easy Crypt requires distinct resolver and relay pairs")
		}
		seen[ident] = true
		pair := easyCryptPair{
			name: name, stamp: serverStamp, target: target,
			relay: &Relay{
				Proto: stamps.StampProtoTypeDNSCryptRelay, Name: relayName,
				Dnscrypt: &DNSCryptRelay{
					RelayUDPAddr: net.UDPAddrFromAddrPort(relayAddr),
					RelayTCPAddr: net.TCPAddrFromAddrPort(relayAddr),
				},
			},
		}
		policy.pairs = append(policy.pairs, pair)
		policy.byName[name] = pair
	}

	// Pins are the complete upstream set. Leave the persisted source and cache
	// preferences intact for other profiles, but do not load them in this one.
	config.SourcesConfig = nil
	config.StaticsConfig = nil
	config.Cache = false
	config.IgnoreSystemDNS = true
	config.EasyCryptNoSystemDNS = true
	config.BootstrapResolvers = nil
	config.BootstrapResolversLegacy = nil
	return policy, nil
}

func configureEasyCryptBootstrap(config *Config) error {
	if !config.EasyCryptNoSystemDNS {
		return nil
	}
	if config.ForwardFile != "" || config.Proxy != "" || config.HTTPProxyURL != "" ||
		config.CaptivePortals.MapFile != "" || len(config.DNS64.Resolvers) != 0 ||
		len(config.BootstrapResolversLegacy) != 0 {
		return errors.New("Protected bootstrap does not allow a separate upstream")
	}
	addresses := append(append([]string(nil), config.ListenAddresses...), config.LocalDoH.ListenAddresses...)
	addresses = append(addresses, config.BootstrapResolvers...)
	for _, address := range addresses {
		endpoint, err := netip.ParseAddrPort(address)
		if err != nil || endpoint.Port() == 0 || !endpoint.Addr().IsLoopback() {
			return errors.New("Protected bootstrap requires literal loopback DNS endpoints")
		}
	}
	config.IgnoreSystemDNS = true
	return nil
}

func easyCryptAlias(name string) bool {
	if len(name) == 0 || len(name) > 80 {
		return false
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') &&
			(c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func easyCryptAddrPort(addr string) (netip.AddrPort, bool) {
	parsed, err := netip.ParseAddrPort(addr)
	if err != nil || parsed.Port() == 0 || parsed.Addr().Zone() != "" ||
		!parsed.Addr().IsGlobalUnicast() && !parsed.Addr().IsLoopback() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(parsed.Addr().Unmap(), parsed.Port()), true
}

func (policy *easyCryptPolicy) permits(server *ServerInfo, now time.Time) bool {
	if server == nil || server.Proto != stamps.StampProtoTypeDNSCrypt ||
		server.certNotAfter.IsZero() || now.Before(server.certNotBefore) || !now.Before(server.certNotAfter) ||
		server.UDPAddr == nil || server.TCPAddr == nil {
		return false
	}
	pair, ok := policy.byName[server.Name]
	udp := server.UDPAddr.AddrPort()
	tcp := server.TCPAddr.AddrPort()
	if !ok || server.Relay == nil || server.Relay != pair.relay ||
		netip.AddrPortFrom(udp.Addr().Unmap(), udp.Port()) != pair.target ||
		netip.AddrPortFrom(tcp.Addr().Unmap(), tcp.Port()) != pair.target {
		return false
	}
	return server.CryptoConstruction == XWingPQ ||
		policy.mode == easyCryptPrefer && isClassicDNSCryptConstruction(server.CryptoConstruction)
}

func (policy *easyCryptPolicy) candidatesLocked(now time.Time, epoch uint64) []*ServerInfo {
	var xwing, classic []*ServerInfo
	for _, pair := range policy.pairs {
		health := policy.health[pair.name]
		if health.epoch != epoch || health.verifiedAt.IsZero() ||
			now.Sub(health.verifiedAt) >= easyCryptHealthyFor || !policy.permits(health.server, now) {
			continue
		}
		if health.server.CryptoConstruction == XWingPQ {
			xwing = append(xwing, health.server)
		} else {
			classic = append(classic, health.server)
		}
	}
	if policy.checked {
		return append(xwing, classic...)
	}
	return xwing
}

func (policy *easyCryptPolicy) candidates(now time.Time, epoch uint64) []*ServerInfo {
	policy.mu.Lock()
	defer policy.mu.Unlock()
	return policy.candidatesLocked(now, epoch)
}

func (policy *easyCryptPolicy) stillCurrent(server *ServerInfo, now time.Time, epoch uint64) bool {
	policy.mu.Lock()
	defer policy.mu.Unlock()
	health := policy.health[server.Name]
	return health.server == server && health.epoch == epoch && !health.verifiedAt.IsZero() &&
		now.Sub(health.verifiedAt) < easyCryptHealthyFor && policy.permits(server, now)
}

func (policy *easyCryptPolicy) requestCheck() {
	select {
	case policy.recheck <- struct{}{}:
	default:
	}
}

func (policy *easyCryptPolicy) recordQuery(server *ServerInfo, epoch uint64, now time.Time, success bool) bool {
	policy.mu.Lock()
	defer policy.mu.Unlock()
	health := policy.health[server.Name]
	if health.server != server || health.epoch != epoch || !policy.permits(server, now) {
		return false
	}
	if success {
		health.verifiedAt = now
		policy.health[server.Name] = health
	} else {
		// Invalidate this result and any concurrent request that selected it.
		delete(policy.health, server.Name)
		policy.requestCheck()
	}
	policy.publishLocked(now, epoch, false)
	return success
}

func (policy *easyCryptPolicy) snapshotLocked(now time.Time, epoch uint64) easyCryptStatus {
	status := easyCryptStatus{
		Version: 1, PID: os.Getpid(), ConfigSHA256: policy.configHash,
		Mode: policy.mode, State: "checking", UpdatedUTC: now.UTC().Truncate(time.Millisecond),
	}
	candidates := policy.candidatesLocked(now, epoch)
	if len(candidates) != 0 {
		status.State = "xwing"
		if candidates[0].CryptoConstruction != XWingPQ {
			status.State = "classic"
		}
		status.Resolver = candidates[0].Name
	} else if policy.checked {
		status.State = "blocked"
	}
	return status
}

func (policy *easyCryptPolicy) publishLocked(now time.Time, epoch uint64, force bool) {
	status := policy.snapshotLocked(now, epoch)
	if !force && status.State == policy.last.State && status.Resolver == policy.last.Resolver {
		return
	}
	if err := writeEasyCryptStatus(policy.statusPath, status); err != nil {
		if !policy.writeErr {
			dlog.Warnf("Could not publish Easy Crypt state: %v", err)
		}
		policy.writeErr = true
		return
	}
	policy.writeErr = false
	policy.last = status
}

func writeEasyCryptStatus(path string, status easyCryptStatus) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".easy-crypt-state-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	err = json.NewEncoder(temporary).Encode(status)
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

func (policy *easyCryptPolicy) start(proxy *Proxy) {
	policy.mu.Lock()
	policy.publishLocked(time.Now(), proxy.networkEpoch(), true)
	policy.mu.Unlock()
	go func() {
		ticker := time.NewTicker(easyCryptHeartbeat)
		defer ticker.Stop()
		for range ticker.C {
			policy.mu.Lock()
			policy.publishLocked(time.Now(), proxy.networkEpoch(), true)
			policy.mu.Unlock()
		}
	}()
	go func() {
		ticker := time.NewTicker(easyCryptRetry)
		defer ticker.Stop()
		lastRefresh := time.Time{}
		for {
			now, epoch := time.Now(), proxy.networkEpoch()
			delay := proxy.certRefreshDelay
			candidates := policy.candidates(now, epoch)
			if len(candidates) != 0 && candidates[0].CryptoConstruction != XWingPQ {
				delay = min(delay, easyCryptClassicRefresh)
			}
			refresh := now.Sub(lastRefresh) >= delay
			policy.checkRoutes(proxy, now, epoch, refresh)
			if refresh {
				lastRefresh = now
			}
			select {
			case <-ticker.C:
			case <-policy.recheck:
			}
		}
	}()
}

func (policy *easyCryptPolicy) checkRoutes(proxy *Proxy, now time.Time, epoch uint64, refresh bool) {
	policy.mu.Lock()
	initial := !policy.checked
	policy.mu.Unlock()
	var checks sync.WaitGroup
	for _, pair := range policy.pairs {
		policy.mu.Lock()
		previous := policy.health[pair.name]
		if !refresh && previous.epoch == epoch && policy.permits(previous.server, now) &&
			now.Sub(previous.verifiedAt) < easyCryptHealthyFor/2 {
			policy.mu.Unlock()
			continue
		}
		policy.mu.Unlock()
		checks.Go(func() {
			server := previous.server
			replaced := refresh || previous.epoch != epoch || !policy.permits(server, time.Now())
			if replaced {
				info, err := fetchDNSCryptServerInfo(proxy, pair.name, pair.stamp, server == nil)
				policy.mu.Lock()
				delete(policy.health, pair.name) // Retire the previously selected certificate.
				policy.mu.Unlock()
				if err != nil {
					dlog.Debugf("[%s] Easy Crypt certificate check failed: %v", pair.name, err)
					return
				}
				info.rtt = ewma.NewMovingAverage(RTTEwmaDecay)
				info.rtt.Set(float64(info.initialRtt))
				proxy.cryptoKeyMu.RLock()
				proxy.recomputeServerSharedKeyLocked(&info)
				proxy.cryptoKeyMu.RUnlock()
				server = &info
			}
			if epoch != proxy.networkEpoch() || !policy.permits(server, time.Now()) {
				return
			}
			probeErr := probeEasyCryptPair(proxy, server)
			if probeErr != nil {
				dlog.Debugf("[%s] Easy Crypt route check failed: %v", pair.name, probeErr)
			}
			policy.mu.Lock()
			defer policy.mu.Unlock()
			current := policy.health[pair.name]
			if epoch != proxy.networkEpoch() || !replaced && current.server != previous.server {
				return
			}
			if probeErr == nil && policy.permits(server, time.Now()) {
				policy.health[pair.name] = easyCryptHealth{server: server, epoch: epoch, verifiedAt: time.Now()}
				policy.publishLocked(time.Now(), proxy.networkEpoch(), false)
			} else if !current.verifiedAt.After(previous.verifiedAt) {
				delete(policy.health, pair.name)
			}
		})
	}
	if initial {
		// X-Wing results are usable as soon as authenticated. Give peers only
		// this first window to produce X-Wing before admitting verified classic.
		completed := make(chan struct{})
		go func() {
			checks.Wait()
			close(completed)
		}()
		window := time.NewTimer(time.Until(now.Add(easyCryptInitialWindow)))
		defer window.Stop()
		select {
		case <-completed:
		case <-window.C:
		}
		policy.mu.Lock()
		policy.checked = true
		policy.publishLocked(time.Now(), proxy.networkEpoch(), false)
		policy.mu.Unlock()
		<-completed
	} else {
		checks.Wait()
	}
	policy.mu.Lock()
	policy.publishLocked(time.Now(), proxy.networkEpoch(), false)
	policy.mu.Unlock()
}

func probeEasyCryptPair(proxy *Proxy, server *ServerInfo) error {
	message := dns.NewMsg(".", dns.TypeNS)
	if err := message.Pack(); err != nil {
		return err
	}
	state := NewPluginsState(proxy, "tcp", nil, proxy.xTransport.mainProto, time.Now())
	// No request capture for these fixed engine checks.
	state.skipLogging = true
	deadline := time.Now().Add(proxy.timeout)
	response, err := processDNSCryptQueryWithin(proxy, server, &state, message.Data, proxy.xTransport.mainProto, deadline)
	if err != nil {
		return err
	}
	reply := &dns.Msg{Data: response}
	if err := reply.Unpack(); err != nil {
		return err
	}
	if err := validateResponseForQuery(message, reply); err != nil {
		return err
	}
	if reply.Rcode != dns.RcodeSuccess {
		return errors.New("root NS lookup did not succeed")
	}
	for _, answer := range reply.Answer {
		if dns.RRToType(answer) == dns.TypeNS && answer.Header().Name == "." {
			return nil
		}
	}
	return errors.New("root NS response did not contain an answer")
}

func (proxy *Proxy) exchangeEasyCrypt(query []byte, question *dns.Msg, state *PluginsState, serverProto string, start time.Time) ([]byte, *ServerInfo) {
	policy := proxy.easyCrypt
	state.skipLogging = true // Attempts belong to one client query.
	defer func() { state.skipLogging = false }()
	deadline := start.Add(state.timeout)
	epoch := proxy.networkEpoch()
	candidates := policy.candidates(time.Now(), epoch)
	for i, server := range candidates {
		now := time.Now()
		if !now.Before(deadline) {
			break
		}
		if epoch != proxy.networkEpoch() || !policy.stillCurrent(server, now, epoch) {
			continue
		}
		state.serverName = server.Name
		state.relayName = server.Relay.Name
		attemptDeadline := now.Add(deadline.Sub(now) / time.Duration(len(candidates)-i))
		response, err := processDNSCryptQueryWithin(proxy, server, state, query, serverProto, attemptDeadline)
		reply := &dns.Msg{Data: response}
		authenticated := err == nil && reply.Unpack() == nil &&
			validateResponseForQuery(question, reply) == nil
		now = time.Now()
		if epoch != proxy.networkEpoch() || !policy.stillCurrent(server, now, epoch) {
			continue
		}
		if policy.recordQuery(server, epoch, now, authenticated) && epoch == proxy.networkEpoch() {
			return response, server
		}
	}
	return nil, nil
}

func (proxy *Proxy) easyCryptServFail(query []byte, state *PluginsState, clientProto string, address *net.Addr, conn net.Conn) []byte {
	message := &dns.Msg{Data: query}
	if message.Unpack() != nil || message.Response || len(message.Question) != 1 {
		return nil
	}
	failure := EmptyResponseFromMessage(message)
	failure.Rcode = dns.RcodeServerFailure
	if failure.Pack() != nil {
		return nil
	}
	state.questionMsg = message
	state.returnCode = PluginsReturnCodeNotReady
	sendResponse(proxy, state, failure.Data, clientProto, address, conn)
	state.ApplyLoggingPlugins(&proxy.pluginsGlobals)
	return failure.Data
}
