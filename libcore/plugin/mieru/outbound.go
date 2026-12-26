package mieru

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mierutp "github.com/enfein/mieru/v3/apis/trafficpattern"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/xchacha20-poly1305/husi/libcore/v2/plugin/pluginoption"
	"golang.org/x/exp/collection/set"
	"google.golang.org/protobuf/encoding/protojson"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[pluginoption.MieruOutboundOptions](registry, pluginoption.TypeMieru, NewOutbound)
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.Lifecycle               = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger log.ContextLogger
	client mieruclient.Client
	mu     sync.Mutex
	closed bool
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options pluginoption.MieruOutboundOptions) (adapter.Outbound, error) {
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
	})
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = log.NewNOPFactory().Logger()
	}

	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	config, err := buildMieruClientConfig(options, mieruDialer{dialer: outboundDialer}, dnsRouter)
	if err != nil {
		return nil, fmt.Errorf("failed to build mieru client config: %w", err)
	}
	c := mieruclient.NewClient()
	if err := c.Store(config); err != nil {
		return nil, fmt.Errorf("failed to store mieru client config: %w", err)
	}

	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(pluginoption.TypeMieru, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:  logger,
		client:  c,
	}, nil
}

func (o *Outbound) ensureClientIsRunning() error {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.closed {
		return net.ErrClosed
	}
	if o.client.IsRunning() {
		return nil
	}

	if err := o.client.Start(); err != nil {
		return fmt.Errorf("failed to start mieru client: %w", err)
	}
	return nil
}

func (o *Outbound) stopClientLocked() error {
	if o.client != nil && o.client.IsRunning() {
		return o.client.Stop()
	}
	return nil
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		ctx, metadata := adapter.ExtendContext(ctx)
		metadata.Outbound = o.Tag()
		metadata.Destination = destination

		if err := o.ensureClientIsRunning(); err != nil {
			return nil, err
		}

		o.logger.InfoContext(ctx, "outbound connection to ", destination)
		d, err := socksAddrToNetAddrSpec(destination, "tcp")
		if err != nil {
			return nil, E.Cause(err, "failed to convert destination address")
		}
		return o.client.DialContext(ctx, d)
	case N.NetworkUDP:
		pc, err := o.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(pc, destination), nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination

	if err := o.ensureClientIsRunning(); err != nil {
		return nil, err
	}

	o.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
	d, err := socksAddrToNetAddrSpec(destination, "udp")
	if err != nil {
		return nil, E.Cause(err, "failed to convert destination address")
	}
	streamConn, err := o.client.DialContext(ctx, d)
	if err != nil {
		return nil, err
	}
	return &threadSafePacketConn{
		PacketConn: mierucommon.NewUDPAssociateWrapper(
			mierucommon.NewPacketOverStreamTunnel(streamConn),
			mierucommon.UDPAssociateReadFromFQDN{},
		),
	}, nil
}

func (o *Outbound) InterfaceUpdated(ctx context.Context) {
	o.mu.Lock()
	defer o.mu.Unlock()
	_ = o.stopClientLocked()
}

func (o *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(o.Close)
	return nil
}

func (o *Outbound) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	return o.stopClientLocked()
}

// mieruDialer is an adapter to mieru dialer interface.
type mieruDialer struct {
	dialer N.Dialer
}

func (md mieruDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	addr := M.ParseSocksaddr(address)
	return md.dialer.DialContext(ctx, network, addr)
}

func (md mieruDialer) ListenPacket(ctx context.Context, network, laddr, raddr string) (net.PacketConn, error) {
	addr := M.ParseSocksaddr(raddr)
	return md.dialer.ListenPacket(ctx, addr)
}

var (
	_ mierucommon.Dialer       = (*mieruDialer)(nil)
	_ mierucommon.PacketDialer = (*mieruDialer)(nil)
)

type mieruResolver struct {
	dnsRouter adapter.DNSRouter
}

var _ mierucommon.DNSResolver = (*mieruResolver)(nil)

func (r mieruResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	filterIPs := func(ips []net.IP) []net.IP {
		switch network {
		case "ip4":
			filtered := make([]net.IP, 0, len(ips))
			for _, ip := range ips {
				if ip4 := ip.To4(); ip4 != nil {
					filtered = append(filtered, ip4)
				}
			}
			return filtered
		case "ip6":
			filtered := make([]net.IP, 0, len(ips))
			for _, ip := range ips {
				if ip.To4() == nil && ip.To16() != nil {
					filtered = append(filtered, ip)
				}
			}
			return filtered
		default:
			return ips
		}
	}
	lookupViaRouter := func(router adapter.DNSRouter) ([]net.IP, bool) {
		if router == nil {
			return nil, false
		}
		addrs, err := router.Lookup(ctx, host, adapter.DNSQueryOptions{})
		if err != nil || len(addrs) == 0 {
			return nil, false
		}
		netIPs := make([]net.IP, len(addrs))
		for i, addr := range addrs {
			netIPs[i] = addr.AsSlice()
		}
		filtered := filterIPs(netIPs)
		if len(filtered) > 0 {
			return filtered, true
		}
		return nil, false
	}
	if ips, ok := lookupViaRouter(r.dnsRouter); ok {
		return ips, nil
	}
	if ips, ok := lookupViaRouter(service.FromContext[adapter.DNSRouter](ctx)); ok {
		return ips, nil
	}
	lookupNet := network
	if lookupNet != "ip4" && lookupNet != "ip6" {
		lookupNet = "ip"
	}
	return net.DefaultResolver.LookupIP(ctx, lookupNet, host)
}

type threadSafePacketConn struct {
	net.PacketConn
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (c *threadSafePacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.PacketConn.ReadFrom(p)
}

func (c *threadSafePacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.PacketConn.WriteTo(p, addr)
}

// socksAddrToNetAddrSpec converts a Socksaddr object to NetAddrSpec, and overrides the network.
func socksAddrToNetAddrSpec(sa M.Socksaddr, network string) (mierumodel.NetAddrSpec, error) {
	if !sa.IsValid() {
		return mierumodel.NetAddrSpec{
			IP:   net.IPv4zero,
			Port: 0,
			Net:  network,
		}, nil
	}
	var nas mierumodel.NetAddrSpec
	if err := nas.From(sa); err != nil {
		return nas, err
	}
	nas.Net = network
	return nas, nil
}

func parseTrafficPattern(s string) (*mierupb.TrafficPattern, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(s), &raw); err == nil {
			if tp, ok := raw["trafficPattern"]; ok {
				s = string(tp)
			}
		}
		pattern := &mierupb.TrafficPattern{}
		unmarshalOpts := protojson.UnmarshalOptions{DiscardUnknown: true}
		if err := unmarshalOpts.Unmarshal([]byte(s), pattern); err != nil {
			return nil, fmt.Errorf("unmarshal json traffic pattern: %w", err)
		}
		return pattern, nil
	}
	return mierutp.Decode(s)
}

type parsedMieruOptions struct {
	transportProtocol *mierupb.TransportProtocol
	portBindings      []*mierupb.PortBinding
	hasMultiplexing   bool
	multiplexing      mierupb.MultiplexingLevel
	hasHandshakeMode  bool
	handshakeMode     mierupb.HandshakeMode
	trafficPattern    *mierupb.TrafficPattern
}

func parseMieruOptions(options pluginoption.MieruOutboundOptions) (*parsedMieruOptions, error) {
	if options.Server == "" {
		return nil, fmt.Errorf("server is empty")
	}
	if options.ServerPort == 0 && len(options.ServerPortRanges) == 0 {
		return nil, fmt.Errorf("either server_port or server_ports must be set")
	}
	transport := strings.ToUpper(options.Transport)
	if transport == "" {
		transport = "TCP"
	}
	var transportProtocol *mierupb.TransportProtocol
	switch transport {
	case "TCP":
		transportProtocol = mierupb.TransportProtocol_TCP.Enum()
	case "UDP":
		transportProtocol = mierupb.TransportProtocol_UDP.Enum()
	default:
		return nil, fmt.Errorf("transport must be TCP or UDP")
	}

	if options.UserName == "" {
		return nil, fmt.Errorf("username is empty")
	}
	if options.Password == "" {
		return nil, fmt.Errorf("password is empty")
	}

	parsed := &parsedMieruOptions{
		transportProtocol: transportProtocol,
	}

	boundPorts := set.Of[int32]()
	if options.ServerPort != 0 {
		port := int32(options.ServerPort)
		parsed.portBindings = append(parsed.portBindings, &mierupb.PortBinding{
			Port:     new(port),
			Protocol: transportProtocol,
		})
		boundPorts.Insert(port)
	}
	for _, rawPR := range options.ServerPortRanges {
		pr := strings.TrimSpace(rawPR)
		begin, end, err := parsePortOrRange(pr)
		if err != nil {
			return nil, fmt.Errorf("invalid server_ports format %q: %w", rawPR, err)
		}
		if begin < 1 || begin > 65535 {
			return nil, fmt.Errorf("begin port must be between 1 and 65535")
		}
		if end < 1 || end > 65535 {
			return nil, fmt.Errorf("end port must be between 1 and 65535")
		}
		if begin > end {
			return nil, fmt.Errorf("begin port must be less than or equal to end port")
		}
		if begin == end && !strings.Contains(pr, "-") {
			port := int32(begin)
			if boundPorts.Insert(port) {
				parsed.portBindings = append(parsed.portBindings, &mierupb.PortBinding{
					Port:     new(port),
					Protocol: transportProtocol,
				})
			}
		} else {
			parsed.portBindings = append(parsed.portBindings, &mierupb.PortBinding{
				PortRange: new(pr),
				Protocol:  transportProtocol,
			})
		}
	}

	if options.Multiplexing != "" {
		mux, ok := mieruMuxValue(options.Multiplexing)
		if !ok {
			return nil, fmt.Errorf("invalid multiplexing level: %s", options.Multiplexing)
		}
		parsed.hasMultiplexing = true
		parsed.multiplexing = mux
	}
	if options.HandshakeMode != "" {
		hs, ok := mieruHandshakeValue(options.HandshakeMode)
		if !ok {
			return nil, fmt.Errorf("invalid handshake mode: %s", options.HandshakeMode)
		}
		parsed.hasHandshakeMode = true
		parsed.handshakeMode = hs
	}
	if options.TrafficPattern != "" {
		tp, err := parseTrafficPattern(options.TrafficPattern)
		if err != nil {
			return nil, fmt.Errorf("failed to decode traffic pattern %q: %w", options.TrafficPattern, err)
		}
		if err := mierutp.Validate(tp); err != nil {
			return nil, fmt.Errorf("invalid traffic pattern %q: %w", options.TrafficPattern, err)
		}
		parsed.trafficPattern = tp
	}

	return parsed, nil
}

func buildMieruClientConfig(options pluginoption.MieruOutboundOptions, dialer mieruDialer, dnsRouter adapter.DNSRouter) (*mieruclient.ClientConfig, error) {
	parsed, err := parseMieruOptions(options)
	if err != nil {
		return nil, fmt.Errorf("failed to validate mieru options: %w", err)
	}

	server := &mierupb.ServerEndpoint{
		PortBindings: parsed.portBindings,
	}
	if M.IsDomainName(options.Server) {
		server.DomainName = new(options.Server)
	} else {
		server.IpAddress = new(options.Server)
	}
	config := &mieruclient.ClientConfig{
		Profile: &mierupb.ClientProfile{
			ProfileName: new("sing-box"),
			User: &mierupb.User{
				Name:     new(options.UserName),
				Password: new(options.Password),
			},
			Servers: []*mierupb.ServerEndpoint{server},
		},
		Dialer:       dialer,
		PacketDialer: dialer,
		Resolver:     mieruResolver{dnsRouter: dnsRouter},
		DNSConfig: &mierucommon.ClientDNSConfig{
			BypassDialerDNS: true,
		},
	}
	if options.MTU > 0 {
		config.Profile.Mtu = new(int32(options.MTU))
	}
	if parsed.hasMultiplexing {
		config.Profile.Multiplexing = &mierupb.MultiplexingConfig{
			Level: parsed.multiplexing.Enum(),
		}
	}
	if parsed.hasHandshakeMode {
		hs := parsed.handshakeMode
		config.Profile.HandshakeMode = (&hs).Enum()
	}
	if parsed.trafficPattern != nil {
		config.Profile.TrafficPattern = parsed.trafficPattern
	}
	return config, nil
}

func parseProtoEnum[E ~int32](s string, valueMap map[string]int32, nameMap map[int32]string, aliases map[string]E) (E, bool) {
	if v, ok := valueMap[s]; ok {
		return E(v), true
	}
	upper := strings.ToUpper(s)
	if v, ok := valueMap[upper]; ok {
		return E(v), true
	}
	if num, err := strconv.Atoi(s); err == nil {
		if _, ok := nameMap[int32(num)]; ok {
			return E(num), true
		}
	}
	if v, ok := aliases[upper]; ok {
		return v, true
	}
	return 0, false
}

var mieruMuxAliases = map[string]mierupb.MultiplexingLevel{
	"MIDDLE":              mierupb.MultiplexingLevel_MULTIPLEXING_MIDDLE,
	"MEDIUM":              mierupb.MultiplexingLevel_MULTIPLEXING_MIDDLE,
	"MULTIPLEXING_MEDIUM": mierupb.MultiplexingLevel_MULTIPLEXING_MIDDLE,
	"LOW":                 mierupb.MultiplexingLevel_MULTIPLEXING_LOW,
	"HIGH":                mierupb.MultiplexingLevel_MULTIPLEXING_HIGH,
	"OFF":                 mierupb.MultiplexingLevel_MULTIPLEXING_OFF,
}

var mieruHandshakeAliases = map[string]mierupb.HandshakeMode{
	"DEFAULT":  mierupb.HandshakeMode_HANDSHAKE_DEFAULT,
	"STANDARD": mierupb.HandshakeMode_HANDSHAKE_STANDARD,
	"1-RTT":    mierupb.HandshakeMode_HANDSHAKE_STANDARD,
	"NO_WAIT":  mierupb.HandshakeMode_HANDSHAKE_NO_WAIT,
	"0-RTT":    mierupb.HandshakeMode_HANDSHAKE_NO_WAIT,
}

func mieruMuxValue(s string) (mierupb.MultiplexingLevel, bool) {
	return parseProtoEnum(s, mierupb.MultiplexingLevel_value, mierupb.MultiplexingLevel_name, mieruMuxAliases)
}

func mieruHandshakeValue(s string) (mierupb.HandshakeMode, bool) {
	return parseProtoEnum(s, mierupb.HandshakeMode_value, mierupb.HandshakeMode_name, mieruHandshakeAliases)
}

func parsePortOrRange(s string) (int, int, error) {
	s = strings.TrimSpace(s)
	if p, err := strconv.Atoi(s); err == nil {
		return p, p, nil
	}
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid port range %q", s)
	}
	begin, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid begin port in %q: %w", s, err)
	}
	end, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid end port in %q: %w", s, err)
	}
	return begin, end, nil
}
