package trojango

import (
	"context"
	crand "crypto/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/trojan"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/smux"
)

const (
	stickyQueueCapacity  = 128
	closePaddingDeadline = 10 * time.Second
)

type stickyConn struct {
	net.Conn
	writeMu   sync.Mutex
	closeOnce sync.Once
	synQueue  [][]byte
	finQueue  [][]byte
}

func newStickyConn(conn net.Conn) *stickyConn {
	return &stickyConn{
		Conn:     conn,
		synQueue: make([][]byte, 0, 8),
		finQueue: make([][]byte, 0, 8),
	}
}

func (c *stickyConn) stickToPayloadLocked(p []byte) []byte {
	if len(c.synQueue) == 0 && len(c.finQueue) == 0 {
		return p
	}

	out := make([]byte, 0, len(p)+8*(len(c.synQueue)+len(c.finQueue)))
	for _, header := range c.synQueue {
		out = append(out, header...)
	}
	clear(c.synQueue)
	c.synQueue = c.synQueue[:0]

	out = append(out, p...)

	for _, header := range c.finQueue {
		out = append(out, header...)
	}
	clear(c.finQueue)
	c.finQueue = c.finQueue[:0]
	return out
}

func (c *stickyConn) pushFrameHeaderLocked(queue *[][]byte, header []byte) error {
	if len(*queue) < stickyQueueCapacity {
		*queue = append(*queue, header)
		return nil
	}
	_, err := c.Conn.Write(c.stickToPayloadLocked(header))
	return err
}

func (c *stickyConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if len(p) == 8 && (p[0] == 1 || p[0] == 2) { // smux protocol version 1 or 2
		switch p[1] {
		case 0: // cmdSYN
			header := make([]byte, 8)
			copy(header, p)
			if err := c.pushFrameHeaderLocked(&c.synQueue, header); err != nil {
				return 0, err
			}
			return 8, nil
		case 1: // cmdFIN
			header := make([]byte, 8)
			copy(header, p)
			if err := c.pushFrameHeaderLocked(&c.finQueue, header); err != nil {
				return 0, err
			}
			return 8, nil
		}
	}
	if _, err := c.Conn.Write(c.stickToPayloadLocked(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *stickyConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		const maxPaddingLength = 512
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		_ = c.SetWriteDeadline(time.Now().Add(closePaddingDeadline))

		var padLen int
		var b [1]byte
		if _, randErr := crand.Read(b[:]); randErr == nil {
			padLen = int(b[0]) * maxPaddingLength / 256
		}
		var padding []byte
		if padLen > 0 {
			padding = make([]byte, padLen)
			_, _ = crand.Read(padding)
		}
		payload := c.stickToPayloadLocked(padding)
		if len(payload) > 0 {
			_, _ = c.Conn.Write(payload)
		}
		_ = c.SetWriteDeadline(time.Time{})
		err = c.Conn.Close()
	})
	return err
}

type smuxSessionInfo struct {
	session        *smux.Session
	underlayConn   net.Conn
	activeStreams  atomic.Int32
	lastActiveNano atomic.Int64
}

func closeSessions(sessions []*smuxSessionInfo) {
	for _, info := range sessions {
		info.session.Close()
		info.underlayConn.Close()
	}
}

type SessionPool struct {
	mu          sync.Mutex
	outbound    *Outbound
	concurrency int
	idleTimeout time.Duration
	sessions    []*smuxSessionInfo
	closed      bool
	closeCh     chan struct{}
	closeOnce   sync.Once
}

func NewSessionPool(outbound *Outbound, concurrency int, idleTimeoutSec int) *SessionPool {
	if concurrency <= 0 {
		concurrency = 8
	}
	if idleTimeoutSec <= 0 {
		idleTimeoutSec = 60
	}
	p := &SessionPool{
		outbound:    outbound,
		concurrency: concurrency,
		idleTimeout: time.Duration(idleTimeoutSec) * time.Second,
		closeCh:     make(chan struct{}),
	}
	go p.cleanLoop()
	return p
}

func (p *SessionPool) cleanLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.closeCh:
			return
		case <-ticker.C:
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				return
			}
			now := time.Now()
			var alive []*smuxSessionInfo
			var dead []*smuxSessionInfo
			for _, info := range p.sessions {
				if info.session.IsClosed() ||
					(info.activeStreams.Load() == 0 && now.Sub(time.Unix(0, info.lastActiveNano.Load())) > p.idleTimeout) {
					dead = append(dead, info)
					continue
				}
				alive = append(alive, info)
			}
			p.sessions = alive
			p.mu.Unlock()

			closeSessions(dead)
		}
	}
}

// acquireSession returns a live session with one active stream slot already reserved.
// Caller must decrement info.activeStreams when the stream finishes or fails to open.
func (p *SessionPool) acquireSession(ctx context.Context) (*smuxSessionInfo, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}

	var alive []*smuxSessionInfo
	var dead []*smuxSessionInfo
	var usable *smuxSessionInfo
	for _, info := range p.sessions {
		if info.session.IsClosed() {
			dead = append(dead, info)
			continue
		}
		alive = append(alive, info)
		if usable == nil && int(info.activeStreams.Load()) < p.concurrency {
			usable = info
		}
	}
	p.sessions = alive
	if usable != nil {
		usable.activeStreams.Add(1)
		usable.lastActiveNano.Store(time.Now().UnixNano())
	}
	p.mu.Unlock()

	closeSessions(dead)
	if usable != nil {
		return usable, nil
	}

	// Create new session outside mutex to avoid blocking other concurrent requests.
	conn, err := p.outbound.dialUnderlay(ctx)
	if err != nil {
		return nil, err
	}

	// Trojan-Go Mux handshake: CommandMux (0x7f) + MUX_CONN (DomainName)
	err = trojan.ClientHandshakeRaw(conn, p.outbound.key, trojan.CommandMux, M.Socksaddr{Fqdn: "MUX_CONN", Port: 0}, nil)
	if err != nil {
		conn.Close()
		return nil, E.Cause(err, "trojan-go mux handshake")
	}

	sticky := newStickyConn(conn)
	session, err := smux.Client(sticky, smux.DefaultConfig())
	if err != nil {
		sticky.Close()
		return nil, E.Cause(err, "smux client create")
	}

	info := &smuxSessionInfo{
		session:      session,
		underlayConn: sticky,
	}
	info.activeStreams.Store(1)
	info.lastActiveNano.Store(time.Now().UnixNano())

	p.mu.Lock()
	if p.closed || ctx.Err() != nil {
		closedErr := ctx.Err()
		if p.closed {
			closedErr = net.ErrClosed
		}
		p.mu.Unlock()
		// Close outside mutex: stickyConn.Close() may wait up to closePaddingDeadline.
		session.Close()
		sticky.Close()
		return nil, closedErr
	}
	p.sessions = append(p.sessions, info)
	p.mu.Unlock()
	return info, nil
}

func (p *SessionPool) removeSession(target *smuxSessionInfo) {
	p.mu.Lock()
	for i, info := range p.sessions {
		if info == target {
			p.sessions = append(p.sessions[:i], p.sessions[i+1:]...)
			break
		}
	}
	p.mu.Unlock()

	target.session.Close()
	target.underlayConn.Close()
}

func (p *SessionPool) openSimplesocksStream(
	ctx context.Context,
	command byte,
	handshakeAddr M.Socksaddr,
	label string,
) (*smux.Stream, func(), error) {
	for attempt := range 2 {
		info, err := p.acquireSession(ctx)
		if err != nil {
			return nil, nil, err
		}

		stream, err := info.session.OpenStream()
		if err != nil {
			info.activeStreams.Add(-1)
			p.removeSession(info)
			if attempt == 0 {
				continue
			}
			return nil, nil, E.Cause(err, "open smux stream for ", label)
		}

		header := buf.NewSize(1 + M.SocksaddrSerializer.AddrPortLen(handshakeAddr))
		if err := header.WriteByte(command); err != nil {
			header.Release()
			stream.Close()
			info.activeStreams.Add(-1)
			return nil, nil, E.Cause(err, "write simplesocks ", label, " command")
		}
		if err := M.SocksaddrSerializer.WriteAddrPort(header, handshakeAddr); err != nil {
			header.Release()
			stream.Close()
			info.activeStreams.Add(-1)
			return nil, nil, E.Cause(err, "write simplesocks ", label, " destination")
		}

		if _, err := stream.Write(header.Bytes()); err != nil {
			header.Release()
			stream.Close()
			info.activeStreams.Add(-1)
			p.removeSession(info)
			if attempt == 0 {
				continue
			}
			return nil, nil, E.Cause(err, "write simplesocks ", label, " header")
		}
		header.Release()

		onClose := func() {
			info.activeStreams.Add(-1)
			info.lastActiveNano.Store(time.Now().UnixNano())
		}
		return stream, onClose, nil
	}
	return nil, nil, net.ErrClosed
}

func (p *SessionPool) DialContext(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	// Simplesocks TCP handshake: CommandTCP(1) + AddrPort
	stream, onClose, err := p.openSimplesocksStream(ctx, trojan.CommandTCP, destination, "tcp")
	if err != nil {
		return nil, err
	}
	return &muxStreamConn{
		Stream:  stream,
		onClose: onClose,
	}, nil
}

func (p *SessionPool) ListenPacket(ctx context.Context, destination M.Socksaddr) (bufio.BindPacketConn, error) {
	// Simplesocks UDP associate handshake: CommandUDP(3) + UDP_CONN
	fakeAddr := M.Socksaddr{Fqdn: "UDP_CONN", Port: 0}
	stream, onClose, err := p.openSimplesocksStream(ctx, trojan.CommandUDP, fakeAddr, "udp")
	if err != nil {
		return nil, err
	}
	packetConn := &muxPacketConn{
		stream:  stream,
		onClose: onClose,
	}
	return bufio.NewBindPacketConn(packetConn, destination), nil
}

func (p *SessionPool) drainSessions(markClosed bool) {
	p.mu.Lock()
	if markClosed {
		p.closed = true
	}
	sessions := p.sessions
	p.sessions = nil
	p.mu.Unlock()

	if markClosed {
		p.closeOnce.Do(func() {
			close(p.closeCh)
		})
	}
	closeSessions(sessions)
}

func (p *SessionPool) Reset() {
	p.drainSessions(false)
}

func (p *SessionPool) Close() error {
	p.drainSessions(true)
	return nil
}

type muxStreamConn struct {
	*smux.Stream
	onClose   func()
	closeOnce sync.Once
}

func (c *muxStreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.Stream.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

type muxPacketConn struct {
	stream    *smux.Stream
	onClose   func()
	closeOnce sync.Once
}

func (c *muxPacketConn) FrontHeadroom() int {
	return M.MaxSocksaddrLength + 4
}

func (c *muxPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	return trojan.ReadPacket(c.stream, buffer)
}

func (c *muxPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	headerLen := M.SocksaddrSerializer.AddrPortLen(destination) + 4
	if buffer.Start() < headerLen {
		newBuffer := buf.NewSize(buffer.Len() + headerLen)
		newBuffer.Resize(headerLen, 0)
		_, _ = newBuffer.Write(buffer.Bytes())
		buffer.Release()
		buffer = newBuffer
	}
	return trojan.WritePacket(c.stream, buffer, destination)
}

func (c *muxPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	buffer := buf.With(p)
	destination, err := c.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	n = buffer.Len()
	if destination.IsDomain() {
		addr = destination
	} else {
		addr = destination.UDPAddr()
	}
	return
}

func (c *muxPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	return bufio.WritePacket(c, p, addr)
}

func (c *muxPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.stream.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (c *muxPacketConn) LocalAddr() net.Addr {
	return c.stream.LocalAddr()
}

func (c *muxPacketConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *muxPacketConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *muxPacketConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}
