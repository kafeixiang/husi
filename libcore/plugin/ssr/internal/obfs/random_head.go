package obfs

import (
	crand "crypto/rand"
	"encoding/binary"
	"hash/crc32"
	randv2 "math/rand/v2"
	"net"
	"sync"

	"github.com/xchacha20-poly1305/husi/libcore/v2/plugin/ssr/internal/pool"
)

func init() {
	register("random_head", newRandomHead, 0)
}

type randomHead struct {
	*Base
}

func newRandomHead(b *Base) Obfs {
	return &randomHead{Base: b}
}

type randomHeadConn struct {
	net.Conn
	*randomHead
	writeMu       sync.Mutex
	hasSentHeader bool
	rawTransSent  bool
	rawTransRecv  bool
	buf           []byte
}

func (r *randomHead) StreamConn(c net.Conn) net.Conn {
	return &randomHeadConn{Conn: c, randomHead: r}
}

func (c *randomHeadConn) Read(b []byte) (int, error) {
	c.writeMu.Lock()
	recvDone := c.rawTransRecv
	c.writeMu.Unlock()
	if recvDone {
		return c.Conn.Read(b)
	}

	buf := pool.Get(pool.RelayBufferSize)
	_, err := c.Conn.Read(buf)
	pool.Put(buf)
	if err != nil {
		return 0, err
	}

	c.writeMu.Lock()
	c.rawTransRecv = true
	flushErr := c.flushPendingLocked()
	c.writeMu.Unlock()
	if flushErr != nil {
		return 0, flushErr
	}
	return c.Conn.Read(b)
}

func (c *randomHeadConn) flushPendingLocked() error {
	if c.rawTransSent || !c.rawTransRecv {
		return nil
	}
	c.rawTransSent = true
	if len(c.buf) == 0 {
		return nil
	}
	pending := c.buf
	c.buf = nil
	_, err := c.Conn.Write(pending)
	return err
}

func (c *randomHeadConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.rawTransSent {
		return c.Conn.Write(b)
	}
	c.buf = append(c.buf, b...)
	if !c.hasSentHeader {
		c.hasSentHeader = true
		dataLength := randv2.IntN(96) + 4
		buf := pool.Get(dataLength + 4)
		defer pool.Put(buf)
		_, _ = crand.Read(buf[:dataLength])
		binary.LittleEndian.PutUint32(buf[dataLength:], 0xffffffff-crc32.ChecksumIEEE(buf[:dataLength]))
		_, err := c.Conn.Write(buf)
		if err != nil {
			return 0, err
		}
		return len(b), nil
	}
	if c.rawTransRecv {
		if err := c.flushPendingLocked(); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	return len(b), nil
}
