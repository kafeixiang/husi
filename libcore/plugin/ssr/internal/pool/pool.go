package pool

import (
	"bytes"
	"sync"
)

const (
	RelayBufferSize     = 2048
	UDPBufferSize       = 2048
	packetBufferSize    = 64 * 1024
	maxPooledBufferCap  = 64 * 1024
)

var (
	bufferPool = sync.Pool{
		New: func() any {
			return &bytes.Buffer{}
		},
	}
	relaySlicePool = sync.Pool{
		New: func() any {
			b := make([]byte, RelayBufferSize)
			return &b
		},
	}
	packetSlicePool = sync.Pool{
		New: func() any {
			b := make([]byte, packetBufferSize)
			return &b
		},
	}
)

func Get(size int) []byte {
	switch {
	case size <= RelayBufferSize:
		return (*relaySlicePool.Get().(*[]byte))[:size]
	case size <= packetBufferSize:
		return (*packetSlicePool.Get().(*[]byte))[:size]
	default:
		return make([]byte, size)
	}
}

func Put(buf []byte) {
	switch cap(buf) {
	case RelayBufferSize:
		b := buf[:RelayBufferSize]
		relaySlicePool.Put(&b)
	case packetBufferSize:
		b := buf[:packetBufferSize]
		packetSlicePool.Put(&b)
	}
}

func GetBuffer() *bytes.Buffer {
	return bufferPool.Get().(*bytes.Buffer)
}

func PutBuffer(buf *bytes.Buffer) {
	if buf.Cap() > maxPooledBufferCap {
		return
	}
	buf.Reset()
	bufferPool.Put(buf)
}
