package tools

import (
	"bytes"
	crand "crypto/rand"
	"encoding/binary"
)

func AppendRandBytes(b *bytes.Buffer, length int) {
	if length <= 0 {
		return
	}
	b.Grow(length)
	var stackBuf [256]byte
	for length > 0 {
		n := min(length, len(stackBuf))
		_, _ = crand.Read(stackBuf[:n])
		b.Write(stackBuf[:n])
		length -= n
	}
}

type XorShift128Plus struct {
	s [2]uint64
}

func (r *XorShift128Plus) Next() uint64 {
	x := r.s[0]
	y := r.s[1]
	r.s[0] = y
	x ^= x << 23
	x ^= y ^ (x >> 17) ^ (y >> 26)
	r.s[1] = x
	return x + y
}

func (r *XorShift128Plus) InitFromBin(bin []byte) {
	var full [16]byte
	copy(full[:], bin)
	r.s[0] = binary.LittleEndian.Uint64(full[:8])
	r.s[1] = binary.LittleEndian.Uint64(full[8:16])
}

func (r *XorShift128Plus) InitFromBinAndLength(bin []byte, length int) {
	var full [16]byte
	copy(full[:], bin)
	binary.LittleEndian.PutUint16(full[:], uint16(length))
	r.s[0] = binary.LittleEndian.Uint64(full[:8])
	r.s[1] = binary.LittleEndian.Uint64(full[8:16])
	for range 4 {
		r.Next()
	}
}
