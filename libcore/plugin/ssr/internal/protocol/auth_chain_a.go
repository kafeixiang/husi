package protocol

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/rc4"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"

	"github.com/xchacha20-poly1305/husi/libcore/v2/plugin/ssr/internal/core"
	N "github.com/xchacha20-poly1305/husi/libcore/v2/plugin/ssr/internal/net"
	"github.com/xchacha20-poly1305/husi/libcore/v2/plugin/ssr/internal/pool"
	"github.com/xchacha20-poly1305/husi/libcore/v2/plugin/ssr/internal/tools"
)

func init() {
	register("auth_chain_a", newAuthChainA, 4)
}

type randDataLengthMethod func(int, []byte, *tools.XorShift128Plus) int

type authChainA struct {
	*Base
	*authData
	*userData
	iv             []byte
	salt           string
	hasSentHeader  bool
	rawTrans       bool
	lastClientHash []byte
	lastServerHash []byte
	encrypter      cipher.Stream
	decrypter      cipher.Stream
	randomClient   tools.XorShift128Plus
	randomServer   tools.XorShift128Plus
	randDataLength randDataLengthMethod
	packID         uint32
	recvID         uint32
}

func newAuthChainA(b *Base) Protocol {
	return &authChainA{
		Base:     b,
		authData: &authData{},
		userData: parseUserData(b.Param, b.Key, nil),
		salt:     "auth_chain_a",
	}
}

func (a *authChainA) StreamConn(c net.Conn, iv []byte) net.Conn {
	p := &authChainA{
		Base:     a.Base,
		authData: a.next(),
		userData: a.userData,
		salt:     a.salt,
		packID:   1,
		recvID:   1,
	}
	p.iv = iv
	p.randDataLength = p.getRandLength
	return &Conn{Conn: c, Protocol: p}
}

func (a *authChainA) PacketConn(c N.EnhancePacketConn) N.EnhancePacketConn {
	p := &authChainA{
		Base:     a.Base,
		salt:     a.salt,
		userData: a.userData,
	}
	return &PacketConn{EnhancePacketConn: c, Protocol: p}
}

func (a *authChainA) Decode(dst, src *bytes.Buffer) error {
	if a.rawTrans {
		_, _ = dst.ReadFrom(src)
		return nil
	}
	if src.Len() <= 4 {
		return nil
	}

	macKey := pool.Get(len(a.userKey) + 4)
	defer pool.Put(macKey)
	copy(macKey, a.userKey)

	for src.Len() > 4 {
		if len(a.lastServerHash) < 16 {
			return errors.New("auth_chain: decode called before handshake initialized")
		}
		binary.LittleEndian.PutUint32(macKey[len(a.userKey):], a.recvID)

		dataLength := int(binary.LittleEndian.Uint16(src.Bytes()[:2]) ^ binary.LittleEndian.Uint16(a.lastServerHash[14:16]))
		randDataLength := a.randDataLength(dataLength, a.lastServerHash, &a.randomServer)
		if randDataLength < 0 {
			return errors.New("ssr crashing blocked")
		}
		length := dataLength + randDataLength

		if length >= 4096 {
			a.rawTrans = true
			src.Reset()
			return errAuthChainLengthError
		}

		if 4+length > src.Len() {
			break
		}

		serverHash := tools.HmacMD5(macKey, src.Bytes()[:length+2])
		if !hmac.Equal(serverHash[:2], src.Bytes()[length+2:length+4]) {
			a.rawTrans = true
			src.Reset()
			return errAuthChainChksumError
		}
		a.lastServerHash = serverHash

		pos := 2
		if dataLength > 0 && randDataLength > 0 {
			pos += getRandStartPos(randDataLength, &a.randomServer)
		}
		if pos+dataLength > src.Len() {
			return errors.New("ssr crashing blocked")
		}

		wantedData := src.Bytes()[pos : pos+dataLength]
		a.decrypter.XORKeyStream(wantedData, wantedData)
		if a.recvID == 1 {
			if len(wantedData) >= 2 {
				dst.Write(wantedData[2:])
			}
		} else {
			dst.Write(wantedData)
		}
		a.recvID++
		src.Next(length + 4)
	}
	return nil
}

func (a *authChainA) Encode(buf *bytes.Buffer, b []byte) error {
	if !a.hasSentHeader {
		dataLength := getDataLength(b)
		if err := a.packAuthData(buf, b[:dataLength]); err != nil {
			return err
		}
		b = b[dataLength:]
		a.hasSentHeader = true
	}
	for len(b) > 2800 {
		a.packData(buf, b[:2800])
		b = b[2800:]
	}
	if len(b) > 0 {
		a.packData(buf, b)
	}
	return nil
}

func (a *authChainA) DecodePacket(b []byte) ([]byte, error) {
	if len(b) < 9 {
		return nil, errAuthChainLengthError
	}
	if !hmac.Equal(tools.HmacMD5(a.userKey, b[:len(b)-1])[:1], b[len(b)-1:]) {
		return nil, errAuthChainChksumError
	}
	md5Data := tools.HmacMD5(a.Key, b[len(b)-8:len(b)-1])

	var rng tools.XorShift128Plus
	randDataLength := udpGetRandLength(md5Data, &rng)
	if len(b) < 8+randDataLength {
		return nil, errAuthChainLengthError
	}

	key := core.Kdf(base64.StdEncoding.EncodeToString(a.userKey)+base64.StdEncoding.EncodeToString(md5Data), 16)
	rc4Cipher, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	wantedData := b[:len(b)-8-randDataLength]
	rc4Cipher.XORKeyStream(wantedData, wantedData)
	return wantedData, nil
}

func (a *authChainA) EncodePacket(buf *bytes.Buffer, b []byte) error {
	var authData [3]byte
	_, _ = crand.Read(authData[:])

	md5Data := tools.HmacMD5(a.Key, authData[:])

	var rng tools.XorShift128Plus
	randDataLength := udpGetRandLength(md5Data, &rng)

	key := core.Kdf(base64.StdEncoding.EncodeToString(a.userKey)+base64.StdEncoding.EncodeToString(md5Data), 16)
	rc4Cipher, err := rc4.NewCipher(key)
	if err != nil {
		return err
	}

	start := buf.Len()
	buf.Write(b)
	encrypted := buf.Bytes()[start : start+len(b)]
	rc4Cipher.XORKeyStream(encrypted, encrypted)

	tools.AppendRandBytes(buf, randDataLength)
	buf.Write(authData[:])
	_ = binary.Write(buf, binary.LittleEndian, binary.LittleEndian.Uint32(a.userID[:])^binary.LittleEndian.Uint32(md5Data[:4]))
	buf.Write(tools.HmacMD5(a.userKey, buf.Bytes()[start:])[:1])
	return nil
}

func (a *authChainA) packAuthData(poolBuf *bytes.Buffer, data []byte) error {
	macKey := pool.Get(len(a.iv) + len(a.Key))
	defer pool.Put(macKey)
	copy(macKey, a.iv)
	copy(macKey[len(a.iv):], a.Key)

	tools.AppendRandBytes(poolBuf, 4)
	a.lastClientHash = tools.HmacMD5(macKey, poolBuf.Bytes())
	if err := a.initRC4Cipher(); err != nil {
		poolBuf.Reset()
		return err
	}
	poolBuf.Write(a.lastClientHash[:8])
	_ = binary.Write(poolBuf, binary.LittleEndian, binary.LittleEndian.Uint32(a.userID[:])^binary.LittleEndian.Uint32(a.lastClientHash[8:12]))
	if err := a.putEncryptedData(poolBuf, a.userKey, [2]int{a.Overhead, 0}, a.salt); err != nil {
		poolBuf.Reset()
		return err
	}
	a.lastServerHash = tools.HmacMD5(a.userKey, poolBuf.Bytes()[12:])
	poolBuf.Write(a.lastServerHash[:4])
	a.packData(poolBuf, data)
	return nil
}

func (a *authChainA) packData(poolBuf *bytes.Buffer, data []byte) {
	macKey := pool.Get(len(a.userKey) + 4)
	defer pool.Put(macKey)
	copy(macKey, a.userKey)
	binary.LittleEndian.PutUint32(macKey[len(a.userKey):], a.packID)
	a.packID++

	length := uint16(len(data)) ^ binary.LittleEndian.Uint16(a.lastClientHash[14:16])

	originalLength := poolBuf.Len()
	_ = binary.Write(poolBuf, binary.LittleEndian, length)
	a.putMixedRandDataAndData(poolBuf, data)
	a.lastClientHash = tools.HmacMD5(macKey, poolBuf.Bytes()[originalLength:])
	poolBuf.Write(a.lastClientHash[:2])
}

func (a *authChainA) putMixedRandDataAndData(poolBuf *bytes.Buffer, data []byte) {
	randDataLength := a.randDataLength(len(data), a.lastClientHash, &a.randomClient)
	if len(data) == 0 {
		tools.AppendRandBytes(poolBuf, randDataLength)
		return
	}
	var startPos int
	if randDataLength > 0 {
		startPos = getRandStartPos(randDataLength, &a.randomClient)
		tools.AppendRandBytes(poolBuf, startPos)
	}
	dataOffset := poolBuf.Len()
	poolBuf.Write(data)
	encrypted := poolBuf.Bytes()[dataOffset : dataOffset+len(data)]
	a.encrypter.XORKeyStream(encrypted, encrypted)
	if randDataLength > startPos {
		tools.AppendRandBytes(poolBuf, randDataLength-startPos)
	}
}

func getRandStartPos(length int, random *tools.XorShift128Plus) int {
	if length == 0 {
		return 0
	}
	return int(int64(random.Next()%8589934609) % int64(length))
}

func chainFallbackRandLength(length int, random *tools.XorShift128Plus) int {
	switch {
	case length > 1300:
		return int(random.Next() % 31)
	case length > 900:
		return int(random.Next() % 127)
	case length > 400:
		return int(random.Next() % 521)
	default:
		return int(random.Next() % 1021)
	}
}

func (a *authChainA) getRandLength(length int, lastHash []byte, random *tools.XorShift128Plus) int {
	if length > 1440 {
		return 0
	}
	random.InitFromBinAndLength(lastHash, length)
	return chainFallbackRandLength(length, random)
}

func (a *authChainA) initRC4Cipher() error {
	key := core.Kdf(base64.StdEncoding.EncodeToString(a.userKey)+base64.StdEncoding.EncodeToString(a.lastClientHash), 16)
	var err error
	a.encrypter, err = rc4.NewCipher(key)
	if err != nil {
		return err
	}
	a.decrypter, err = rc4.NewCipher(key)
	return err
}

func udpGetRandLength(lastHash []byte, random *tools.XorShift128Plus) int {
	random.InitFromBin(lastHash)
	return int(random.Next() % 127)
}
