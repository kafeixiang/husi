package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/binary"
	randv2 "math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xchacha20-poly1305/husi/libcore/v2/plugin/ssr/internal/core"
)

type Base struct {
	Key      []byte
	Overhead int
	Param    string
}

type userData struct {
	userKey []byte
	userID  [4]byte
}

func parseUserData(param string, fallbackKey []byte, keyTransform func([]byte) []byte) *userData {
	u := &userData{}
	if idStr, pass, ok := strings.Cut(param, ":"); ok {
		if userID, err := strconv.ParseUint(idStr, 10, 32); err == nil {
			binary.LittleEndian.PutUint32(u.userID[:], uint32(userID))
			if keyTransform != nil {
				u.userKey = keyTransform([]byte(pass))
			} else {
				u.userKey = []byte(pass)
			}
		}
	}
	if len(u.userKey) == 0 {
		u.userKey = fallbackKey
		_, _ = crand.Read(u.userID[:])
	}
	return u
}

type authData struct {
	clientID     [4]byte
	connectionID uint32
	mutex        sync.Mutex
}

func (a *authData) next() *authData {
	r := &authData{}
	a.mutex.Lock()
	defer a.mutex.Unlock()
	if a.connectionID > 0xff000000 || a.connectionID == 0 {
		_, _ = crand.Read(a.clientID[:])
		a.connectionID = randv2.Uint32() & 0xffffff
	}
	a.connectionID++
	copy(r.clientID[:], a.clientID[:])
	r.connectionID = a.connectionID
	return r
}

func (a *authData) putAuthData(buf *bytes.Buffer) {
	_ = binary.Write(buf, binary.LittleEndian, uint32(time.Now().Unix()))
	buf.Write(a.clientID[:])
	_ = binary.Write(buf, binary.LittleEndian, a.connectionID)
}

func (a *authData) putEncryptedData(b *bytes.Buffer, userKey []byte, paddings [2]int, salt string) error {
	var encrypt [16]byte
	binary.LittleEndian.PutUint32(encrypt[:], uint32(time.Now().Unix()))
	copy(encrypt[4:], a.clientID[:])
	binary.LittleEndian.PutUint32(encrypt[8:], a.connectionID)
	binary.LittleEndian.PutUint16(encrypt[12:], uint16(paddings[0]))
	binary.LittleEndian.PutUint16(encrypt[14:], uint16(paddings[1]))

	cipherKey := core.Kdf(base64.StdEncoding.EncodeToString(userKey)+salt, 16)
	block, err := aes.NewCipher(cipherKey)
	if err != nil {
		return err
	}
	var zeroIV [16]byte
	cipher.NewCBCEncrypter(block, zeroIV[:]).CryptBlocks(encrypt[:], encrypt[:])

	b.Write(encrypt[:])
	return nil
}
