package shadowstream

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"strconv"
)

type Cipher interface {
	IVSize() int
	Encrypter(iv []byte) cipher.Stream
	Decrypter(iv []byte) cipher.Stream
}

type KeySizeError int

func (e KeySizeError) Error() string {
	return "key size error: need " + strconv.Itoa(int(e)) + " bytes"
}

type ctrStream struct{ cipher.Block }

func (b *ctrStream) IVSize() int                       { return b.BlockSize() }
func (b *ctrStream) Decrypter(iv []byte) cipher.Stream { return b.Encrypter(iv) }
func (b *ctrStream) Encrypter(iv []byte) cipher.Stream { return cipher.NewCTR(b.Block, iv) }

func AESCTR(key []byte) (Cipher, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &ctrStream{blk}, nil
}

type cfbStream struct{ cipher.Block }

func (b *cfbStream) IVSize() int { return b.BlockSize() }

//nolint:staticcheck
func (b *cfbStream) Decrypter(iv []byte) cipher.Stream { return cipher.NewCFBDecrypter(b.Block, iv) }

//nolint:staticcheck
func (b *cfbStream) Encrypter(iv []byte) cipher.Stream { return cipher.NewCFBEncrypter(b.Block, iv) }

func AESCFB(key []byte) (Cipher, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &cfbStream{blk}, nil
}

type rc4Md5Cipher struct {
	key   []byte
	ivLen int
}

func (c *rc4Md5Cipher) IVSize() int {
	return c.ivLen
}

func (c *rc4Md5Cipher) Encrypter(iv []byte) cipher.Stream {
	h := md5.New()
	h.Write(c.key)
	h.Write(iv)
	s, _ := rc4.NewCipher(h.Sum(nil))
	return s
}

func (c *rc4Md5Cipher) Decrypter(iv []byte) cipher.Stream {
	return c.Encrypter(iv)
}

func RC4MD5(key []byte) (Cipher, error) {
	return &rc4Md5Cipher{key: key, ivLen: 16}, nil
}
