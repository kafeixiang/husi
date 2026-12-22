package shadowstream

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"
	"fmt"

	"github.com/deatil/go-cryptobin/cipher/camellia"
	"github.com/deatil/go-cryptobin/cipher/hc"
	"github.com/deatil/go-cryptobin/cipher/idea"
	"github.com/deatil/go-cryptobin/cipher/rabbit"
	"github.com/deatil/go-cryptobin/cipher/rc2"
	"github.com/deatil/go-cryptobin/cipher/salsa20"
	"github.com/deatil/go-cryptobin/cipher/seed"
	"github.com/deatil/go-cryptobin/cipher/xsalsa20"
	"github.com/deatil/go-cryptobin/mode"
	"github.com/emmansun/gmsm/zuc"
	"golang.org/x/crypto/blowfish" //nolint:staticcheck
	"golang.org/x/crypto/cast5"    //nolint:staticcheck
)

type cfb8Stream struct{ cipher.Block }

func (b *cfb8Stream) IVSize() int                       { return b.BlockSize() }
func (b *cfb8Stream) Encrypter(iv []byte) cipher.Stream { return mode.NewCFB8Encrypter(b.Block, iv) }
func (b *cfb8Stream) Decrypter(iv []byte) cipher.Stream { return mode.NewCFB8Decrypter(b.Block, iv) }

type ofbStream struct{ cipher.Block }

func (b *ofbStream) IVSize() int { return b.BlockSize() }

//nolint:staticcheck
func (b *ofbStream) Encrypter(iv []byte) cipher.Stream { return cipher.NewOFB(b.Block, iv) }
func (b *ofbStream) Decrypter(iv []byte) cipher.Stream { return b.Encrypter(iv) }

type streamFactoryCipher struct {
	ivLen   int
	key     []byte
	factory func(key, iv []byte) (cipher.Stream, error)
}

func (c *streamFactoryCipher) IVSize() int { return c.ivLen }

func (c *streamFactoryCipher) Encrypter(iv []byte) cipher.Stream {
	s, err := c.factory(c.key, iv)
	if err != nil {
		panic(err)
	}
	return s
}

func (c *streamFactoryCipher) Decrypter(iv []byte) cipher.Stream {
	return c.Encrypter(iv)
}

func newBlockCipher(key []byte, newBlock func([]byte) (cipher.Block, error), wrap func(cipher.Block) Cipher) (Cipher, error) {
	blk, err := newBlock(key)
	if err != nil {
		return nil, err
	}
	return wrap(blk), nil
}

func wrapCFB(b cipher.Block) Cipher  { return &cfbStream{b} }
func wrapCFB8(b cipher.Block) Cipher { return &cfb8Stream{b} }
func wrapOFB(b cipher.Block) Cipher  { return &ofbStream{b} }

func NewExtraCipher(name string, key []byte) (Cipher, error) {
	switch name {
	case "AES-128-CFB8", "AES-192-CFB8", "AES-256-CFB8":
		return newBlockCipher(key, aes.NewCipher, wrapCFB8)
	case "AES-128-OFB", "AES-192-OFB", "AES-256-OFB":
		return newBlockCipher(key, aes.NewCipher, wrapOFB)

	case "CAMELLIA-128-CFB", "CAMELLIA-192-CFB", "CAMELLIA-256-CFB":
		return newBlockCipher(key, camellia.NewCipher, wrapCFB)
	case "CAMELLIA-128-CFB8", "CAMELLIA-192-CFB8", "CAMELLIA-256-CFB8":
		return newBlockCipher(key, camellia.NewCipher, wrapCFB8)

	case "RC4-MD5-6":
		return &rc4Md5Cipher{key: key, ivLen: 6}, nil
	case "RC4":
		return &streamFactoryCipher{ivLen: 0, key: key, factory: rc4Factory}, nil

	case "BF-CFB":
		return newBlockCipher(key, func(k []byte) (cipher.Block, error) { return blowfish.NewCipher(k) }, wrapCFB)
	case "CAST5-CFB":
		return newBlockCipher(key, func(k []byte) (cipher.Block, error) { return cast5.NewCipher(k) }, wrapCFB)
	case "DES-CFB":
		return newBlockCipher(key, des.NewCipher, wrapCFB)
	case "IDEA-CFB":
		return newBlockCipher(key, idea.NewCipher, wrapCFB)
	case "RC2-CFB":
		return newBlockCipher(key, func(k []byte) (cipher.Block, error) { return rc2.NewCipher(k, 16) }, wrapCFB)
	case "SEED-CFB":
		return newBlockCipher(key, seed.NewCipher, wrapCFB)

	case "XSALSA20":
		return &streamFactoryCipher{ivLen: 24, key: key, factory: xsalsa20Factory}, nil
	case "SALSA20":
		return &streamFactoryCipher{ivLen: 8, key: key, factory: salsa20Factory}, nil
	case "RABBIT":
		return &streamFactoryCipher{ivLen: 8, key: key, factory: rabbitFactory}, nil
	case "HC128":
		return &streamFactoryCipher{ivLen: 16, key: key, factory: hc128Factory}, nil
	case "ZUC128":
		return &streamFactoryCipher{ivLen: 16, key: key, factory: zuc128Factory}, nil
	}
	return nil, fmt.Errorf("unsupported cipher: %s", name)
}

func rc4Factory(key, _ []byte) (cipher.Stream, error) {
	return rc4.NewCipher(key)
}

func xsalsa20Factory(key, iv []byte) (cipher.Stream, error) {
	return xsalsa20.NewCipher(key, iv)
}

func salsa20Factory(key, iv []byte) (cipher.Stream, error) {
	return salsa20.NewCipher(key, iv)
}

func rabbitFactory(key, iv []byte) (cipher.Stream, error) {
	return rabbit.NewCipher(key, iv)
}

func hc128Factory(key, iv []byte) (cipher.Stream, error) {
	return hc.NewCipher(key, iv)
}

func zuc128Factory(key, iv []byte) (cipher.Stream, error) {
	return zuc.NewCipher(key, iv)
}
