package protocol

import "github.com/xchacha20-poly1305/husi/libcore/v2/plugin/ssr/internal/tools"

func init() {
	register("auth_aes128_md5", newAuthAES128MD5, 9)
}

func newAuthAES128MD5(b *Base) Protocol {
	fn := &authAES128Function{salt: "auth_aes128_md5", hmac: tools.HmacMD5, hashDigest: tools.MD5Sum}
	return &authAES128{
		Base:               b,
		authData:           &authData{},
		authAES128Function: fn,
		userData:           parseUserData(b.Param, b.Key, fn.hashDigest),
	}
}
