// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package security

import (
	"errors"

	baseCodec "masterdnsvpn-go/internal/basecodec"
	"masterdnsvpn-go/internal/config"
	"masterdnsvpn-go/internal/rustbridge"
)

// The codecs (none, XOR, ChaCha20, AES-128/192/256-GCM) and their key derivation run in Rust
// (libhiddify_rs, crate hiddify-dns-tunnel, module masterdns). Results keep the Go code's nil
// and empty slices: methods 0 and 1 give nil for empty input, 2 to 5 give an empty slice from
// Encrypt and nil from Decrypt.

var (
	ErrInvalidCodecMethod = errors.New("invalid encryption method")
	ErrInvalidCiphertext  = errors.New("invalid ciphertext")
)

type Codec struct {
	method int
	rs     *rustbridge.Codec
}

func codecErr(code int) error {
	rustbridge.PanicIfCounterOverflow(code)
	switch code {
	case rustbridge.ErrInvalidCodecMethod:
		return ErrInvalidCodecMethod
	case rustbridge.ErrInvalidLowerBase36:
		return baseCodec.ErrInvalidLowerBase36
	default:
		return ErrInvalidCiphertext
	}
}

func NewCodecFromConfig(cfg config.ServerConfig, rawKey string) (*Codec, error) {
	return NewCodec(cfg.DataEncryptionMethod, rawKey)
}

func NewCodec(method int, rawKey string) (*Codec, error) {
	if method < 0 || method > 5 {
		return nil, ErrInvalidCodecMethod
	}
	rs, code := rustbridge.NewCodec(method, rawKey)
	if code != rustbridge.OK {
		return nil, codecErr(code)
	}
	return &Codec{method: method, rs: rs}, nil
}

func (c *Codec) encrypt(data []byte) ([]byte, error) {
	if len(data) == 0 {
		if c.method <= 1 {
			return nil, nil
		}
		return []byte{}, nil
	}
	out, code := c.rs.Encrypt(data)
	if code != rustbridge.OK {
		return nil, codecErr(code)
	}
	return out, nil
}

func (c *Codec) decrypt(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	out, code := c.rs.Decrypt(data)
	if code != rustbridge.OK {
		return nil, codecErr(code)
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}

func (c *Codec) Encrypt(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	return c.encrypt(data)
}

func (c *Codec) Decrypt(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	return c.decrypt(data)
}

func (c *Codec) Method() int {
	if c == nil {
		return 0
	}
	return c.method
}

func (c *Codec) EncryptAndEncode(data []byte) (string, error) {
	if c == nil {
		return "", ErrInvalidCodecMethod
	}
	if c.method == 0 {
		return baseCodec.Encode(data), nil
	}
	encrypted, err := c.encrypt(data)
	if err != nil {
		return "", err
	}
	return baseCodec.Encode(encrypted), nil
}

func (c *Codec) EncryptAndEncodeBytes(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	if c.method == 0 {
		return baseCodec.EncodeToBytes(data), nil
	}
	encrypted, err := c.encrypt(data)
	if err != nil {
		return nil, err
	}
	return baseCodec.EncodeToBytes(encrypted), nil
}

func (c *Codec) DecodeAndDecrypt(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	decoded, err := baseCodec.Decode(data)
	if err != nil {
		return nil, err
	}
	if c.method == 0 {
		return decoded, nil
	}
	return c.decrypt(decoded)
}

func (c *Codec) DecodeStringAndDecrypt(data string) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	decoded, err := baseCodec.DecodeString(data)
	if err != nil {
		return nil, err
	}
	if c.method == 0 {
		return decoded, nil
	}
	return c.decrypt(decoded)
}
