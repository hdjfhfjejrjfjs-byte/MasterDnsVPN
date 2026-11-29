// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package basecodec

import (
	"encoding/base32"
	"encoding/base64"
	"errors"
	"strings"

	"masterdnsvpn-go/internal/rustbridge"
)

// LowerBase36, LowerBase32 and RawBase64 run in Rust (libhiddify_rs, crate hiddify-dns-tunnel,
// module masterdns), with the error values and the nil/empty results of the Go code they replace.

var ErrInvalidLowerBase36 = errors.New("invalid lower base36 data")

// codeErr maps a Rust status; lower base36 decoding has one failure, ErrInvalidLowerBase36.
func codeErr(int) error {
	return ErrInvalidLowerBase36
}

// --- LowerBase36 ---

func EncodedLenLowerBase36(n int) int {
	if n <= 0 {
		return 0
	}
	return rustbridge.EncodedLenLowerBase36(n)
}

func EncodeLowerBase36To(dst []byte, data []byte) int {
	if len(data) == 0 {
		return 0
	}
	out := rustbridge.EncodeLowerBase36(data)
	return copy(dst[:len(out)], out)
}

func EncodeLowerBase36Bytes(data []byte) []byte {
	out := rustbridge.EncodeLowerBase36(data)
	if out == nil {
		return []byte{}
	}
	return out
}

func EncodeLowerBase36(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	return string(rustbridge.EncodeLowerBase36(data))
}

func DecodeLowerBase36(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return []byte{}, nil
	}
	out, code := rustbridge.DecodeLowerBase36(data)
	if code != rustbridge.OK {
		return nil, codeErr(code)
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}

func DecodeLowerBase36String(data string) ([]byte, error) {
	if len(data) == 0 {
		return []byte{}, nil
	}
	out, code := rustbridge.DecodeLowerBase36String(data)
	if code != rustbridge.OK {
		return nil, codeErr(code)
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}

// --- LowerBase32 ---

func EncodedLenLowerBase32(n int) int {
	if n <= 0 {
		return 0
	}
	return rustbridge.EncodedLenLowerBase32(n)
}

func EncodeLowerBase32To(dst []byte, data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := rustbridge.EncodedLenLowerBase32(len(data))
	copy(dst[:n], rustbridge.EncodeLowerBase32(data))
	return n
}

func EncodeLowerBase32Bytes(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	return rustbridge.EncodeLowerBase32(data)
}

func EncodeLowerBase32(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	return string(rustbridge.EncodeLowerBase32(data))
}

func DecodeLowerBase32(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return []byte{}, nil
	}
	out, code, offset := rustbridge.DecodeLowerBase32(data)
	if code != rustbridge.OK {
		return nil, base32.CorruptInputError(offset)
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}

func DecodeLowerBase32String(data string) ([]byte, error) {
	if data == "" {
		return []byte{}, nil
	}
	return DecodeLowerBase32([]byte(strings.ToLower(data)))
}

// --- RawBase64 ---

func EncodeRawBase64(data []byte) []byte {
	if len(data) == 0 {
		return []byte{}
	}
	return rustbridge.EncodeRawBase64(data)
}

func EncodedRawBase64Len(n int) int {
	return rustbridge.EncodedRawBase64Len(n)
}

func EncodeRawBase64To(dst []byte, data []byte) []byte {
	if len(data) == 0 {
		return dst
	}
	return append(dst, rustbridge.EncodeRawBase64(data)...)
}

func EncodeRawBase64Into(dst []byte, data []byte) {
	if len(data) == 0 {
		return
	}
	out := rustbridge.EncodeRawBase64(data)
	copy(dst[:len(out)], out)
}

func DecodeRawBase64(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return []byte{}, nil
	}
	out, code, offset := rustbridge.DecodeRawBase64(data)
	if code != rustbridge.OK {
		return nil, base64.CorruptInputError(offset)
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}
