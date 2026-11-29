package compression

import (
	"errors"
	"io"

	"masterdnsvpn-go/internal/rustbridge"
)

// ZSTD, LZ4 (with the 4-byte little-endian size prefix of Python's lz4.block) and raw DEFLATE
// run in Rust (libhiddify_rs, crate hiddify-dns-tunnel, module masterdns), with the same 10 MiB
// decompression cap. The type helpers below are small tables and stay in Go.

const (
	TypeOff  = 0
	TypeZSTD = 1
	TypeLZ4  = 2
	TypeZLIB = 3

	DefaultMinSize = 100

	// maxDecompressedSize caps decompressed output to prevent decompression bombs.
	maxDecompressedSize = 10 * 1024 * 1024 // 10 MB
)

var ErrDecompressedTooLarge = errors.New("decompressed payload exceeds safety limit")

const availableTypeMask uint8 = (1 << TypeOff) | (1 << TypeZSTD) | (1 << TypeLZ4) | (1 << TypeZLIB)

var normalizedPackedPairNibble = [16]uint8{
	TypeOff,
	TypeZSTD,
	TypeLZ4,
	TypeZLIB,
	TypeOff,
	TypeOff,
	TypeOff,
	TypeOff,
	TypeOff,
	TypeOff,
	TypeOff,
	TypeOff,
	TypeOff,
	TypeOff,
	TypeOff,
	TypeOff,
}

func NormalizeType(value uint8) uint8 {
	if value <= TypeZLIB {
		return value
	}
	return TypeOff
}

func IsTypeAvailable(value uint8) bool {
	value = NormalizeType(value)
	return availableTypeMask&(1<<value) != 0
}

func NormalizeAvailableType(value uint8) uint8 {
	if value > TypeZLIB || availableTypeMask&(1<<value) == 0 {
		return TypeOff
	}
	return value
}

func PackPair(uploadType uint8, downloadType uint8) uint8 {
	if uploadType > TypeZLIB {
		uploadType = TypeOff
	}
	if downloadType > TypeZLIB {
		downloadType = TypeOff
	}
	return (uploadType << 4) | downloadType
}

func SplitPair(value uint8) (uint8, uint8) {
	return normalizedPackedPairNibble[(value>>4)&0x0F], normalizedPackedPairNibble[value&0x0F]
}

func TypeName(value uint8) string {
	switch NormalizeType(value) {
	case TypeZSTD:
		return "ZSTD"
	case TypeLZ4:
		return "LZ4"
	case TypeZLIB:
		return "ZLIB"
	default:
		return "OFF"
	}
}

// CompressPayload returns data itself when it is not compressed.
func CompressPayload(data []byte, compType uint8, minSize int) ([]byte, uint8) {
	if len(data) == 0 {
		return data, TypeOff
	}
	compType = NormalizeAvailableType(compType)
	if compType == TypeOff {
		return data, TypeOff
	}
	out, used := rustbridge.CompressPayload(data, compType, minSize)
	if used == TypeOff {
		return data, TypeOff
	}
	return out, used
}

// TryDecompressPayload returns data itself when there is nothing to decompress.
func TryDecompressPayload(data []byte, compType uint8) ([]byte, bool) {
	if len(data) == 0 {
		return data, true
	}
	compType = NormalizeAvailableType(compType)
	if compType == TypeOff {
		return data, true
	}
	out, ok := rustbridge.DecompressPayload(data, compType)
	if !ok {
		return nil, false
	}
	if out == nil {
		out = []byte{}
	}
	return out, true
}

func rawErr(code int) error {
	if code == rustbridge.ErrDecompressedTooLarge {
		return ErrDecompressedTooLarge
	}
	return io.ErrUnexpectedEOF
}

func compressZSTD(data []byte) ([]byte, error) {
	out, code := rustbridge.CompressRaw(data, TypeZSTD)
	if code != rustbridge.OK {
		return nil, rawErr(code)
	}
	return out, nil
}

func decompressZSTD(data []byte) ([]byte, error) {
	out, code := rustbridge.DecompressRaw(data, TypeZSTD)
	if code != rustbridge.OK {
		return nil, rawErr(code)
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}
