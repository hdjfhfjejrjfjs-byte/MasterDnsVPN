package basecodec

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
)

// The Rust decoders must match encoding/base32 and encoding/base64, which the Go code used,
// on valid and invalid input alike (results, error type and CorruptInputError offset).

var hBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func hRandomText(rng *rand.Rand, alphabet string) []byte {
	b := make([]byte, rng.Intn(40))
	for i := range b {
		switch rng.Intn(20) {
		case 0:
			b[i] = byte(rng.Intn(256))
		case 1:
			b[i] = "\r\n=\xff"[rng.Intn(4)]
		default:
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
	}
	return b
}

func TestH_Base32MatchesStdlib(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	alphabet := "abcdefghijklmnopqrstuvwxyz234567ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	for i := 0; i < 30000; i++ {
		in := hRandomText(rng, alphabet)
		got, err := DecodeLowerBase32(in)
		var want []byte
		var werr error
		if len(in) == 0 {
			want = []byte{}
		} else {
			norm := []byte(strings.Map(func(r rune) rune {
				if r >= 'A' && r <= 'Z' {
					return r + 'a' - 'A'
				}
				return r
			}, string(in)))
			if len(norm) != len(in) { // strings.Map rewrites invalid UTF-8; lower bytes directly
				norm = bytes.Clone(in)
				for j, c := range norm {
					if c >= 'A' && c <= 'Z' {
						norm[j] = c + 'a' - 'A'
					}
				}
			}
			out := make([]byte, hBase32.DecodedLen(len(norm)))
			n, e := hBase32.Decode(out, norm)
			if e != nil {
				werr = e
			} else {
				want = out[:n]
			}
		}
		if (err == nil) != (werr == nil) || (err != nil && err.Error() != werr.Error()) || !bytes.Equal(got, want) {
			t.Fatalf("%q: got %x %v, want %x %v", in, got, err, want, werr)
		}
	}
	for _, d := range [][]byte{{}, {0}, {0xff}, []byte("MasterDnsVPN-123")} {
		if enc := EncodeLowerBase32(d); enc != hBase32.EncodeToString(d) {
			t.Fatalf("encode %x: %q", d, enc)
		}
	}
}

func TestH_RawBase64MatchesStdlib(t *testing.T) {
	rng := rand.New(rand.NewSource(6))
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := 0; i < 30000; i++ {
		in := hRandomText(rng, alphabet)
		got, err := DecodeRawBase64(in)
		want, werr := []byte{}, error(nil)
		if len(in) > 0 {
			out := make([]byte, base64.RawStdEncoding.DecodedLen(len(in)))
			n, e := base64.RawStdEncoding.Decode(out, in)
			if e != nil {
				want, werr = nil, e
			} else {
				want = out[:n]
			}
		}
		if (err == nil) != (werr == nil) || (err != nil && err.Error() != werr.Error()) || !bytes.Equal(got, want) {
			t.Fatalf("%q: got %x %v, want %x %v", in, got, err, want, werr)
		}
		if enc := EncodeRawBase64(want); len(want) > 0 && string(enc) != base64.RawStdEncoding.EncodeToString(want) {
			t.Fatalf("encode %x: %q", want, enc)
		}
	}
}

func TestH_LowerBase36Vectors(t *testing.T) {
	cases := []struct{ in, enc string }{
		{"", ""},
		{"\x00", "00"},
		{"\xff", "73"},
		{"\x00\x00\x01", "00001"},
		{"\xff\xff\xff\xff\xff\xff\xff", "jpia9pm8jr3"},
	}
	for _, c := range cases {
		if got := EncodeLowerBase36([]byte(c.in)); got != c.enc {
			t.Fatalf("%x: %q want %q", c.in, got, c.enc)
		}
		dec, err := DecodeLowerBase36String(strings.ToUpper(c.enc))
		if err != nil || !bytes.Equal(dec, []byte(c.in)) {
			t.Fatalf("decode %q: %x %v", c.enc, dec, err)
		}
	}
	// Non-canonical blocks keep the low bytes, as the Go uint64 arithmetic did.
	if dec, err := DecodeLowerBase36([]byte("zz")); err != nil || !bytes.Equal(dec, []byte{0x0f}) {
		t.Fatalf("zz: %x %v", dec, err)
	}
	if _, err := DecodeLowerBase36([]byte("a")); err != ErrInvalidLowerBase36 {
		t.Fatalf("length 1: %v", err)
	}
}
