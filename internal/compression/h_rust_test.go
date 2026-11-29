package compression

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"math/rand"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
)

// The Rust codecs must read what the previous Go encoders (klauspost zstd, pierrec lz4,
// compress/flate) wrote, and those Go decoders must read what Rust writes.

func hSamples() [][]byte {
	rng := rand.New(rand.NewSource(11))
	random := make([]byte, 4096)
	rng.Read(random)
	return [][]byte{
		bytes.Repeat([]byte("abcabcabcabcabcabcabcabc"), 16),
		bytes.Repeat([]byte("zstd-roundtrip-"), 128),
		append(bytes.Repeat([]byte{0}, 3000), random[:500]...),
		random,
		[]byte("short"),
	}
}

func TestH_ZSTDInterop(t *testing.T) {
	enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	dec, _ := zstd.NewReader(nil)
	defer dec.Close()
	for i, data := range hSamples() {
		goFrame := enc.EncodeAll(data, nil)
		got, err := decompressZSTD(goFrame)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("sample %d: rust decode of klauspost frame: %v", i, err)
		}
		// Two concatenated frames decode as one stream, as with klauspost.
		got, err = decompressZSTD(append(append([]byte(nil), goFrame...), goFrame...))
		if err != nil || !bytes.Equal(got, append(append([]byte(nil), data...), data...)) {
			t.Fatalf("sample %d: concatenated frames: %v", i, err)
		}
		rsFrame, err := compressZSTD(data)
		if err != nil {
			t.Fatal(err)
		}
		back, err := dec.DecodeAll(rsFrame, nil)
		if err != nil || !bytes.Equal(back, data) {
			t.Fatalf("sample %d: klauspost decode of rust frame: %v", i, err)
		}
	}
	bomb := enc.EncodeAll(make([]byte, maxDecompressedSize+1), nil)
	if _, err := decompressZSTD(bomb); err != ErrDecompressedTooLarge {
		t.Fatalf("bomb: %v", err)
	}
}

func TestH_LZ4Interop(t *testing.T) {
	for i, data := range hSamples() {
		buf := make([]byte, lz4.CompressBlockBound(len(data))+4)
		binary.LittleEndian.PutUint32(buf, uint32(len(data)))
		n, err := lz4.CompressBlock(data, buf[4:], nil)
		if err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			got, ok := TryDecompressPayload(buf[:n+4], TypeLZ4)
			if !ok || !bytes.Equal(got, data) {
				t.Fatalf("sample %d: rust decode of pierrec block", i)
			}
		}
		comp, used := CompressPayload(data, TypeLZ4, 1)
		if used != TypeLZ4 {
			continue
		}
		size := binary.LittleEndian.Uint32(comp)
		out := make([]byte, size)
		m, err := lz4.UncompressBlock(comp[4:], out)
		if err != nil || m != int(size) || !bytes.Equal(out, data) {
			t.Fatalf("sample %d: pierrec decode of rust block: %v", i, err)
		}
	}
}

func TestH_DeflateInterop(t *testing.T) {
	for i, data := range hSamples() {
		var b bytes.Buffer
		w, _ := flate.NewWriter(&b, 1)
		w.Write(data)
		w.Close()
		got, ok := TryDecompressPayload(b.Bytes(), TypeZLIB)
		if !ok || !bytes.Equal(got, data) {
			t.Fatalf("sample %d: rust inflate of compress/flate stream", i)
		}
		if _, ok := TryDecompressPayload(append(b.Bytes(), 0), TypeZLIB); ok {
			t.Fatalf("sample %d: trailing byte accepted", i)
		}
		comp, used := CompressPayload(data, TypeZLIB, 1)
		if used != TypeZLIB {
			continue
		}
		r := flate.NewReader(bytes.NewReader(comp))
		var out bytes.Buffer
		if _, err := out.ReadFrom(r); err != nil || !bytes.Equal(out.Bytes(), data) {
			t.Fatalf("sample %d: compress/flate inflate of rust stream: %v", i, err)
		}
	}
}

func TestH_CompressPayloadKeepsInputWhenOff(t *testing.T) {
	data := []byte("tiny")
	out, used := CompressPayload(data, TypeZSTD, DefaultMinSize)
	if used != TypeOff || &out[0] != &data[0] {
		t.Fatal("uncompressed payload must be returned as is")
	}
	out, ok := TryDecompressPayload(data, TypeOff)
	if !ok || &out[0] != &data[0] {
		t.Fatal("TypeOff payload must be returned as is")
	}
}
