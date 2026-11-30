// Package rustbridge is the one cgo boundary between MasterDnsVPN and libhiddify_rs (crate
// hiddify-dns-tunnel, module masterdns). basecodec, security, compression, vpnproto and
// dnsparser call it and map its status codes back to their own error values.
package rustbridge

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"runtime"
	"unsafe"
)

// Status codes returned by the Rust side (MdError).
const (
	OK                          = 0
	ErrInvalidLowerBase36       = 1
	ErrInvalidLowerBase32       = 2
	ErrInvalidRawBase64         = 3
	ErrInvalidCodecMethod       = 4
	ErrInvalidCiphertext        = 5
	ErrDecompressedTooLarge     = 6
	ErrCompressionFailed        = 7
	ErrVpnPacketTooShort        = 8
	ErrVpnInvalidPacketType     = 9
	ErrVpnInvalidHeaderCheck    = 10
	ErrVpnInvalidEncodedData    = 11
	ErrVpnCodecUnavailable      = 12
	ErrVpnInvalidCompressed     = 13
	ErrDnsPacketTooShort        = 14
	ErrDnsInvalidName           = 15
	ErrDnsInvalidQuestion       = 16
	ErrDnsInvalidAnswer         = 17
	ErrDnsNotDnsMessage         = 18
	ErrDnsNotDnsRequest         = 19
	ErrDnsTXTAnswerMissing      = 20
	ErrDnsTXTAnswerMalformed    = 21
	ErrDnsTXTAnswerTooLarge     = 22
	ErrChaChaCounterOverflow    = 23
	chachaCounterOverflowReason = "chacha20: counter overflow"
)

// PanicIfCounterOverflow re-raises the panic x/crypto/chacha20 raised in the Go implementation.
func PanicIfCounterOverflow(code int) {
	if code == ErrChaChaCounterOverflow {
		panic(chachaCounterOverflowReason)
	}
}

func takeBytes(buf C.HiddifyBuf) []byte {
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(buf)
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func bp(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func sp(s string) (*C.uint8_t, C.size_t) {
	if len(s) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s))), C.size_t(len(s))
}

func b2u(v bool) C.uint8_t {
	if v {
		return 1
	}
	return 0
}

// --- basecodec ---

func EncodedLenLowerBase36(n int) int { return int(C.hiddify_md_b36_enc_len(C.size_t(n))) }

func EncodeLowerBase36(data []byte) []byte {
	p, l := bp(data)
	var o C.HiddifyBuf
	C.hiddify_md_b36_encode(p, l, &o)
	return takeBytes(o)
}

func DecodeLowerBase36(data []byte) ([]byte, int) {
	p, l := bp(data)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_b36_decode(p, l, &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func DecodeLowerBase36String(data string) ([]byte, int) {
	p, l := sp(data)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_b36_decode(p, l, &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func EncodedLenLowerBase32(n int) int { return int(C.hiddify_md_b32_enc_len(C.size_t(n))) }

func EncodeLowerBase32(data []byte) []byte {
	p, l := bp(data)
	var o C.HiddifyBuf
	C.hiddify_md_b32_encode(p, l, &o)
	return takeBytes(o)
}

// DecodeLowerBase32 returns the CorruptInputError offset on failure.
func DecodeLowerBase32(data []byte) ([]byte, int, int) {
	p, l := bp(data)
	var o C.HiddifyBuf
	var off C.size_t
	if rc := C.hiddify_md_b32_decode(p, l, &o, &off); rc != 0 {
		return nil, int(rc), int(off)
	}
	return takeBytes(o), OK, 0
}

func EncodedRawBase64Len(n int) int { return int(C.hiddify_md_b64_enc_len(C.size_t(n))) }

func EncodeRawBase64(data []byte) []byte {
	p, l := bp(data)
	var o C.HiddifyBuf
	C.hiddify_md_b64_encode(p, l, &o)
	return takeBytes(o)
}

// DecodeRawBase64 returns the CorruptInputError offset on failure.
func DecodeRawBase64(data []byte) ([]byte, int, int) {
	p, l := bp(data)
	var o C.HiddifyBuf
	var off C.size_t
	if rc := C.hiddify_md_b64_decode(p, l, &o, &off); rc != 0 {
		return nil, int(rc), int(off)
	}
	return takeBytes(o), OK, 0
}

// --- security ---

// Codec owns a Rust security codec; it is freed when unreachable.
type Codec struct {
	handle C.uintptr_t
}

func NewCodec(method int, rawKey string) (*Codec, int) {
	p, l := sp(rawKey)
	var h C.uintptr_t
	if rc := C.hiddify_md_codec_new(C.int32_t(method), p, l, &h); rc != 0 {
		return nil, int(rc)
	}
	c := &Codec{handle: h}
	runtime.AddCleanup(c, func(h C.uintptr_t) { C.hiddify_md_codec_free(h) }, h)
	return c, OK
}

func (c *Codec) Encrypt(data []byte) ([]byte, int) {
	p, l := bp(data)
	var o C.HiddifyBuf
	rc := C.hiddify_md_codec_encrypt(c.handle, p, l, &o)
	runtime.KeepAlive(c)
	if rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func (c *Codec) Decrypt(data []byte) ([]byte, int) {
	p, l := bp(data)
	var o C.HiddifyBuf
	var isNil C.uint8_t
	rc := C.hiddify_md_codec_decrypt(c.handle, p, l, &isNil, &o)
	runtime.KeepAlive(c)
	if rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

// --- compression ---

func CompressPayload(data []byte, compType uint8, minSize int) ([]byte, uint8) {
	p, l := bp(data)
	var o C.HiddifyBuf
	var used C.uint8_t
	C.hiddify_md_compress_payload(p, l, C.uint8_t(compType), C.ptrdiff_t(minSize), &used, &o)
	return takeBytes(o), uint8(used)
}

func DecompressPayload(data []byte, compType uint8) ([]byte, bool) {
	p, l := bp(data)
	var o C.HiddifyBuf
	var ok C.uint8_t
	C.hiddify_md_decompress_payload(p, l, C.uint8_t(compType), &ok, &o)
	return takeBytes(o), ok != 0
}

func CompressRaw(data []byte, compType uint8) ([]byte, int) {
	p, l := bp(data)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_compress_raw(p, l, C.uint8_t(compType), &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func DecompressRaw(data []byte, compType uint8) ([]byte, int) {
	p, l := bp(data)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_decompress_raw(p, l, C.uint8_t(compType), &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

// --- vpnproto ---

// Packet flag bits as the Rust table returns them.
const (
	FlagValid       = 1 << 0
	FlagStream      = 1 << 1
	FlagSequence    = 1 << 2
	FlagFragment    = 1 << 3
	FlagCompression = 1 << 4
)

func VpnFlags(packetType uint8) uint8 { return uint8(C.hiddify_md_vpn_flags(C.uint8_t(packetType))) }

func VpnHeaderSize(packetType uint8) int {
	return int(C.hiddify_md_vpn_header_size(C.uint8_t(packetType)))
}

func VpnCheckByte(header []byte) byte {
	p, l := bp(header)
	return byte(C.hiddify_md_vpn_check_byte(p, l))
}

func VpnIsPackable(packetType uint8, payloadLen int) bool {
	return C.hiddify_md_vpn_is_packable(C.uint8_t(packetType), C.size_t(payloadLen)) != 0
}

type VpnHeader struct {
	SessionID          uint8
	PacketType         uint8
	SessionCookie      uint8
	HasStreamID        bool
	StreamID           uint16
	HasSequenceNum     bool
	SequenceNum        uint16
	HasFragmentInfo    bool
	FragmentID         uint8
	TotalFragments     uint8
	HasCompressionType bool
	CompressionType    uint8
	HeaderLength       int
	Payload            []byte
}

func vpnHeaderFrom(p *C.CMdVpnPacket) VpnHeader {
	return VpnHeader{
		SessionID:          uint8(p.session_id),
		PacketType:         uint8(p.packet_type),
		SessionCookie:      uint8(p.session_cookie),
		HasStreamID:        p.has_stream_id != 0,
		StreamID:           uint16(p.stream_id),
		HasSequenceNum:     p.has_sequence_num != 0,
		SequenceNum:        uint16(p.sequence_num),
		HasFragmentInfo:    p.has_fragment_info != 0,
		FragmentID:         uint8(p.fragment_id),
		TotalFragments:     uint8(p.total_fragments),
		HasCompressionType: p.has_compression_type != 0,
		CompressionType:    uint8(p.compression_type),
		HeaderLength:       int(p.header_length),
		Payload:            takeBytes(p.payload),
	}
}

// VpnParseHeader parses the header at data[offset:]; the caller slices the payload.
func VpnParseHeader(data []byte, offset int) (VpnHeader, int) {
	p, l := bp(data)
	var out C.CMdVpnPacket
	if rc := C.hiddify_md_vpn_parse(p, l, C.size_t(offset), 0, &out); rc != 0 {
		return VpnHeader{}, int(rc)
	}
	return vpnHeaderFrom(&out), OK
}

type VpnBuildArgs struct {
	SessionID       uint8
	PacketType      uint8
	SessionCookie   uint8
	StreamID        uint16
	SequenceNum     uint16
	FragmentID      uint8
	TotalFragments  uint8
	CompressionType uint8
}

func VpnBuildRaw(a VpnBuildArgs, payload []byte) ([]byte, int) {
	args := C.CMdVpnBuildArgs{
		session_id:       C.uint8_t(a.SessionID),
		packet_type:      C.uint8_t(a.PacketType),
		session_cookie:   C.uint8_t(a.SessionCookie),
		stream_id:        C.uint16_t(a.StreamID),
		sequence_num:     C.uint16_t(a.SequenceNum),
		fragment_id:      C.uint8_t(a.FragmentID),
		total_fragments:  C.uint8_t(a.TotalFragments),
		compression_type: C.uint8_t(a.CompressionType),
	}
	p, l := bp(payload)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_vpn_build(args, p, l, 0, 0, &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

// --- dnsparser ---

type DNSHeader struct {
	ID, Flags                          uint16
	QR, OpCode, AA, TC, RD, RA, Z, RC  uint8
	QDCount, ANCount, NSCount, ARCount uint16
}

type DNSQuestion struct {
	Name        string
	Type, Class uint16
}

type DNSRecord struct {
	Name        string
	Type, Class uint16
	TTL         uint32
	RDLen       uint16
	RDataOffset int
	RDataLen    int
}

type reader struct {
	b []byte
}

func (r *reader) take(n int) []byte {
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}
func (r *reader) u8() uint8   { return r.take(1)[0] }
func (r *reader) u16() uint16 { return binary.NativeEndian.Uint16(r.take(2)) }
func (r *reader) u32() uint32 { return binary.NativeEndian.Uint32(r.take(4)) }
func (r *reader) str() string { return string(r.take(int(r.u32()))) }

func (r *reader) header() DNSHeader {
	var h DNSHeader
	h.ID = r.u16()
	h.Flags = r.u16()
	h.QR, h.OpCode, h.AA, h.TC, h.RD, h.RA, h.Z, h.RC = r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8()
	h.QDCount, h.ANCount, h.NSCount, h.ARCount = r.u16(), r.u16(), r.u16(), r.u16()
	return h
}

func (r *reader) questions() []DNSQuestion {
	n := int(r.u32())
	if n == 0 {
		return nil
	}
	out := make([]DNSQuestion, n)
	for i := range out {
		out[i].Name = r.str()
		out[i].Type = r.u16()
		out[i].Class = r.u16()
	}
	return out
}

func (r *reader) records() []DNSRecord {
	n := int(r.u32())
	if n == 0 {
		return nil
	}
	out := make([]DNSRecord, n)
	for i := range out {
		out[i].Name = r.str()
		out[i].Type = r.u16()
		out[i].Class = r.u16()
		out[i].TTL = r.u32()
		out[i].RDLen = r.u16()
		out[i].RDataOffset = int(r.u32())
		out[i].RDataLen = int(r.u32())
	}
	return out
}

// DNSParseLite mode: 0 = any packet, 1 = request, 2 = complete datagram.
func DNSParseLite(data []byte, mode uint8) (DNSHeader, []DNSQuestion, int, int) {
	p, l := bp(data)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_dns_parse_lite(p, l, C.uint8_t(mode), &o); rc != 0 {
		return DNSHeader{}, nil, 0, int(rc)
	}
	r := reader{b: takeBytes(o)}
	h := r.header()
	qEnd := int(r.u32())
	return h, r.questions(), qEnd, OK
}

func DNSParseFull(data []byte) (DNSHeader, []DNSQuestion, [3][]DNSRecord, int) {
	p, l := bp(data)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_dns_parse_full(p, l, &o); rc != 0 {
		return DNSHeader{}, nil, [3][]DNSRecord{}, int(rc)
	}
	r := reader{b: takeBytes(o)}
	h := r.header()
	q := r.questions()
	return h, q, [3][]DNSRecord{r.records(), r.records(), r.records()}, OK
}

func DNSBuildRCodeResponse(request []byte, rcode uint8) ([]byte, int) {
	p, l := bp(request)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_dns_build_rcode_resp(p, l, C.uint8_t(rcode), &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func DNSBuildLiteResponse(request []byte, h DNSHeader, questionEnd int, rcode uint8, authoritative bool) ([]byte, int) {
	p, l := bp(request)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_dns_build_lite_resp(p, l, C.uint16_t(h.ID), C.uint16_t(h.Flags), C.uint8_t(h.QR), C.uint8_t(h.OpCode),
		C.uint16_t(h.QDCount), C.uint16_t(h.ANCount), C.uint16_t(h.NSCount), C.uint16_t(h.ARCount),
		C.ptrdiff_t(questionEnd), C.uint8_t(rcode), b2u(authoritative), &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func DNSEncodeName(name string) ([]byte, int) {
	p, l := sp(name)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_dns_encode_name(p, l, &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func DNSFirstQuestionName(packet []byte) ([]byte, string, bool) {
	p, l := bp(packet)
	var raw, parsed C.HiddifyBuf
	if C.hiddify_md_dns_first_question_name(p, l, &raw, &parsed) == 0 {
		return nil, "", false
	}
	return takeBytes(raw), string(takeBytes(parsed)), true
}

func DNSMaxEncodedQNameChars(domain string) int {
	p, l := sp(domain)
	return int(C.hiddify_md_dns_max_qname_chars(p, l))
}

func DNSBuildTXTQuestion(name string, qType, ednsUDPSize uint16) ([]byte, int) {
	p, l := sp(name)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_dns_build_txt_question(p, l, C.uint16_t(qType), C.uint16_t(ednsUDPSize), &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func DNSBuildTunnelQuestionPrepared(normalizedDomain string, domainQname, encodedFrame []byte, qType, ednsUDPSize uint16) ([]byte, int) {
	np, nl := sp(normalizedDomain)
	qp, ql := bp(domainQname)
	fp, fl := bp(encodedFrame)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_dns_build_tunnel_question_prepared(np, nl, qp, ql, fp, fl, C.uint16_t(qType), C.uint16_t(ednsUDPSize), &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func packSlices(items [][]byte) []byte {
	size := 4
	for _, it := range items {
		size += 4 + len(it)
	}
	out := make([]byte, 0, size)
	out = binary.NativeEndian.AppendUint32(out, uint32(len(items)))
	for _, it := range items {
		out = binary.NativeEndian.AppendUint32(out, uint32(len(it)))
		out = append(out, it...)
	}
	return out
}

func unpackSlices(raw []byte) [][]byte {
	if len(raw) < 4 {
		return nil
	}
	n := int(binary.NativeEndian.Uint32(raw))
	raw = raw[4:]
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		size := int(binary.NativeEndian.Uint32(raw))
		out = append(out, append([]byte(nil), raw[4:4+size]...))
		raw = raw[4+size:]
	}
	return out
}

func DNSBuildTXTResponse(questionPacket, nameBytes []byte, payloads [][]byte) ([]byte, int) {
	qp, ql := bp(questionPacket)
	np, nl := bp(nameBytes)
	packed := packSlices(payloads)
	pp, pl := bp(packed)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_dns_build_txt_response(qp, ql, np, nl, pp, pl, &o); rc != 0 {
		return nil, int(rc)
	}
	return takeBytes(o), OK
}

func DNSBuildTXTAnswerChunks(rawFrame []byte, baseEncode bool) ([][]byte, int) {
	p, l := bp(rawFrame)
	var o C.HiddifyBuf
	if rc := C.hiddify_md_dns_build_txt_chunks(p, l, b2u(baseEncode), &o); rc != 0 {
		return nil, int(rc)
	}
	return unpackSlices(takeBytes(o)), OK
}

// DNSExtractVPNResponse returns the CorruptInputError offset when base64 decoding failed.
func DNSExtractVPNResponse(packet []byte, baseEncoded bool) (VpnHeader, int, int) {
	p, l := bp(packet)
	var out C.CMdVpnPacket
	var off C.size_t
	if rc := C.hiddify_md_dns_extract_vpn_response(p, l, b2u(baseEncoded), &out, &off); rc != 0 {
		return VpnHeader{}, int(rc), int(off)
	}
	return vpnHeaderFrom(&out), OK, 0
}
