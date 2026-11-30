// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package dnsparser

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"masterdnsvpn-go/internal/compression"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/rustbridge"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

// DNS parsing (with compression-pointer and length limits), the synthetic responses, TXT
// question/answer building and TXT chunk reassembly run in Rust (libhiddify_rs, crate
// hiddify-dns-tunnel, module masterdns). Unicode case handling (strings.ToLower and
// strings.EqualFold on names) and log formatting stay in Go. Resource record RData still alias
// the parsed packet.

var (
	ErrPacketTooShort  = errors.New("dns packet too short")
	ErrInvalidName     = errors.New("invalid dns name")
	ErrInvalidQuestion = errors.New("invalid dns question section")
	ErrInvalidAnswer   = errors.New("invalid dns resource record section")
	ErrNotDNSMessage   = errors.New("packet does not look like a complete dns message")
	ErrNotDNSRequest   = errors.New("packet does not look like a supported dns request")

	ErrTXTAnswerMissing   = errors.New("dns txt answer missing")
	ErrTXTAnswerMalformed = errors.New("dns txt answer malformed")
	ErrTXTAnswerTooLarge  = errors.New("dns txt answer too large")
)

const (
	dnsHeaderSize     = 12
	maxNameJumps      = 10
	maxNameWireLength = 255

	maxLikelyQuestions  = 64
	maxLikelyAnswers    = 256
	maxLikelyAuthority  = 256
	maxLikelyAdditional = 256

	maxDNSNameLen       = 253
	maxDNSLabelLen      = 63
	maxTXTAnswerPayload = 255
	maxTXTEncodedChunk  = 191
)

func dnsErr(code int, offset int) error {
	switch code {
	case rustbridge.ErrDnsPacketTooShort:
		return ErrPacketTooShort
	case rustbridge.ErrDnsInvalidName:
		return ErrInvalidName
	case rustbridge.ErrDnsInvalidQuestion:
		return ErrInvalidQuestion
	case rustbridge.ErrDnsInvalidAnswer:
		return ErrInvalidAnswer
	case rustbridge.ErrDnsNotDnsMessage:
		return ErrNotDNSMessage
	case rustbridge.ErrDnsNotDnsRequest:
		return ErrNotDNSRequest
	case rustbridge.ErrDnsTXTAnswerMissing:
		return ErrTXTAnswerMissing
	case rustbridge.ErrDnsTXTAnswerMalformed:
		return ErrTXTAnswerMalformed
	case rustbridge.ErrDnsTXTAnswerTooLarge:
		return ErrTXTAnswerTooLarge
	case rustbridge.ErrInvalidRawBase64:
		return base64.CorruptInputError(offset)
	case rustbridge.ErrVpnPacketTooShort, rustbridge.ErrVpnInvalidPacketType, rustbridge.ErrVpnInvalidHeaderCheck,
		rustbridge.ErrVpnInvalidEncodedData, rustbridge.ErrVpnCodecUnavailable, rustbridge.ErrVpnInvalidCompressed:
		return VpnProto.VpnErr(code)
	}
	return ErrInvalidAnswer
}

type Header struct {
	ID      uint16
	Flags   uint16
	QR      uint8
	OpCode  uint8
	AA      uint8
	TC      uint8
	RD      uint8
	RA      uint8
	Z       uint8
	RCode   uint8
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

type ResourceRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RDLen uint16
	RData []byte
}

type Packet struct {
	Header      Header
	Questions   []Question
	Answers     []ResourceRecord
	Authorities []ResourceRecord
	Additional  []ResourceRecord
}

type LitePacket struct {
	Header            Header
	Questions         []Question
	FirstQuestion     Question
	HasQuestion       bool
	QuestionEndOffset int
}

func headerFrom(h rustbridge.DNSHeader) Header {
	return Header{
		ID: h.ID, Flags: h.Flags, QR: h.QR, OpCode: h.OpCode, AA: h.AA, TC: h.TC, RD: h.RD, RA: h.RA, Z: h.Z, RCode: h.RC,
		QDCount: h.QDCount, ANCount: h.ANCount, NSCount: h.NSCount, ARCount: h.ARCount,
	}
}

func headerTo(h Header) rustbridge.DNSHeader {
	return rustbridge.DNSHeader{
		ID: h.ID, Flags: h.Flags, QR: h.QR, OpCode: h.OpCode, AA: h.AA, TC: h.TC, RD: h.RD, RA: h.RA, Z: h.Z, RC: h.RCode,
		QDCount: h.QDCount, ANCount: h.ANCount, NSCount: h.NSCount, ARCount: h.ARCount,
	}
}

func questionsFrom(qs []rustbridge.DNSQuestion) []Question {
	if qs == nil {
		return nil
	}
	out := make([]Question, len(qs))
	for i, q := range qs {
		out[i] = Question{Name: q.Name, Type: q.Type, Class: q.Class}
	}
	return out
}

func recordsFrom(data []byte, rrs []rustbridge.DNSRecord) []ResourceRecord {
	if rrs == nil {
		return nil
	}
	out := make([]ResourceRecord, len(rrs))
	for i, rr := range rrs {
		out[i] = ResourceRecord{
			Name: rr.Name, Type: rr.Type, Class: rr.Class, TTL: rr.TTL, RDLen: rr.RDLen,
			RData: data[rr.RDataOffset : rr.RDataOffset+rr.RDataLen],
		}
	}
	return out
}

func parseLite(data []byte, mode uint8) (LitePacket, error) {
	h, qs, qEnd, code := rustbridge.DNSParseLite(data, mode)
	if code != rustbridge.OK {
		return LitePacket{}, dnsErr(code, 0)
	}
	packet := LitePacket{Header: headerFrom(h), Questions: questionsFrom(qs), QuestionEndOffset: qEnd}
	packet.HasQuestion = len(packet.Questions) > 0
	if packet.HasQuestion {
		packet.FirstQuestion = packet.Questions[0]
	}
	return packet, nil
}

func ParsePacketLite(data []byte) (LitePacket, error) {
	return parseLite(data, 0)
}

func ParseDNSRequestLite(data []byte) (LitePacket, error) {
	return parseLite(data, 1)
}

// ParseDNSDatagramLite parses a complete, structurally plausible DNS request or
// response. Unlike ParseDNSRequestLite, it validates every declared section and
// rejects trailing data so callers can use success as a routing boundary.
func ParseDNSDatagramLite(data []byte) (LitePacket, error) {
	return parseLite(data, 2)
}

func ParsePacket(data []byte) (Packet, error) {
	h, qs, sections, code := rustbridge.DNSParseFull(data)
	if code != rustbridge.OK {
		return Packet{}, dnsErr(code, 0)
	}
	return Packet{
		Header:      headerFrom(h),
		Questions:   questionsFrom(qs),
		Answers:     recordsFrom(data, sections[0]),
		Authorities: recordsFrom(data, sections[1]),
		Additional:  recordsFrom(data, sections[2]),
	}, nil
}

// --- synthetic responses ---

func BuildEmptyNoErrorResponse(request []byte) ([]byte, error) {
	return buildResponseWithRCode(request, Enums.DNSR_CODE_NO_ERROR)
}

func BuildEmptyNoErrorResponseFromLite(request []byte, parsed LitePacket) ([]byte, error) {
	return buildResponseFromLite(request, parsed, Enums.DNSR_CODE_NO_ERROR, false)
}

func BuildNoDataResponse(request []byte) ([]byte, error) {
	parsed, err := ParseDNSRequestLite(request)
	if err != nil {
		return nil, err
	}
	return BuildNoDataResponseFromLite(request, parsed)
}

func BuildNoDataResponseFromLite(request []byte, parsed LitePacket) ([]byte, error) {
	return buildResponseFromLite(request, parsed, Enums.DNSR_CODE_NO_ERROR, false)
}

func BuildNameErrorResponseFromLite(request []byte, parsed LitePacket) ([]byte, error) {
	return buildResponseFromLite(request, parsed, Enums.DNSR_CODE_NAME_ERROR, true)
}

func BuildFormatErrorResponse(request []byte) ([]byte, error) {
	return buildResponseWithRCode(request, Enums.DNSR_CODE_FORMAT_ERROR)
}

func BuildFormatErrorResponseFromLite(request []byte, parsed LitePacket) ([]byte, error) {
	return buildResponseFromLite(request, parsed, Enums.DNSR_CODE_FORMAT_ERROR, false)
}

func BuildRefusedResponseFromLite(request []byte, parsed LitePacket) ([]byte, error) {
	return buildResponseFromLite(request, parsed, Enums.DNSR_CODE_REFUSED, false)
}

func BuildServerFailureResponse(request []byte) ([]byte, error) {
	return buildResponseWithRCode(request, Enums.DNSR_CODE_SERVER_FAILURE)
}

func BuildServerFailureResponseFromLite(request []byte, parsed LitePacket) ([]byte, error) {
	return buildResponseFromLite(request, parsed, Enums.DNSR_CODE_SERVER_FAILURE, false)
}

func BuildNotImplementedResponseFromLite(request []byte, parsed LitePacket) ([]byte, error) {
	return buildResponseFromLite(request, parsed, Enums.DNSR_CODE_NOT_IMPLEMENTED, false)
}

func buildResponseWithRCode(request []byte, rcode uint8) ([]byte, error) {
	out, code := rustbridge.DNSBuildRCodeResponse(request, rcode)
	if code != rustbridge.OK {
		return nil, dnsErr(code, 0)
	}
	return out, nil
}

func buildResponseFromLite(request []byte, parsed LitePacket, rcode uint8, authoritative bool) ([]byte, error) {
	out, code := rustbridge.DNSBuildLiteResponse(request, headerTo(parsed.Header), parsed.QuestionEndOffset, rcode, authoritative)
	if code != rustbridge.OK {
		return nil, dnsErr(code, 0)
	}
	return out, nil
}

// --- tunnel transport ---

func encodeDNSNameStrict(name string) ([]byte, error) {
	out, code := rustbridge.DNSEncodeName(name)
	if code != rustbridge.OK {
		return nil, dnsErr(code, 0)
	}
	return out, nil
}

func BuildTXTQuestionPacket(name string, qType uint16, ednsUDPSize uint16) ([]byte, error) {
	out, code := rustbridge.DNSBuildTXTQuestion(name, qType, ednsUDPSize)
	if code != rustbridge.OK {
		return nil, dnsErr(code, 0)
	}
	return out, nil
}

func BuildTunnelTXTQuestionPacket(domain string, encodedFrame []byte, qType uint16, ednsUDPSize uint16) ([]byte, error) {
	normalizedDomain, domainQname, err := PrepareTunnelDomainQname(domain)
	if err != nil {
		return nil, err
	}

	return BuildTunnelTXTQuestionPacketPrepared(normalizedDomain, domainQname, encodedFrame, qType, ednsUDPSize)
}

func BuildTunnelTXTQuestionPacketPrepared(normalizedDomain string, domainQname []byte, encodedFrame []byte, qType uint16, ednsUDPSize uint16) ([]byte, error) {
	out, code := rustbridge.DNSBuildTunnelQuestionPrepared(normalizedDomain, domainQname, encodedFrame, qType, ednsUDPSize)
	if code != rustbridge.OK {
		return nil, dnsErr(code, 0)
	}
	return out, nil
}

func PrepareTunnelDomainQname(domain string) (string, []byte, error) {
	normalizedDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if normalizedDomain == "" {
		return "", nil, ErrInvalidName
	}

	domainQname, err := encodeDNSNameStrict(normalizedDomain)
	if err != nil {
		return "", nil, err
	}
	return normalizedDomain, domainQname, nil
}

func sameDNSName(a string, b string) bool {
	a = strings.TrimSuffix(a, ".")
	b = strings.TrimSuffix(b, ".")
	return strings.EqualFold(a, b)
}

func responseAnswerNameBytes(questionPacket []byte, answerName string) ([]byte, error) {
	rawName, parsedName, ok := rustbridge.DNSFirstQuestionName(questionPacket)
	if ok && sameDNSName(parsedName, answerName) {
		return rawName, nil
	}
	return encodeDNSNameStrict(answerName)
}

func BuildTXTResponsePacket(questionPacket []byte, answerName string, answerPayloads [][]byte) ([]byte, error) {
	if len(questionPacket) < dnsHeaderSize {
		return nil, ErrPacketTooShort
	}
	nameBytes, err := responseAnswerNameBytes(questionPacket, answerName)
	if err != nil {
		return nil, err
	}
	out, code := rustbridge.DNSBuildTXTResponse(questionPacket, nameBytes, answerPayloads)
	if code != rustbridge.OK {
		return nil, dnsErr(code, 0)
	}
	return out, nil
}

func BuildVPNResponsePacket(questionPacket []byte, answerName string, packet VpnProto.Packet, baseEncode bool) ([]byte, error) {
	rawFrame, err := VpnProto.BuildRawAuto(VpnProto.BuildOptions{
		SessionID:       packet.SessionID,
		PacketType:      packet.PacketType,
		SessionCookie:   packet.SessionCookie,
		StreamID:        packet.StreamID,
		SequenceNum:     packet.SequenceNum,
		FragmentID:      packet.FragmentID,
		TotalFragments:  packet.TotalFragments,
		CompressionType: packet.CompressionType,
		Payload:         packet.Payload,
	}, compression.DefaultMinSize)
	if err != nil {
		return nil, err
	}

	answerPayloads, err := buildTXTAnswerChunks(rawFrame, baseEncode)
	if err != nil {
		return nil, err
	}
	return BuildTXTResponsePacket(questionPacket, answerName, answerPayloads)
}

func ExtractVPNResponse(packet []byte, baseEncoded bool) (VpnProto.Packet, error) {
	h, code, offset := rustbridge.DNSExtractVPNResponse(packet, baseEncoded)
	if code != rustbridge.OK {
		return VpnProto.Packet{}, dnsErr(code, offset)
	}
	payload := h.Payload
	if payload == nil {
		payload = []byte{}
	}
	return VpnProto.PacketFromHeader(h, payload), nil
}

func DescribeResponseWithoutTunnelPayload(packet []byte) string {
	parsed, err := ParsePacket(packet)
	if err != nil {
		return fmt.Sprintf("unparseable dns response: %v", err)
	}

	qName := "-"
	if len(parsed.Questions) > 0 && parsed.Questions[0].Name != "" {
		qName = parsed.Questions[0].Name
	}

	answerKinds := summarizeRecordTypes(parsed.Answers)
	if answerKinds == "" {
		answerKinds = "none"
	}

	return fmt.Sprintf(
		"RCODE=%d QD=%d AN=%d NS=%d AR=%d QName=%s Answers=%s",
		parsed.Header.RCode,
		parsed.Header.QDCount,
		parsed.Header.ANCount,
		parsed.Header.NSCount,
		parsed.Header.ARCount,
		qName,
		answerKinds,
	)
}

func summarizeRecordTypes(records []ResourceRecord) string {
	if len(records) == 0 {
		return ""
	}

	counts := make(map[uint16]int, len(records))
	order := make([]uint16, 0, len(records))
	for _, rr := range records {
		if _, ok := counts[rr.Type]; !ok {
			order = append(order, rr.Type)
		}
		counts[rr.Type]++
	}

	parts := make([]string, 0, len(order))
	for _, rrType := range order {
		parts = append(parts, fmt.Sprintf("%s x%d", Enums.DNSRecordTypeName(rrType), counts[rrType]))
	}
	return strings.Join(parts, ", ")
}

func CalculateMaxEncodedQNameChars(domain string) int {
	return rustbridge.DNSMaxEncodedQNameChars(domain)
}

func EncodeDataToLabels(data string) string {
	if len(data) <= maxDNSLabelLen {
		return data
	}

	var b strings.Builder
	b.Grow(len(data) + len(data)/maxDNSLabelLen)
	for start := 0; start < len(data); start += maxDNSLabelLen {
		if start > 0 {
			b.WriteByte('.')
		}
		end := start + maxDNSLabelLen
		if end > len(data) {
			end = len(data)
		}
		b.WriteString(data[start:end])
	}
	return b.String()
}

func BuildTunnelQuestionName(domain string, encodedFrame string) (string, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return "", ErrInvalidName
	}
	if encodedFrame == "" {
		return domain, nil
	}

	name := EncodeDataToLabels(encodedFrame) + "." + domain
	if len(name) > maxDNSNameLen {
		return "", ErrInvalidName
	}
	return name, nil
}

func buildTXTAnswerChunks(rawFrame []byte, baseEncode bool) ([][]byte, error) {
	chunks, code := rustbridge.DNSBuildTXTAnswerChunks(rawFrame, baseEncode)
	if code != rustbridge.OK {
		return nil, dnsErr(code, 0)
	}
	return chunks, nil
}
