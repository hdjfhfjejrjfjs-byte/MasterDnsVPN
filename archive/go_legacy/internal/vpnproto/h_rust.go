// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package vpnproto

import (
	"errors"
	"strconv"
	"strings"

	"masterdnsvpn-go/internal/compression"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/rustbridge"
	"masterdnsvpn-go/internal/security"
)

// The packet flag table, header parsing, the header check byte and frame building run in Rust
// (libhiddify_rs, crate hiddify-dns-tunnel, module masterdns). Payloads still alias the input
// slice as before; compression goes through the Rust-backed compression package.

var (
	ErrPacketTooShort           = errors.New("vpn packet too short")
	ErrInvalidPacketType        = errors.New("invalid vpn packet type")
	ErrInvalidHeaderCheck       = errors.New("invalid vpn header check")
	ErrInvalidEncodedData       = errors.New("invalid encoded vpn labels")
	ErrCodecUnavailable         = errors.New("vpn codec unavailable")
	ErrInvalidCompressedPayload = errors.New("invalid compressed vpn payload")
)

const (
	integrityLength = 2
	minHeaderLength = 4
)

// PackedControlBlockSize is the fixed size of each block inside a PACKET_PACKED_CONTROL_BLOCKS
// Structure: Type(1) + StreamID(2) + SeqNum(2) + FragID(1) + Total(1) = 7 Bytes
const PackedControlBlockSize = 7

// VpnErr maps a Rust status code to this package's errors.
func VpnErr(code int) error {
	switch code {
	case rustbridge.ErrVpnPacketTooShort:
		return ErrPacketTooShort
	case rustbridge.ErrVpnInvalidPacketType:
		return ErrInvalidPacketType
	case rustbridge.ErrVpnInvalidHeaderCheck:
		return ErrInvalidHeaderCheck
	case rustbridge.ErrVpnInvalidEncodedData:
		return ErrInvalidEncodedData
	case rustbridge.ErrVpnCodecUnavailable:
		return ErrCodecUnavailable
	case rustbridge.ErrVpnInvalidCompressed:
		return ErrInvalidCompressedPayload
	}
	return ErrPacketTooShort
}

// Header layout (from the Python parser, without total_data_length in the fragment extension):
//
//	[0] Session ID, [1] Packet Type, then by type: Stream ID (2), Sequence Number (2),
//	Fragment ID (1) + Total Fragments (1), Compression Type (1); then Session Cookie (1) and
//	Header Check (1). The payload follows the header check byte.
type Packet struct {
	SessionID     uint8
	PacketType    uint8
	SessionCookie uint8

	HasStreamID bool
	StreamID    uint16

	HasSequenceNum bool
	SequenceNum    uint16

	HasFragmentInfo bool
	FragmentID      uint8
	TotalFragments  uint8

	HasCompressionType bool
	CompressionType    uint8

	HeaderLength int
	Payload      []byte
}

type BuildOptions struct {
	SessionID       uint8
	PacketType      uint8
	SessionCookie   uint8
	StreamID        uint16
	SequenceNum     uint16
	FragmentID      uint8
	TotalFragments  uint8
	CompressionType uint8
	Payload         []byte
}

// PacketFromHeader turns a parsed Rust header into a Packet with the given payload.
func PacketFromHeader(h rustbridge.VpnHeader, payload []byte) Packet {
	return Packet{
		SessionID:          h.SessionID,
		PacketType:         h.PacketType,
		SessionCookie:      h.SessionCookie,
		HasStreamID:        h.HasStreamID,
		StreamID:           h.StreamID,
		HasSequenceNum:     h.HasSequenceNum,
		SequenceNum:        h.SequenceNum,
		HasFragmentInfo:    h.HasFragmentInfo,
		FragmentID:         h.FragmentID,
		TotalFragments:     h.TotalFragments,
		HasCompressionType: h.HasCompressionType,
		CompressionType:    h.CompressionType,
		HeaderLength:       h.HeaderLength,
		Payload:            payload,
	}
}

func ParseFromLabels(labels string, codec *security.Codec) (Packet, error) {
	if codec == nil {
		return Packet{}, ErrCodecUnavailable
	}
	if labels == "" {
		return Packet{}, ErrInvalidEncodedData
	}

	raw, err := codec.DecodeStringAndDecrypt(labels)
	if err != nil {
		return Packet{}, err
	}

	return Parse(raw)
}

func Parse(data []byte) (Packet, error) {
	return ParseAtOffset(data, 0)
}

func ParseAtOffset(data []byte, offset int) (Packet, error) {
	if offset < 0 || offset >= len(data) {
		return Packet{}, ErrPacketTooShort
	}
	h, code := rustbridge.VpnParseHeader(data, offset)
	if code != rustbridge.OK {
		return Packet{}, VpnErr(code)
	}
	return PacketFromHeader(h, data[offset+h.HeaderLength:]), nil
}

func computeHeaderCheckByte(header []byte) byte {
	return rustbridge.VpnCheckByte(header)
}

func hasStreamExtension(packetType uint8) bool {
	return rustbridge.VpnFlags(packetType)&rustbridge.FlagStream != 0
}

func hasSequenceExtension(packetType uint8) bool {
	return rustbridge.VpnFlags(packetType)&rustbridge.FlagSequence != 0
}

func hasFragmentExtension(packetType uint8) bool {
	return rustbridge.VpnFlags(packetType)&rustbridge.FlagFragment != 0
}

func hasCompressionExtension(packetType uint8) bool {
	return rustbridge.VpnFlags(packetType)&rustbridge.FlagCompression != 0
}

func BuildRaw(opts BuildOptions) ([]byte, error) {
	raw, code := rustbridge.VpnBuildRaw(rustbridge.VpnBuildArgs{
		SessionID:       opts.SessionID,
		PacketType:      opts.PacketType,
		SessionCookie:   opts.SessionCookie,
		StreamID:        opts.StreamID,
		SequenceNum:     opts.SequenceNum,
		FragmentID:      opts.FragmentID,
		TotalFragments:  opts.TotalFragments,
		CompressionType: opts.CompressionType,
	}, opts.Payload)
	if code != rustbridge.OK {
		return nil, VpnErr(code)
	}
	return raw, nil
}

func BuildEncoded(opts BuildOptions, codec *security.Codec) (string, error) {
	raw, err := BuildRaw(opts)
	if err != nil {
		return "", err
	}
	if codec == nil {
		return "", ErrCodecUnavailable
	}
	return codec.EncryptAndEncode(raw)
}

func HeaderRawSize(packetType uint8) int {
	return rustbridge.VpnHeaderSize(packetType)
}

func MaxHeaderRawSize() int {
	maxSize := 0
	for packetType := range 256 {
		size := HeaderRawSize(uint8(packetType))
		if size > maxSize {
			maxSize = size
		}
	}
	return maxSize
}

func MaxHeaderPacketType() uint8 {
	var bestType uint8
	maxSize := 0
	for packetType := range 256 {
		size := HeaderRawSize(uint8(packetType))
		if size > maxSize {
			maxSize = size
			bestType = uint8(packetType)
		}
	}
	return bestType
}

// --- payload ---

func PreparePayload(packetType uint8, payload []byte, requestedCompression uint8, minSize int) ([]byte, uint8) {
	requestedCompression = compression.NormalizeAvailableType(requestedCompression)
	if requestedCompression == compression.TypeOff {
		return payload, compression.TypeOff
	}

	if !hasCompressionExtension(packetType) {
		return payload, compression.TypeOff
	}
	if len(payload) == 0 {
		return payload, compression.TypeOff
	}
	return compression.CompressPayload(payload, requestedCompression, minSize)
}

func InflatePayload(packet Packet) (Packet, error) {
	if !packet.HasCompressionType || packet.CompressionType == compression.TypeOff {
		return packet, nil
	}

	payload, ok := compression.TryDecompressPayload(packet.Payload, packet.CompressionType)
	if !ok {
		return Packet{}, ErrInvalidCompressedPayload
	}
	packet.Payload = payload
	return packet, nil
}

func ParseInflatedFromLabels(labels string, codec *security.Codec) (Packet, error) {
	packet, err := ParseFromLabels(labels, codec)
	if err != nil {
		return Packet{}, err
	}

	return InflatePayload(packet)
}

func ParseInflated(data []byte) (Packet, error) {
	packet, err := Parse(data)
	if err != nil {
		return Packet{}, err
	}

	return InflatePayload(packet)
}

func BuildRawAuto(opts BuildOptions, minSize int) ([]byte, error) {
	payload, compressionType := PreparePayload(opts.PacketType, opts.Payload, opts.CompressionType, minSize)
	opts.Payload = payload
	opts.CompressionType = compressionType
	return BuildRaw(opts)
}

func BuildEncodedAuto(opts BuildOptions, codec *security.Codec, minSize int) (string, error) {
	raw, err := BuildRawAuto(opts, minSize)
	if err != nil {
		return "", err
	}
	if codec == nil {
		return "", ErrCodecUnavailable
	}
	return codec.EncryptAndEncode(raw)
}

// --- packed control blocks ---

// IsPackableControlPacket returns true if a packet type is eligible for packing.
// Only control packets without payload should be packed.
func IsPackableControlPacket(packetType uint8, payloadLen int) bool {
	return rustbridge.VpnIsPackable(packetType, payloadLen)
}

// AppendPackedControlBlock serializes a control packet metadata into a 7-byte block and appends it to dst.
func AppendPackedControlBlock(dst []byte, ptype uint8, streamID uint16, sn uint16, fragID uint8, total uint8) []byte {
	return append(dst,
		ptype,
		uint8(streamID>>8), uint8(streamID),
		uint8(sn>>8), uint8(sn),
		fragID,
		total,
	)
}

// ForEachPackedControlBlock iterates over a packed-blocks payload and invokes yield for each block.
func ForEachPackedControlBlock(payload []byte, yield func(ptype uint8, streamID uint16, sn uint16, fragID uint8, total uint8) bool) {
	if payload == nil || yield == nil {
		return
	}

	for offset := 0; offset+PackedControlBlockSize <= len(payload); offset += PackedControlBlockSize {
		ptype := payload[offset]
		streamID := uint16(payload[offset+1])<<8 | uint16(payload[offset+2])
		sn := uint16(payload[offset+3])<<8 | uint16(payload[offset+4])
		fragID := payload[offset+5]
		total := payload[offset+6]

		if !yield(ptype, streamID, sn, fragID, total) {
			break
		}
	}
}

// DescribePackedControlBlocks returns a compact summary suitable for logs.
// Example: "Blocks(4): PACKET_STREAM_DATA_ACK x2, PACKET_STREAM_DATA_NACK x1, PACKET_STREAM_CLOSE_WRITE_ACK x1"
func DescribePackedControlBlocks(payload []byte, maxKinds int) string {
	if len(payload) == 0 {
		return "Blocks(0)"
	}
	if maxKinds <= 0 {
		maxKinds = 4
	}

	order := make([]uint8, 0, maxKinds)
	counts := make(map[uint8]int)
	totalBlocks := 0

	ForEachPackedControlBlock(payload, func(ptype uint8, _ uint16, _ uint16, _ uint8, _ uint8) bool {
		totalBlocks++
		if _, exists := counts[ptype]; !exists {
			order = append(order, ptype)
		}
		counts[ptype]++
		return true
	})

	if totalBlocks == 0 {
		return "Blocks(0)"
	}

	var b strings.Builder
	b.WriteString("Blocks(")
	b.WriteString(strconv.Itoa(totalBlocks))
	b.WriteString("): ")

	limit := len(order)
	if limit > maxKinds {
		limit = maxKinds
	}

	for i := 0; i < limit; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		ptype := order[i]
		b.WriteString(Enums.PacketTypeName(ptype))
		b.WriteString(" x")
		b.WriteString(strconv.Itoa(counts[ptype]))
	}

	if len(order) > limit {
		b.WriteString(", +")
		b.WriteString(strconv.Itoa(len(order) - limit))
		b.WriteString(" more types")
	}

	return b.String()
}
