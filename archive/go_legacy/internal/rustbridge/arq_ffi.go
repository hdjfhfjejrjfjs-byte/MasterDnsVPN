package rustbridge

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"runtime"
	"time"
	"unsafe"
)

type ArqCoreConfig struct {
	WindowSize                 int
	ReceiveWindowSize          int
	Limit                      int
	RTO                        time.Duration
	MaxRTO                     time.Duration
	DataPacketTTL              time.Duration
	MaxDataRetries             int
	EnableControlReliability   bool
	ControlRTO                 time.Duration
	ControlMaxRTO              time.Duration
	ControlMaxRetries          int
	ControlPacketTTL           time.Duration
	DataNackMaxGap             int
	DataNackInitialDelay       time.Duration
	DataNackRepeatInterval     time.Duration
	SetupControlSynType        uint8
	SetupControlSocks5SynType  uint8
}

type ArqRtoState struct {
	SRTT        time.Duration
	RTTVar      time.Duration
	CurrentBase time.Duration
	Initialized bool
}

type ArqDataRtxJob struct {
	SN              uint16
	CompressionType uint8
	HighPriority    bool
	Data            []byte
}

type ArqControlRtxJob struct {
	Key         uint32
	Priority    int
	PacketType  uint8
	SequenceNum uint16
	FragmentID  uint8
	TotalFrags  uint8
	TTL         time.Duration
	Payload     []byte
}

type ArqDebugDataItem struct {
	Data            []byte
	CreatedAt       time.Time
	LastSentAt      time.Time
	Dispatched      bool
	LastNackSentAt  time.Time
	Retries         int
	CurrentRTO      time.Duration
	SampleEligible  bool
	CompressionType uint8
	TTL             time.Duration
}

type ArqDebugCtrlItem struct {
	PacketType     uint8
	SequenceNum    uint16
	FragmentID     uint8
	TotalFragments uint8
	AckType        uint8
	Payload        []byte
	Priority       int
	CreatedAt      time.Time
	LastSentAt     time.Time
	Dispatched     bool
	Retries        int
	CurrentRTO     time.Duration
	SampleEligible bool
	TTL            time.Duration
}

type ArqCore struct {
	handle C.uintptr_t
}

func freeArqCore(h uintptr) {
	C.hiddify_md_arq_free(C.uintptr_t(h))
}

func timeToNs(t time.Time) C.int64_t {
	if t.IsZero() {
		return 0
	}
	return C.int64_t(t.UnixNano())
}

func nsToTime(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func unpackU16s(raw []byte) []uint16 {
	if len(raw) < 2 {
		return nil
	}
	out := make([]uint16, len(raw)/2)
	for i := range out {
		out[i] = binary.NativeEndian.Uint16(raw[i*2:])
	}
	return out
}

func NewArqCore(cfg ArqCoreConfig) *ArqCore {
	cCfg := C.CMdArqConfig{
		window_size:                 C.size_t(cfg.WindowSize),
		receive_window_size:         C.size_t(cfg.ReceiveWindowSize),
		limit:                       C.size_t(cfg.Limit),
		rto_ns:                      C.int64_t(cfg.RTO.Nanoseconds()),
		max_rto_ns:                  C.int64_t(cfg.MaxRTO.Nanoseconds()),
		data_packet_ttl_ns:          C.int64_t(cfg.DataPacketTTL.Nanoseconds()),
		max_data_retries:            C.int32_t(cfg.MaxDataRetries),
		enable_control_reliability:  b2u(cfg.EnableControlReliability),
		control_rto_ns:              C.int64_t(cfg.ControlRTO.Nanoseconds()),
		control_max_rto_ns:          C.int64_t(cfg.ControlMaxRTO.Nanoseconds()),
		control_max_retries:         C.int32_t(cfg.ControlMaxRetries),
		control_packet_ttl_ns:       C.int64_t(cfg.ControlPacketTTL.Nanoseconds()),
		data_nack_max_gap:           C.int32_t(cfg.DataNackMaxGap),
		data_nack_initial_delay_ns:  C.int64_t(cfg.DataNackInitialDelay.Nanoseconds()),
		data_nack_repeat_interval_ns: C.int64_t(cfg.DataNackRepeatInterval.Nanoseconds()),
		setup_control_syn_type:      C.uint8_t(cfg.SetupControlSynType),
		setup_control_socks5_type:   C.uint8_t(cfg.SetupControlSocks5SynType),
	}
	h := C.hiddify_md_arq_new(cCfg)
	c := &ArqCore{handle: h}
	runtime.AddCleanup(c, freeArqCore, uintptr(h))
	return c
}

func (c *ArqCore) Counts() (sndLen, rcvLen, ctrlLen, nackSentLen int, sndNxt, rcvNxt uint16) {
	var sl, rl, cl, nl C.size_t
	var sn, rn C.uint16_t
	C.hiddify_md_arq_counts(c.handle, &sl, &rl, &cl, &nl, &sn, &rn)
	runtime.KeepAlive(c)
	return int(sl), int(rl), int(cl), int(nl), uint16(sn), uint16(rn)
}

func (c *ArqCore) SetSndNxt(sn uint16) {
	C.hiddify_md_arq_set_snd_nxt(c.handle, C.uint16_t(sn))
	runtime.KeepAlive(c)
}

func (c *ArqCore) SetWindows(windowSize, receiveWindowSize int) {
	C.hiddify_md_arq_set_windows(c.handle, C.size_t(windowSize), C.size_t(receiveWindowSize))
	runtime.KeepAlive(c)
}

func (c *ArqCore) HasSnd(sn uint16) bool {
	v := C.hiddify_md_arq_has_snd(c.handle, C.uint16_t(sn)) != 0
	runtime.KeepAlive(c)
	return v
}

func (c *ArqCore) HasRcv(sn uint16) bool {
	v := C.hiddify_md_arq_has_rcv(c.handle, C.uint16_t(sn)) != 0
	runtime.KeepAlive(c)
	return v
}

func (c *ArqCore) RTOInfo(isControl bool) (ArqRtoState, time.Duration) {
	var st C.CMdArqRtoState
	var base C.int64_t
	C.hiddify_md_arq_rto_info(c.handle, b2u(isControl), &st, &base)
	runtime.KeepAlive(c)
	return ArqRtoState{
		SRTT:        time.Duration(st.srtt_ns),
		RTTVar:      time.Duration(st.rttvar_ns),
		CurrentBase: time.Duration(st.current_base_ns),
		Initialized: st.initialized != 0,
	}, time.Duration(base)
}

func (c *ArqCore) NoteRTOSample(isControl bool, sample time.Duration) {
	C.hiddify_md_arq_note_rto_sample(c.handle, b2u(isControl), C.int64_t(sample.Nanoseconds()))
	runtime.KeepAlive(c)
}

func (c *ArqCore) NoteTXDequeued(isData bool, packetType uint8, sn uint16, fragID uint8, now time.Time) {
	C.hiddify_md_arq_note_tx_dequeued(c.handle, b2u(isData), C.uint8_t(packetType), C.uint16_t(sn), C.uint8_t(fragID), timeToNs(now))
	runtime.KeepAlive(c)
}

func (c *ArqCore) SndInsertNext(data []byte, compressionType uint8, ttl time.Duration, now time.Time) (uint16, time.Duration) {
	dp, dl := bp(data)
	var sn C.uint16_t
	var rto C.int64_t
	C.hiddify_md_arq_snd_insert_next(c.handle, dp, dl, C.uint8_t(compressionType), C.int64_t(ttl.Nanoseconds()), timeToNs(now), &sn, &rto)
	runtime.KeepAlive(c)
	return uint16(sn), time.Duration(rto)
}

func (c *ArqCore) SndMarkEnqueueFailed(sn uint16, now time.Time) {
	C.hiddify_md_arq_snd_mark_enqueue_failed(c.handle, C.uint16_t(sn), timeToNs(now))
	runtime.KeepAlive(c)
}

func (c *ArqCore) SndAck(sn uint16, now time.Time) (handled, windowBelow, sampleEligible bool, sample time.Duration) {
	var below, elig C.uint8_t
	var sNs C.int64_t
	h := C.hiddify_md_arq_snd_ack(c.handle, C.uint16_t(sn), timeToNs(now), &below, &elig, &sNs) != 0
	runtime.KeepAlive(c)
	return h, below != 0, elig != 0, time.Duration(sNs)
}

func (c *ArqCore) SndNackPrepare(sn uint16, now time.Time) (ok bool, prevNs int64, comp uint8, ttl time.Duration, data []byte) {
	var cPrev, cTTL C.int64_t
	var cComp C.uint8_t
	var oData C.HiddifyBuf
	if C.hiddify_md_arq_snd_nack_prepare(c.handle, C.uint16_t(sn), timeToNs(now), &cPrev, &cComp, &cTTL, &oData) == 0 {
		runtime.KeepAlive(c)
		return false, 0, 0, 0, nil
	}
	runtime.KeepAlive(c)
	return true, int64(cPrev), uint8(cComp), time.Duration(cTTL), takeBytes(oData)
}

func (c *ArqCore) SndNackFinish(sn uint16, ok bool, now time.Time, prevNs int64) {
	C.hiddify_md_arq_snd_nack_finish(c.handle, C.uint16_t(sn), b2u(ok), timeToNs(now), C.int64_t(prevNs))
	runtime.KeepAlive(c)
}

func (c *ArqCore) RetransmitPriorityKinds(sns []uint16) []bool {
	if len(sns) == 0 {
		return nil
	}
	outBytes := make([]uint8, len(sns))
	C.hiddify_md_arq_retransmit_priority_kinds(
		c.handle,
		(*C.uint16_t)(unsafe.Pointer(&sns[0])),
		C.size_t(len(sns)),
		(*C.uint8_t)(unsafe.Pointer(&outBytes[0])),
	)
	runtime.KeepAlive(c)
	out := make([]bool, len(sns))
	for i, b := range outBytes {
		out[i] = b != 0
	}
	return out
}

// ScanDataRetransmits returns status (0=ok, 1=ttlExpired, 2=retryExceeded) and jobs.
func (c *ArqCore) ScanDataRetransmits(now time.Time, draining bool) (int, []ArqDataRtxJob) {
	var oPacked C.HiddifyBuf
	rc := int(C.hiddify_md_arq_scan_data_rtx(c.handle, timeToNs(now), b2u(draining), &oPacked))
	runtime.KeepAlive(c)
	if rc != 0 {
		return rc, nil
	}
	raw := takeBytes(oPacked)
	if len(raw) < 4 {
		return 0, nil
	}
	cnt := int(binary.NativeEndian.Uint32(raw[:4]))
	raw = raw[4:]
	jobs := make([]ArqDataRtxJob, 0, cnt)
	for i := 0; i < cnt && len(raw) >= 8; i++ {
		sn := binary.NativeEndian.Uint16(raw[0:2])
		comp := raw[2]
		hp := raw[3] != 0
		dlen := int(binary.NativeEndian.Uint32(raw[4:8]))
		raw = raw[8:]
		data := append([]byte(nil), raw[:dlen]...)
		raw = raw[dlen:]
		jobs = append(jobs, ArqDataRtxJob{SN: sn, CompressionType: comp, HighPriority: hp, Data: data})
	}
	return 0, jobs
}

func (c *ArqCore) MarkDataRetransmitted(sn uint16, now time.Time, draining bool) {
	C.hiddify_md_arq_mark_data_rtx(c.handle, C.uint16_t(sn), timeToNs(now), b2u(draining))
	runtime.KeepAlive(c)
}

func (c *ArqCore) RcvInsert(sn uint16, data []byte) uint8 {
	dp, dl := bp(data)
	st := uint8(C.hiddify_md_arq_rcv_insert(c.handle, C.uint16_t(sn), dp, dl))
	runtime.KeepAlive(c)
	return st
}

func (c *ArqCore) RcvHasReady() bool {
	v := C.hiddify_md_arq_rcv_has_ready(c.handle) != 0
	runtime.KeepAlive(c)
	return v
}

func (c *ArqCore) RcvContiguousReady() int {
	n := int(C.hiddify_md_arq_rcv_contiguous_ready(c.handle))
	runtime.KeepAlive(c)
	return n
}

func (c *ArqCore) RcvDrainContiguous() (int, []byte) {
	var cnt C.size_t
	var oData C.HiddifyBuf
	C.hiddify_md_arq_rcv_drain_contiguous(c.handle, &cnt, &oData)
	runtime.KeepAlive(c)
	return int(cnt), takeBytes(oData)
}

func (c *ArqCore) NackOnReceive(sn uint16, now time.Time) []uint16 {
	var oSns C.HiddifyBuf
	C.hiddify_md_arq_nack_on_receive(c.handle, C.uint16_t(sn), timeToNs(now), &oSns)
	runtime.KeepAlive(c)
	return unpackU16s(takeBytes(oSns))
}

func (c *ArqCore) NackGapRecovery(now time.Time) []uint16 {
	var oSns C.HiddifyBuf
	C.hiddify_md_arq_nack_gap_recovery(c.handle, timeToNs(now), &oSns)
	runtime.KeepAlive(c)
	return unpackU16s(takeBytes(oSns))
}

func (c *ArqCore) NackNoteSent(sn uint16, now time.Time) {
	C.hiddify_md_arq_nack_note_sent(c.handle, C.uint16_t(sn), timeToNs(now))
	runtime.KeepAlive(c)
}

func (c *ArqCore) NackClearSN(sn uint16) {
	C.hiddify_md_arq_nack_clear_sn(c.handle, C.uint16_t(sn))
	runtime.KeepAlive(c)
}

func (c *ArqCore) CtrlHasKey(packetType uint8, seqNum uint16, fragID uint8) bool {
	v := C.hiddify_md_arq_ctrl_has_key(c.handle, C.uint8_t(packetType), C.uint16_t(seqNum), C.uint8_t(fragID)) != 0
	runtime.KeepAlive(c)
	return v
}

func (c *ArqCore) CtrlInsert(packetType uint8, seqNum uint16, fragID, totalFrags, ackType uint8, priority int, ttl time.Duration, payload []byte, now time.Time, enqueueOK bool) bool {
	pp, pl := bp(payload)
	v := C.hiddify_md_arq_ctrl_insert(c.handle, C.uint8_t(packetType), C.uint16_t(seqNum), C.uint8_t(fragID), C.uint8_t(totalFrags), C.uint8_t(ackType), C.int32_t(priority), C.int64_t(ttl.Nanoseconds()), pp, pl, timeToNs(now), b2u(enqueueOK)) != 0
	runtime.KeepAlive(c)
	return v
}

func (c *ArqCore) CtrlClearKey(packetType uint8, seqNum uint16, fragID uint8) {
	C.hiddify_md_arq_ctrl_clear_key(c.handle, C.uint8_t(packetType), C.uint16_t(seqNum), C.uint8_t(fragID))
	runtime.KeepAlive(c)
}

func (c *ArqCore) CtrlAck(originPtype uint8, seqNum uint16, fragID uint8, isCloseStream bool, now time.Time) (tracked, sampleEligible bool, sample time.Duration) {
	var elig C.uint8_t
	var sNs C.int64_t
	tr := C.hiddify_md_arq_ctrl_ack(c.handle, C.uint8_t(originPtype), C.uint16_t(seqNum), C.uint8_t(fragID), b2u(isCloseStream), timeToNs(now), &elig, &sNs) != 0
	runtime.KeepAlive(c)
	return tr, elig != 0, time.Duration(sNs)
}

func (c *ArqCore) ScanControlRetransmits(now time.Time) (reasonKind int, expiredPtype uint8, jobs []ArqControlRtxJob) {
	var cPtype C.uint8_t
	var oPacked C.HiddifyBuf
	rc := int(C.hiddify_md_arq_scan_ctrl_rtx(c.handle, timeToNs(now), &cPtype, &oPacked))
	runtime.KeepAlive(c)
	if rc != 0 {
		return rc, uint8(cPtype), nil
	}
	raw := takeBytes(oPacked)
	if len(raw) < 4 {
		return 0, 0, nil
	}
	cnt := int(binary.NativeEndian.Uint32(raw[:4]))
	raw = raw[4:]
	jobs = make([]ArqControlRtxJob, 0, cnt)
	for i := 0; i < cnt && len(raw) >= 25; i++ {
		key := binary.NativeEndian.Uint32(raw[0:4])
		prio := int(int32(binary.NativeEndian.Uint32(raw[4:8])))
		ptype := raw[8]
		sn := binary.NativeEndian.Uint16(raw[9:11])
		fid := raw[11]
		tfrags := raw[12]
		ttl := time.Duration(int64(binary.NativeEndian.Uint64(raw[13:21])))
		plen := int(binary.NativeEndian.Uint32(raw[21:25]))
		raw = raw[25:]
		payload := append([]byte(nil), raw[:plen]...)
		raw = raw[plen:]
		jobs = append(jobs, ArqControlRtxJob{
			Key: key, Priority: prio, PacketType: ptype, SequenceNum: sn,
			FragmentID: fid, TotalFrags: tfrags, TTL: ttl, Payload: payload,
		})
	}
	return 0, 0, jobs
}

func (c *ArqCore) MarkControlRetransmitted(key uint32, now time.Time) {
	C.hiddify_md_arq_mark_ctrl_rtx(c.handle, C.uint32_t(key), timeToNs(now))
	runtime.KeepAlive(c)
}

func (c *ArqCore) ClearAll(clearControl bool) {
	C.hiddify_md_arq_clear_all(c.handle, b2u(clearControl))
	runtime.KeepAlive(c)
}

func (c *ArqCore) ClearOutbound(clearControl bool) (sndKeys, nackKeys []uint16) {
	var oSnd, oNack C.HiddifyBuf
	C.hiddify_md_arq_clear_outbound(c.handle, b2u(clearControl), &oSnd, &oNack)
	runtime.KeepAlive(c)
	return unpackU16s(takeBytes(oSnd)), unpackU16s(takeBytes(oNack))
}

func (c *ArqCore) ClearSndOnly() []uint16 {
	var oSnd C.HiddifyBuf
	C.hiddify_md_arq_clear_snd_only(c.handle, &oSnd)
	runtime.KeepAlive(c)
	return unpackU16s(takeBytes(oSnd))
}

func (c *ArqCore) ClearRcvOnly() {
	C.hiddify_md_arq_clear_rcv_only(c.handle)
	runtime.KeepAlive(c)
}

func (c *ArqCore) DebugPutSnd(sn uint16, item ArqDebugDataItem) {
	dp, dl := bp(item.Data)
	cItem := C.CMdArqDebugDataItem{
		created_at_ns:       timeToNs(item.CreatedAt),
		last_sent_at_ns:     timeToNs(item.LastSentAt),
		dispatched:          b2u(item.Dispatched),
		last_nack_sent_at_ns: timeToNs(item.LastNackSentAt),
		retries:             C.int32_t(item.Retries),
		current_rto_ns:      C.int64_t(item.CurrentRTO.Nanoseconds()),
		sample_eligible:     b2u(item.SampleEligible),
		compression_type:    C.uint8_t(item.CompressionType),
		ttl_ns:              C.int64_t(item.TTL.Nanoseconds()),
	}
	C.hiddify_md_arq_debug_put_snd(c.handle, C.uint16_t(sn), cItem, dp, dl)
	runtime.KeepAlive(c)
}

func (c *ArqCore) DebugGetSnd(sn uint16) (ArqDebugDataItem, bool) {
	var ci C.CMdArqDebugDataItem
	if C.hiddify_md_arq_debug_get_snd(c.handle, C.uint16_t(sn), &ci) == 0 {
		runtime.KeepAlive(c)
		return ArqDebugDataItem{}, false
	}
	runtime.KeepAlive(c)
	return ArqDebugDataItem{
		CreatedAt:       nsToTime(int64(ci.created_at_ns)),
		LastSentAt:      nsToTime(int64(ci.last_sent_at_ns)),
		Dispatched:      ci.dispatched != 0,
		LastNackSentAt:  nsToTime(int64(ci.last_nack_sent_at_ns)),
		Retries:         int(ci.retries),
		CurrentRTO:      time.Duration(ci.current_rto_ns),
		SampleEligible:  ci.sample_eligible != 0,
		CompressionType: uint8(ci.compression_type),
		TTL:             time.Duration(ci.ttl_ns),
	}, true
}

func (c *ArqCore) DebugPutRcv(sn uint16, data []byte) {
	dp, dl := bp(data)
	C.hiddify_md_arq_debug_put_rcv(c.handle, C.uint16_t(sn), dp, dl)
	runtime.KeepAlive(c)
}

func (c *ArqCore) DebugPutCtrl(key uint32, item ArqDebugCtrlItem) {
	pp, pl := bp(item.Payload)
	cItem := C.CMdArqDebugCtrlItem{
		packet_type:     C.uint8_t(item.PacketType),
		seq_num:         C.uint16_t(item.SequenceNum),
		frag_id:         C.uint8_t(item.FragmentID),
		total_frags:     C.uint8_t(item.TotalFragments),
		ack_type:        C.uint8_t(item.AckType),
		priority:        C.int32_t(item.Priority),
		created_at_ns:   timeToNs(item.CreatedAt),
		last_sent_at_ns: timeToNs(item.LastSentAt),
		dispatched:      b2u(item.Dispatched),
		retries:         C.int32_t(item.Retries),
		current_rto_ns:  C.int64_t(item.CurrentRTO.Nanoseconds()),
		sample_eligible: b2u(item.SampleEligible),
		ttl_ns:          C.int64_t(item.TTL.Nanoseconds()),
	}
	C.hiddify_md_arq_debug_put_ctrl(c.handle, C.uint32_t(key), cItem, pp, pl)
	runtime.KeepAlive(c)
}

func (c *ArqCore) DebugGetCtrl(key uint32) (ArqDebugCtrlItem, bool) {
	var ci C.CMdArqDebugCtrlItem
	if C.hiddify_md_arq_debug_get_ctrl(c.handle, C.uint32_t(key), &ci) == 0 {
		runtime.KeepAlive(c)
		return ArqDebugCtrlItem{}, false
	}
	runtime.KeepAlive(c)
	return ArqDebugCtrlItem{
		PacketType:     uint8(ci.packet_type),
		SequenceNum:    uint16(ci.seq_num),
		FragmentID:     uint8(ci.frag_id),
		TotalFragments: uint8(ci.total_frags),
		AckType:        uint8(ci.ack_type),
		Priority:       int(ci.priority),
		CreatedAt:      nsToTime(int64(ci.created_at_ns)),
		LastSentAt:     nsToTime(int64(ci.last_sent_at_ns)),
		Dispatched:     ci.dispatched != 0,
		Retries:        int(ci.retries),
		CurrentRTO:     time.Duration(ci.current_rto_ns),
		SampleEligible: ci.sample_eligible != 0,
		TTL:            time.Duration(ci.ttl_ns),
	}, true
}
