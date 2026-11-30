package rustbridge

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"runtime"
)

func unpackU64s(raw []byte) []uint64 {
	n := len(raw) / 8
	if n == 0 {
		return nil
	}
	out := make([]uint64, n)
	for i := 0; i < n; i++ {
		out[i] = binary.LittleEndian.Uint64(raw[i*8 : i*8+8])
	}
	return out
}

func readLenBytes(raw []byte, off int) ([]byte, int) {
	if off+4 > len(raw) {
		return nil, len(raw)
	}
	l := int(binary.LittleEndian.Uint32(raw[off : off+4]))
	off += 4
	if off+l > len(raw) {
		return nil, len(raw)
	}
	return raw[off : off+l], off + l
}

// --- DnsCacheStore ---

type DnsCacheCore struct {
	h C.uintptr_t
}

func freeDnsCache(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_md_cache_free(h)
	}
}

func NewDnsCache(maxRecords int, cacheTTLNs int64, pendingTimeoutNs int64) *DnsCacheCore {
	h := C.hiddify_md_cache_new(C.size_t(maxRecords), C.int64_t(cacheTTLNs), C.int64_t(pendingTimeoutNs))
	c := &DnsCacheCore{h: h}
	runtime.AddCleanup(c, freeDnsCache, h)
	return c
}

func PatchDnsResponseForQuery(rawResponse []byte, rawQuery []byte) []byte {
	rp, rl := bp(rawResponse)
	qp, ql := bp(rawQuery)
	var out C.HiddifyBuf
	C.hiddify_md_cache_patch_response(rp, rl, qp, ql, &out)
	return takeBytes(out)
}

func (c *DnsCacheCore) LookupOrCreatePending(key string, domain string, qType uint16, qClass uint16, nowNs int64) (status uint8, response []byte, dispatchNeeded bool) {
	if c == nil || c.h == 0 {
		return 0, nil, false
	}
	kp, kl := sp(key)
	dp, dl := sp(domain)
	var st, disp C.uint8_t
	var resp C.HiddifyBuf
	C.hiddify_md_cache_lookup_or_create(c.h, kp, kl, dp, dl, C.uint16_t(qType), C.uint16_t(qClass), C.int64_t(nowNs), &st, &disp, &resp)
	runtime.KeepAlive(c)
	return uint8(st), takeBytes(resp), disp != 0
}

func (c *DnsCacheCore) GetReady(key string, rawQuery []byte, nowNs int64) ([]byte, bool) {
	if c == nil || c.h == 0 {
		return nil, false
	}
	kp, kl := sp(key)
	qp, ql := bp(rawQuery)
	var resp C.HiddifyBuf
	ok := C.hiddify_md_cache_get_ready(c.h, kp, kl, qp, ql, C.int64_t(nowNs), &resp) != 0
	runtime.KeepAlive(c)
	if !ok {
		return nil, false
	}
	return takeBytes(resp), true
}

func (c *DnsCacheCore) SetReady(key string, domain string, qType uint16, qClass uint16, rawResponse []byte, nowNs int64) {
	if c == nil || c.h == 0 {
		return
	}
	kp, kl := sp(key)
	dp, dl := sp(domain)
	rp, rl := bp(rawResponse)
	C.hiddify_md_cache_set_ready(c.h, kp, kl, dp, dl, C.uint16_t(qType), C.uint16_t(qClass), rp, rl, C.int64_t(nowNs))
	runtime.KeepAlive(c)
}

type CacheSnapshotRaw struct {
	Status           uint8
	QuestionType     uint16
	QuestionClass    uint16
	CreatedAtNs      int64
	LastUsedAtNs     int64
	LastDispatchAtNs int64
	Domain           string
	Response         []byte
}

func (c *DnsCacheCore) Snapshot(key string) (CacheSnapshotRaw, bool) {
	if c == nil || c.h == 0 {
		return CacheSnapshotRaw{}, false
	}
	kp, kl := sp(key)
	var out C.HiddifyBuf
	ok := C.hiddify_md_cache_snapshot(c.h, kp, kl, &out) != 0
	runtime.KeepAlive(c)
	if !ok {
		return CacheSnapshotRaw{}, false
	}
	raw := takeBytes(out)
	if len(raw) < 29 {
		return CacheSnapshotRaw{}, false
	}
	var snap CacheSnapshotRaw
	snap.Status = raw[0]
	snap.QuestionType = binary.LittleEndian.Uint16(raw[1:3])
	snap.QuestionClass = binary.LittleEndian.Uint16(raw[3:5])
	snap.CreatedAtNs = int64(binary.LittleEndian.Uint64(raw[5:13]))
	snap.LastUsedAtNs = int64(binary.LittleEndian.Uint64(raw[13:21]))
	snap.LastDispatchAtNs = int64(binary.LittleEndian.Uint64(raw[21:29]))
	dom, off := readLenBytes(raw, 29)
	resp, _ := readLenBytes(raw, off)
	snap.Domain = string(dom)
	if len(resp) > 0 {
		snap.Response = append([]byte(nil), resp...)
	}
	return snap, true
}

func (c *DnsCacheCore) HasPending() bool {
	if c == nil || c.h == 0 {
		return false
	}
	ok := C.hiddify_md_cache_has_pending(c.h) != 0
	runtime.KeepAlive(c)
	return ok
}

func (c *DnsCacheCore) TotalCount() int {
	if c == nil || c.h == 0 {
		return 0
	}
	n := int(C.hiddify_md_cache_total_count(c.h))
	runtime.KeepAlive(c)
	return n
}

func (c *DnsCacheCore) ClearPending() {
	if c == nil || c.h == 0 {
		return
	}
	C.hiddify_md_cache_clear_pending(c.h)
	runtime.KeepAlive(c)
}

func (c *DnsCacheCore) EncodeBinary(nowNs int64) (int, []byte, bool) {
	if c == nil || c.h == 0 {
		return 0, nil, false
	}
	var cnt C.size_t
	var out C.HiddifyBuf
	dirty := C.hiddify_md_cache_encode_binary(c.h, C.int64_t(nowNs), &cnt, &out) != 0
	runtime.KeepAlive(c)
	if !dirty {
		return 0, nil, false
	}
	return int(cnt), takeBytes(out), true
}

func (c *DnsCacheCore) ClearDirty() {
	if c == nil || c.h == 0 {
		return
	}
	C.hiddify_md_cache_clear_dirty(c.h)
	runtime.KeepAlive(c)
}

func (c *DnsCacheCore) DecodeBinary(data []byte, nowNs int64) (int, error) {
	if c == nil || c.h == 0 {
		return 0, errors.New("nil cache")
	}
	dp, dl := bp(data)
	var loaded C.size_t
	var outErr C.HiddifyBuf
	rc := C.hiddify_md_cache_decode_binary(c.h, dp, dl, C.int64_t(nowNs), &loaded, &outErr)
	runtime.KeepAlive(c)
	if rc != 0 {
		msg := string(takeBytes(outErr))
		if msg == "" {
			msg = "decode cache failed"
		}
		return 0, errors.New(msg)
	}
	return int(loaded), nil
}

// --- MLQ Core ---

type MlqCore struct {
	h C.uintptr_t
}

func freeMlq(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_md_mlq_free(h)
	}
}

func NewMlq(initialCap int) *MlqCore {
	h := C.hiddify_md_mlq_new(C.size_t(max(initialCap, 0)))
	c := &MlqCore{h: h}
	runtime.AddCleanup(c, freeMlq, h)
	return c
}

func (c *MlqCore) Push(priority int, key uint64) bool {
	ok := C.hiddify_md_mlq_push(c.h, C.int32_t(priority), C.uint64_t(key)) != 0
	runtime.KeepAlive(c)
	return ok
}

func (c *MlqCore) Pop() (uint64, int, bool) {
	var k C.uint64_t
	var p C.int32_t
	ok := C.hiddify_md_mlq_pop(c.h, &k, &p) != 0
	runtime.KeepAlive(c)
	return uint64(k), int(p), ok
}

func (c *MlqCore) Peek() (uint64, int, bool) {
	var k C.uint64_t
	var p C.int32_t
	ok := C.hiddify_md_mlq_peek(c.h, &k, &p) != 0
	runtime.KeepAlive(c)
	return uint64(k), int(p), ok
}

func (c *MlqCore) PeekPriority(priority int) (uint64, bool) {
	var k C.uint64_t
	ok := C.hiddify_md_mlq_peek_priority(c.h, C.int32_t(priority), &k) != 0
	runtime.KeepAlive(c)
	return uint64(k), ok
}

func (c *MlqCore) Remove(key uint64) bool {
	ok := C.hiddify_md_mlq_remove(c.h, C.uint64_t(key)) != 0
	runtime.KeepAlive(c)
	return ok
}

func (c *MlqCore) Count(priority int) int {
	n := int(C.hiddify_md_mlq_count(c.h, C.int32_t(priority)))
	runtime.KeepAlive(c)
	return n
}

func (c *MlqCore) Size() int {
	n := int(C.hiddify_md_mlq_size(c.h))
	runtime.KeepAlive(c)
	return n
}

func (c *MlqCore) HighestPriority() int {
	p := int(C.hiddify_md_mlq_highest_priority(c.h))
	runtime.KeepAlive(c)
	return p
}

func (c *MlqCore) KeysUpTo(maxPriority int) []uint64 {
	var out C.HiddifyBuf
	C.hiddify_md_mlq_keys_up_to(c.h, C.int32_t(maxPriority), &out)
	runtime.KeepAlive(c)
	return unpackU64s(takeBytes(out))
}

func (c *MlqCore) Clear() []uint64 {
	var out C.HiddifyBuf
	C.hiddify_md_mlq_clear(c.h, &out)
	runtime.KeepAlive(c)
	return unpackU64s(takeBytes(out))
}

// --- FragmentStore Core ---

type FragStoreCore struct {
	h C.uintptr_t
}

func freeFragStore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_md_frag_free(h)
	}
}

func NewFragStore(capacity int) *FragStoreCore {
	h := C.hiddify_md_frag_new(C.size_t(max(capacity, 0)))
	c := &FragStoreCore{h: h}
	runtime.AddCleanup(c, freeFragStore, h)
	return c
}

func (c *FragStoreCore) Collect(key uint64, payload []byte, fragID uint8, totalFrags uint8, nowNs int64, retentionNs int64) ([]byte, bool, bool) {
	pp, pl := bp(payload)
	var out C.HiddifyBuf
	st := C.hiddify_md_frag_collect(c.h, C.uint64_t(key), pp, pl, C.uint8_t(fragID), C.uint8_t(totalFrags), C.int64_t(nowNs), C.int64_t(retentionNs), &out)
	runtime.KeepAlive(c)
	switch st {
	case 1:
		res := takeBytes(out)
		if res == nil {
			res = []byte{}
		}
		return res, true, false
	case 2:
		return nil, false, true
	default:
		return nil, false, false
	}
}

func (c *FragStoreCore) Purge(nowNs int64, retentionNs int64) {
	C.hiddify_md_frag_purge(c.h, C.int64_t(nowNs), C.int64_t(retentionNs))
	runtime.KeepAlive(c)
}

func (c *FragStoreCore) Remove(key uint64) {
	C.hiddify_md_frag_remove(c.h, C.uint64_t(key))
	runtime.KeepAlive(c)
}

func (c *FragStoreCore) Keys() []uint64 {
	var out C.HiddifyBuf
	C.hiddify_md_frag_keys(c.h, &out)
	runtime.KeepAlive(c)
	return unpackU64s(takeBytes(out))
}

// --- DomainMatcher Core ---

type DomainMatcherCore struct {
	h C.uintptr_t
}

func freeDomainMatcher(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_md_domain_free(h)
	}
}

func NewDomainMatcher(domains []string, minLabelLength int) *DomainMatcherCore {
	packed := make([]byte, 4)
	binary.LittleEndian.PutUint32(packed[0:4], uint32(len(domains)))
	for _, d := range domains {
		packed = binary.LittleEndian.AppendUint32(packed, uint32(len(d)))
		packed = append(packed, d...)
	}
	pp, pl := bp(packed)
	h := C.hiddify_md_domain_new(pp, pl, C.size_t(max(minLabelLength, 0)))
	c := &DomainMatcherCore{h: h}
	runtime.AddCleanup(c, freeDomainMatcher, h)
	return c
}

func (c *DomainMatcherCore) Domains() []string {
	if c == nil || c.h == 0 {
		return nil
	}
	var out C.HiddifyBuf
	C.hiddify_md_domain_list(c.h, &out)
	runtime.KeepAlive(c)
	raw := takeBytes(out)
	if len(raw) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(raw[0:4]))
	if n == 0 {
		return nil
	}
	res := make([]string, 0, n)
	off := 4
	for i := 0; i < n; i++ {
		b, next := readLenBytes(raw, off)
		res = append(res, string(b))
		off = next
	}
	return res
}

func (c *DomainMatcherCore) Match(hasQuestion bool, qname string, qtype uint16) (action uint8, reason, requestName, baseDomain, labels string) {
	if c == nil || c.h == 0 {
		return 0, "", "", "", ""
	}
	qp, ql := sp(qname)
	var act C.uint8_t
	var out C.HiddifyBuf
	C.hiddify_md_domain_match(c.h, b2u(hasQuestion), qp, ql, C.uint16_t(qtype), &act, &out)
	runtime.KeepAlive(c)
	raw := takeBytes(out)
	r1, off := readLenBytes(raw, 0)
	r2, off := readLenBytes(raw, off)
	r3, off := readLenBytes(raw, off)
	r4, _ := readLenBytes(raw, off)
	return uint8(act), string(r1), string(r2), string(r3), string(r4)
}
