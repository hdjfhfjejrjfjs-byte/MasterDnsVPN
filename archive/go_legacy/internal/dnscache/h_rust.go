package dnscache

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"time"

	"masterdnsvpn-go/internal/rustbridge"
)

type Status uint8

const (
	StatusPending Status = iota + 1
	StatusReady
)

type Entry struct {
	Domain         string
	QuestionType   uint16
	QuestionClass  uint16
	Status         Status
	CreatedAt      time.Time
	LastUsedAt     time.Time
	LastDispatchAt time.Time
	Response       []byte
}

type LookupResult struct {
	Status         Status
	Response       []byte
	DispatchNeeded bool
}

type Store struct {
	core *rustbridge.DnsCacheCore
}

func New(maxRecords int, cacheTTL time.Duration, pendingTimeout time.Duration) *Store {
	return &Store{
		core: rustbridge.NewDnsCache(maxRecords, int64(cacheTTL), int64(pendingTimeout)),
	}
}

func BuildKey(domain string, qType uint16, qClass uint16) string {
	key := make([]byte, 4+len(domain))
	binary.BigEndian.PutUint16(key[0:2], qType)
	binary.BigEndian.PutUint16(key[2:4], qClass)
	copy(key[4:], domain)
	return string(key)
}

func PatchResponseForQuery(rawResponse []byte, rawQuery []byte) []byte {
	return rustbridge.PatchDnsResponseForQuery(rawResponse, rawQuery)
}

func (s *Store) LookupOrCreatePending(key string, domain string, qType uint16, qClass uint16, now time.Time) LookupResult {
	if s == nil || s.core == nil || key == "" {
		return LookupResult{}
	}
	st, resp, disp := s.core.LookupOrCreatePending(key, domain, qType, qClass, now.UnixNano())
	return LookupResult{
		Status:         Status(st),
		Response:       resp,
		DispatchNeeded: disp,
	}
}

func (s *Store) GetReady(key string, rawQuery []byte, now time.Time) ([]byte, bool) {
	if s == nil || s.core == nil || key == "" {
		return nil, false
	}
	return s.core.GetReady(key, rawQuery, now.UnixNano())
}

func (s *Store) SetReady(key string, domain string, qType uint16, qClass uint16, rawResponse []byte, now time.Time) {
	if s == nil || s.core == nil || key == "" || len(rawResponse) < 2 {
		return
	}
	s.core.SetReady(key, domain, qType, qClass, rawResponse, now.UnixNano())
}

func (s *Store) Snapshot(key string) (Entry, bool) {
	if s == nil || s.core == nil || key == "" {
		return Entry{}, false
	}
	snap, ok := s.core.Snapshot(key)
	if !ok {
		return Entry{}, false
	}
	var created, lastUsed, lastDispatch time.Time
	if snap.CreatedAtNs != 0 {
		created = time.Unix(0, snap.CreatedAtNs)
	}
	if snap.LastUsedAtNs != 0 {
		lastUsed = time.Unix(0, snap.LastUsedAtNs)
	}
	if snap.LastDispatchAtNs != 0 {
		lastDispatch = time.Unix(0, snap.LastDispatchAtNs)
	}
	return Entry{
		Domain:         snap.Domain,
		QuestionType:   snap.QuestionType,
		QuestionClass:  snap.QuestionClass,
		Status:         Status(snap.Status),
		CreatedAt:      created,
		LastUsedAt:     lastUsed,
		LastDispatchAt: lastDispatch,
		Response:       snap.Response,
	}, true
}

func (s *Store) HasPending() bool {
	if s == nil || s.core == nil {
		return false
	}
	return s.core.HasPending()
}

func (s *Store) TotalCount() int {
	if s == nil || s.core == nil {
		return 0
	}
	return s.core.TotalCount()
}

func (s *Store) ClearPending() {
	if s == nil || s.core == nil {
		return
	}
	s.core.ClearPending()
}

func (s *Store) LoadFromFile(path string, now time.Time) (int, error) {
	if s == nil || s.core == nil || path == "" {
		return 0, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	return s.core.DecodeBinary(data, now.UnixNano())
}

func (s *Store) SaveToFile(path string, now time.Time) (int, error) {
	if s == nil || s.core == nil || path == "" {
		return 0, nil
	}
	saved, payload, dirty := s.core.EncodeBinary(now.UnixNano())
	if !dirty {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	tempPath := path + ".tmp"
	if err := os.WriteFile(tempPath, payload, 0o644); err != nil {
		return 0, err
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return 0, err
	}
	s.core.ClearDirty()
	return saved, nil
}
