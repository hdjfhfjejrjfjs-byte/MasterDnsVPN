package fragmentstore

import (
	"sync"
	"time"

	"masterdnsvpn-go/internal/rustbridge"
)

type Store[K comparable] struct {
	mu      sync.Mutex
	core    *rustbridge.FragStoreCore
	keyToID map[K]uint64
	idToKey map[uint64]K
	nextID  uint64
}

func New[K comparable](capacity int) *Store[K] {
	if capacity < 1 {
		capacity = 16
	}
	return &Store[K]{
		core:    rustbridge.NewFragStore(capacity),
		keyToID: make(map[K]uint64, capacity),
		idToKey: make(map[uint64]K, capacity),
		nextID:  1,
	}
}

func (s *Store[K]) getOrCreateIDLocked(key K) uint64 {
	if id, ok := s.keyToID[key]; ok {
		return id
	}
	id := s.nextID
	s.nextID++
	s.keyToID[key] = id
	s.idToKey[id] = key
	return id
}

func (s *Store[K]) pruneKeyMapsLocked() {
	if len(s.idToKey) <= 64 {
		return
	}
	active := s.core.Keys()
	if len(active)*2 >= len(s.idToKey) {
		return
	}
	keep := make(map[uint64]struct{}, len(active))
	for _, id := range active {
		keep[id] = struct{}{}
	}
	for id, k := range s.idToKey {
		if _, ok := keep[id]; !ok {
			delete(s.idToKey, id)
			delete(s.keyToID, k)
		}
	}
}

func (s *Store[K]) Collect(key K, payload []byte, fragmentID uint8, totalFragments uint8, now time.Time, retention time.Duration) ([]byte, bool, bool) {
	if totalFragments <= 1 && retention <= 0 {
		return append([]byte(nil), payload...), true, false
	}
	if totalFragments > 1 && fragmentID >= totalFragments {
		return nil, false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	id := s.getOrCreateIDLocked(key)
	assembled, complete, duplicate := s.core.Collect(id, payload, fragmentID, totalFragments, now.UnixNano(), int64(retention))
	s.pruneKeyMapsLocked()
	return assembled, complete, duplicate
}

func (s *Store[K]) Purge(now time.Time, retention time.Duration) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.core.Purge(now.UnixNano(), int64(retention))
	s.pruneKeyMapsLocked()
	s.mu.Unlock()
}

func (s *Store[K]) Remove(key K) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if id, ok := s.keyToID[key]; ok {
		s.core.Remove(id)
		delete(s.keyToID, key)
		delete(s.idToKey, id)
	}
	s.mu.Unlock()
}

func (s *Store[K]) RemoveIf(match func(K) bool) {
	if s == nil || match == nil {
		return
	}
	s.mu.Lock()
	for k, id := range s.keyToID {
		if match(k) {
			s.core.Remove(id)
			delete(s.keyToID, k)
			delete(s.idToKey, id)
		}
	}
	s.mu.Unlock()
}
