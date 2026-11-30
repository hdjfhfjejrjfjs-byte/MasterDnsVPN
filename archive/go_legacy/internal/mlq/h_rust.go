package mlq

import (
	"sync"
	"sync/atomic"

	"masterdnsvpn-go/internal/rustbridge"
)

// MultiLevelQueue is a thread-safe, multi-priority queue backed by Rust MlqCore.
// Lower priority numbers are higher priority.
type MultiLevelQueue[T any] struct {
	mu       sync.RWMutex
	core     *rustbridge.MlqCore
	values   map[uint64]T
	fastSize atomic.Int32
}

func New[T any](initialCapacity int) *MultiLevelQueue[T] {
	if initialCapacity < 0 {
		initialCapacity = 0
	}
	return &MultiLevelQueue[T]{
		core:   rustbridge.NewMlq(initialCapacity),
		values: make(map[uint64]T, initialCapacity),
	}
}

func (m *MultiLevelQueue[T]) Push(priority int, key uint64, item T) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.core.Push(priority, key) {
		return false
	}
	m.values[key] = item
	m.fastSize.Add(1)
	return true
}

func (m *MultiLevelQueue[T]) Pop() (T, int, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var zero T
	key, prio, ok := m.core.Pop()
	if !ok {
		return zero, 0, false
	}
	item := m.values[key]
	delete(m.values, key)
	m.fastSize.Add(-1)
	return item, prio, true
}

func (m *MultiLevelQueue[T]) Peek() (T, int, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var zero T
	key, prio, ok := m.core.Peek()
	if !ok {
		return zero, 0, false
	}
	item, exists := m.values[key]
	if !exists {
		return zero, 0, false
	}
	return item, prio, true
}

func (m *MultiLevelQueue[T]) Get(key uint64) (T, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	item, exists := m.values[key]
	return item, exists
}

func (m *MultiLevelQueue[T]) RemoveByKey(key uint64) (T, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var zero T
	if !m.core.Remove(key) {
		return zero, false
	}
	item := m.values[key]
	delete(m.values, key)
	m.fastSize.Add(-1)
	return item, true
}

func (m *MultiLevelQueue[T]) Count(priority int) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.core.Count(priority)
}

func (m *MultiLevelQueue[T]) Size() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.core.Size()
}

func (m *MultiLevelQueue[T]) FastSize() int {
	if m == nil {
		return 0
	}
	return int(m.fastSize.Load())
}

func (m *MultiLevelQueue[T]) Clear(callback func(T)) {
	m.mu.Lock()
	defer m.mu.Unlock()

	keys := m.core.Clear()
	if callback != nil {
		for _, k := range keys {
			if item, ok := m.values[k]; ok {
				callback(item)
			}
		}
	}
	clear(m.values)
	m.fastSize.Store(0)
}

func (m *MultiLevelQueue[T]) HighestPriority() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.core.HighestPriority()
}

func (m *MultiLevelQueue[T]) PopIf(priority int, predicate func(T) bool, _ func(T) uint64) (T, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var zero T
	key, ok := m.core.PeekPriority(priority)
	if !ok {
		return zero, false
	}
	item, exists := m.values[key]
	if !exists {
		return zero, false
	}
	if predicate != nil && !predicate(item) {
		return zero, false
	}
	if !m.core.Remove(key) {
		return zero, false
	}
	delete(m.values, key)
	m.fastSize.Add(-1)
	return item, true
}

func (m *MultiLevelQueue[T]) PopAnyIf(maxPriority int, predicate func(T) bool, _ func(T) uint64) (T, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var zero T
	keys := m.core.KeysUpTo(maxPriority)
	for _, k := range keys {
		item, exists := m.values[k]
		if !exists {
			continue
		}
		if predicate != nil && !predicate(item) {
			continue
		}
		if m.core.Remove(k) {
			delete(m.values, k)
			m.fastSize.Add(-1)
			return item, true
		}
	}
	return zero, false
}
