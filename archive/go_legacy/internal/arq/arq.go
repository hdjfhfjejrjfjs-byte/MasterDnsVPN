// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================
// Package arq provides a high-performance, QUIC-inspired reliable transport
// overlay specifically designed to operate over DNS/UDP architectures.
// ==============================================================================
package arq

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/rustbridge"
)

// StreamState mirrors Python's Stream_State enum
type StreamState int

const (
	StateOpen StreamState = iota
	StateHalfClosedLocal
	StateHalfClosedRemote
	StateClosing
	StateReset
	StateClosed
	StateDraining
	StateTimeWait
)

// PacketEnqueuer abstracts the transmission layer (Client or Server stream)
type PacketEnqueuer interface {
	PushTXPacket(priority int, packetType uint8, sequenceNum uint16, fragmentID uint8, totalFragments uint8, compressionType uint8, ttl time.Duration, payload []byte) bool
}

type terminalOwner interface {
	OnARQClosed(reason string)
}

type queuedDataRemover interface {
	RemoveQueuedData(sequenceNum uint16) bool
}

type queuedDataNackRemover interface {
	RemoveQueuedDataNack(sequenceNum uint16) bool
}

type Logger interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Errorf(format string, args ...any)
}

type DummyLogger struct{}

func (d *DummyLogger) Debugf(f string, a ...any) {}
func (d *DummyLogger) Infof(f string, a ...any)  {}
func (d *DummyLogger) Errorf(f string, a ...any) {}

type arqDataItem struct {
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

type arqControlItem struct {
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

type adaptiveRTOState struct {
	srtt        time.Duration
	rttvar      time.Duration
	currentBase time.Duration
	initialized bool
}

type rtxJob struct {
	sn              uint16
	data            []byte
	compressionType uint8
}
type rxPayload struct {
	sn   uint16
	data []byte
}

var setupControlPacketTypes = map[uint8]bool{
	Enums.PACKET_STREAM_SYN: true,
	Enums.PACKET_SOCKS5_SYN: true,
}

type ARQ struct {
	mu sync.RWMutex

	streamID             uint16
	sessionID            uint8
	ioReady              bool
	streamWorkersStarted bool
	enqueuer             PacketEnqueuer
	localConn            io.ReadWriteCloser
	logger               Logger

	mtu             int
	compressionType uint8

	// Rust-backed ARQ core (sndBuf, rcvBuf, controlSndBuf, adaptive RTO, NACK & rtx)
	core *rustbridge.ArqCore

	// Stream lifecycle and flags
	state        StreamState
	closed       bool
	closeReason  string
	lastActivity time.Time

	closeReadSent     bool
	closeReadReceived bool
	closeReadAcked    bool
	closeReadSeqSent  *uint16

	closeWriteSent     bool
	closeWriteReceived bool
	closeWriteAcked    bool
	closeWriteSeqSent  *uint16

	rstReceived bool
	rstSent     bool
	rstAcked    bool
	rstSeqSent  *uint16

	localWriteClosed   bool
	localWriterBroken  bool
	localWritePending  bool
	stopLocalRead      bool
	deferredClose      bool
	deferredReason     string
	deferredDeadline   time.Time
	deferredPacket     uint8
	clientEOFAt        time.Time
	closeReadAckedAt   time.Time
	lastDuplicateAckAt time.Time
	waitingAck         bool
	waitingAckFor      uint8
	ackWaitDeadline    time.Time
	drainProgressAt    time.Time
	drainQueueFailAt   time.Time
	drainQueueFails    int
	drainStallLogged   bool

	IsClient bool

	// Backpressure
	windowSize        int
	receiveWindowSize int
	limit             int
	windowNotFull     chan struct{} // Acts as asyncio.Event
	writeLock         sync.Mutex    // equivalent to asyncio.Lock for writer

	// Tuning Configuration
	rto                  time.Duration
	maxRTO               time.Duration
	inactivityTimeout    time.Duration
	dataPacketTTL        time.Duration
	maxDataRetries       int
	terminalDrainTimeout time.Duration
	terminalAckWait      time.Duration

	// Control-plane tuning
	enableControlReliability bool
	controlRto               time.Duration
	controlMaxRto            time.Duration
	controlMaxRetries        int
	controlPacketTTL         time.Duration
	dataNackMaxGap           int
	dataNackInitialDelay     time.Duration
	dataNackRepeatInterval   time.Duration

	// Virtual streams do not emit local close side effects.
	isVirtual bool

	// Concurrency
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	flushSignal    chan struct{}
	rxChan         chan rxPayload
	pendingInbound int
}

type closeWriter interface {
	CloseWrite() error
}

type writeDeadlineSetter interface {
	SetWriteDeadline(time.Time) error
}

type ioErrorClass int

const (
	ioErrorFatal ioErrorClass = iota
	ioErrorTimeout
	ioErrorEOF
	ioErrorClosed
	ioErrorTransient
)

const (
	ioRetryBackoff         = 100 * time.Millisecond
	ioTransientReadBudget  = 3 * time.Second
	ioTransientWriteBudget = 3
)

func classifyIOError(err error) ioErrorClass {
	if err == nil {
		return ioErrorFatal
	}
	if errors.Is(err, io.EOF) {
		return ioErrorEOF
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return ioErrorClosed
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return ioErrorTimeout
		}
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if errors.Is(opErr.Err, syscall.EAGAIN) || errors.Is(opErr.Err, syscall.EWOULDBLOCK) || errors.Is(opErr.Err, syscall.EINTR) {
			return ioErrorTransient
		}
	}
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
		return ioErrorTransient
	}
	return ioErrorFatal
}

// Config represents the extensive ARQ tuning configuration identically ported from Python
type Config struct {
	WindowSize                  int
	RTO                         float64
	MaxRTO                      float64
	IsVirtual                   bool
	StartPaused                 bool
	EnableControlReliability    bool
	ControlRTO                  float64
	ControlMaxRTO               float64
	ControlMaxRetries           int
	InactivityTimeout           float64
	DataPacketTTL               float64
	MaxDataRetries              int
	ControlPacketTTL            float64
	DataNackMaxGap              int
	DataNackInitialDelaySeconds float64
	DataNackRepeatSeconds       float64
	TerminalDrainTimeout        float64
	TerminalAckWaitTimeout      float64
	CompressionType             uint8
	IsClient                    bool
	InboundQueueSize            int
}

type CloseOptions struct {
	Force          bool
	SendRST        bool
	SendCloseWrite bool
	SendCloseRead  bool
	AfterDrain     bool
	TTL            time.Duration
}

func (a *ARQ) IsClosed() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.closed
}

func (a *ARQ) State() StreamState {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.state
}

func (a *ARQ) HasPendingSequence(sn uint16) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.core.HasSnd(sn)
}

func (a *ARQ) sndBufLenLocked() int {
	n, _, _, _, _, _ := a.core.Counts()
	return n
}

func (a *ARQ) rcvBufLenLocked() int {
	_, n, _, _, _, _ := a.core.Counts()
	return n
}

func (a *ARQ) controlSndBufLenLocked() int {
	_, _, n, _, _, _ := a.core.Counts()
	return n
}

func (a *ARQ) rcvNxtLocked() uint16 {
	_, _, _, _, _, rn := a.core.Counts()
	return rn
}

// NewARQ instantiates a pristine reliable streaming overlay suitable for client or server
func NewARQ(streamID uint16, sessionID uint8, enqueuer PacketEnqueuer, localConn io.ReadWriteCloser, mtu int, logger Logger, cfg Config) *ARQ {
	if logger == nil {
		logger = &DummyLogger{}
	}

	windowSize := max(cfg.WindowSize, 300)
	receiveWindowSize := max(windowSize, windowSize*2)

	limit := max(int(float64(windowSize)*0.8), 50)

	a := &ARQ{
		streamID:  streamID,
		sessionID: sessionID,
		ioReady:   !cfg.StartPaused,
		enqueuer:  enqueuer,
		localConn: localConn,
		logger:    logger,
		mtu:       mtu,

		state:        StateOpen,
		lastActivity: time.Now(),

		windowSize:        windowSize,
		receiveWindowSize: receiveWindowSize,
		limit:             limit,
		windowNotFull:     make(chan struct{}, 1),
		writeLock:         sync.Mutex{},
		flushSignal:       make(chan struct{}, 1),

		inactivityTimeout:    time.Duration(maxF(120.0, cfg.InactivityTimeout) * float64(time.Second)),
		dataPacketTTL:        time.Duration(maxF(120.0, cfg.DataPacketTTL) * float64(time.Second)),
		maxDataRetries:       maxI(60, cfg.MaxDataRetries),
		terminalDrainTimeout: time.Duration(maxF(60.0, cfg.TerminalDrainTimeout) * float64(time.Second)),
		terminalAckWait:      time.Duration(maxF(30.0, cfg.TerminalAckWaitTimeout) * float64(time.Second)),

		enableControlReliability: cfg.EnableControlReliability,
		controlMaxRetries:        maxI(5, cfg.ControlMaxRetries),
		controlPacketTTL:         time.Duration(maxF(120.0, cfg.ControlPacketTTL) * float64(time.Second)),
		dataNackMaxGap:           maxI(0, cfg.DataNackMaxGap),
		dataNackInitialDelay:     time.Duration(maxF(0.0, cfg.DataNackInitialDelaySeconds) * float64(time.Second)),
		dataNackRepeatInterval:   time.Duration(maxF(0.1, cfg.DataNackRepeatSeconds) * float64(time.Second)),

		isVirtual:       cfg.IsVirtual,
		compressionType: cfg.CompressionType,

		rxChan: make(chan rxPayload, func() int {
			if cfg.InboundQueueSize > 0 {
				return cfg.InboundQueueSize
			}

			if windowSize <= 512 {
				return windowSize * 4
			} else if windowSize <= 2048 {
				return windowSize * 2
			}

			return windowSize + (windowSize / 2)
		}()),
	}

	a.streamWorkersStarted = false

	// Apply Event unblock state
	a.signalWindowNotFull()

	userMaxRto := maxF(0.05, cfg.MaxRTO)
	a.maxRTO = time.Duration(userMaxRto * float64(time.Second))
	a.rto = time.Duration(minF(maxF(0.05, cfg.RTO), userMaxRto) * float64(time.Second))

	userControlMaxRto := maxF(0.05, cfg.ControlMaxRTO)
	a.controlMaxRto = time.Duration(userControlMaxRto * float64(time.Second))
	a.controlRto = time.Duration(minF(maxF(0.05, cfg.ControlRTO), userControlMaxRto) * float64(time.Second))
	a.IsClient = cfg.IsClient

	a.core = rustbridge.NewArqCore(rustbridge.ArqCoreConfig{
		WindowSize:                a.windowSize,
		ReceiveWindowSize:         a.receiveWindowSize,
		Limit:                     a.limit,
		RTO:                       a.rto,
		MaxRTO:                    a.maxRTO,
		DataPacketTTL:             a.dataPacketTTL,
		MaxDataRetries:            a.maxDataRetries,
		EnableControlReliability:  a.enableControlReliability,
		ControlRTO:                a.controlRto,
		ControlMaxRTO:             a.controlMaxRto,
		ControlMaxRetries:         a.controlMaxRetries,
		ControlPacketTTL:          a.controlPacketTTL,
		DataNackMaxGap:            a.dataNackMaxGap,
		DataNackInitialDelay:      a.dataNackInitialDelay,
		DataNackRepeatInterval:    a.dataNackRepeatInterval,
		SetupControlSynType:       Enums.PACKET_STREAM_SYN,
		SetupControlSocks5SynType: Enums.PACKET_SOCKS5_SYN,
	})

	a.ctx, a.cancel = context.WithCancel(context.Background())
	return a
}

// Start launches the core background loops for IO multiplexing and retransmission
func (a *ARQ) Start() {
	a.wg.Add(1)
	go a.retransmitLoop()

	a.wg.Add(1)
	go a.rxLoop()

	if a.ioReady {
		a.startStreamWorkers()
	}
}

func (a *ARQ) startStreamWorkers() {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.streamWorkersStarted {
		return
	}

	if a.localConn == nil {
		return
	}

	a.streamWorkersStarted = true

	a.wg.Add(1)
	go a.ioLoop()

	a.wg.Add(1)
	go a.writeLoop()

	a.signalFlushReady()
}

func (a *ARQ) SetLocalConn(conn io.ReadWriteCloser) {
	a.mu.Lock()
	if a.localConn != nil {
		a.mu.Unlock()
		return
	}
	a.localConn = conn
	shouldStart := a.ctx != nil && a.ctx.Err() == nil && a.ioReady
	a.mu.Unlock()

	if shouldStart {
		a.startStreamWorkers()
		a.signalFlushReady()
	}
}

func (a *ARQ) SetIOReady(ready bool) {
	a.mu.Lock()
	changed := a.ioReady != ready
	a.ioReady = ready
	a.mu.Unlock()

	if !changed {
		return
	}

	if ready {
		a.startStreamWorkers()
		a.signalFlushReady()
	}
}

// Done returns a channel that is closed when the ARQ context is cancelled or the stream is closed.
func (a *ARQ) Done() <-chan struct{} {
	return a.ctx.Done()
}

// ---------------------------------------------------------------------
// Small Utilities
// ---------------------------------------------------------------------

func minF(x, y float64) float64 {
	if x < y {
		return x
	}
	return y
}

func maxF(x, y float64) float64 {
	if x > y {
		return x
	}
	return y
}

func maxI(x, y int) int {
	if x > y {
		return x
	}
	return y
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func clampDuration(v, minV, maxV time.Duration) time.Duration {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func updateAdaptiveRTO(state adaptiveRTOState, sample, minRTO, maxRTO time.Duration) adaptiveRTOState {
	sample = clampDuration(sample, minRTO, maxRTO)

	if !state.initialized {
		state.srtt = sample
		state.rttvar = sample / 2
		state.initialized = true
	} else {
		delta := absDuration(state.srtt - sample)
		state.rttvar = time.Duration((3*state.rttvar + delta) / 4)
		state.srtt = time.Duration((7*state.srtt + sample) / 8)
	}

	state.currentBase = clampDuration(state.srtt+4*state.rttvar, minRTO, maxRTO)
	return state
}

const (
	dataRetransmitRTOGrowthFactor    = 1.35
	controlRetransmitRTOGrowthFactor = 1.25
	setupControlRTOGrowthFactor      = 1.15
)

// ---------------------------------------------------------------------
// Flow Control & Shared State Helpers
// ---------------------------------------------------------------------

func (a *ARQ) signalWindowNotFull() {
	select {
	case a.windowNotFull <- struct{}{}:
	default:
	}
}

func (a *ARQ) waitWindowNotFull() {
	timer := time.NewTimer(200 * time.Millisecond)
	waitStarted := time.Time{}
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()

	for {
		a.mu.RLock()
		sndBufLen := a.sndBufLenLocked()
		if sndBufLen < a.limit || a.closed {
			a.mu.RUnlock()
			return
		}
		a.mu.RUnlock()

		now := time.Now()
		if waitStarted.IsZero() {
			waitStarted = now
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(200 * time.Millisecond)

		select {
		case <-a.windowNotFull:
		case <-timer.C:
		case <-a.ctx.Done():
			return
		}
	}
}

func (a *ARQ) signalFlushReady() {
	select {
	case a.flushSignal <- struct{}{}:
	default:
	}
}

// IsReset checks whether stream is explicitly in reset path
func (a *ARQ) IsReset() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.state == StateReset || a.rstReceived || a.rstSent
}

// setState atomically transitions the stream
func (a *ARQ) setState(newState StreamState) {
	a.state = newState
}

func (a *ARQ) closeReadReceivedLocked() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.closeReadReceived
}

func (a *ARQ) isClosed() bool {
	return a.IsClosed()
}

// clearAllQueues is used to wipe state instantly (RST / Abort semantics)
// Caller must hold a.mu.
func (a *ARQ) clearAllQueues(clearControl bool) {
	a.core.ClearAll(clearControl)
	a.signalWindowNotFull()
}

func (a *ARQ) clearOutboundStateLocked(clearControl bool) {
	sndKeys, nackKeys := a.core.ClearOutbound(clearControl)
	if remover, ok := a.enqueuer.(queuedDataRemover); ok {
		for _, sn := range sndKeys {
			remover.RemoveQueuedData(sn)
		}
	}

	if nackRemover, ok := a.enqueuer.(queuedDataNackRemover); ok {
		for _, sn := range nackKeys {
			nackRemover.RemoveQueuedDataNack(sn)
		}
	}

	a.signalWindowNotFull()
}

func (a *ARQ) contiguousReadyLocked() int {
	return a.core.RcvContiguousReady()
}

func formatAgoFrom(now time.Time, ts time.Time) string {
	if ts.IsZero() {
		return "-"
	}
	return now.Sub(ts).Round(time.Millisecond).String()
}

func formatDeadlineDelta(now time.Time, deadline time.Time) string {
	if deadline.IsZero() {
		return "-"
	}
	delta := deadline.Sub(now).Round(time.Millisecond)
	return delta.String()
}

func (a *ARQ) currentDataBaseRTO() time.Duration {
	_, base := a.core.RTOInfo(false)
	return base
}

func (a *ARQ) currentControlBaseRTO() time.Duration {
	_, base := a.core.RTOInfo(true)
	return base
}

func (a *ARQ) noteSuccessfulDataSample(sample time.Duration) {
	a.mu.Lock()
	a.core.NoteRTOSample(false, sample)
	a.mu.Unlock()
}

func (a *ARQ) noteSuccessfulControlSample(sample time.Duration) {
	a.mu.Lock()
	a.core.NoteRTOSample(true, sample)
	a.mu.Unlock()
}

func (a *ARQ) NoteTXPacketDequeued(packetType uint8, sequenceNum uint16, fragmentID uint8) {
	now := time.Now()

	a.mu.Lock()
	defer a.mu.Unlock()

	isData := packetType == Enums.PACKET_STREAM_DATA || packetType == Enums.PACKET_STREAM_RESEND
	a.core.NoteTXDequeued(isData, packetType, sequenceNum, fragmentID, now)
}

// ---------------------------------------------------------------------
// Transitions & Hooks
// ---------------------------------------------------------------------
func (a *ARQ) MarkCloseReadSent() {
	a.mu.Lock()
	a.closeReadSent = true

	if a.closeReadReceived {
		a.setState(StateClosing)
	} else {
		a.setState(StateHalfClosedLocal)
	}
	a.mu.Unlock()

	a.tryFinalizeRemoteEOF()
}

func (a *ARQ) MarkCloseReadReceived() {
	a.mu.Lock()
	if a.isVirtual {
		a.mu.Unlock()
		return
	}

	a.closeReadReceived = true

	if a.closeReadSent {
		a.setState(StateClosing)
	} else {
		a.setState(StateHalfClosedRemote)
	}
	a.mu.Unlock()

	a.signalFlushReady()
	a.tryFinalizeRemoteEOF()
}

func (a *ARQ) markCloseReadAcked() {
	a.mu.Lock()
	a.closeReadAcked = true
	a.closeReadAckedAt = time.Now()

	if a.closeReadReceived {
		a.setState(StateClosing)
	}

	a.mu.Unlock()
}

func (a *ARQ) MarkCloseWriteSent() {
	a.mu.Lock()
	a.closeWriteSent = true
	a.localWriterBroken = true
	a.localWriteClosed = true
	a.core.ClearRcvOnly()
	if a.closeReadReceived {
		a.setState(StateClosing)
	}
	a.mu.Unlock()
}

func (a *ARQ) MarkCloseWriteReceived() {
	a.mu.Lock()
	if a.isVirtual {
		a.mu.Unlock()
		return
	}
	a.closeWriteReceived = true
	a.stopLocalRead = true

	sndKeys := a.core.ClearSndOnly()
	if remover, ok := a.enqueuer.(queuedDataRemover); ok {
		for _, sn := range sndKeys {
			remover.RemoveQueuedData(sn)
		}
	}
	a.signalWindowNotFull()
	a.mu.Unlock()

	// A peer close-write can empty outbound state without passing through ReceiveAck.
	// If we were draining toward a deferred terminal packet, re-evaluate it now.
	a.settleTerminalDrain()
	a.tryFinalizeRemoteEOF()
}

func (a *ARQ) markCloseWriteAcked() {
	a.mu.Lock()
	a.closeWriteAcked = true
	a.localWriterBroken = true
	a.localWriteClosed = true
	a.mu.Unlock()
}

func (a *ARQ) maybeInitiateClientCloseReadAfterWriterBreak() {
	a.mu.Lock()
	shouldInitiate := a.IsClient &&
		a.localWriterBroken &&
		!a.closed &&
		!a.rstSent &&
		!a.rstReceived &&
		!a.closeReadSent &&
		!a.closeReadReceived
	pendingOutbound := a.sndBufLenLocked() > 0 || a.localWritePending
	a.mu.Unlock()

	if !shouldInitiate {
		return
	}

	a.Close("Client local endpoint disconnected after write side closed", CloseOptions{
		SendCloseRead: true,
		AfterDrain:    pendingOutbound,
	})
}

func (a *ARQ) tryFinalizeClientLocalDisconnect() {
	a.mu.Lock()
	sndLen, rcvLen, _, _, _, _ := a.core.Counts()
	shouldClose := a.IsClient &&
		!a.closed &&
		a.localWriterBroken &&
		a.closeWriteAcked &&
		a.closeReadSent &&
		a.closeReadAcked &&
		sndLen == 0 &&
		rcvLen == 0 &&
		a.pendingInbound == 0 &&
		!a.localWritePending &&
		!a.waitingAck &&
		!a.deferredClose
	a.mu.Unlock()

	if shouldClose {
		a.finalizeClose("client local disconnect completed")
	}
}

func (a *ARQ) markLocalWriterBroken(reason string) {
	a.mu.Lock()
	a.localWriterBroken = true
	a.localWritePending = false
	a.core.ClearRcvOnly()
	a.mu.Unlock()
}

func (a *ARQ) noteClientEOF(now time.Time) {
	a.mu.Lock()
	if a.IsClient && a.clientEOFAt.IsZero() {
		a.clientEOFAt = now
	}
	a.mu.Unlock()
}

func (a *ARQ) halfCloseLocalWriter() {
	a.mu.Lock()
	if a.localWriteClosed || a.closed {
		a.mu.Unlock()
		return
	}

	a.localWriteClosed = true
	conn := a.localConn
	a.mu.Unlock()

	if conn == nil {
		return
	}

	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

func (a *ARQ) clearWaitingAck(packetType uint8) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.waitingAck && a.waitingAckFor == packetType {
		a.waitingAck = false
		a.waitingAckFor = 0
		a.ackWaitDeadline = time.Time{}
	}
}

func (a *ARQ) resetDrainTrackingLocked(now time.Time) {
	a.drainProgressAt = now
	a.drainQueueFailAt = time.Time{}
	a.drainQueueFails = 0
	a.drainStallLogged = false
}

func (a *ARQ) noteDrainProgressLocked(now time.Time) {
	a.resetDrainTrackingLocked(now)
}

func (a *ARQ) noteDrainQueueFailure(now time.Time) {
	a.mu.Lock()
	if a.deferredClose || a.state == StateDraining {
		a.drainQueueFailAt = now
		a.drainQueueFails++
	}
	a.mu.Unlock()
}

func (a *ARQ) runFinalAckWatchdog(now time.Time) {
	a.mu.Lock()
	shouldAck := !a.closed &&
		!a.rstSent &&
		!a.rstReceived &&
		a.IsClient &&
		a.closeReadSent &&
		a.closeReadAcked &&
		!a.closeReadReceived &&
		!a.closeWriteSent &&
		!a.closeWriteAcked &&
		!a.closeWriteReceived &&
		!a.localWriterBroken &&
		a.rcvBufLenLocked() == 0 &&
		a.pendingInbound == 0 &&
		!a.localWritePending &&
		a.rcvNxtLocked() > 0 &&
		now.Sub(a.lastActivity) >= 2*time.Second &&
		(a.lastDuplicateAckAt.IsZero() || now.Sub(a.lastDuplicateAckAt) >= 2*time.Second)
	if !shouldAck {
		a.mu.Unlock()
		return
	}

	ackSN := a.rcvNxtLocked() - 1
	lastActivityAgo := now.Sub(a.lastActivity).Round(time.Millisecond)
	a.lastDuplicateAckAt = now
	a.mu.Unlock()

	a.logger.Debugf(
		"ARQ Final ACK Watchdog | Session: %d | Stream: %d | AckSeq: %d | LastActivityAgo: %s",
		a.sessionID,
		a.streamID,
		ackSN,
		lastActivityAgo,
	)

	a.enqueuer.PushTXPacket(
		Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_ACK),
		Enums.PACKET_STREAM_DATA_ACK,
		ackSN, 0, 0, 0, 0, nil,
	)
}

func (a *ARQ) clearTrackedControlPacket(packetType uint8, sequenceNum uint16, fragmentID uint8) {
	a.mu.Lock()
	a.core.CtrlClearKey(packetType, sequenceNum, fragmentID)
	a.mu.Unlock()
}

func (a *ARQ) tryFinalizeRemoteEOF() {
	a.mu.Lock()
	waitingForCloseReadAck := a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_READ
	receiveDrained := (a.rcvBufLenLocked() == 0 && a.pendingInbound == 0) || a.localWriterBroken
	writeSideSettled := (!a.localWriterBroken && (!a.closeWriteSent || a.closeWriteAcked)) ||
		(a.localWriterBroken && (a.closeWriteAcked || a.closeWriteReceived))
	shouldClose := !a.closed &&
		a.closeReadReceived &&
		receiveDrained &&
		(!a.localWritePending || a.localWriterBroken) &&
		(a.closeReadAcked || (a.closeReadSent && !waitingForCloseReadAck)) &&
		writeSideSettled
	a.mu.Unlock()

	if shouldClose {
		a.finalizeClose("close handshake completed")
		return
	}

	a.tryFinalizeClientLocalDisconnect()
}

func (a *ARQ) tryFinalizePeerResetDrain() bool {
	a.mu.Lock()
	if !a.rstReceived || a.closed {
		a.mu.Unlock()
		return false
	}

	contiguousReady := a.contiguousReadyLocked()
	rcvBufLen := a.rcvBufLenLocked()
	pendingInbound := a.pendingInbound
	localWritePending := a.localWritePending
	a.mu.Unlock()

	if contiguousReady > 0 {
		a.signalFlushReady()
		return false
	}

	if localWritePending || pendingInbound > 0 {
		return false
	}

	if rcvBufLen > 0 {
		a.finalizeClose("peer reset received with non-contiguous buffered data")
		return true
	}

	a.finalizeClose("peer reset received")
	return true
}

func (a *ARQ) MarkRstSent() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rstSent = true
	a.clearAllQueues(true)
	a.setState(StateReset)
}

func (a *ARQ) MarkRstReceived() {
	a.mu.Lock()
	if a.isVirtual {
		a.mu.Unlock()
		return
	}

	a.rstReceived = true
	a.stopLocalRead = true
	a.clearOutboundStateLocked(true)
	a.setState(StateReset)
	a.mu.Unlock()
	a.signalFlushReady()
}

func (a *ARQ) markRstAcked() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rstAcked = true
	a.clearAllQueues(true)
	a.setState(StateReset)
}

// ---------------------------------------------------------------------
// Core Loops
// ---------------------------------------------------------------------

// ioLoop reads from local socket data and enqueues reliable outbound packets
func (a *ARQ) ioLoop() {
	defer a.wg.Done()

	resetRequired := false
	resetAfterDrain := false
	gracefulEOF := false
	alreadyHandled := false
	var errorReason string
	var transientReadSince time.Time

	buf := make([]byte, max(a.mtu, 1))
	ioReadyTimer := time.NewTimer(100 * time.Millisecond)
	defer func() {
		if !ioReadyTimer.Stop() {
			select {
			case <-ioReadyTimer.C:
			default:
			}
		}
	}()

	for !a.isClosed() {
		a.waitWindowNotFull()

		a.mu.Lock()
		if a.stopLocalRead || a.closed {
			a.mu.Unlock()
			alreadyHandled = true
			break
		}

		if !a.ioReady {
			a.mu.Unlock()
			if !ioReadyTimer.Stop() {
				select {
				case <-ioReadyTimer.C:
				default:
				}
			}
			ioReadyTimer.Reset(100 * time.Millisecond)
			select {
			case <-a.ctx.Done():
				return
			case <-ioReadyTimer.C:
				continue
			}
		}

		if a.localConn == nil {
			a.mu.Unlock()
			errorReason = "Local connection missing"
			resetRequired = true
			break
		}
		localConn := a.localConn
		a.mu.Unlock()

		if c, ok := localConn.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		}

		n, err := localConn.Read(buf)
		if n > 0 {
			transientReadSince = time.Time{}
			raw := append([]byte(nil), buf[:n]...)

			now := time.Now()
			a.mu.Lock()
			a.lastActivity = now
			sn, _ := a.core.SndInsertNext(raw, a.compressionType, 0, now)
			a.mu.Unlock()

			ok := a.enqueuer.PushTXPacket(
				Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA),
				Enums.PACKET_STREAM_DATA,
				sn, 0, 0, a.compressionType, 0, raw,
			)
			if !ok {
				a.mu.Lock()
				a.core.SndMarkEnqueueFailed(sn, time.Now())
				a.mu.Unlock()
			}
		}

		if err != nil {
			switch classifyIOError(err) {
			case ioErrorTimeout:
				transientReadSince = time.Time{}
				continue
			case ioErrorTransient:
				now := time.Now()
				if transientReadSince.IsZero() {
					transientReadSince = now
				} else if now.Sub(transientReadSince) > ioTransientReadBudget {
					errorReason = "Repeated transient read errors: " + err.Error()
					resetRequired = true
					resetAfterDrain = n > 0
					break
				}
				time.Sleep(ioRetryBackoff)
				continue
			case ioErrorEOF:
				transientReadSince = time.Time{}
				errorReason = "Local App Closed Connection (EOF)"
				a.noteClientEOF(time.Now())
				gracefulEOF = true
			case ioErrorClosed:
				transientReadSince = time.Time{}
				if a.isGracefulCloseInProgress() {
					alreadyHandled = true
					break
				}
				errorReason = "Local connection closed"
				resetRequired = true
				resetAfterDrain = n > 0
			default:
				transientReadSince = time.Time{}
				errorReason = "Read Error: " + err.Error()
				resetRequired = true
				resetAfterDrain = n > 0
			}
			break
		}

		if n <= 0 {
			continue
		}
	}

	if a.isClosed() || alreadyHandled {
		return
	}

	if resetRequired {
		a.Close(errorReason, CloseOptions{SendRST: true, AfterDrain: resetAfterDrain})
		return
	}

	if gracefulEOF {
		a.Close(errorReason, CloseOptions{SendCloseRead: true, AfterDrain: true})
		return
	}
}

// ---------------------------------------------------------------------
// Terminal Emit / Drain Helpers
// ---------------------------------------------------------------------

// deferTerminalPacket arms a drain-before-terminal phase.
// It stops new local reads, waits for pending outbound data to drain,
// then `settleTerminalDrain` decides whether to emit the requested close packet or fall back to RST.
func (a *ARQ) deferTerminalPacket(reason string, packetType uint8) {
	a.mu.Lock()
	if a.closed || a.isVirtual {
		a.mu.Unlock()
		return
	}

	if a.state != StateReset && a.state != StateClosed {
		a.setState(StateDraining)
	}

	a.stopLocalRead = true
	a.deferredClose = true
	a.deferredReason = reason
	a.deferredPacket = packetType

	deadline := time.Now().Add(a.terminalDrainTimeout)
	if a.deferredDeadline.IsZero() || deadline.After(a.deferredDeadline) {
		a.deferredDeadline = deadline
	}
	a.resetDrainTrackingLocked(time.Now())

	sndBufLen := a.sndBufLenLocked()
	a.mu.Unlock()

	if sndBufLen == 0 {
		a.settleTerminalDrain()
	}
}

// settleTerminalDrain completes a previously deferred terminal close.
func (a *ARQ) settleTerminalDrain() {
	var (
		packetType uint8
		shouldEmit bool
		reason     string
	)

	a.mu.Lock()
	if a.closed || !a.deferredClose {
		a.mu.Unlock()
		return
	}

	switch {
	case a.sndBufLenLocked() == 0:
		shouldEmit = true
		packetType = a.deferredPacket
		reason = a.deferredReason
	case !a.deferredDeadline.IsZero() && time.Now().After(a.deferredDeadline):
		shouldEmit = true
		packetType = Enums.PACKET_STREAM_RST
		reason = a.deferredReason + " but drain timeout expired"
	default:
		a.mu.Unlock()
		return
	}

	a.deferredClose = false
	a.deferredReason = ""
	a.deferredDeadline = time.Time{}
	a.deferredPacket = 0
	a.mu.Unlock()
	if shouldEmit {
		a.Close(reason, CloseOptions{
			SendCloseRead:  packetType == Enums.PACKET_STREAM_CLOSE_READ,
			SendCloseWrite: packetType == Enums.PACKET_STREAM_CLOSE_WRITE,
			SendRST:        packetType == Enums.PACKET_STREAM_RST,
		})
	}
}

func (a *ARQ) emitTerminalPacketWithTTL(packetType uint8, reason string, ttl time.Duration) {
	a.mu.Lock()
	if a.closed || a.isVirtual {
		a.mu.Unlock()
		return
	}

	a.closeReason = reason
	a.stopLocalRead = true
	a.deferredClose = false
	a.deferredReason = ""
	a.deferredDeadline = time.Time{}
	a.deferredPacket = 0

	if a.waitingAck && a.waitingAckFor == packetType {
		a.mu.Unlock()
		return
	}

	switch packetType {
	case Enums.PACKET_STREAM_CLOSE_READ:
		if a.rstSent || a.rstReceived || a.closeReadSent {
			a.mu.Unlock()
			return
		}
		if a.closeReadSeqSent == nil {
			seq := uint16(0)
			a.closeReadSeqSent = &seq
		}
		seq := *a.closeReadSeqSent
		a.waitingAck = true
		a.waitingAckFor = packetType
		a.ackWaitDeadline = time.Now().Add(a.terminalAckWait)
		a.mu.Unlock()

		a.MarkCloseReadSent()
		ackType := uint8(Enums.PACKET_STREAM_CLOSE_READ_ACK)
		a.SendControlPacketWithTTL(Enums.PACKET_STREAM_CLOSE_READ, seq, 0, 0, nil, Enums.DefaultPacketPriority(Enums.PACKET_STREAM_CLOSE_READ), a.enableControlReliability, &ackType, ttl)
	case Enums.PACKET_STREAM_CLOSE_WRITE:
		if a.rstReceived || a.rstSent || a.closeWriteSent {
			a.mu.Unlock()
			return
		}
		if a.closeWriteSeqSent == nil {
			seq := uint16(0)
			a.closeWriteSeqSent = &seq
		}
		seq := *a.closeWriteSeqSent
		a.waitingAck = true
		a.waitingAckFor = packetType
		a.ackWaitDeadline = time.Now().Add(a.terminalAckWait)
		a.mu.Unlock()

		a.MarkCloseWriteSent()
		ackType := uint8(Enums.PACKET_STREAM_CLOSE_WRITE_ACK)
		a.SendControlPacketWithTTL(Enums.PACKET_STREAM_CLOSE_WRITE, seq, 0, 0, nil, Enums.DefaultPacketPriority(Enums.PACKET_STREAM_CLOSE_WRITE), a.enableControlReliability, &ackType, ttl)
	case Enums.PACKET_STREAM_RST:
		if a.rstReceived || a.rstSent {
			a.mu.Unlock()
			return
		}
		if a.rstSeqSent == nil {
			seq := uint16(0)
			a.rstSeqSent = &seq
		}
		rstSeq := *a.rstSeqSent
		a.clearAllQueues(true)
		a.waitingAck = true
		a.waitingAckFor = packetType
		a.ackWaitDeadline = time.Now().Add(a.terminalAckWait)
		a.mu.Unlock()

		a.MarkRstSent()
		ackType := uint8(Enums.PACKET_STREAM_RST_ACK)
		a.SendControlPacketWithTTL(Enums.PACKET_STREAM_RST, rstSeq, 0, 0, nil, Enums.DefaultPacketPriority(Enums.PACKET_STREAM_RST), a.enableControlReliability, &ackType, ttl)
	default:
		a.mu.Unlock()
	}
}

// ---------------------------------------------------------------------
// Retransmit Scheduler
// ---------------------------------------------------------------------

func (a *ARQ) retransmitLoop() {
	defer a.wg.Done()

	timer := time.NewTimer(100 * time.Millisecond)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()

	for {
		a.mu.Lock()
		rtoFactor := a.rto
		if a.enableControlReliability && a.controlRto < rtoFactor {
			rtoFactor = a.controlRto
		}

		baseInterval := max(rtoFactor/3, 50*time.Millisecond)

		sndLen, _, ctrlLen, _, _, _ := a.core.Counts()
		hasPending := sndLen > 0 || (a.enableControlReliability && ctrlLen > 0)
		a.mu.Unlock()

		interval := baseInterval
		if !hasPending {
			interval = max(baseInterval*4, 100*time.Millisecond)
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(interval)
		select {
		case <-a.ctx.Done():
			return
		case <-timer.C:
		}

		func() {
			defer func() {
				if r := recover(); r != nil {
					a.logger.Debugf("Retransmit check panic on stream %d: %v", a.streamID, r)
				}
			}()
			a.checkRetransmits()
		}()
	}
}

// ---------------------------------------------------------------------
// Data Plane
// ---------------------------------------------------------------------

// ReceiveData handles inbound STREAM_DATA and emit STREAM_DATA_ACK.
func (a *ARQ) ReceiveData(sn uint16, data []byte) bool {
	a.mu.Lock()
	if a.closed || a.rstReceived || a.rstSent {
		a.mu.Unlock()
		return false
	}

	if a.localWriterBroken {
		needCloseWrite := a.localWriterBroken &&
			!a.closeWriteSent &&
			!(a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_WRITE) &&
			!a.closed &&
			!a.rstReceived &&
			!a.rstSent
		a.mu.Unlock()
		if needCloseWrite {
			a.Close("Inbound data received after local writer closed", CloseOptions{SendCloseWrite: true})
		}
		return false
	}

	a.pendingInbound++
	a.mu.Unlock()

	safeData := append([]byte(nil), data...)

	select {
	case a.rxChan <- rxPayload{sn: sn, data: safeData}:
		return true
	default:
		a.mu.Lock()
		if a.pendingInbound > 0 {
			a.pendingInbound--
		}
		a.mu.Unlock()
		return false
	}
}

func (a *ARQ) rxLoop() {
	defer a.wg.Done()

	for {
		select {
		case <-a.ctx.Done():
			drained := 0
			for {
				select {
				case <-a.rxChan:
					drained++
				default:
					if drained > 0 {
						a.mu.Lock()
						a.pendingInbound -= drained
						if a.pendingInbound < 0 {
							a.pendingInbound = 0
						}
						a.mu.Unlock()
					}
					return
				}
			}
		case payload := <-a.rxChan:
			a.processReceivedData(payload.sn, payload.data)
		}
	}
}

// processReceivedData handles inbound data on the original per-packet path so
// ACK/NACK/flush timing stays conservative under heavy loss and reordering.
func (a *ARQ) processReceivedData(sn uint16, data []byte) {
	now := time.Now()

	a.mu.Lock()
	if a.pendingInbound > 0 {
		a.pendingInbound--
	}

	if a.localWriterBroken || a.closeWriteSent || a.closeWriteAcked {
		needCloseWrite := a.localWriterBroken &&
			!a.closeWriteSent &&
			!(a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_WRITE) &&
			!a.closed &&
			!a.rstReceived &&
			!a.rstSent
		a.mu.Unlock()
		if needCloseWrite {
			a.Close("Inbound data received after local writer closed", CloseOptions{SendCloseWrite: true})
		}
		return
	}

	a.lastActivity = now
	status := a.core.RcvInsert(sn, data)
	a.mu.Unlock()

	if status == 0 {
		a.enqueuer.PushTXPacket(
			Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_ACK),
			Enums.PACKET_STREAM_DATA_ACK,
			sn, 0, 0, 0, 0, nil,
		)
		return
	}
	if status == 1 {
		return
	}

	a.enqueuer.PushTXPacket(
		Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_ACK),
		Enums.PACKET_STREAM_DATA_ACK,
		sn, 0, 0, 0, 0, nil,
	)

	if status == 3 {
		if remover, ok := a.enqueuer.(queuedDataNackRemover); ok {
			remover.RemoveQueuedDataNack(sn)
		}
	}
	a.maybeSendDataNacks(sn)
	a.signalFlushReady()
}

func (a *ARQ) processReceivedDataBatch(batch []rxPayload) {
	for _, payload := range batch {
		a.processReceivedData(payload.sn, payload.data)
	}
}

func (a *ARQ) writeLoop() {
	defer a.wg.Done()

	for {
		// Check rcvBuf before blocking — signals may have been coalesced
		// while we were writing, so data can be ready without a new signal.
		a.mu.RLock()
		hasReady := a.core.RcvHasReady()
		a.mu.RUnlock()

		if !hasReady {
			select {
			case <-a.ctx.Done():
				return
			case <-a.flushSignal:
			}
		}

		for {
			if a.isClosed() {
				return
			}

			a.mu.Lock()
			if !a.ioReady || a.closed {
				a.mu.Unlock()
				break
			}

			if a.localConn == nil {
				a.mu.Unlock()
				a.Close("Local connection missing for writer", CloseOptions{SendRST: true, AfterDrain: true})
				return
			}

			drainedChunks, merged := a.core.RcvDrainContiguous()
			a.localWritePending = drainedChunks > 0
			conn := a.localConn
			a.mu.Unlock()

			if drainedChunks == 0 {
				a.mu.Lock()
				cr := a.closeReadReceived
				rstReceived := a.rstReceived
				pendingInbound := a.pendingInbound
				a.mu.Unlock()
				if cr && pendingInbound == 0 {
					a.halfCloseLocalWriter()
				}
				if rstReceived && a.tryFinalizePeerResetDrain() {
					return
				}
				a.tryFinalizeRemoteEOF()
				break
			}

			shouldExit := false
			recheckClose := false
			func() {
				defer func() {
					a.mu.Lock()
					a.localWritePending = false
					a.mu.Unlock()
					if recheckClose {
						a.tryFinalizeRemoteEOF()
					}
				}()

				{
					remaining := merged
					transientRetries := 0
					for len(remaining) > 0 {
						if wd, ok := conn.(writeDeadlineSetter); ok {
							_ = wd.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
						}
						a.writeLock.Lock()
						n, err := conn.Write(remaining)
						a.writeLock.Unlock()
						if n > 0 {
							remaining = remaining[n:]
						}
						if err == nil {
							continue
						}

						class := classifyIOError(err)
						if class == ioErrorTimeout || class == ioErrorTransient {
							if transientRetries >= ioTransientWriteBudget {
								a.markLocalWriterBroken("local app write timeout/transient budget exceeded: " + err.Error())
								if a.isGracefulCloseInProgress() {
									a.Close("Local App Write Error during graceful close: "+err.Error(), CloseOptions{SendCloseWrite: true})
									shouldExit = true
									return
								}
								a.Close("Local App Write Error: "+err.Error(), CloseOptions{SendCloseWrite: true})
								shouldExit = true
								return
							}
							transientRetries++
							time.Sleep(ioRetryBackoff)
							continue
						}

						if class == ioErrorEOF || class == ioErrorClosed {
							a.markLocalWriterBroken("local app writer closed: " + err.Error())
							if a.isGracefulCloseInProgress() {
								a.Close("Local App Closed Connection (writer closed during graceful close)", CloseOptions{SendCloseWrite: true})
								shouldExit = true
								return
							}
							a.Close("Local App Closed Connection (writer closed)", CloseOptions{SendCloseWrite: true})
							shouldExit = true
							return
						}

						if a.isGracefulCloseInProgress() {
							a.markLocalWriterBroken("local app write error during graceful close: " + err.Error())
							a.Close("Local App Write Error during graceful close: "+err.Error(), CloseOptions{SendCloseWrite: true})
							shouldExit = true
							return
						}
						a.markLocalWriterBroken("local app write error: " + err.Error())
						a.Close("Local App Write Error: "+err.Error(), CloseOptions{SendCloseWrite: true})
						shouldExit = true
						return
					}
				}
			}()
			if shouldExit {
				return
			}
			if a.tryFinalizePeerResetDrain() {
				return
			}
			a.tryFinalizeRemoteEOF()
		}
	}
}

func (a *ARQ) isGracefulCloseInProgress() bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return true
	}

	if a.waitingAck && (a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_READ || a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_WRITE) {
		return true
	}

	if a.deferredClose && (a.deferredPacket == Enums.PACKET_STREAM_CLOSE_READ || a.deferredPacket == Enums.PACKET_STREAM_CLOSE_WRITE) {
		return true
	}

	switch a.state {
	case StateHalfClosedLocal, StateHalfClosedRemote, StateClosing, StateDraining, StateTimeWait:
		return true
	}

	return a.closeReadSent || a.closeReadReceived || a.closeWriteSent || a.closeWriteReceived
}

// ReceiveAck resolves inbound STREAM_DATA_ACK and frees SEND_WINDOW backpressure buffer slots.
// It returns true only when this ARQ instance was actually tracking the data packet.
func (a *ARQ) ReceiveAck(packetType uint8, sn uint16) bool {
	a.mu.Lock()
	now := time.Now()
	a.lastActivity = now
	handled, shouldSignalWindow, sampleEligible, sample := a.core.SndAck(sn, now)
	if handled && (a.deferredClose || a.state == StateDraining) {
		a.noteDrainProgressLocked(now)
	}
	a.mu.Unlock()

	if shouldSignalWindow {
		a.signalWindowNotFull()
	}

	if handled {
		if sampleEligible {
			a.noteSuccessfulDataSample(sample)
		}
		if remover, ok := a.enqueuer.(queuedDataRemover); ok {
			remover.RemoveQueuedData(sn)
		}

		if a.closeReadReceivedLocked() {
			a.tryFinalizeRemoteEOF()
		}
		a.settleTerminalDrain()
	}
	return handled
}

func (a *ARQ) HandleDataNack(sn uint16) bool {
	if a.isClosed() || a.IsReset() {
		return false
	}

	now := time.Now()
	a.mu.Lock()
	a.lastActivity = now
	okPrep, prevNs, compressionType, ttl, data := a.core.SndNackPrepare(sn, now)
	a.mu.Unlock()
	if !okPrep {
		return false
	}

	ok := a.enqueuer.PushTXPacket(
		Enums.DefaultPacketPriority(Enums.PACKET_STREAM_RESEND),
		Enums.PACKET_STREAM_RESEND,
		sn, 0, 0, compressionType, ttl, data,
	)
	a.mu.Lock()
	a.core.SndNackFinish(sn, ok, now, prevNs)
	a.mu.Unlock()
	return ok
}

func (a *ARQ) maybeSendDataNacks(sn uint16) {
	if a == nil || a.dataNackMaxGap <= 0 {
		return
	}

	now := time.Now()
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	missingSeqs := a.core.NackOnReceive(sn, now)
	a.mu.Unlock()

	for _, missing := range missingSeqs {
		if !a.enqueuer.PushTXPacket(
			Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_NACK),
			Enums.PACKET_STREAM_DATA_NACK,
			missing, 0, 0, 0, 0, nil,
		) {
			a.noteDrainQueueFailure(now)
			continue
		}
		a.mu.Lock()
		a.core.NackNoteSent(missing, now)
		a.mu.Unlock()
	}
}

func (a *ARQ) runGapRecoveryWatchdog(now time.Time) {
	if a == nil || a.dataNackMaxGap <= 0 || a.isClosed() {
		return
	}

	a.mu.Lock()
	if a.closed || now.Sub(a.lastActivity) < a.dataNackRepeatInterval {
		a.mu.Unlock()
		return
	}
	missingSeqs := a.core.NackGapRecovery(now)
	a.mu.Unlock()

	for _, missing := range missingSeqs {
		if !a.enqueuer.PushTXPacket(
			Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_NACK),
			Enums.PACKET_STREAM_DATA_NACK,
			missing, 0, 0, 0, 0, nil,
		) {
			continue
		}
		a.mu.Lock()
		a.core.NackNoteSent(missing, now)
		a.mu.Unlock()
	}
}

// ---------------------------------------------------------------------
// Control Plane Verification
// ---------------------------------------------------------------------

func (a *ARQ) SendControlPacketWithTTL(packetType uint8, sequenceNum uint16, fragmentID uint8, totalFragments uint8, payload []byte, priority int, trackForAck bool, customAckType *uint8, ttl time.Duration) bool {
	copyData := append([]byte(nil), payload...)
	priority = Enums.NormalizePacketPriority(packetType, priority)

	if !a.enableControlReliability || !trackForAck {
		return a.enqueuer.PushTXPacket(priority, packetType, sequenceNum, fragmentID, totalFragments, 0, ttl, copyData)
	}

	var expectedAck uint8
	if customAckType != nil {
		expectedAck = *customAckType
	} else {
		val, ok := Enums.ControlAckFor(packetType)
		if !ok {
			return true
		}
		expectedAck = val
	}

	now := time.Now()

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.core.CtrlHasKey(packetType, sequenceNum, fragmentID) {
		return true
	}

	ok := a.enqueuer.PushTXPacket(priority, packetType, sequenceNum, fragmentID, totalFragments, 0, ttl, copyData)
	a.core.CtrlInsert(packetType, sequenceNum, fragmentID, totalFragments, expectedAck, priority, ttl, copyData, now, ok)
	return ok
}

func (a *ARQ) handleTrackedPacketTTLExpiry(packetType uint8, reason string) {
	if _, ok := Enums.GetPacketCloseStream(packetType); ok &&
		packetType != Enums.PACKET_STREAM_CLOSE_READ &&
		packetType != Enums.PACKET_STREAM_CLOSE_WRITE {
		a.finalizeClose(reason)
		return
	}

	a.Close(reason, CloseOptions{SendRST: true})
}

func (a *ARQ) handleTrackedTerminalAck(originPtype uint8) bool {
	if _, ok := Enums.GetPacketCloseStream(originPtype); ok &&
		originPtype != Enums.PACKET_STREAM_CLOSE_READ &&
		originPtype != Enums.PACKET_STREAM_CLOSE_WRITE &&
		originPtype != Enums.PACKET_STREAM_RST {
		a.finalizeClose(fmt.Sprintf("%s acknowledged", Enums.PacketTypeName(originPtype)))
		return true
	}

	return false
}

func (a *ARQ) handleWaitingTerminalAck(ackPacketType uint8, isWaitingCloseRead bool, isWaitingCloseWrite bool, isWaitingRst bool) bool {
	if ackPacketType == Enums.PACKET_STREAM_CLOSE_READ_ACK && isWaitingCloseRead {
		a.markCloseReadAcked()
		a.clearWaitingAck(Enums.PACKET_STREAM_CLOSE_READ)
		a.tryFinalizeRemoteEOF()
		return true
	}

	if ackPacketType == Enums.PACKET_STREAM_CLOSE_WRITE_ACK && isWaitingCloseWrite {
		a.markCloseWriteAcked()
		a.clearWaitingAck(Enums.PACKET_STREAM_CLOSE_WRITE)
		a.maybeInitiateClientCloseReadAfterWriterBreak()
		a.tryFinalizeRemoteEOF()
		return true
	}

	if ackPacketType == Enums.PACKET_STREAM_RST_ACK && isWaitingRst {
		a.markRstAcked()
		a.finalizeClose("RST acknowledged")
		return true
	}

	return false
}

func (a *ARQ) handleTrackedCloseOrResetAck(originPtype uint8) bool {
	switch originPtype {
	case Enums.PACKET_STREAM_CLOSE_READ:
		a.markCloseReadAcked()
		a.clearWaitingAck(Enums.PACKET_STREAM_CLOSE_READ)
		a.tryFinalizeRemoteEOF()
		return true
	case Enums.PACKET_STREAM_CLOSE_WRITE:
		a.markCloseWriteAcked()
		a.clearWaitingAck(Enums.PACKET_STREAM_CLOSE_WRITE)
		a.maybeInitiateClientCloseReadAfterWriterBreak()
		a.tryFinalizeRemoteEOF()
		return true
	case Enums.PACKET_STREAM_RST:
		a.markRstAcked()
		a.finalizeClose("RST acknowledged")
		return true
	default:
		return false
	}
}

func (a *ARQ) ReceiveControlAck(ackPacketType uint8, sequenceNum uint16, fragmentID uint8) bool {
	a.mu.Lock()
	now := time.Now()
	a.lastActivity = now
	originPtype, ok := Enums.ReverseControlAckFor(ackPacketType)
	if !ok {
		a.mu.Unlock()
		return false
	}

	_, isCloseStreamPacket := Enums.GetPacketCloseStream(originPtype)
	tracked, sampleEligible, sample := a.core.CtrlAck(originPtype, sequenceNum, fragmentID, isCloseStreamPacket, now)

	waitingFor := a.waitingAckFor
	isWaitingCloseRead := ackPacketType == Enums.PACKET_STREAM_CLOSE_READ_ACK && waitingFor == Enums.PACKET_STREAM_CLOSE_READ
	isWaitingCloseWrite := ackPacketType == Enums.PACKET_STREAM_CLOSE_WRITE_ACK && waitingFor == Enums.PACKET_STREAM_CLOSE_WRITE
	isWaitingRst := ackPacketType == Enums.PACKET_STREAM_RST_ACK && waitingFor == Enums.PACKET_STREAM_RST

	if !tracked && !isWaitingCloseRead && !isWaitingCloseWrite && !isWaitingRst {
		a.mu.Unlock()
		return false
	}
	a.mu.Unlock()

	if tracked && sampleEligible {
		a.noteSuccessfulControlSample(sample)
	}

	if tracked && a.handleTrackedCloseOrResetAck(originPtype) {
		return true
	}

	if tracked && a.handleTrackedTerminalAck(originPtype) {
		return true
	}

	if a.handleWaitingTerminalAck(ackPacketType, isWaitingCloseRead, isWaitingCloseWrite, isWaitingRst) {
		return true
	}

	return tracked
}

func (a *ARQ) HandleAckPacket(packetType uint8, sequenceNum uint16, fragmentID uint8) bool {
	if packetType == Enums.PACKET_STREAM_DATA_ACK {
		return a.ReceiveAck(packetType, sequenceNum)
	}

	if _, ok := Enums.ReverseControlAckFor(packetType); !ok {
		return false
	}

	return a.ReceiveControlAck(packetType, sequenceNum, fragmentID)
}

// ---------------------------------------------------------------------
// Retransmit Checks
// ---------------------------------------------------------------------

func (a *ARQ) checkRetransmits() {
	if a.isClosed() {
		return
	}

	now := time.Now()
	a.runGapRecoveryWatchdog(now)
	a.runFinalAckWatchdog(now)

	if a.handleTerminalRetransmitState(now) {
		return
	}

	a.mu.RLock()
	draining := a.deferredClose || a.state == StateDraining
	scanStatus, jobs := a.core.ScanDataRetransmits(now, draining)
	a.mu.RUnlock()

	if scanStatus == 1 {
		a.handleTrackedPacketTTLExpiry(Enums.PACKET_STREAM_DATA, "Packet TTL expired")
		return
	}
	if scanStatus == 2 {
		a.Close("Max retransmissions exceeded", CloseOptions{SendRST: true})
		return
	}

	for _, j := range jobs {
		priority := Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA)
		packetType := uint8(Enums.PACKET_STREAM_DATA)

		if j.HighPriority {
			priority = Enums.DefaultPacketPriority(Enums.PACKET_STREAM_RESEND)
			packetType = uint8(Enums.PACKET_STREAM_RESEND)
		}

		ok := a.enqueuer.PushTXPacket(
			priority,
			packetType,
			j.SN, 0, 0, j.CompressionType, 0, j.Data,
		)
		if !ok {
			a.noteDrainQueueFailure(now)
			continue
		}

		a.mu.Lock()
		a.core.MarkDataRetransmitted(j.SN, now, draining)
		a.mu.Unlock()
	}

	if a.enableControlReliability {
		a.checkControlRetransmits(now)
	}
}

func (a *ARQ) retransmitPriorityKinds(jobs []rtxJob) []bool {
	if len(jobs) == 0 {
		return nil
	}
	sns := make([]uint16, len(jobs))
	for i, j := range jobs {
		sns[i] = j.sn
	}
	return a.core.RetransmitPriorityKinds(sns)
}

func (a *ARQ) handleTerminalRetransmitState(now time.Time) bool {
	a.mu.Lock()
	if a.deferredClose {
		pending := a.sndBufLenLocked()
		shouldClose := pending == 0
		shouldAbort := !a.deferredDeadline.IsZero() && now.After(a.deferredDeadline)
		stalledFor := time.Duration(0)
		if !a.drainProgressAt.IsZero() {
			stalledFor = now.Sub(a.drainProgressAt)
		}
		queueBlocked := a.drainQueueFails >= 3 &&
			!a.drainQueueFailAt.IsZero() &&
			now.Sub(a.drainQueueFailAt) <= 30*time.Second
		shouldAbortEarly := pending > 0 && queueBlocked && stalledFor >= 20*time.Second
		if shouldAbortEarly && !a.drainStallLogged {
			a.drainStallLogged = true
			a.logger.Debugf(
				"ARQ Drain Stall | Session: %d | Stream: %d | Pending: %d | QueueFails: %d | StalledFor: %s | LastQueueFailAgo: %s | Reason: %s",
				a.sessionID,
				a.streamID,
				pending,
				a.drainQueueFails,
				stalledFor.Round(time.Millisecond),
				now.Sub(a.drainQueueFailAt).Round(time.Millisecond),
				a.deferredReason,
			)
		}
		a.mu.Unlock()

		if shouldClose || shouldAbort {
			a.settleTerminalDrain()
		} else if shouldAbortEarly {
			a.Close("Deferred drain stalled after resend queue pressure", CloseOptions{SendRST: true})
		}

		return a.isClosed()
	}

	if a.waitingAck && !a.ackWaitDeadline.IsZero() && now.After(a.ackWaitDeadline) {
		waitingFor := a.waitingAckFor
		a.mu.Unlock()

		if waitingFor == Enums.PACKET_STREAM_RST {
			a.finalizeClose("Terminal ACK wait timeout")
			return true
		}

		if waitingFor == Enums.PACKET_STREAM_CLOSE_READ || waitingFor == Enums.PACKET_STREAM_CLOSE_WRITE {
			a.Close("Close handshake ACK wait timeout", CloseOptions{SendRST: true})
			return false
		}

		return false
	}

	if a.rstReceived && !a.closed {
		a.mu.Unlock()
		return a.tryFinalizePeerResetDrain()
	}

	sndLen, rcvLen, ctrlLen, _, _, _ := a.core.Counts()
	receiveDrainedForCloseWrite := rcvLen == 0 && a.pendingInbound == 0 && !a.localWritePending
	peerFinishedSending := a.closeReadReceived || a.localWriterBroken
	shouldInitiateCloseWriteAfterEOF := a.IsClient &&
		((!a.clientEOFAt.IsZero() && now.Sub(a.clientEOFAt) >= 2*time.Second) ||
			(!a.closeReadAckedAt.IsZero() && now.Sub(a.closeReadAckedAt) >= 2*time.Second)) &&
		!a.closed &&
		!a.rstSent &&
		!a.rstReceived &&
		a.closeReadSent &&
		a.closeReadAcked &&
		!a.closeWriteSent &&
		!a.closeWriteAcked &&
		!a.closeWriteReceived &&
		!(a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_WRITE) &&
		receiveDrainedForCloseWrite &&
		peerFinishedSending
	if shouldInitiateCloseWriteAfterEOF {
		a.mu.Unlock()
		a.Close("Client close-read grace elapsed", CloseOptions{SendCloseWrite: true})
		return false
	}

	if now.Sub(a.lastActivity) > a.inactivityTimeout {
		hasPending := sndLen > 0 || (a.enableControlReliability && ctrlLen > 0)
		if hasPending {
			a.lastActivity = now
			a.mu.Unlock()
			return false
		}

		a.mu.Unlock()
		a.Close("Stream Inactivity Timeout (Dead)", CloseOptions{SendRST: true})
		return true
	}

	a.mu.Unlock()
	return false
}

func (a *ARQ) checkControlRetransmits(now time.Time) {
	a.mu.Lock()
	reasonKind, expiredPtype, jobs := a.core.ScanControlRetransmits(now)
	if reasonKind != 0 {
		a.mu.Unlock()
		reason := "Packet TTL expired"
		if reasonKind == 2 {
			reason = "Control packet expired"
		} else if reasonKind == 3 {
			reason = "Control packet max retransmissions exceeded"
		}
		a.handleTrackedPacketTTLExpiry(expiredPtype, reason)
		return
	}

	for _, j := range jobs {
		ok := a.enqueuer.PushTXPacket(j.Priority, j.PacketType, j.SequenceNum, j.FragmentID, j.TotalFrags, 0, j.TTL, j.Payload)
		if !ok {
			continue
		}
		a.core.MarkControlRetransmitted(j.Key, now)
	}
	a.mu.Unlock()
}

// ---------------------------------------------------------------------
// Final Close Path
// ---------------------------------------------------------------------

func (a *ARQ) finalizeClose(reason string) {
	a.mu.Lock()
	if a.closed || a.isVirtual {
		a.mu.Unlock()
		return
	}

	sndBufLen, rcvBufLen, controlSndBufLen, _, _, rcvNxt := a.core.Counts()
	contiguousReady := a.contiguousReadyLocked()
	pendingInbound := a.pendingInbound
	rxQueueLen := len(a.rxChan)
	rxQueueCap := cap(a.rxChan)
	prevState := a.state
	closeReadSent := a.closeReadSent
	closeReadReceived := a.closeReadReceived
	closeReadAcked := a.closeReadAcked
	closeWriteSent := a.closeWriteSent
	closeWriteReceived := a.closeWriteReceived
	closeWriteAcked := a.closeWriteAcked
	rstSent := a.rstSent
	rstReceived := a.rstReceived
	rstAcked := a.rstAcked
	localWritePending := a.localWritePending
	localWriteClosed := a.localWriteClosed
	localWriterBroken := a.localWriterBroken
	waitingAck := a.waitingAck
	waitingAckFor := a.waitingAckFor
	deferredClose := a.deferredClose
	deferredPacket := a.deferredPacket
	priorReason := a.closeReason
	ioReady := a.ioReady
	stopLocalRead := a.stopLocalRead
	streamWorkersStarted := a.streamWorkersStarted
	lastActivityAgo := formatAgoFrom(time.Now(), a.lastActivity)
	clientEOFAgo := formatAgoFrom(time.Now(), a.clientEOFAt)
	closeReadAckedAgo := formatAgoFrom(time.Now(), a.closeReadAckedAt)
	ackDeadlineIn := formatDeadlineDelta(time.Now(), a.ackWaitDeadline)
	deferredDeadlineIn := formatDeadlineDelta(time.Now(), a.deferredDeadline)
	a.closeReason = reason
	a.closed = true
	a.deferredClose = false
	a.deferredReason = ""
	a.deferredDeadline = time.Time{}
	a.deferredPacket = 0
	a.waitingAck = false
	a.waitingAckFor = 0
	a.ackWaitDeadline = time.Time{}

	if a.state == StateReset || a.rstReceived || a.rstSent {
		a.setState(StateReset)
	} else if a.closeReadSent || a.closeReadReceived || a.closeWriteSent || a.closeWriteReceived {
		a.setState(StateTimeWait)
	} else {
		a.setState(StateClosing)
	}

	a.cancel()

	if a.localConn != nil {
		_ = a.localConn.Close()
	}

	a.clearAllQueues(true)
	a.mu.Unlock()

	a.logger.Debugf(
		"ARQ Stream Closed | Session: %d | Stream: %d | Reason: %s | PriorReason: %s | PrevState: %d | SndBuf: %d | RcvBuf: %d | ControlSndBuf: %d | ContigRcv: %d | PendingInbound: %d | RxQueue: %d/%d | RcvNxt: %d | LocalWrite: pending=%t closed=%t broken=%t | CloseRead: %t/%t/%t | CloseWrite: %t/%t/%t | WaitingAck: %t/%s/%s | Deferred: %t/%s/%s | IO: ready=%t stopRead=%t workers=%t | RST: %t/%t/%t | Since: lastActivity=%s clientEOF=%s closeReadAcked=%s",
		a.sessionID,
		a.streamID,
		reason,
		priorReason,
		prevState,
		sndBufLen,
		rcvBufLen,
		controlSndBufLen,
		contiguousReady,
		pendingInbound,
		rxQueueLen,
		rxQueueCap,
		rcvNxt,
		localWritePending,
		localWriteClosed,
		localWriterBroken,
		closeReadSent,
		closeReadReceived,
		closeReadAcked,
		closeWriteSent,
		closeWriteReceived,
		closeWriteAcked,
		waitingAck,
		Enums.PacketTypeName(waitingAckFor),
		ackDeadlineIn,
		deferredClose,
		Enums.PacketTypeName(deferredPacket),
		deferredDeadlineIn,
		ioReady,
		stopLocalRead,
		streamWorkersStarted,
		rstSent,
		rstReceived,
		rstAcked,
		lastActivityAgo,
		clientEOFAgo,
		closeReadAckedAgo,
	)

	if owner, ok := a.enqueuer.(terminalOwner); ok {
		owner.OnARQClosed(reason)
	}
}

// Close is the single close entrypoint for this ARQ stream.
// Modes are expressed through options:
// - Force: finalize immediately
// - SendCloseRead: local read side ended; peer should finish draining inbound and close writer
// - SendCloseWrite: local write side ended; peer should stop sending to us
// - SendRST: reset close, optionally after drain
func (a *ARQ) Close(reason string, opts CloseOptions) {
	if a.isVirtual && !opts.Force {
		return
	}

	if opts.Force || (!opts.SendRST && !opts.SendCloseRead && !opts.SendCloseWrite) {
		a.mu.Lock()
		a.isVirtual = false
		a.mu.Unlock()
		a.finalizeClose(reason)
		return
	}

	if opts.SendCloseRead {
		if opts.AfterDrain {
			a.deferTerminalPacket(reason, Enums.PACKET_STREAM_CLOSE_READ)
			return
		}

		a.emitTerminalPacketWithTTL(Enums.PACKET_STREAM_CLOSE_READ, reason, opts.TTL)
		return
	}

	if opts.SendCloseWrite {
		a.emitTerminalPacketWithTTL(Enums.PACKET_STREAM_CLOSE_WRITE, reason, opts.TTL)
		return
	}

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}

	alreadyResetting := a.rstSent || a.rstReceived ||
		(a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_RST) ||
		(a.deferredClose && a.deferredPacket == Enums.PACKET_STREAM_RST)

	if alreadyResetting {
		a.mu.Unlock()
		return
	}

	hasPendingData := a.sndBufLenLocked() > 0
	a.closeReason = reason
	a.setState(StateReset)
	a.deferredClose = false
	a.deferredReason = ""
	a.deferredDeadline = time.Time{}
	a.deferredPacket = 0
	a.mu.Unlock()

	if opts.AfterDrain && hasPendingData {
		a.deferTerminalPacket(reason, Enums.PACKET_STREAM_RST)
		return
	}

	a.emitTerminalPacketWithTTL(Enums.PACKET_STREAM_RST, reason, opts.TTL)
}
