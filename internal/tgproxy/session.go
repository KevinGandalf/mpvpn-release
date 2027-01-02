package tgproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// A session is one app connected through the WEB proxy. It carries many
// streams (one per connection the app would open to a proxy), in the
// "https" carrier of the protocol: numbered POSTs up, one long poll down.

const (
	maxStreams       = 64
	maxStreamsTotal  = 2048 // all sessions
	maxTombstones    = 4096
	maxQueuedUp      = 16 << 20 // received, not yet passed on, per session
	maxQueuedDown    = 2 << 20
	itemCost         = 256 // charged for every queued piece besides its bytes
	batchBytes       = 1 << 20
	grantBytes       = 256 << 10 // smaller WINDOW grants wait for other traffic
	pollWait         = 25 * time.Second
	sessionSilence   = 2 * time.Minute
	maxQueuedUpTotal = 64 << 20 // all sessions
)

type session struct {
	w       *Web
	a       *access
	token   string
	touched atomic.Int64 // last request, unix nanoseconds

	up sync.Mutex // held by the one uplink request being read and applied

	mu       sync.Mutex
	dead     bool
	streams  map[uint32]*stream
	gone     map[uint32]bool // closed ids, never reused
	goneList []uint32
	upSeq    uint64
	upSum    [32]byte
	queuedUp int
	out      []byte            // frames for the next batch
	credit   map[uint32]uint32 // WINDOW to grant
	batch    []byte            // delivered, not yet acknowledged
	cursor   uint64
	poll     chan struct{} // closed when a newer poll takes over
	wake     chan struct{} // something to send (capacity 1)
	room     *sync.Cond    // space in out, or dead
	timer    *time.Timer
}

type stream struct {
	s    *session
	id   uint32
	cond *sync.Cond // on s.mu

	in     [][]byte // received from the app
	closed bool
	recv   int64 // credit the app still has
	send   int64 // credit the app gave us
}

func newSession(w *Web, a *access, token string) *session {
	s := &session{w: w, a: a, token: token, streams: map[uint32]*stream{}, gone: map[uint32]bool{},
		credit: map[uint32]uint32{}, wake: make(chan struct{}, 1)}
	s.touched.Store(time.Now().UnixNano())
	s.room = sync.NewCond(&s.mu)
	s.timer = time.AfterFunc(sessionSilence, s.close)
	return s
}

// touch keeps the session alive; it ends after sessionSilence without one.
func (s *session) touch() {
	s.touched.Store(time.Now().UnixNano())
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dead {
		s.timer.Reset(sessionSilence)
	}
}

func (s *session) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// close ends the session and every stream.
func (s *session) close() {
	s.w.forget(s)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead {
		return
	}
	s.dead = true
	s.timer.Stop()
	for _, st := range s.streams {
		st.shut()
	}
	s.streams = map[uint32]*stream{}
	s.out, s.batch = nil, nil
	if s.poll != nil {
		close(s.poll)
		s.poll = nil
	}
	s.room.Broadcast()
}

// shut ends a stream (s.mu held); what is still queued is dropped.
func (st *stream) shut() {
	if st.closed {
		return
	}
	st.closed = true
	n := 0
	for _, b := range st.in {
		n += len(b) + itemCost
	}
	st.in = nil
	st.s.queuedUp -= n
	st.s.w.queued.Add(-int64(n))
	st.cond.Broadcast()
	st.s.room.Broadcast()
}

// remove forgets a stream and keeps its id as used (s.mu held).
func (s *session) remove(st *stream) {
	st.shut()
	delete(s.streams, st.id)
	delete(s.credit, st.id)
	s.gone[st.id] = true
	s.goneList = append(s.goneList, st.id)
	if len(s.goneList) > maxTombstones {
		delete(s.gone, s.goneList[0])
		s.goneList = s.goneList[1:]
	}
}

type upResult int

const (
	upOK upResult = iota
	upBusy
	upBad
)

// uplink applies one numbered body. A repeated last one is acknowledged
// again; upBusy means: nothing applied, try the same later. s.up is held.
func (s *session) uplink(seq uint64, body []byte) upResult {
	sum := sha256.Sum256(body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead {
		return upBad
	}
	if seq == s.upSeq && seq > 0 && sum == s.upSum {
		return upOK
	}
	if seq != s.upSeq+1 {
		return upBad
	}
	frames, err := parseFrames(body)
	if err != nil || len(frames) == 0 {
		return upBad
	}
	data := 0
	for _, f := range frames {
		if f.typ == fData {
			data += len(f.payload) + itemCost
		}
	}
	if data > 0 && (s.queuedUp > 0 && s.queuedUp+data > maxQueuedUp || s.w.queued.Load()+int64(data) > maxQueuedUpTotal) {
		return upBusy
	}
	for _, f := range frames {
		if !s.apply(f) {
			return upBad
		}
	}
	s.upSeq, s.upSum = seq, sum
	return upOK
}

func (s *session) apply(f frame) bool {
	st := s.streams[f.stream]
	switch f.typ {
	case fPong:
		return true
	case fHello:
		return false // only in the first request
	case fOpen:
		if st != nil || s.gone[f.stream] {
			return false
		}
		st = &stream{s: s, id: f.stream, cond: sync.NewCond(&s.mu), recv: window, send: window}
		if len(s.streams) >= maxStreams || s.w.streams.Load() >= maxStreamsTotal {
			s.remove(st)
			s.out = appendFrame(s.out, fClose, f.stream, nil)
			s.notify()
			return len(s.out) < 2*maxQueuedDown // never fetched: give up
		}
		s.streams[f.stream] = st
		s.w.streams.Add(1)
		go func() {
			defer s.w.streams.Add(-1)
			s.w.relay(st, s.a)
		}()
		return true
	}
	if st == nil {
		return s.gone[f.stream] // late frames of a closed stream are ignored
	}
	switch f.typ {
	case fData:
		n := len(f.payload)
		if int64(n) > st.recv {
			return false
		}
		st.recv -= int64(n)
		if n < dataChunk/2 {
			f.payload = bytes.Clone(f.payload) // does not keep the whole body alive
		}
		st.in = append(st.in, f.payload)
		s.queuedUp += n + itemCost
		s.w.queued.Add(int64(n + itemCost))
		st.cond.Broadcast()
	case fWindow:
		st.send = min(st.send+int64(binary.BigEndian.Uint32(f.payload)), 1<<32-1)
		s.room.Broadcast()
	case fClose:
		s.remove(st)
	}
	return true
}

// Read gives the relay what the app sent.
func (st *stream) Read(p []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(st.in) == 0 && !st.closed {
		st.cond.Wait()
	}
	if st.closed {
		return 0, io.EOF
	}
	n := copy(p, st.in[0])
	freed := n
	if st.in[0] = st.in[0][n:]; len(st.in[0]) == 0 {
		st.in[0] = nil
		st.in = st.in[1:]
		freed += itemCost
	}
	s.queuedUp -= freed
	s.w.queued.Add(-int64(freed))
	// The relay writes before it reads again and blocks there, so the
	// queue stays bounded by the credit plus one buffer.
	st.recv += int64(n)
	if s.credit[st.id] += uint32(n); s.credit[st.id] >= grantBytes {
		s.notify()
	}
	return n, nil
}

// Write queues data for the app within the credit it gave.
func (st *stream) Write(p []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	done := 0
	for done < len(p) {
		for !st.closed && (st.send <= 0 || len(s.out) >= maxQueuedDown) {
			s.room.Wait()
		}
		if st.closed {
			return done, io.ErrClosedPipe
		}
		n := min(len(p)-done, dataChunk, int(st.send))
		s.out = appendFrame(s.out, fData, st.id, p[done:done+n])
		st.send -= int64(n)
		done += n
		s.notify()
	}
	return done, nil
}

// Close tells the app (unless it closed the stream itself).
func (st *stream) Close() error {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[st.id] == st {
		s.remove(st)
		s.out = appendFrame(s.out, fClose, st.id, nil)
		s.notify()
	}
	return nil
}

// take moves frames worth about batchBytes into the next batch (s.mu held).
func (s *session) take() []byte {
	var b []byte
	frames := 0
	for id, n := range s.credit {
		if len(s.out) == 0 && n < grantBytes {
			continue
		}
		if frames >= maxFrames/2 {
			break
		}
		b = appendFrame(b, fWindow, id, binary.BigEndian.AppendUint32(nil, n))
		delete(s.credit, id)
		frames++
	}
	end := 0
	for end < len(s.out) && end < batchBytes && frames < maxFrames {
		end += frameHeader + int(binary.BigEndian.Uint32(s.out[end+4:]))
		frames++
	}
	if end > 0 {
		b = append(b, s.out[:end]...)
		if end == len(s.out) {
			s.out = nil
		} else {
			s.out = append([]byte(nil), s.out[end:]...)
		}
		s.room.Broadcast()
	}
	return b
}

// downlink answers a poll: the cursor acknowledges the batch before it. ok is
// false for a cursor that cannot be right. An empty batch means: nothing yet.
func (s *session) downlink(ctx context.Context, cursor uint64) (batch []byte, next uint64, ok bool) {
	s.mu.Lock()
	if s.dead {
		s.mu.Unlock()
		return nil, 0, false
	}
	if s.batch != nil && cursor+1 == s.cursor {
		defer s.mu.Unlock()
		return s.batch, s.cursor, true // the answer got lost
	}
	if cursor != s.cursor {
		s.mu.Unlock()
		return nil, 0, false
	}
	s.batch = nil
	if s.poll != nil {
		close(s.poll) // the newest poll wins
	}
	me := make(chan struct{})
	s.poll = me
	s.mu.Unlock()

	t := time.NewTimer(pollWait)
	defer t.Stop()
	for {
		s.mu.Lock()
		if s.dead {
			s.mu.Unlock()
			return nil, 0, false
		}
		if s.poll != me {
			s.mu.Unlock()
			s.notify() // may have swallowed the newer one's wake-up
			return nil, cursor, true
		}
		if b := s.take(); len(b) > 0 {
			s.cursor++
			s.batch, s.poll = b, nil
			next = s.cursor
			s.mu.Unlock()
			return b, next, true
		}
		s.mu.Unlock()
		select {
		case <-s.wake:
		case <-me:
		case <-t.C:
			return s.leave(me, cursor)
		case <-ctx.Done():
			return s.leave(me, cursor)
		}
	}
}

func (s *session) leave(me chan struct{}, cursor uint64) ([]byte, uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poll == me {
		s.poll = nil
	}
	return nil, cursor, !s.dead
}
