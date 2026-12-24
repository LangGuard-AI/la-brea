package core

import (
	"sync"
	"sync/atomic"
	"time"
)

// SSE streams have their own small cap, apart from rawSlots: in all, and from one address. A
// stream ends when its session has had no message for mcpIdle; a comment every 15 to 30 seconds
// keeps proxies from closing it meanwhile.
var (
	mcpStreamsMax       = 16
	mcpStreamsPerSource = 2
	mcpIdle             = 5 * time.Minute
	mcpKeepAlive        = [2]time.Duration{15 * time.Second, 30 * time.Second}

	mcpSlots = struct {
		sync.Mutex
		n  int
		by map[string]int
	}{by: map[string]int{}}
)

// mcpTake claims a stream for ip; false when either cap is full.
func mcpTake(ip string) bool {
	mcpSlots.Lock()
	defer mcpSlots.Unlock()
	if mcpSlots.n >= mcpStreamsMax || mcpSlots.by[ip] >= mcpStreamsPerSource {
		return false
	}
	mcpSlots.n++
	mcpSlots.by[ip]++
	return true
}

func mcpGive(ip string) {
	mcpSlots.Lock()
	defer mcpSlots.Unlock()
	mcpSlots.n--
	if mcpSlots.by[ip]--; mcpSlots.by[ip] <= 0 {
		delete(mcpSlots.by, ip)
	}
}

// mcpStream is an open event stream: the legacy transport's GET /sse, or a Streamable HTTP
// session's GET. Its messages come from POSTs on other connections.
type mcpStream struct {
	events chan []byte
	queued atomic.Int64 // the bytes in events
	kill   chan struct{}
	once   sync.Once
	crash  atomic.Bool
	last   atomic.Int64 // the session's last message, in Unix nanoseconds
}

func newMCPStream() *mcpStream {
	st := &mcpStream{events: make(chan []byte, 8), kill: make(chan struct{})}
	st.touch()
	return st
}

func (st *mcpStream) touch() { st.last.Store(time.Now().UnixNano()) }

// end closes the stream: as the process dies (crash: nothing more is written), or as the SDK's
// transport closes it (the response ends). A nil stream is none.
func (st *mcpStream) end(crash bool) {
	if st == nil {
		return
	}
	if crash {
		st.crash.Store(true)
	}
	st.once.Do(func() { close(st.kill) })
}

// send queues an event; a client that does not read loses what its queue cannot hold: 8 events,
// and mcpReplyMax bytes past the first.
func (st *mcpStream) send(b []byte) {
	st.touch()
	if n := st.queued.Add(int64(len(b))); n > mcpReplyMax && n > int64(len(b)) {
		st.queued.Add(-int64(len(b)))
		return
	}
	select {
	case st.events <- b:
	default:
		st.queued.Add(-int64(len(b)))
	}
}
