package web

// GET /api/stream tells a browser that something has changed, as server-sent
// events, so that it does not have to ask. The scanner writes from another
// process, so one watcher reads the database's change counters for all who
// listen, and only while somebody does.
//
//	event: change     the counters moved; data is core.Version
//	event: ping       nothing happened; the stream is alive
//	event: signedout  the session ended, and so does the stream

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
)

const (
	watchEvery = 200 * time.Millisecond // between looks at the counters
	pingEvery  = 10 * time.Second       // a silent stream says it is alive
	sendWithin = 30 * time.Second       // a client that takes no more is dropped
)

// feed is the one watcher and those it wakes.
type feed struct {
	version     func() (core.Version, error)
	every, ping time.Duration

	mu      sync.Mutex
	clients map[chan struct{}]bool
	stop    chan struct{} // of the watcher; nil when none runs
	now     core.Version  // as the watcher last read it
	read    bool          // now holds a reading of the running watcher
}

// join returns a channel that is sent to when there is a version to send: after
// the counters have moved, and at once if they have already been read.
func (f *feed) join() chan struct{} {
	wake := make(chan struct{}, 1) // one pending wake stands for any number
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clients[wake] = true
	if f.read {
		wake <- struct{}{}
	}
	if f.stop == nil {
		f.stop = make(chan struct{})
		go f.watch(f.stop)
	}
	return wake
}

func (f *feed) leave(wake chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.clients, wake)
	if len(f.clients) == 0 && f.stop != nil {
		close(f.stop)
		f.stop, f.read = nil, false
	}
}

// latest is what the watcher last read, if it has read anything.
func (f *feed) latest() (core.Version, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now, f.read
}

// wake has every stream look again: at the counters, and at its session.
func (f *feed) wake() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wakeLocked()
}

func (f *feed) wakeLocked() {
	for c := range f.clients {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

// publish keeps a reading of the watcher that stop belongs to, and wakes the
// streams if it differs from the last.
func (f *feed) publish(v core.Version, stop <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stop != stop || f.read && v == f.now {
		return
	}
	f.now, f.read = v, true
	f.wakeLocked()
}

func (f *feed) watch(stop <-chan struct{}) {
	tick := time.NewTicker(f.every)
	defer tick.Stop()
	failed := false
	for {
		v, err := f.version()
		switch {
		case err != nil:
			if !failed {
				log.Printf("web: watch the database: %v", err)
			}
			failed = true
		default:
			failed = false
			f.publish(v, stop)
		}
		select {
		case <-stop:
			return
		case <-tick.C:
		}
	}
}

func (s *server) stream(w http.ResponseWriter, r *http.Request, u user) {
	out := http.NewResponseController(w)
	// The server's limits on reading and writing a request are not meant for a
	// response that stays open.
	_ = out.SetReadDeadline(time.Time{})
	send := func(event string, data any) bool {
		body, err := json.Marshal(data)
		if err != nil {
			return false
		}
		// Not every writer has deadlines; the ones that serve a network do.
		_ = out.SetWriteDeadline(time.Now().Add(sendWithin))
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, body); err != nil {
			return false
		}
		return out.Flush() == nil
	}

	w.Header().Set("Content-Type", "text/event-stream")
	wake := s.feed.join()
	defer s.feed.leave(wake)
	ping := time.NewTicker(s.feed.ping)
	defer ping.Stop()

	var told core.Version
	first, idle := true, false
	_ = out.SetWriteDeadline(time.Now().Add(sendWithin))
	if out.Flush() != nil {
		return
	}
	for {
		if !s.stillSignedIn(u) {
			send("signedout", struct{}{})
			return
		}
		v, read := s.feed.latest()
		switch {
		case read && (first || v != told):
			first, told = false, v
			if !send("change", v) {
				return
			}
		case idle:
			if !send("ping", struct{}{}) {
				return
			}
		}
		idle = false
		select {
		case <-r.Context().Done():
			return
		case <-wake:
		case <-ping.C:
			idle = true
		}
	}
}
