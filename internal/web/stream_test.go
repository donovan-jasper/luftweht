package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/donovan-jasper/luftweht/internal/core"
	"github.com/donovan-jasper/luftweht/internal/store"
)

const writerEnv = "LUFTWEHT_TEST_WRITE_DB"

// TestWriteFromAnotherProcess is the scanner's side of TestStream: run as a
// process of its own, it writes one line to the database it is given.
func TestWriteFromAnotherProcess(t *testing.T) {
	path := os.Getenv(writerEnv)
	if path == "" {
		t.Skip("a helper of TestStream")
	}
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Log("info", "written elsewhere"); err != nil {
		t.Fatal(err)
	}
}

type sse struct{ event, data string }

// events reads a stream until it ends.
func events(body io.Reader) <-chan sse {
	out := make(chan sse, 100)
	go func() {
		defer close(out)
		var e sse
		lines := bufio.NewScanner(body)
		for lines.Scan() {
			switch key, value, _ := strings.Cut(lines.Text(), ": "); key {
			case "event":
				e.event = value
			case "data":
				e.data = value
			case "":
				out <- e
				e = sse{}
			}
		}
	}()
	return out
}

// next returns the next event of a name, passing over others.
func next(t *testing.T, in <-chan sse, name string) sse {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case e, ok := <-in:
			if !ok {
				t.Fatalf("the stream ended without a %q event", name)
			}
			if e.event == name {
				return e
			}
		case <-deadline:
			t.Fatalf("no %q event", name)
		}
	}
}

func version(t *testing.T, e sse) (v core.Version) {
	t.Helper()
	if err := json.Unmarshal([]byte(e.data), &v); err != nil {
		t.Fatalf("data %q: %v", e.data, err)
	}
	return v
}

// The stream tells of writes made by another process, and outlives the limits a
// server puts on reading and writing a request, over HTTP/1.1 and HTTP/2.
func TestStream(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "http1", true: "http2"}[h2], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "d.db")
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.CreateUser("alice", testHash(t), "admin"); err != nil {
				t.Fatal(err)
			}
			handler := New(db, Options{SecureCookies: true}).(*server)
			handler.feed.ping = 50 * time.Millisecond
			ts := httptest.NewUnstartedServer(handler)
			ts.EnableHTTP2 = h2
			// Long enough for signing in, which hashes a password, on a busy machine.
			const limit = 2 * time.Second
			ts.Config.ReadTimeout, ts.Config.WriteTimeout = limit, limit
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ts.StartTLS()
			defer ts.Close()
			client := ts.Client()
			client.Jar, _ = cookiejar.New(nil)
			if !h2 {
				client.Transport.(*http.Transport).TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
			}
			res, err := client.Post(ts.URL+"/api/login", "application/json",
				strings.NewReader(`{"name":"alice","password":"`+testPassword+`"}`))
			if err != nil {
				t.Fatal(err)
			}
			var me struct{ CSRF string }
			err = json.NewDecoder(res.Body).Decode(&me)
			res.Body.Close()
			if err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("login: %s %v", res.Status, err)
			}

			open := func() (<-chan sse, func()) {
				t.Helper()
				request, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
				res, err := client.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				if got := res.Header.Get("Content-Type"); res.StatusCode != http.StatusOK || got != "text/event-stream" {
					t.Fatalf("%s %q", res.Status, got)
				}
				if want := map[bool]int{false: 1, true: 2}[h2]; res.ProtoMajor != want {
					t.Fatalf("HTTP/%d, want %d", res.ProtoMajor, want)
				}
				return events(res.Body), func() { res.Body.Close() }
			}
			in, closeFirst := open()
			first := version(t, next(t, in, "change"))
			second, closeSecond := open()
			if v := version(t, next(t, second, "change")); v != first {
				t.Errorf("a second client was told %+v, not %+v", v, first)
			}

			// Well past what the server allows an ordinary response.
			time.Sleep(limit + limit/2)
			next(t, in, "ping")
			write := exec.Command(os.Args[0], "-test.run=^TestWriteFromAnotherProcess$")
			write.Env = append(os.Environ(), writerEnv+"="+path)
			if out, err := write.CombinedOutput(); err != nil {
				t.Fatalf("writer: %v\n%s", err, out)
			}
			for _, client := range []<-chan sse{in, second} {
				if v := version(t, next(t, client, "change")); v.Revision <= first.Revision {
					t.Errorf("revision %d after %d", v.Revision, first.Revision)
				}
			}
			if err := db.SetActivity("sweep", &core.Activity{Sent: 1}); err != nil {
				t.Fatal(err)
			}
			if v := version(t, next(t, in, "change")); v.Pulse <= first.Pulse {
				t.Errorf("pulse %d after %d", v.Pulse, first.Pulse)
			}

			// Signing out ends the session, and so its streams.
			closeSecond()
			request, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/logout", nil)
			request.Header.Set("X-CSRF-Token", me.CSRF)
			res, err = client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			next(t, in, "signedout")
			if _, ok := <-in; ok {
				t.Error("the stream went on after signing out")
			}
			closeFirst()

			// Nobody listens: the watcher stops.
			deadline := time.Now().Add(5 * time.Second)
			for {
				handler.feed.mu.Lock()
				running, clients := handler.feed.stop != nil, len(handler.feed.clients)
				handler.feed.mu.Unlock()
				if !running && clients == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("watcher running %v with %d clients", running, clients)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// A changed password ends a stream that is open.
func TestStreamEndsWithTheSession(t *testing.T) {
	e := newEnv(t)
	e.srv.feed.ping = 20 * time.Millisecond
	c := e.login("alice")
	ts := httptest.NewServer(e.srv)
	defer ts.Close()
	request, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/stream", nil)
	request.AddCookie(c.cookie)
	res, err := ts.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	in := events(res.Body)
	next(t, in, "change")
	e.store.CreateUser("alice", "another hash", "admin")
	next(t, in, "signedout")
}
