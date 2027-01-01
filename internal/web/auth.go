package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters: the second recommended set of RFC 9106.
const (
	argonTime    = 3
	argonMemory  = 64 << 10 // KiB
	argonThreads = 4
	argonKeyLen  = 32
	argonSaltLen = 16

	minPassword = 12   // characters
	maxPassword = 1024 // bytes
	maxName     = 128  // bytes
)

// HashPassword returns an argon2id hash in the usual $argon2id$... form.
func HashPassword(password string) (string, error) {
	if utf8.RuneCountInString(password) < minPassword {
		return "", fmt.Errorf("password must be at least %d characters", minPassword)
	}
	if len(password) > maxPassword {
		return "", errors.New("password is too long")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		argonMemory, argonTime, argonThreads, b.EncodeToString(salt), b.EncodeToString(key)), nil
}

// CheckPassword reports whether password matches a hash made by HashPassword.
// A malformed or implausibly expensive hash matches nothing.
func CheckPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" ||
		parts[2] != "v="+strconv.Itoa(argon2.Version) || len(password) > maxPassword {
		return false
	}
	var memory, passes uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &threads); err != nil {
		return false
	}
	if memory > 1<<20 || passes < 1 || passes > 10 || threads < 1 || threads > 16 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, passes, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash is checked for unknown names, so they take as long as wrong passwords.
var dummyHash = sync.OnceValue(func() string {
	h, err := HashPassword("no user has this password")
	if err != nil {
		panic(err)
	}
	return h
})

// --- throttling ---

const (
	maxFailures           = 5  // per name and address
	maxFailuresPerAddress = 20 // per address, against trying many names
	lockFor               = 15 * time.Minute
)

type bucket struct {
	failed, running int
	last            time.Time // latest failure
}

// throttle counts failed logins. An attempt is counted while it is being
// checked, so that parallel guesses cannot slip past the limit.
type throttle struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

func throttleKeys(name, addr string) (pair, address string) {
	if a, err := netip.ParseAddr(addr); err == nil && a.Is6() && !a.Is4In6() {
		// One machine holds a whole /64.
		if p, err := a.WithZone("").Prefix(64); err == nil {
			addr = p.String()
		}
	}
	return "n\x00" + addr + "\x00" + strings.ToLower(name), "a\x00" + addr
}

// reserve claims one attempt, or says how long to wait.
func (t *throttle) reserve(name, addr string, now time.Time) (wait time.Duration, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, b := range t.buckets {
		if b.running == 0 && now.Sub(b.last) >= lockFor {
			delete(t.buckets, k)
		}
	}
	pair, address := throttleKeys(name, addr)
	for key, limit := range map[string]int{pair: maxFailures, address: maxFailuresPerAddress} {
		if b := t.buckets[key]; b != nil && b.failed+b.running >= limit {
			wait = max(wait, b.last.Add(lockFor).Sub(now), time.Second)
		}
	}
	if wait > 0 {
		return wait, false
	}
	for _, key := range []string{pair, address} {
		b := t.buckets[key]
		if b == nil {
			b = &bucket{last: now}
			t.buckets[key] = b
		}
		b.running++
	}
	return 0, true
}

// done settles an attempt claimed with reserve.
func (t *throttle) done(name, addr string, now time.Time, failed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	pair, address := throttleKeys(name, addr)
	for _, key := range []string{pair, address} {
		b := t.buckets[key]
		if b == nil {
			continue
		}
		b.running--
		switch {
		case failed:
			b.failed++
			b.last = now
		case key == pair:
			b.failed = 0
		}
		if b.running == 0 && b.failed == 0 {
			delete(t.buckets, key)
		}
	}
}

// --- sessions ---

const (
	cookieName = "luftweht_session"
	csrfHeader = "X-CSRF-Token"
	sessionTTL = 12 * time.Hour
)

type session struct {
	name    string
	hash    string // password hash at login; a changed password ends the session
	csrf    string
	expires time.Time
}

// user is the signed-in caller of one request.
type user struct {
	Name, Role, CSRF string
	id               [32]byte
	hash             string // password hash the session was signed in with
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// handle registers a route that needs a session, and the CSRF token for
// anything but a read. The role is read on every request.
func (s *server) handle(pattern string, h func(http.ResponseWriter, *http.Request, user)) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(cookieName)
		if err != nil {
			fail(w, http.StatusUnauthorized, "sign in first")
			return
		}
		id := sha256.Sum256([]byte(cookie.Value))
		s.mu.Lock()
		se, ok := s.sessions[id]
		if ok && !s.now().Before(se.expires) {
			delete(s.sessions, id)
			ok = false
		}
		s.mu.Unlock()
		if !ok {
			fail(w, http.StatusUnauthorized, "sign in first")
			return
		}
		hash, role, exists, err := s.store.User(se.name)
		if err != nil {
			broken(w, err)
			return
		}
		if !exists || hash != se.hash {
			s.endSession(id)
			fail(w, http.StatusUnauthorized, "sign in first")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(se.csrf)) != 1 {
			fail(w, http.StatusForbidden, "missing or wrong CSRF token; reload the page")
			return
		}
		h(w, r, user{Name: se.name, Role: role, CSRF: se.csrf, id: id, hash: se.hash})
	})
}

// stillSignedIn says whether the session a long request began with still holds.
func (s *server) stillSignedIn(u user) bool {
	s.mu.Lock()
	se, ok := s.sessions[u.id]
	ok = ok && s.now().Before(se.expires)
	s.mu.Unlock()
	if !ok {
		return false
	}
	hash, _, exists, err := s.store.User(u.Name)
	return err == nil && exists && hash == u.hash
}

func (s *server) endSession(id [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

func (s *server) sessionCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: cookieName, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.opts.SecureCookies, SameSite: http.SameSiteStrictMode,
	}
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	// A JSON content type cannot be sent cross-site without a preflight, which
	// keeps other pages from signing a browser in.
	if !isJSON(r) {
		fail(w, http.StatusUnsupportedMediaType, "send application/json")
		return
	}
	var in struct{ Name, Password string }
	if !readJSON(w, r, maxLoginBody, &in) {
		return
	}
	if in.Name == "" || len(in.Name) > maxName || len(in.Password) > maxPassword {
		fail(w, http.StatusUnauthorized, "wrong name or password")
		return
	}
	addr, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		addr = r.RemoteAddr
	}
	if wait, ok := s.throttle.reserve(in.Name, addr, s.now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		fail(w, http.StatusTooManyRequests,
			fmt.Sprintf("too many failed logins; try again in %d minutes", int(math.Ceil(wait.Minutes()))))
		return
	}

	hash, role, exists, err := s.store.User(in.Name)
	if err != nil {
		s.throttle.done(in.Name, addr, s.now(), false)
		broken(w, err)
		return
	}
	check := hash
	if !exists {
		check = dummyHash()
	}
	s.hashing <- struct{}{}
	matched := CheckPassword(check, in.Password)
	<-s.hashing
	ok := exists && matched
	s.throttle.done(in.Name, addr, s.now(), !ok)
	if !ok {
		s.audit(in.Name, "login failed from "+addr)
		fail(w, http.StatusUnauthorized, "wrong name or password")
		return
	}

	token, err := randomToken()
	if err != nil {
		broken(w, err)
		return
	}
	csrf, err := randomToken()
	if err != nil {
		broken(w, err)
		return
	}
	s.mu.Lock()
	for id, se := range s.sessions {
		if !s.now().Before(se.expires) {
			delete(s.sessions, id)
		}
	}
	s.sessions[sha256.Sum256([]byte(token))] = session{name: in.Name, hash: hash, csrf: csrf, expires: s.now().Add(sessionTTL)}
	s.mu.Unlock()

	s.audit(in.Name, "login from "+addr)
	http.SetCookie(w, s.sessionCookie(token, int(sessionTTL.Seconds())))
	s.me(w, r, user{Name: in.Name, Role: role, CSRF: csrf})
}

func (s *server) logout(w http.ResponseWriter, _ *http.Request, u user) {
	s.endSession(u.id)
	s.feed.wake() // its streams close now
	s.audit(u.Name, "logout")
	http.SetCookie(w, s.sessionCookie("", -1))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) me(w http.ResponseWriter, _ *http.Request, u user) {
	writeJSON(w, http.StatusOK, map[string]string{
		"name": u.Name, "role": u.Role, "csrf": u.CSRF, "engagement": s.opts.Engagement,
	})
}
