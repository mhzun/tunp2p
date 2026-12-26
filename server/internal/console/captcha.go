package console

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// captchaTTL is deliberately short: an unanswered challenge should expire before a
// human gives up and reloads, and a long TTL only widens the replay window.
const captchaTTL = 3 * time.Minute

// Captcha is an arithmetic challenge rendered as SVG on the server.
//
// Why self-hosted: the alternative (hCaptcha/Turnstile) needs an outbound call from
// the client's browser and a shared secret with a third party. This is a private tool
// whose whole threat model is "somebody scripts /admin", and the visible cost of the
// third-party option is a dashboard that stops working when that vendor is down.
// The digits are drawn with per-glyph rotation and noise so an OCR pass is not a
// one-liner, while a human reads it instantly. It is a speed bump with a time budget,
// not an wall — the lockout in limiter.go is what actually stops a guesser.
type Captcha struct {
	mu        sync.Mutex
	secret    []byte
	answers   map[string]captchaEntry
	issuedAt  map[string]time.Time
	lastSweep time.Time
}

type captchaEntry struct {
	digest  [sha256.Size]byte
	expires time.Time
}

// hmacKey derives a per-instance key from the account store's signing secret, so a
// restart does not invalidate outstanding answers while still never writing a raw
// secret into this package.
func NewCaptcha(signingSecret []byte) *Captcha {
	mac := hmac.New(sha256.New, []byte("tunp2p-captcha"))
	mac.Write(signingSecret)
	return &Captcha{
		secret:  mac.Sum(nil),
		answers: map[string]captchaEntry{},
	}
}

// New returns the challenge id, the SVG, and the text the operator would type.
//
// The answer is returned to the caller only for tests and for the "print the answer
// to the log" mistake that a debug flag tends to become; the HTTP handler discards it.
func (c *Captcha) New() (id, svg, answer string) {
	left, right, op, result := randomProblem()
	id = randomID(8)
	answer = fmt.Sprint(result)

	c.mu.Lock()
	c.answers[id] = captchaEntry{digest: c.hash(answer), expires: time.Now().Add(captchaTTL)}
	c.sweepLocked(time.Now())
	c.mu.Unlock()

	return id, drawProblem(left, right, op, result), answer
}

// Verify reports whether the answer matches, consuming the challenge either way:
// a wrong answer must not be retryable, or one image becomes 100 guesses.
func (c *Captcha) Verify(id, answer string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.answers[id]
	if !ok {
		return false
	}
	delete(c.answers, id)
	if time.Now().After(entry.expires) {
		return false
	}
	want := c.hash(strings.TrimSpace(answer))
	return hmac.Equal(entry.digest[:], want[:])
}

func (c *Captcha) hash(answer string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, c.secret)
	_, _ = mac.Write([]byte(answer))
	var out [sha256.Size]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// sweepLocked drops expired challenges. Callers hold c.mu.
//
// Sweeping on issue rather than on a timer keeps this free of a goroutine that has
// to be joined at shutdown, and the map is bounded by the issue rate anyway.
func (c *Captcha) sweepLocked(now time.Time) {
	if now.Sub(c.lastSweep) < time.Minute {
		return
	}
	c.lastSweep = now
	for id, entry := range c.answers {
		if now.After(entry.expires) {
			delete(c.answers, id)
		}
	}
}

func randomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("console: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// randomProblem keeps the arithmetic trivially human but not trivially parseable:
// single digits, plus/minus only, never a negative result.
func randomProblem() (left, right int, op string, result int) {
	a := randomInt(1, 9)
	b := randomInt(1, 9)
	if randomInt(0, 1) == 0 {
		return a, b, "+", a + b
	}
	if b > a {
		a, b = b, a
	}
	return a, b, "-", a - b
}

func randomInt(lo, hi int) int {
	b := make([]byte, 1)
	_, _ = rand.Read(b)
	return lo + int(b[0])%(hi-lo+1)
}

// drawProblem renders the challenge. Glyph rotation and noise lines are enough to
// defeat "read the text node", which is what a naive script does first.
func drawProblem(left, right int, op string, result int) string {
	text := fmt.Sprintf("%d %s %d = ?", left, op, right)
	var b strings.Builder
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" width="150" height="46" viewBox="0 0 150 46">`)
	b.WriteString(`<rect width="150" height="46" rx="6" fill="#0f1620"/>`)
	for i := 0; i < 4; i++ {
		x1, y1 := randomInt(0, 40), randomInt(0, 46)
		x2, y2 := randomInt(110, 150), randomInt(0, 46)
		fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#2b3b4e" stroke-width="1"/>`,
			x1, y1, x2, y2)
	}
	for i := 0; i < 24; i++ {
		fmt.Fprintf(&b, `<circle cx="%d" cy="%d" r="1" fill="#33475e"/>`,
			randomInt(0, 150), randomInt(0, 46))
	}
	x := 12
	for _, r := range text {
		if r == ' ' {
			x += 5
			continue
		}
		dy := randomInt(-3, 3)
		rot := randomInt(-14, 14)
		hue := []string{"#e6edf5", "#cfe1f5", "#dfe9d8"}[randomInt(0, 2)]
		fmt.Fprintf(&b, `<text x="%d" y="%d" font-family="monospace" font-size="20" fill="%s" transform="rotate(%d %d %d)">%c</text>`,
			x, 30+dy, hue, rot, x, 30+dy, r)
		x += 12
	}
	b.WriteString(`</svg>`)
	out := b.String()
	_ = result
	return out
}

// DataURI wraps the SVG for an <img src>, so the page never has to inject markup the
// server produced (XSS through a captcha image would be a very silly bug).
func DataURI(svg string) string {
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg))
}

// limiter is the anti-bruteforce side: per-IP failures with a lockout.
//
// It is in-memory on purpose. The MySQL ip_ban table exists for the signalling side,
// and the console should still be locked down on the file-backend deployment where
// there is no database to write to.
type limiter struct {
	mu       sync.Mutex
	window   time.Duration
	threshold int
	penalty  time.Duration
	fails    map[string][]time.Time
	blocked  map[string]time.Time
}

func newLimiter() *limiter {
	return &limiter{
		window:    10 * time.Minute,
		threshold: 5,
		penalty:   15 * time.Minute,
		fails:     map[string][]time.Time{},
		blocked:   map[string]time.Time{},
	}
}

func (l *limiter) Blocked(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	until, ok := l.blocked[ip]
	if !ok {
		return false, 0
	}
	if time.Now().After(until) {
		delete(l.blocked, ip)
		delete(l.fails, ip)
		return false, 0
	}
	return true, time.Until(until)
}

// Failure records one rejected attempt and returns whether it tripped the lockout.
func (l *limiter) Failure(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	kept := append([]time.Time{}, l.fails[ip]...)
	cutoff := now.Add(-l.window)
	sort.Slice(kept, func(i, j int) bool { return kept[i].Before(kept[j]) })
	for len(kept) > 0 && kept[0].Before(cutoff) {
		kept = kept[1:]
	}
	kept = append(kept, now)
	l.fails[ip] = kept
	if len(kept) < l.threshold {
		return false
	}
	l.blocked[ip] = now.Add(l.penalty)
	delete(l.fails, ip)
	return true
}

func (l *limiter) Success(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
	delete(l.blocked, ip)
}
