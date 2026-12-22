package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// connectFixture is a server with project "p" and a clock the test moves.
type connectFixture struct {
	srv *Server
	now time.Time
	h   http.Handler
}

func newConnectFixture(t *testing.T) *connectFixture {
	t.Helper()
	f := &connectFixture{now: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
	srv, err := New(contributorConfig(t, t.TempDir()), WithSigner(mustSigner(t)), WithClock(func() time.Time { return f.now }))
	if err != nil {
		t.Fatal(err)
	}
	f.srv, f.h = srv, srv.Handler()
	return f
}

func (f *connectFixture) post(t *testing.T, path string, body any, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
	req.RemoteAddr = "203.0.113.7:5555"
	for i := 0; i+1 < len(header); i += 2 {
		if header[i] == "RemoteAddr" {
			req.RemoteAddr = header[i+1]
			continue
		}
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func connectBody(t *testing.T, project, label string) (map[string]string, ed25519.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"project": project, "label": label, "public_key": base64.StdEncoding.EncodeToString(pub)}, pub
}

type connectReply struct {
	Code      string `json:"code"`
	PollToken string `json:"poll_token"`
	ExpiresIn int    `json:"expires_in"`
}

func (f *connectFixture) connect(t *testing.T, label string) (connectReply, ed25519.PublicKey) {
	t.Helper()
	body, pub := connectBody(t, "p", label)
	rec := f.post(t, "/connect", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /connect = %d %s", rec.Code, rec.Body.String())
	}
	var reply connectReply
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	return reply, pub
}

func TestConnectGivesACodeAndAPollToken(t *testing.T) {
	f := newConnectFixture(t)
	reply, _ := f.connect(t, "ada's laptop")
	if !regexp.MustCompile(`^[A-HJ-NP-Z2-9]{8}$`).MatchString(reply.Code) || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(reply.PollToken) ||
		reply.ExpiresIn != 600 || strings.Contains(reply.PollToken, reply.Code) {
		t.Fatalf("reply = %+v", reply)
	}
	other, _ := f.connect(t, "second")
	if other.Code == reply.Code || other.PollToken == reply.PollToken {
		t.Fatal("two requests got the same code or token")
	}
}

func TestConnectRefusesWhatItCannotUse(t *testing.T) {
	f := newConnectFixture(t)
	good, _ := connectBody(t, "p", "ok")
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for key, val := range good {
			m[key] = val
		}
		m[k] = v
		return m
	}
	cases := map[string]struct {
		body   map[string]string
		status int
	}{
		"unknown project":  {with("project", "nobody"), http.StatusNotFound},
		"no project":       {with("project", ""), http.StatusBadRequest},
		"not base64":       {with("public_key", "!!!"), http.StatusBadRequest},
		"a short key":      {with("public_key", base64.StdEncoding.EncodeToString([]byte("short"))), http.StatusBadRequest},
		"no label":         {with("label", ""), http.StatusBadRequest},
		"a long label":     {with("label", strings.Repeat("x", 65)), http.StatusBadRequest},
		"a control in it":  {with("label", "a\nb"), http.StatusBadRequest},
		"a tab":            {with("label", "a\tb"), http.StatusBadRequest},
		"a bidi override":  {with("label", "ada\u202e)ptop"), http.StatusBadRequest},
		"a bidi isolate":   {with("label", "ada\u2066x"), http.StatusBadRequest},
		"a line separator": {with("label", "ada\u2028x"), http.StatusBadRequest},
		"a zero-width":     {with("label", "ad\u200ba"), http.StatusBadRequest},
		"a cyrillic a":     {with("label", "\u0430da"), http.StatusBadRequest},
		"only spaces":      {with("label", "    "), http.StatusBadRequest},
		"printable ascii":  {with("label", "Ada's laptop (home) #2"), http.StatusOK},
		"a contributor id": {with("contributor_id", "admin-00000000"), http.StatusOK}, // an unknown field is ignored, never trusted
	}
	for name, c := range cases {
		if rec := f.post(t, "/connect", c.body); rec.Code != c.status {
			t.Errorf("%s: status %d, want %d (%s)", name, rec.Code, c.status, rec.Body.String())
		}
	}
}

func TestConnectIsCappedPerSource(t *testing.T) {
	f := newConnectFixture(t)
	for i := 0; i < maxPendingPerIP; i++ {
		f.connect(t, "x")
	}
	body, _ := connectBody(t, "p", "one too many")
	if rec := f.post(t, "/connect", body); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", rec.Code)
	}
	// Another source is not affected, and the tunnel's header names the real source when the peer is loopback.
	if rec := f.post(t, "/connect", body, "RemoteAddr", "198.51.100.9:1"); rec.Code != http.StatusOK {
		t.Fatalf("another source: %d", rec.Code)
	}
	if rec := f.post(t, "/connect", body, "RemoteAddr", "127.0.0.1:1", "CF-Connecting-IP", "203.0.113.200"); rec.Code != http.StatusOK {
		t.Fatalf("a fresh source behind the tunnel: %d", rec.Code)
	}
	for i := 0; i < maxPendingPerIP-1; i++ {
		b, _ := connectBody(t, "p", "tunnel")
		f.post(t, "/connect", b, "RemoteAddr", "127.0.0.1:1", "CF-Connecting-IP", "203.0.113.200")
	}
	b, _ := connectBody(t, "p", "tunnel")
	if rec := f.post(t, "/connect", b, "RemoteAddr", "127.0.0.1:1", "CF-Connecting-IP", "203.0.113.200"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the cap behind the tunnel: %d", rec.Code)
	}
	// A header from a non-loopback peer is not trusted: it cannot dodge the cap.
	if rec := f.post(t, "/connect", b, "CF-Connecting-IP", "192.0.2.77"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a spoofed header: %d", rec.Code)
	}
}

func (f *connectFixture) poll(t *testing.T, token string) (int, map[string]any) {
	t.Helper()
	rec := f.post(t, "/connect/poll", map[string]string{"poll_token": token})
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestPollingFollowsTheApproval(t *testing.T) {
	f := newConnectFixture(t)
	reply, pub := f.connect(t, "ada's laptop")
	if code, body := f.poll(t, reply.PollToken); code != http.StatusAccepted || body["status"] != "pending" {
		t.Fatalf("before approval: %d %v", code, body)
	}
	c, err := f.srv.approveConnection(reply.Code)
	if err != nil || c.ID != contributorID("p", pub) {
		t.Fatalf("approve: %+v, %v", c, err)
	}
	code, body := f.poll(t, reply.PollToken)
	if code != http.StatusOK || body["contributor_id"] != c.ID || body["fingerprint"] != fingerprint(pub) || body["project"] != "p" {
		t.Fatalf("after approval: %d %v", code, body)
	}
	if _, has := body["public_key"]; has {
		t.Error("the poll answer repeats key material")
	}
	// The answer is delivered once.
	if code, _ := f.poll(t, reply.PollToken); code != http.StatusGone {
		t.Fatalf("a second poll: %d, want 410", code)
	}
	if code, _ := f.poll(t, strings.Repeat("0", 32)); code != http.StatusNotFound {
		t.Fatalf("an unknown token: %d, want 404", code)
	}
	if code, _ := f.poll(t, reply.Code); code != http.StatusNotFound {
		t.Fatalf("the code used as a token: %d, want 404", code)
	}
}

func TestADeniedOrExpiredRequestGetsNoCredential(t *testing.T) {
	f := newConnectFixture(t)
	denied, _ := f.connect(t, "to deny")
	if err := f.srv.denyConnection(denied.Code); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.poll(t, denied.PollToken); code != http.StatusForbidden {
		t.Fatalf("denied: %d, want 403", code)
	}
	expiring, _ := f.connect(t, "to expire")
	f.now = f.now.Add(10*time.Minute + time.Second)
	if code, _ := f.poll(t, expiring.PollToken); code != http.StatusGone {
		t.Fatalf("expired: %d, want 410", code)
	}
	if _, err := f.srv.approveConnection(expiring.Code); err == nil {
		t.Fatal("an expired code was approved")
	}
	if _, err := f.srv.approveConnection("ZZZZZZZZ"); err == nil {
		t.Fatal("an unknown code was approved")
	}
	if got := f.srv.pendingConnections(); len(got) != 0 {
		t.Fatalf("pending after expiry = %+v", got)
	}
}

func TestThePendingListShowsWhatTheOperatorMustSee(t *testing.T) {
	f := newConnectFixture(t)
	reply, pub := f.connect(t, "ada's laptop")
	got := f.srv.pendingConnections()
	if len(got) != 1 || got[0].Code != reply.Code || got[0].Project != "p" || got[0].Label != "ada's laptop" || got[0].Fingerprint != fingerprint(pub) {
		t.Fatalf("pending = %+v", got)
	}
	// A code typed in lower case, or with a hyphen, is the same code.
	if _, err := f.srv.approveConnection(strings.ToLower(reply.Code[:4]) + "-" + reply.Code[4:]); err != nil {
		t.Fatalf("a hand-typed code: %v", err)
	}
}

func TestTheSameKeyApprovedTwiceIsOneContributor(t *testing.T) {
	f := newConnectFixture(t)
	body, _ := connectBody(t, "p", "first")
	var codes []string
	for i := 0; i < 2; i++ {
		rec := f.post(t, "/connect", body)
		var reply connectReply
		_ = json.Unmarshal(rec.Body.Bytes(), &reply)
		codes = append(codes, reply.Code)
	}
	a, err1 := f.srv.approveConnection(codes[0])
	b, err2 := f.srv.approveConnection(codes[1])
	if err1 != nil || err2 != nil || a.ID != b.ID {
		t.Fatalf("%+v %v / %+v %v", a, err1, b, err2)
	}
}

func TestAnUnpolledExpiredRequestCannotBeApprovedOrListed(t *testing.T) {
	f := newConnectFixture(t)
	reply, _ := f.connect(t, "never polled")
	f.now = f.now.Add(10*time.Minute + time.Second)
	if got := f.srv.pendingConnections(); len(got) != 0 {
		t.Fatalf("an expired request is still listed: %+v", got)
	}
	if _, err := f.srv.approveConnection(reply.Code); err == nil {
		t.Fatal("an expired request was approved")
	}
}

func TestEveryTokenLeavesTheTableAtExpiry(t *testing.T) {
	f := newConnectFixture(t)
	waiting, _ := f.connect(t, "waiting")
	approved, _ := f.connect(t, "approved")
	denied, _ := f.connect(t, "denied")
	if _, err := f.srv.approveConnection(approved.Code); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.denyConnection(denied.Code); err != nil {
		t.Fatal(err)
	}
	f.poll(t, approved.PollToken) // delivered: the code is freed, the token stays as a tombstone
	f.poll(t, denied.PollToken)
	_ = waiting
	f.now = f.now.Add(10*time.Minute + time.Second)
	f.srv.pendingConnections() // any visit to the table purges it
	conns := f.srv.connections
	conns.mu.Lock()
	defer conns.mu.Unlock()
	if len(conns.byCode) != 0 || len(conns.byToken) != 0 {
		t.Fatalf("after expiry: %d codes and %d tokens remain, want none", len(conns.byCode), len(conns.byToken))
	}
}

func TestTheTotalCapCountsTombstonesToo(t *testing.T) {
	f := newConnectFixture(t)
	conns := f.srv.connections
	conns.mu.Lock()
	for i := 0; i < maxPendingTotal; i++ {
		var h [32]byte
		h[0], h[1] = byte(i), byte(i>>8)
		conns.byToken[h] = &pendingConn{tokenHash: h, state: stateDelivered, expires: f.now.Add(time.Minute)}
	}
	conns.mu.Unlock()
	body, _ := connectBody(t, "p", "one more")
	if rec := f.post(t, "/connect", body); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("with the table full of tombstones: %d, want 429", rec.Code)
	}
}

func TestAConnectRequestForARevokedKeyIsRefusedAtOnce(t *testing.T) {
	f := newConnectFixture(t)
	reply, pub := f.connect(t, "ada")
	c, err := f.srv.approveConnection(reply.Code)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.srv.revokeContributor(c.ID); err != nil {
		t.Fatal(err)
	}
	body := map[string]string{"project": "p", "label": "ada again", "public_key": base64.StdEncoding.EncodeToString(pub)}
	rec := f.post(t, "/connect", body)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "contributor_revoked") {
		t.Fatalf("a revoked key asking again: %d %s, want 403 contributor_revoked", rec.Code, rec.Body.String())
	}
	if got := f.srv.pendingConnections(); len(got) != 0 {
		t.Fatalf("a request was queued for a revoked key: %+v", got)
	}
}
