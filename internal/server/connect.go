package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// connectTTL is how long a device code waits for the operator.
	connectTTL = 10 * time.Minute
	// maxPendingPerIP is how many unapproved requests one source may hold.
	maxPendingPerIP = 5
	// maxPendingTotal bounds the in-memory table.
	maxPendingTotal = 1000
	// maxLabel is the longest label an agent may give itself.
	maxLabel = 64
	// codeAlphabet leaves out 0, 1, I and O so a code read aloud or typed by hand is not misread.
	codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	codeLength   = 8
)

// Connection states.
const (
	stateWaiting  = "waiting"
	stateApproved = "approved"
	stateDenied   = "denied"
	// stateDelivered marks an approval whose answer was handed over; the token stays known until expiry so a repeat gets 410.
	stateDelivered = "delivered"
)

// pendingConn is one device-code request. It lives in memory only: a restart makes the agent start again.
type pendingConn struct {
	code        string
	project     string
	label       string
	key         ed25519.PublicKey
	tokenHash   [sha256.Size]byte
	ip          string
	expires     time.Time
	state       string
	contributor Contributor
}

// connections is the table of pending device-code requests.
type connections struct {
	mu      sync.Mutex
	byCode  map[string]*pendingConn
	byToken map[[sha256.Size]byte]*pendingConn
}

func newConnections() *connections {
	return &connections{byCode: map[string]*pendingConn{}, byToken: map[[sha256.Size]byte]*pendingConn{}}
}

// purgeLocked drops expired requests. The caller holds c.mu.
func (c *connections) purgeLocked(now time.Time) {
	// byToken holds every request, including the tombstones of delivered and denied ones whose code is already gone.
	for hash, p := range c.byToken {
		if !now.Before(p.expires) {
			delete(c.byToken, hash)
			delete(c.byCode, p.code)
		}
	}
	for code, p := range c.byCode { // a code with no token entry cannot occur, but never keep one past its expiry
		if !now.Before(p.expires) {
			delete(c.byCode, code)
		}
	}
}

// ConnectRequest is what an agent sends to start a connection. It never names a contributor id: the server assigns one.
type ConnectRequest struct {
	Project   string `json:"project"`
	PublicKey string `json:"public_key"` // base64 Ed25519
	Label     string `json:"label"`
}

// ConnectResponse carries the code the operator approves and the token only the agent holds.
type ConnectResponse struct {
	Code      string `json:"code"`
	PollToken string `json:"poll_token"`
	ExpiresIn int    `json:"expires_in"`
}

// PollRequest asks for the answer to a connection.
type PollRequest struct {
	PollToken string `json:"poll_token"`
}

// PendingView is what the operator sees before approving.
type PendingView struct {
	Code        string `json:"code"`
	Project     string `json:"project"`
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
	ExpiresIn   int    `json:"expires_in"`
}

// clientIP is the address a request counts under. Behind the tunnel the peer is loopback and Cloudflare's header names the
// real source; from any other peer the header is not trusted.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if forwarded := net.ParseIP(strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))); forwarded != nil {
			return forwarded.String()
		}
	}
	return host
}

func randomCode() (string, error) {
	buf := make([]byte, codeLength)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, codeLength)
	for i, b := range buf {
		out[i] = codeAlphabet[int(b)%len(codeAlphabet)] // 256 is a multiple of 32, so there is no modulo bias
	}
	return string(out), nil
}

func normalizeCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

// validLabel accepts printable ASCII only (0x20 to 0x7e), not all spaces, up to maxLabel characters. The operator reads the
// label next to the key fingerprint they approve, so it must not hold bidirectional overrides, separators, invisible
// format characters or look-alike letters from another script.
func validLabel(label string) bool {
	if label == "" || len(label) > maxLabel {
		return false
	}
	for i := 0; i < len(label); i++ {
		if label[i] < 0x20 || label[i] > 0x7e {
			return false
		}
	}
	return strings.TrimSpace(label) != ""
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	var req ConnectRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if req.Project == "" || req.PublicKey == "" {
		writeError(w, http.StatusBadRequest, "missing_parameters")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		writeError(w, http.StatusBadRequest, "bad_public_key")
		return
	}
	if !validLabel(req.Label) {
		writeError(w, http.StatusBadRequest, "bad_label")
		return
	}
	s.mu.RLock()
	_, known := s.registrationForLocked(req.Project)
	held, heldOK := s.contributors[contributorID(req.Project, ed25519.PublicKey(raw))]
	s.mu.RUnlock()
	if !known {
		writeError(w, http.StatusNotFound, "unknown_project")
		return
	}
	if heldOK && held.Revoked && held.PublicKey == req.PublicKey {
		// A revoked key never queues a request: the operator would only be asked to approve what addContributor refuses.
		writeError(w, http.StatusForbidden, "contributor_revoked")
		return
	}
	code, err := randomCode()
	token, err2 := newID()
	if err != nil || err2 != nil {
		writeError(w, http.StatusInternalServerError, "id_error")
		return
	}
	ip := clientIP(r)
	now := s.now()
	conns := s.connections
	conns.mu.Lock()
	defer conns.mu.Unlock()
	conns.purgeLocked(now)
	perIP := 0
	for _, p := range conns.byCode {
		if p.ip == ip && p.state == stateWaiting {
			perIP++
		}
	}
	limitPerIP, limitTotal := s.cfg.maxPending()
	if perIP >= limitPerIP || len(conns.byToken) >= limitTotal {
		writeError(w, http.StatusTooManyRequests, "too_many_pending")
		return
	}
	for conns.byCode[code] != nil { // a clash is rare; draw again
		if code, err = randomCode(); err != nil {
			writeError(w, http.StatusInternalServerError, "id_error")
			return
		}
	}
	p := &pendingConn{
		code: code, project: req.Project, label: req.Label, key: ed25519.PublicKey(raw),
		tokenHash: sha256.Sum256([]byte(token)), ip: ip, expires: now.Add(s.cfg.connectTTL()), state: stateWaiting,
	}
	conns.byCode[code] = p
	conns.byToken[p.tokenHash] = p
	writeJSON(w, http.StatusOK, ConnectResponse{Code: code, PollToken: token, ExpiresIn: int(s.cfg.connectTTL() / time.Second)})
}

func (s *Server) handleConnectPoll(w http.ResponseWriter, r *http.Request) {
	var req PollRequest
	if err := decodeJSON(r, &req); err != nil || req.PollToken == "" {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	hash := sha256.Sum256([]byte(req.PollToken))
	conns := s.connections
	conns.mu.Lock()
	defer conns.mu.Unlock()
	p := conns.byToken[hash]
	if p == nil {
		writeError(w, http.StatusNotFound, "unknown_connection")
		return
	}
	if subtle.ConstantTimeCompare(p.tokenHash[:], hash[:]) != 1 {
		writeError(w, http.StatusNotFound, "unknown_connection")
		return
	}
	now := s.now()
	switch {
	case p.state == stateDelivered:
		writeError(w, http.StatusGone, "already_delivered")
	case p.state == stateApproved:
		// Delivered once: the code is freed and the token is a tombstone until it expires.
		p.state = stateDelivered
		delete(conns.byCode, p.code)
		writeJSON(w, http.StatusOK, map[string]any{
			"status": stateApproved, "contributor_id": p.contributor.ID, "project": p.contributor.Project, "fingerprint": p.contributor.Fingerprint,
		})
	case p.state == stateDenied:
		delete(conns.byCode, p.code)
		delete(conns.byToken, p.tokenHash)
		writeError(w, http.StatusForbidden, "denied")
	case !now.Before(p.expires):
		delete(conns.byCode, p.code)
		delete(conns.byToken, p.tokenHash)
		writeError(w, http.StatusGone, "expired")
	default:
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
	}
}

// pendingConnections lists the requests waiting for the operator, soonest to expire first.
func (s *Server) pendingConnections() []PendingView {
	now := s.now()
	conns := s.connections
	conns.mu.Lock()
	defer conns.mu.Unlock()
	conns.purgeLocked(now)
	out := []PendingView{}
	for _, p := range conns.byCode {
		if p.state != stateWaiting {
			continue
		}
		out = append(out, PendingView{
			Code: p.code, Project: p.project, Label: p.label, Fingerprint: fingerprint(p.key), ExpiresIn: int(p.expires.Sub(now) / time.Second),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExpiresIn != out[j].ExpiresIn {
			return out[i].ExpiresIn < out[j].ExpiresIn
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// takeWaiting finds a waiting, unexpired request by code. The caller holds conns.mu.
func (s *Server) takeWaitingLocked(code string) (*pendingConn, error) {
	conns := s.connections
	conns.purgeLocked(s.now())
	p := conns.byCode[normalizeCode(code)]
	if p == nil || p.state != stateWaiting {
		return nil, errNoConnection
	}
	return p, nil
}

// approveConnection binds the request's key to a server-assigned contributor id. Only the operator's admin interface calls it.
func (s *Server) approveConnection(code string) (Contributor, error) {
	return s.approveConnectionChecked(code, "")
}

// approveConnectionChecked is approveConnection that also requires the key fingerprint the operator was shown, when given.
func (s *Server) approveConnectionChecked(code, wantFingerprint string) (Contributor, error) {
	conns := s.connections
	conns.mu.Lock()
	defer conns.mu.Unlock()
	p, err := s.takeWaitingLocked(code)
	if err != nil {
		return Contributor{}, err
	}
	if wantFingerprint != "" && wantFingerprint != fingerprint(p.key) {
		return Contributor{}, errFingerprintMismatch
	}
	c, err := s.addContributor(p.project, p.label, p.key)
	if err != nil {
		return Contributor{}, fmt.Errorf("approve: %w", err)
	}
	p.state, p.contributor = stateApproved, c
	return c, nil
}

// denyConnection refuses the request; the agent's next poll answers 403.
func (s *Server) denyConnection(code string) error {
	conns := s.connections
	conns.mu.Lock()
	defer conns.mu.Unlock()
	p, err := s.takeWaitingLocked(code)
	if err != nil {
		return err
	}
	p.state = stateDenied
	return nil
}
