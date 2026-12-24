package server

import (
	"crypto/ed25519"
	"net/http"
	"time"
)

// signatureWindow is how far a signed request's timestamp may differ from the server clock.
const signatureWindow = 5 * time.Minute

// authError is a refusal of a contributor's request: the HTTP status and the error code.
type authError struct {
	status int
	code   string
}

// contributorKeyLocked finds the key a request must be signed with: the contributor must exist, belong to the project and
// not be revoked. The caller holds s.mu (read or write).
func (s *Server) contributorKeyLocked(project, id string) (ed25519.PublicKey, *authError) {
	if id == "" {
		return nil, &authError{http.StatusUnauthorized, "contributor_required"}
	}
	c, ok := s.contributors[id]
	if !ok || c.Project != project || c.Key() == nil {
		return nil, &authError{http.StatusUnauthorized, "unknown_contributor"}
	}
	if c.Revoked {
		return nil, &authError{http.StatusForbidden, "contributor_revoked"}
	}
	return c.Key(), nil
}

// checkSignedRequestLocked verifies a lease or giveup request: signed by the contributor's key over its canonical JSON with
// the signature field empty, and made within the clock window. The caller holds s.mu. payload is that canonical JSON.
func (s *Server) checkSignedRequestLocked(reg Registration, id string, signedAt int64, payload, sig []byte) *authError {
	key, err := s.contributorKeyLocked(reg.ProjectID, id)
	if err != nil {
		return err
	}
	delta := time.Unix(signedAt, 0).Sub(s.now())
	if window := s.cfg.signatureWindow(); delta < -window || delta > window {
		return &authError{http.StatusUnauthorized, "stale_signature"}
	}
	if len(sig) == 0 || !ed25519.Verify(key, payload, sig) {
		return &authError{http.StatusUnauthorized, "bad_contributor_signature"}
	}
	return nil
}

// checkSignedResultLocked verifies a result signed by the contributor's key. The caller holds s.mu (read or write).
func (s *Server) checkSignedResultLocked(reg Registration, id string, payload, sig []byte) *authError {
	key, err := s.contributorKeyLocked(reg.ProjectID, id)
	if err != nil {
		return err
	}
	if len(sig) == 0 || !ed25519.Verify(key, payload, sig) {
		return &authError{http.StatusUnauthorized, "bad_contributor_signature"}
	}
	return nil
}
