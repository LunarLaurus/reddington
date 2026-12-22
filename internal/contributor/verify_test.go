package contributor

import (
	"crypto/ed25519"

	"reddington/internal/protocol"
)

// verifyCanonical checks sig over the canonical JSON of v, as the server does.
func verifyCanonical(pub ed25519.PublicKey, v any, sig []byte) bool {
	payload, err := protocol.CanonicalJSON(v)
	return err == nil && ed25519.Verify(pub, payload, sig)
}
