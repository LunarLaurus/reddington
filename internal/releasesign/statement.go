package releasesign

import (
	"crypto/ed25519"
	"fmt"

	"reddington/internal/protocol"
)

// The type fields of the three root-signed statements.
const (
	// TypeKeyChange makes Key the current release key.
	TypeKeyChange = "reddington-key-change-v1"
	// TypeRevoke revokes the key KeyID for good.
	TypeRevoke = "reddington-revoke-v1"
	// TypeUnblock clears one block list entry: the key KeyID or the version Version.
	TypeUnblock = "reddington-unblock-v1"
)

// Statement is a root-signed key change, revocation or unblock. Only the fields its type uses are present in its
// canonical JSON; a statement holding any other field is refused.
type Statement struct {
	// Key is the new release public key in standard base64 (key change only).
	Key string `json:"key,omitempty"`
	// KeyID names the key revoked or unblocked (revoke, and an unblock of a key).
	KeyID string `json:"key_id,omitempty"`
	// Sequence rises with every root-signed statement, across all three types.
	Sequence uint64 `json:"sequence"`
	// Type is TypeKeyChange, TypeRevoke or TypeUnblock.
	Type string `json:"type"`
	// Version is the version unblocked (an unblock of a version only).
	Version string `json:"version,omitempty"`
}

// ParseStatement reads a root-signed statement. It refuses anything but one valid statement in canonical form. It does
// not check a signature: ApplyStatement does.
func ParseStatement(data []byte) (Statement, error) {
	var s Statement
	if err := decodeCanonical(data, &s); err != nil {
		return Statement{}, err
	}
	if err := validateStatement(s); err != nil {
		return Statement{}, err
	}
	return s, nil
}

// validateStatement checks the type, the sequence and that exactly the fields of the type are set, each well formed.
func validateStatement(s Statement) error {
	if err := checkSequence(s.Sequence); err != nil {
		return err
	}
	switch s.Type {
	case TypeKeyChange:
		if s.KeyID != "" || s.Version != "" {
			return refuse(ReasonMalformed, "a key change holds only key, sequence and type")
		}
		pub, err := ParsePublicKey(s.Key)
		if err != nil || EncodePublicKey(pub) != s.Key {
			return refuse(ReasonMalformed, "key must be a public key in standard base64")
		}
	case TypeRevoke:
		if s.Key != "" || s.Version != "" {
			return refuse(ReasonMalformed, "a revocation holds only key_id, sequence and type")
		}
		if !isKeyID(s.KeyID) {
			return refuse(ReasonMalformed, "key_id must be 64 lower-case hex characters")
		}
	case TypeUnblock:
		if s.Key != "" || (s.KeyID == "") == (s.Version == "") {
			return refuse(ReasonMalformed, "an unblock holds exactly one of key_id or version, with sequence and type")
		}
		if s.KeyID != "" && !isKeyID(s.KeyID) {
			return refuse(ReasonMalformed, "key_id must be 64 lower-case hex characters")
		}
		if s.Version != "" {
			if _, err := ParseVersion(s.Version); err != nil {
				return refuse(ReasonMalformed, err.Error())
			}
		}
	default:
		return refuse(ReasonMalformed, fmt.Sprintf("type must be %q, %q or %q", TypeKeyChange, TypeRevoke, TypeUnblock))
	}
	return nil
}

// EncodeStatement returns the canonical bytes of a statement, after the same checks ParseStatement makes.
func EncodeStatement(s Statement) ([]byte, error) {
	if err := validateStatement(s); err != nil {
		return nil, err
	}
	data, err := protocol.CanonicalJSON(s)
	if err != nil {
		return nil, fmt.Errorf("encode statement: %w", err)
	}
	return data, nil
}

// SignStatement returns the canonical bytes of s and the root key's detached signature over them.
func SignStatement(root ed25519.PrivateKey, s Statement) (data, sig []byte, err error) {
	if _, err := PublicOf(root); err != nil {
		return nil, nil, err
	}
	data, err = EncodeStatement(s)
	if err != nil {
		return nil, nil, err
	}
	return data, ed25519.Sign(root, data), nil
}
