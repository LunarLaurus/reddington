package releasesign

import "errors"

// Reason is why a release file or a root-signed statement was refused. A Reason is an error, so a caller can test a
// refusal with errors.Is(err, releasesign.ReasonBadSignature).
type Reason string

// The refusal reasons. Each one has a row in the table-driven tests and a line in docs/release-signing.md.
const (
	// ReasonInvalidState: the trusted state handed in is not usable (a missing or malformed root key, a release key equal
	// to the root key, a malformed revoked key id). The function fails closed rather than guess.
	ReasonInvalidState Reason = "invalid-state"
	// ReasonInvalidBlockList: the block list handed in holds an entry that is not a version or a key id. Every release is
	// refused rather than an entry being skipped.
	ReasonInvalidBlockList Reason = "invalid-block-list"
	// ReasonMalformed: the bytes are not one valid document in its canonical encoding.
	ReasonMalformed Reason = "malformed"
	// ReasonBadSignature: the detached signature is not a valid Ed25519 signature of these bytes by the expected key.
	ReasonBadSignature Reason = "bad-signature"
	// ReasonKeyNotCurrent: the release names a key that is not the client's current release key.
	ReasonKeyNotCurrent Reason = "key-not-current"
	// ReasonKeyRevoked: the key was revoked by a root-signed statement. A revocation is permanent.
	ReasonKeyRevoked Reason = "key-revoked"
	// ReasonKeyBlocked: the key is on the block list.
	ReasonKeyBlocked Reason = "key-blocked"
	// ReasonKeyIsRoot: a key change names the root key as the release key. The root key never signs releases.
	ReasonKeyIsRoot Reason = "key-is-root"
	// ReasonChannelMismatch: the channel in the file is not the one its version implies.
	ReasonChannelMismatch Reason = "channel-mismatch"
	// ReasonChannelNotOptedIn: the release is a pre-release and the client has not opted into pre-releases.
	ReasonChannelNotOptedIn Reason = "channel-not-opted-in"
	// ReasonVersionBlocked: the version is on the block list.
	ReasonVersionBlocked Reason = "version-blocked"
	// ReasonVersionNotNewer: the version is at or below the installed one.
	ReasonVersionNotNewer Reason = "version-not-newer"
	// ReasonSequenceNotHigher: the sequence number is at or below the last one accepted (a replay or a rollback).
	ReasonSequenceNotHigher Reason = "sequence-not-higher"
	// ReasonSequenceGap: a root-signed statement's sequence is more than one above the last applied, so at least one
	// statement in between is missing. It is retryable: apply the missing ones first, in order.
	ReasonSequenceGap Reason = "sequence-gap"
	// ReasonZipNotListed: a client zip's name is not in the release file.
	ReasonZipNotListed Reason = "zip-not-listed"
	// ReasonZipDigestMismatch: a client zip's SHA-256 is not the one the release file lists for that name.
	ReasonZipDigestMismatch Reason = "zip-digest-mismatch"
	// ReasonFileNotListed: a file's name is not in the tools release file.
	ReasonFileNotListed Reason = "file-not-listed"
	// ReasonFileDigestMismatch: a file's SHA-256 is not the one the tools release file lists for that name.
	ReasonFileDigestMismatch Reason = "file-digest-mismatch"
)

// Reasons lists every refusal reason, in declaration order. The tests use it to prove that each has a case.
func Reasons() []Reason {
	return []Reason{
		ReasonInvalidState, ReasonInvalidBlockList, ReasonMalformed, ReasonBadSignature, ReasonKeyNotCurrent,
		ReasonKeyRevoked, ReasonKeyBlocked, ReasonKeyIsRoot, ReasonChannelMismatch, ReasonChannelNotOptedIn,
		ReasonVersionBlocked, ReasonVersionNotNewer, ReasonSequenceNotHigher, ReasonSequenceGap, ReasonZipNotListed,
		ReasonZipDigestMismatch, ReasonFileNotListed, ReasonFileDigestMismatch,
	}
}

// Error makes a Reason usable as an error and as an errors.Is target.
func (r Reason) Error() string { return "refused: " + string(r) }

// Refusal is the error every function in this package returns when it refuses input. Detail never holds key material.
type Refusal struct {
	Reason Reason
	Detail string
}

// Error names the reason and the detail.
func (e *Refusal) Error() string {
	if e.Detail == "" {
		return e.Reason.Error()
	}
	return e.Reason.Error() + ": " + e.Detail
}

// Unwrap returns the Reason, so errors.Is(err, ReasonX) works through a Refusal.
func (e *Refusal) Unwrap() error { return e.Reason }

// refuse builds a Refusal.
func refuse(reason Reason, detail string) error { return &Refusal{Reason: reason, Detail: detail} }

// ReasonOf returns the reason of a refusal, or an empty Reason when err is not one.
func ReasonOf(err error) Reason {
	var refusal *Refusal
	if errors.As(err, &refusal) {
		return refusal.Reason
	}
	var reason Reason
	if errors.As(err, &reason) {
		return reason
	}
	return ""
}
