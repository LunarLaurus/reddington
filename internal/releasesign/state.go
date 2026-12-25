package releasesign

import (
	"crypto/ed25519"
	"crypto/subtle"
	"fmt"
	"sort"
)

// BlockList is a set of versions and release keys no client may install or trust. The coordinator publishes one in its
// signed manifest; the caller verifies that manifest (with the project's pinned server key) before handing the list in.
type BlockList struct {
	// Versions are MAJOR.MINOR.PATCH strings.
	Versions []string
	// KeyIDs name release keys (see KeyID).
	KeyIDs []string
}

// validate refuses an entry that is not a version or a key id. A list with one bad entry is refused whole: skipping an
// entry would unblock it.
func (b BlockList) validate() error {
	for _, v := range b.Versions {
		if _, err := ParseVersion(v); err != nil {
			return fmt.Errorf("block list version: %w", err)
		}
	}
	for _, id := range b.KeyIDs {
		if !isKeyID(id) {
			return fmt.Errorf("block list key id %q is not 64 lower-case hex characters", id)
		}
	}
	return nil
}

// State is what a client trusts. The caller holds it, passes it in, and stores the new State that ApplyStatement,
// ObserveBlockList and RecordInstall return; no function here changes the State it is given.
type State struct {
	// RootKey is the offline root public key, built into the client as a constant.
	RootKey ed25519.PublicKey
	// RootSequence is the sequence of the last root-signed statement applied (0 before any).
	RootSequence uint64
	// ReleaseKey is the current release key. It is empty after the current key is revoked, until a key change.
	ReleaseKey ed25519.PublicKey
	// Revoked names every revoked release key. A revocation is never undone.
	Revoked []string
	// Blocked is every block list entry ever observed and not cleared by a root-signed unblock.
	Blocked BlockList
	// Installed is the version running now.
	Installed Version
	// ReleaseSequence is the sequence of the installed release (0 before any).
	ReleaseSequence uint64
	// PreReleases is the client's opt-in to the pre-release channel. Stable releases are always accepted.
	PreReleases bool
}

// clone returns a deep copy, so a returned State shares no slice with the one passed in.
func (s State) clone() State {
	out := s
	out.RootKey = append(ed25519.PublicKey(nil), s.RootKey...)
	if len(s.ReleaseKey) > 0 {
		out.ReleaseKey = append(ed25519.PublicKey(nil), s.ReleaseKey...)
	}
	out.Revoked = append([]string(nil), s.Revoked...)
	out.Blocked = BlockList{
		Versions: append([]string(nil), s.Blocked.Versions...),
		KeyIDs:   append([]string(nil), s.Blocked.KeyIDs...),
	}
	return out
}

// validate fails closed on a state no client should hold.
func (s State) validate() error {
	if len(s.RootKey) != ed25519.PublicKeySize {
		return refuse(ReasonInvalidState, "no root key of 32 bytes")
	}
	if len(s.ReleaseKey) != 0 && len(s.ReleaseKey) != ed25519.PublicKeySize {
		return refuse(ReasonInvalidState, "the release key is not 32 bytes")
	}
	if !isStrongPublicKey(s.RootKey) {
		return refuse(ReasonInvalidState, "the root key is not a canonical curve point of large order")
	}
	if len(s.ReleaseKey) != 0 && !isStrongPublicKey(s.ReleaseKey) {
		return refuse(ReasonInvalidState, "the release key is not a canonical curve point of large order")
	}
	if len(s.ReleaseKey) != 0 && subtle.ConstantTimeCompare(s.ReleaseKey, s.RootKey) == 1 {
		return refuse(ReasonInvalidState, "the release key is the root key")
	}
	for _, id := range s.Revoked {
		if !isKeyID(id) {
			return refuse(ReasonInvalidState, "a revoked key id is malformed")
		}
	}
	if err := s.Blocked.validate(); err != nil {
		return refuse(ReasonInvalidState, err.Error())
	}
	return nil
}

// validateWithoutRoot is validate for a caller that holds no root key: the release key (when there is one), the revoked key ids
// and the block list are checked as validate checks them, and the root key is not looked at. A tools release is verified
// this way until the root key joins the chain.
func (s State) validateWithoutRoot() error {
	if len(s.ReleaseKey) != 0 && len(s.ReleaseKey) != ed25519.PublicKeySize {
		return refuse(ReasonInvalidState, "the release key is not 32 bytes")
	}
	if len(s.ReleaseKey) != 0 && !isStrongPublicKey(s.ReleaseKey) {
		return refuse(ReasonInvalidState, "the release key is not a canonical curve point of large order")
	}
	for _, id := range s.Revoked {
		if !isKeyID(id) {
			return refuse(ReasonInvalidState, "a revoked key id is malformed")
		}
	}
	if err := s.Blocked.validate(); err != nil {
		return refuse(ReasonInvalidState, err.Error())
	}
	return nil
}

// containsKeyID reports whether ids holds id, comparing in constant time.
func containsKeyID(ids []string, id string) bool {
	found := false
	for _, candidate := range ids {
		if sameKeyID(candidate, id) {
			found = true
		}
	}
	return found
}

// contains reports whether list holds s.
func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// union returns the sorted set of the entries of a and b.
func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			if !seen[item] {
				seen[item] = true
				out = append(out, item)
			}
		}
	}
	sort.Strings(out)
	return out
}

// without returns list less every copy of s.
func without(list []string, s string) []string {
	var out []string
	for _, item := range list {
		if item != s {
			out = append(out, item)
		}
	}
	return out
}

// Verify decides whether a client in state may install the release in data, signed by sig (the raw 64 signature
// bytes; see ParseSignature). blocks is the block list from the coordinator's verified manifest; the entries already in
// state.Blocked apply too. It returns the release on accept, or a *Refusal. The checks run in this order, and the first
// that fails is the reason: the state, the block list, the file's form, a revoked key, a blocked key, a key that is not
// current, the signature, the channel against the version, the channel opt-in, a blocked version, the sequence, and the
// version against the installed one.
//
// Verify is pure: it reads no clock, file or network and changes nothing. On an accepted install the caller records it
// with RecordInstall; a release that is accepted but fails to install leaves the state as it was, so it can be retried.
func Verify(state State, blocks BlockList, data, sig []byte) (Release, error) {
	if err := state.validate(); err != nil {
		return Release{}, err
	}
	if err := blocks.validate(); err != nil {
		return Release{}, refuse(ReasonInvalidBlockList, err.Error())
	}
	r, version, err := decodeRelease(data)
	if err != nil {
		return Release{}, err
	}
	if containsKeyID(state.Revoked, r.KeyID) {
		return Release{}, refuse(ReasonKeyRevoked, r.KeyID)
	}
	if containsKeyID(state.Blocked.KeyIDs, r.KeyID) || containsKeyID(blocks.KeyIDs, r.KeyID) {
		return Release{}, refuse(ReasonKeyBlocked, r.KeyID)
	}
	if len(state.ReleaseKey) == 0 {
		return Release{}, refuse(ReasonKeyNotCurrent, "the client has no current release key")
	}
	if !sameKeyID(r.KeyID, KeyID(state.ReleaseKey)) {
		return Release{}, refuse(ReasonKeyNotCurrent, r.KeyID)
	}
	if !verifySignature(state.ReleaseKey, data, sig) {
		return Release{}, refuse(ReasonBadSignature, "the signature does not verify with the current release key")
	}
	if err := checkChannel(r, version); err != nil {
		return Release{}, err
	}
	if version.Channel() == ChannelPreRelease && !state.PreReleases {
		return Release{}, refuse(ReasonChannelNotOptedIn, r.Version+" is a pre-release")
	}
	if contains(state.Blocked.Versions, r.Version) || contains(blocks.Versions, r.Version) {
		return Release{}, refuse(ReasonVersionBlocked, r.Version)
	}
	if r.Sequence <= state.ReleaseSequence {
		return Release{}, refuse(ReasonSequenceNotHigher, fmt.Sprintf("release sequence %d, last accepted %d", r.Sequence,
			state.ReleaseSequence))
	}
	if version.Compare(state.Installed) <= 0 {
		return Release{}, refuse(ReasonVersionNotNewer, fmt.Sprintf("%s is not above the installed %s", r.Version,
			state.Installed))
	}
	return r, nil
}

// RecordInstall returns state with r recorded as installed: its version and its sequence. Call it only with a release
// Verify accepted, once the new binary is running.
func RecordInstall(state State, r Release) (State, error) {
	version, err := ParseVersion(r.Version)
	if err != nil {
		return State{}, refuse(ReasonMalformed, err.Error())
	}
	if err := checkSequence(r.Sequence); err != nil {
		return State{}, err
	}
	next := state.clone()
	next.Installed = version
	next.ReleaseSequence = r.Sequence
	return next, nil
}

// ObserveBlockList returns state with every entry of blocks added to state.Blocked. Entries are only ever added here: a
// coordinator that drops an entry from its list does not clear it, and only a root-signed unblock (ApplyStatement)
// does. A list with a malformed entry is refused whole.
func ObserveBlockList(state State, blocks BlockList) (State, error) {
	if err := blocks.validate(); err != nil {
		return State{}, refuse(ReasonInvalidBlockList, err.Error())
	}
	next := state.clone()
	next.Blocked = BlockList{
		Versions: union(state.Blocked.Versions, blocks.Versions),
		KeyIDs:   union(state.Blocked.KeyIDs, blocks.KeyIDs),
	}
	return next, nil
}

// ApplyStatement verifies a root-signed statement against state.RootKey and returns the state with it applied. The
// sequence must be exactly one above state.RootSequence: at or below is a replay (sequence-not-higher), and further
// above means a statement in between is missing (sequence-gap, retryable once the missing ones are applied in order), so
// no revocation can be skipped. It also refuses a key change to a revoked key or to the root key, and anything
// malformed or badly signed; a refused statement leaves the sequence where it was. A key change makes the new key current and the old one merely not current; a
// revocation of the current key leaves no current key until the next key change; an unblock removes one entry from
// state.Blocked (an entry the coordinator still lists is blocked again by Verify and the next ObserveBlockList).
func ApplyStatement(state State, data, sig []byte) (State, Statement, error) {
	if err := state.validate(); err != nil {
		return State{}, Statement{}, err
	}
	s, err := ParseStatement(data)
	if err != nil {
		return State{}, Statement{}, err
	}
	if !verifySignature(state.RootKey, data, sig) {
		return State{}, Statement{}, refuse(ReasonBadSignature, "the signature does not verify with the root key")
	}
	if s.Sequence <= state.RootSequence {
		return State{}, Statement{}, refuse(ReasonSequenceNotHigher, fmt.Sprintf("root sequence %d, last applied %d",
			s.Sequence, state.RootSequence))
	}
	// Written as a difference so a caller-supplied RootSequence near the top cannot overflow.
	if s.Sequence-state.RootSequence != 1 {
		return State{}, Statement{}, refuse(ReasonSequenceGap, fmt.Sprintf("root sequence %d, last applied %d: apply %d first",
			s.Sequence, state.RootSequence, state.RootSequence+1))
	}
	next := state.clone()
	switch s.Type {
	case TypeKeyChange:
		pub, err := ParsePublicKey(s.Key)
		if err != nil {
			return State{}, Statement{}, refuse(ReasonMalformed, err.Error())
		}
		if subtle.ConstantTimeCompare(pub, state.RootKey) == 1 {
			return State{}, Statement{}, refuse(ReasonKeyIsRoot, "the root key never signs releases")
		}
		if containsKeyID(state.Revoked, KeyID(pub)) {
			return State{}, Statement{}, refuse(ReasonKeyRevoked, KeyID(pub))
		}
		next.ReleaseKey = pub
	case TypeRevoke:
		next.Revoked = union(state.Revoked, []string{s.KeyID})
		if len(next.ReleaseKey) != 0 && sameKeyID(KeyID(next.ReleaseKey), s.KeyID) {
			next.ReleaseKey = nil
		}
	case TypeUnblock:
		if s.KeyID != "" {
			next.Blocked.KeyIDs = without(next.Blocked.KeyIDs, s.KeyID)
		} else {
			next.Blocked.Versions = without(next.Blocked.Versions, s.Version)
		}
	}
	next.RootSequence = s.Sequence
	return next, s, nil
}
