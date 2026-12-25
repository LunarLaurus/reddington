package releasesign

import (
	"crypto/ed25519"
	"testing"
)

// statementCase differs from the valid baseline (baseState and a root-signed key change to otherPub at sequence 4) in
// one thing, and names the reason ApplyStatement must give, or "" for an accept.
type statementCase struct {
	name   string
	reason Reason
	build  func(t *testing.T) (State, []byte, []byte)
}

// keyChange is the baseline statement: make otherPub the release key.
func keyChange() Statement {
	return Statement{Type: TypeKeyChange, Sequence: 4, Key: EncodePublicKey(otherPub)}
}

// rootSigned returns baseState and s signed by the root key.
func rootSigned(s Statement) func(t *testing.T) (State, []byte, []byte) {
	return func(t *testing.T) (State, []byte, []byte) {
		data, sig := mustSignStatement(t, rootPriv, s)
		return baseState(), data, sig
	}
}

// rawRootSigned returns baseState and s encoded without checks and signed by the root key.
func rawRootSigned(s Statement) func(t *testing.T) (State, []byte, []byte) {
	return func(t *testing.T) (State, []byte, []byte) {
		data, sig := signRaw(t, rootPriv, s)
		return baseState(), data, sig
	}
}

var statementCases = []statementCase{
	{"a key change is applied", "", rootSigned(keyChange())},
	{"a revocation is applied", "", rootSigned(Statement{Type: TypeRevoke, Sequence: 4, KeyID: KeyID(otherPub)})},
	{"an unblock of a version is applied", "", rootSigned(Statement{Type: TypeUnblock, Sequence: 4, Version: "0.73.0"})},
	{"an unblock of a key is applied", "", rootSigned(Statement{Type: TypeUnblock, Sequence: 4, KeyID: KeyID(otherPub)})},
	{"a sequence that skips one", ReasonSequenceGap, rootSigned(Statement{Type: TypeKeyChange, Sequence: 5,
		Key: EncodePublicKey(otherPub)})},
	{"a sequence far above the last", ReasonSequenceGap, rootSigned(Statement{Type: TypeKeyChange, Sequence: 900,
		Key: EncodePublicKey(otherPub)})},

	{"no root key", ReasonInvalidState, func(t *testing.T) (State, []byte, []byte) {
		data, sig := mustSignStatement(t, rootPriv, keyChange())
		state := baseState()
		state.RootKey = nil
		return state, data, sig
	}},

	{"bytes that are not JSON", ReasonMalformed, func(t *testing.T) (State, []byte, []byte) {
		return baseState(), []byte("{"), ed25519.Sign(rootPriv, []byte("{"))
	}},
	{"an unknown type", ReasonMalformed, rawRootSigned(Statement{Type: "reddington-grant-v1", Sequence: 4,
		Key: EncodePublicKey(otherPub)})},
	{"a key change that also names a version", ReasonMalformed, rawRootSigned(Statement{Type: TypeKeyChange, Sequence: 4,
		Key: EncodePublicKey(otherPub), Version: "0.73.0"})},
	{"a key change with a key that is not base64", ReasonMalformed, rawRootSigned(Statement{Type: TypeKeyChange,
		Sequence: 4, Key: "not base64!"})},
	{"a key change with a 31-byte key", ReasonMalformed, rawRootSigned(Statement{Type: TypeKeyChange, Sequence: 4,
		Key: EncodePublicKey(otherPub[:31])})},
	{"a revocation that also names a key", ReasonMalformed, rawRootSigned(Statement{Type: TypeRevoke, Sequence: 4,
		KeyID: KeyID(otherPub), Key: EncodePublicKey(otherPub)})},
	{"a revocation of a malformed key id", ReasonMalformed, rawRootSigned(Statement{Type: TypeRevoke, Sequence: 4,
		KeyID: "ABCDEF"})},
	{"an unblock of both a key and a version", ReasonMalformed, rawRootSigned(Statement{Type: TypeUnblock, Sequence: 4,
		KeyID: KeyID(otherPub), Version: "0.73.0"})},
	{"an unblock of nothing", ReasonMalformed, rawRootSigned(Statement{Type: TypeUnblock, Sequence: 4})},
	{"an unblock of a malformed version", ReasonMalformed, rawRootSigned(Statement{Type: TypeUnblock, Sequence: 4,
		Version: "0.73.0-rc.1"})},
	{"a statement with sequence 0", ReasonMalformed, rawRootSigned(Statement{Type: TypeKeyChange, Sequence: 0,
		Key: EncodePublicKey(otherPub)})},
	{"a statement with a sequence above 2^53-1", ReasonMalformed, rawRootSigned(Statement{Type: TypeKeyChange,
		Sequence: MaxSequence + 1, Key: EncodePublicKey(otherPub)})},

	{"a statement signed by the release key", ReasonBadSignature, func(t *testing.T) (State, []byte, []byte) {
		data, _ := mustSignStatement(t, rootPriv, keyChange())
		return baseState(), data, ed25519.Sign(releasePriv, data)
	}},
	{"a statement with a corrupted signature", ReasonBadSignature, func(t *testing.T) (State, []byte, []byte) {
		data, sig := mustSignStatement(t, rootPriv, keyChange())
		sig[0] ^= 1
		return baseState(), data, sig
	}},

	{"a sequence equal to the last applied", ReasonSequenceNotHigher, rootSigned(Statement{Type: TypeKeyChange, Sequence: 3,
		Key: EncodePublicKey(otherPub)})},
	{"a sequence below the last applied", ReasonSequenceNotHigher, rootSigned(Statement{Type: TypeRevoke, Sequence: 1,
		KeyID: KeyID(releasePub)})},

	{"a key change to a revoked key", ReasonKeyRevoked, func(t *testing.T) (State, []byte, []byte) {
		data, sig := mustSignStatement(t, rootPriv, keyChange())
		state := baseState()
		state.Revoked = []string{KeyID(otherPub)}
		return state, data, sig
	}},

	{"a key change to the root key", ReasonKeyIsRoot, rootSigned(Statement{Type: TypeKeyChange, Sequence: 4,
		Key: EncodePublicKey(rootPub)})},
}

func TestApplyStatementRefusals(t *testing.T) {
	for _, tc := range statementCases {
		t.Run(tc.name, func(t *testing.T) {
			state, data, sig := tc.build(t)
			next, s, err := ApplyStatement(state, data, sig)
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if next.RootSequence != s.Sequence {
					t.Fatalf("root sequence %d after applying %d", next.RootSequence, s.Sequence)
				}
				return
			}
			wantReason(t, err, tc.reason)
			if next.RootKey != nil || s.Type != "" {
				t.Fatal("a refusal returned a state or a statement")
			}
		})
	}
}

func TestKeyChangeMakesTheNewKeyCurrent(t *testing.T) {
	data, sig := mustSignStatement(t, rootPriv, keyChange())
	next, _, err := ApplyStatement(baseState(), data, sig)
	if err != nil {
		t.Fatal(err)
	}
	if KeyID(next.ReleaseKey) != KeyID(otherPub) {
		t.Fatal("the key change did not make the new key current")
	}
	r := baseRelease()
	r.KeyID = KeyID(otherPub)
	rdata, rsig := mustSignRelease(t, otherPriv, r)
	if _, err := Verify(next, BlockList{}, rdata, rsig); err != nil {
		t.Fatalf("a release by the new key was refused: %v", err)
	}
}

// Revoking the current key leaves the client with no current key: it then refuses every release until a key change.
func TestRevokingTheCurrentKeyLeavesNoCurrentKey(t *testing.T) {
	data, sig := mustSignStatement(t, rootPriv, Statement{Type: TypeRevoke, Sequence: 4, KeyID: KeyID(releasePub)})
	next, _, err := ApplyStatement(baseState(), data, sig)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.ReleaseKey) != 0 {
		t.Fatal("the revoked key is still current")
	}
	rdata, rsig := mustSignRelease(t, releasePriv, baseRelease())
	_, err = Verify(next, BlockList{}, rdata, rsig)
	wantReason(t, err, ReasonKeyRevoked)

	// A later key change back to the revoked key is refused: a revocation is never undone.
	back, bsig := mustSignStatement(t, rootPriv, Statement{Type: TypeKeyChange, Sequence: 5, Key: EncodePublicKey(releasePub)})
	_, _, err = ApplyStatement(next, back, bsig)
	wantReason(t, err, ReasonKeyRevoked)
}

// ApplyStatement must not change the state it is given.
func TestApplyStatementLeavesItsInputAlone(t *testing.T) {
	state := baseState()
	state.Blocked = BlockList{Versions: []string{"0.73.0"}, KeyIDs: []string{KeyID(otherPub)}}
	data, sig := mustSignStatement(t, rootPriv, Statement{Type: TypeUnblock, Sequence: 4, Version: "0.73.0"})
	next, _, err := ApplyStatement(state, data, sig)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Blocked.Versions) != 0 || len(state.Blocked.Versions) != 1 || state.RootSequence != 3 {
		t.Fatalf("input %+v, output %+v", state.Blocked, next.Blocked)
	}
	data, sig = mustSignStatement(t, rootPriv, Statement{Type: TypeRevoke, Sequence: 4, KeyID: KeyID(releasePub)})
	if _, _, err := ApplyStatement(state, data, sig); err != nil {
		t.Fatal(err)
	}
	if len(state.ReleaseKey) == 0 || len(state.Revoked) != 0 {
		t.Fatal("a revocation changed the input state")
	}
}
