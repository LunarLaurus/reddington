package releasesign

import (
	"crypto/sha256"
	"testing"
)

// Every replay path: an old signed document handed in again must be refused.
func TestReplayPaths(t *testing.T) {
	t.Run("the same release twice", func(t *testing.T) {
		data, sig := mustSignRelease(t, releasePriv, baseRelease())
		r, err := Verify(baseState(), BlockList{}, data, sig)
		if err != nil {
			t.Fatal(err)
		}
		installed, err := RecordInstall(baseState(), r)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Verify(installed, BlockList{}, data, sig)
		wantReason(t, err, ReasonSequenceNotHigher)
	})

	t.Run("an older release after an install", func(t *testing.T) {
		old := baseRelease()
		old.Version, old.Sequence = "0.73.0", 10
		newer := baseRelease()
		newer.Version, newer.Sequence = "0.74.0", 11
		ndata, nsig := mustSignRelease(t, releasePriv, newer)
		r, err := Verify(baseState(), BlockList{}, ndata, nsig)
		if err != nil {
			t.Fatal(err)
		}
		installed, err := RecordInstall(baseState(), r)
		if err != nil {
			t.Fatal(err)
		}
		odata, osig := mustSignRelease(t, releasePriv, old)
		_, err = Verify(installed, BlockList{}, odata, osig)
		wantReason(t, err, ReasonSequenceNotHigher)
	})

	t.Run("a higher version with a lower sequence", func(t *testing.T) {
		r := baseRelease()
		r.Version, r.Sequence = "0.80.0", 5
		data, sig := mustSignRelease(t, releasePriv, r)
		_, err := Verify(baseState(), BlockList{}, data, sig)
		wantReason(t, err, ReasonSequenceNotHigher)
	})

	t.Run("the same root statement twice", func(t *testing.T) {
		data, sig := mustSignStatement(t, rootPriv, keyChange())
		next, _, err := ApplyStatement(baseState(), data, sig)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = ApplyStatement(next, data, sig)
		wantReason(t, err, ReasonSequenceNotHigher)
	})

	t.Run("an older root statement after a newer one", func(t *testing.T) {
		older, osig := mustSignStatement(t, rootPriv, Statement{Type: TypeUnblock, Sequence: 4, Version: "0.71.0"})
		newer, nsig := mustSignStatement(t, rootPriv, Statement{Type: TypeKeyChange, Sequence: 5,
			Key: EncodePublicKey(otherPub)})
		next, _, err := ApplyStatement(baseState(), older, osig)
		if err != nil {
			t.Fatal(err)
		}
		next, _, err = ApplyStatement(next, newer, nsig)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = ApplyStatement(next, older, osig)
		wantReason(t, err, ReasonSequenceNotHigher)
	})

	t.Run("an old key change replayed to restore a replaced key", func(t *testing.T) {
		toOther, s1 := mustSignStatement(t, rootPriv, Statement{Type: TypeKeyChange, Sequence: 4,
			Key: EncodePublicKey(otherPub)})
		toRelease, s2 := mustSignStatement(t, rootPriv, Statement{Type: TypeKeyChange, Sequence: 5,
			Key: EncodePublicKey(releasePub)})
		state, _, err := ApplyStatement(baseState(), toOther, s1)
		if err != nil {
			t.Fatal(err)
		}
		state, _, err = ApplyStatement(state, toRelease, s2)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = ApplyStatement(state, toOther, s1)
		wantReason(t, err, ReasonSequenceNotHigher)
	})

	t.Run("a release by the old key after a key change", func(t *testing.T) {
		data, sig := mustSignStatement(t, rootPriv, keyChange())
		next, _, err := ApplyStatement(baseState(), data, sig)
		if err != nil {
			t.Fatal(err)
		}
		rdata, rsig := mustSignRelease(t, releasePriv, baseRelease())
		_, err = Verify(next, BlockList{}, rdata, rsig)
		wantReason(t, err, ReasonKeyNotCurrent)
	})

	t.Run("a release by a revoked key after a revocation and a key change", func(t *testing.T) {
		revoke, s1 := mustSignStatement(t, rootPriv, Statement{Type: TypeRevoke, Sequence: 4, KeyID: KeyID(releasePub)})
		change, s2 := mustSignStatement(t, rootPriv, Statement{Type: TypeKeyChange, Sequence: 5,
			Key: EncodePublicKey(otherPub)})
		state, _, err := ApplyStatement(baseState(), revoke, s1)
		if err != nil {
			t.Fatal(err)
		}
		state, _, err = ApplyStatement(state, change, s2)
		if err != nil {
			t.Fatal(err)
		}
		rdata, rsig := mustSignRelease(t, releasePriv, baseRelease())
		_, err = Verify(state, BlockList{}, rdata, rsig)
		wantReason(t, err, ReasonKeyRevoked)
	})
}

// A statement that arrives ahead of an earlier one is refused as a gap and changes nothing, so a feed that drops or
// reorders a revocation cannot make a client lose it.
func TestOutOfOrderStatementsKeepTheRevocation(t *testing.T) {
	revoke, rsig := mustSignStatement(t, rootPriv, Statement{Type: TypeRevoke, Sequence: 4, KeyID: KeyID(releasePub)})
	unblock, usig := mustSignStatement(t, rootPriv, Statement{Type: TypeUnblock, Sequence: 5, Version: "0.73.0"})

	state := baseState()
	next, _, err := ApplyStatement(state, unblock, usig)
	wantReason(t, err, ReasonSequenceGap)
	if next.RootKey != nil {
		t.Fatal("a gap returned a state")
	}

	state, _, err = ApplyStatement(state, revoke, rsig)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = ApplyStatement(state, unblock, usig)
	if err != nil {
		t.Fatalf("the same unblock, now in order, was refused: %v", err)
	}
	data, sig := mustSignRelease(t, releasePriv, baseRelease())
	_, err = Verify(state, BlockList{}, data, sig)
	wantReason(t, err, ReasonKeyRevoked)
}

// A key change refused for its content leaves the sequence where it was, so a corrected statement at the same number
// still applies.
func TestARefusedKeyChangeDoesNotUseUpItsSequence(t *testing.T) {
	bad, bsig := mustSignStatement(t, rootPriv, Statement{Type: TypeKeyChange, Sequence: 4, Key: EncodePublicKey(rootPub)})
	_, _, err := ApplyStatement(baseState(), bad, bsig)
	wantReason(t, err, ReasonKeyIsRoot)
	good, gsig := mustSignStatement(t, rootPriv, keyChange())
	next, _, err := ApplyStatement(baseState(), good, gsig)
	if err != nil || next.RootSequence != 4 {
		t.Fatalf("the corrected statement at sequence 4: %v, root sequence %d", err, next.RootSequence)
	}
}

// A coordinator can add a block but cannot clear one: only a root-signed unblock does, and only once the coordinator has
// dropped the entry too.
func TestBlockListIsStickyUntilARootSignedUnblock(t *testing.T) {
	data, sig := mustSignRelease(t, releasePriv, baseRelease())
	state, err := ObserveBlockList(baseState(), BlockList{Versions: []string{"0.73.0"}, KeyIDs: []string{KeyID(otherPub)}})
	if err != nil {
		t.Fatal(err)
	}

	// The coordinator's next manifest no longer lists the version: it stays blocked.
	state, err = ObserveBlockList(state, BlockList{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(state, BlockList{}, data, sig)
	wantReason(t, err, ReasonVersionBlocked)

	// A release-key signature cannot clear it: only the root key's.
	unblock := Statement{Type: TypeUnblock, Sequence: 4, Version: "0.73.0"}
	udata, _ := mustSignStatement(t, rootPriv, unblock)
	_, _, err = ApplyStatement(state, udata, mustSign(releasePriv, udata))
	wantReason(t, err, ReasonBadSignature)

	udata, usig := mustSignStatement(t, rootPriv, unblock)
	cleared, _, err := ApplyStatement(state, udata, usig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(cleared, BlockList{}, data, sig); err != nil {
		t.Fatalf("still refused after the unblock: %v", err)
	}
	if len(cleared.Blocked.KeyIDs) != 1 {
		t.Fatal("the unblock of a version cleared a key block too")
	}

	// While the coordinator still lists it, the version is blocked again.
	_, err = Verify(cleared, BlockList{Versions: []string{"0.73.0"}}, data, sig)
	wantReason(t, err, ReasonVersionBlocked)
	reblocked, err := ObserveBlockList(cleared, BlockList{Versions: []string{"0.73.0"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(reblocked, BlockList{}, data, sig)
	wantReason(t, err, ReasonVersionBlocked)
}

func TestObserveBlockListRefusesAMalformedListWhole(t *testing.T) {
	_, err := ObserveBlockList(baseState(), BlockList{Versions: []string{"0.73.0", "latest"}})
	wantReason(t, err, ReasonInvalidBlockList)
}

// Each signed document carries its own type, so one kind is never accepted as another.
func TestDomainSeparation(t *testing.T) {
	rdata, rsig := mustSignRelease(t, releasePriv, baseRelease())
	if _, err := ParseStatement(rdata); err == nil {
		t.Fatal("a release file parsed as a statement")
	}
	// Even signed by the root key, a release file is not a statement.
	_, _, err := ApplyStatement(baseState(), rdata, mustSign(rootPriv, rdata))
	wantReason(t, err, ReasonMalformed)

	for _, s := range []Statement{
		keyChange(),
		{Type: TypeRevoke, Sequence: 4, KeyID: KeyID(otherPub)},
		{Type: TypeUnblock, Sequence: 4, Version: "0.73.0"},
	} {
		sdata, _ := mustSignStatement(t, rootPriv, s)
		_, err := Verify(baseState(), BlockList{}, sdata, mustSign(releasePriv, sdata))
		wantReason(t, err, ReasonMalformed)
		if _, err := ParseRelease(sdata); err == nil {
			t.Fatalf("a %s statement parsed as a release", s.Type)
		}
	}
	// A release signature is not a signature of anything else.
	sdata, _ := mustSignStatement(t, rootPriv, keyChange())
	_, _, err = ApplyStatement(baseState(), sdata, rsig)
	wantReason(t, err, ReasonBadSignature)
}

func TestCheckClientZip(t *testing.T) {
	r := baseRelease()
	r.Clients[0].SHA256 = hexSum([]byte("linux zip"))
	if err := CheckClientZip(r, "reddington-linux-amd64.zip", sha256.Sum256([]byte("linux zip"))); err != nil {
		t.Fatalf("the listed zip was refused: %v", err)
	}
	err := CheckClientZip(r, "reddington-linux-amd64.zip", sha256.Sum256([]byte("tampered zip")))
	wantReason(t, err, ReasonZipDigestMismatch)
	err = CheckClientZip(r, "reddington-darwin-arm64.zip", sha256.Sum256([]byte("linux zip")))
	wantReason(t, err, ReasonZipNotListed)
}

// zipCases lists the reasons only CheckClientZip gives, for TestEveryReasonHasACase.
var zipCases = []Reason{ReasonZipDigestMismatch, ReasonZipNotListed, ReasonFileDigestMismatch, ReasonFileNotListed}

// TestEveryReasonHasACase fails when a refusal reason has no row in a table-driven test.
func TestEveryReasonHasACase(t *testing.T) {
	covered := map[Reason]bool{}
	for _, tc := range verifyCases {
		covered[tc.reason] = true
	}
	for _, tc := range statementCases {
		covered[tc.reason] = true
	}
	for _, reason := range zipCases {
		covered[reason] = true
	}
	for _, reason := range Reasons() {
		if !covered[reason] {
			t.Errorf("reason %q has no test case", reason)
		}
	}
	if len(Reasons()) == 0 {
		t.Fatal("no reasons: the check compared nothing")
	}
}
