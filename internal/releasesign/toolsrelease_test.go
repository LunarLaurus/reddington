package releasesign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"strings"
	"testing"
)

// baseTools is a valid tools release for releasePub, with the three binaries of a release.
func baseTools() ToolsRelease {
	return ToolsRelease{
		Files: []ToolsFile{
			{Name: "reddington-tools-v0.88.0-linux-amd64", SHA256: hexSum([]byte("linux"))},
			{Name: "reddington-tools-v0.88.0-darwin-arm64", SHA256: hexSum([]byte("mac"))},
			{Name: "reddington-tools-v0.88.0-windows-amd64.exe", SHA256: hexSum([]byte("win"))},
		},
		KeyID:   KeyID(releasePub),
		Type:    TypeToolsRelease,
		Version: "0.88.0",
	}
}

func mustSignTools(t *testing.T, priv ed25519.PrivateKey, r ToolsRelease) (data, sig []byte) {
	t.Helper()
	prepared, err := PrepareToolsRelease(r, priv.Public().(ed25519.PublicKey)) //nolint:forcetypeassert // an Ed25519 key
	if err != nil {
		t.Fatal(err)
	}
	data, sig, err = SignToolsRelease(priv, prepared)
	if err != nil {
		t.Fatal(err)
	}
	return data, sig
}

func TestAToolsReleaseIsSignedSortedAndVerifiedByTheCurrentReleaseKey(t *testing.T) {
	data, sig := mustSignTools(t, releasePriv, baseTools())
	r, err := VerifyTools(baseState(), data, sig)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if r.Version != "0.88.0" || len(r.Files) != 3 || r.Files[0].Name != "reddington-tools-v0.88.0-darwin-arm64" {
		t.Fatalf("release = %+v", r)
	}
	// The canonical bytes parse back to the same release, and encoding that gives the same bytes.
	parsed, err := ParseToolsRelease(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := EncodeToolsRelease(parsed)
	if err != nil || string(again) != string(data) {
		t.Fatalf("re-encoded: %v\n%s\n%s", err, again, data)
	}
	// Nothing of the release's state is needed beyond the keys: no sequence, installed version or channel.
	state := baseState()
	state.Installed = Version{Major: 9}
	state.ReleaseSequence = 999
	if _, err := VerifyTools(state, data, sig); err != nil {
		t.Fatalf("a client on a newer version refused a pinned tools release: %v", err)
	}
}

// The release key alone is enough to verify a tools release: the root key joins with the auto-update chain. A client release
// still needs a state with a root key.
func TestAToolsReleaseIsVerifiedWithTheReleaseKeyAlone(t *testing.T) {
	data, sig := mustSignTools(t, releasePriv, baseTools())
	state := State{ReleaseKey: append(ed25519.PublicKey(nil), releasePub...)}
	r, err := VerifyTools(state, data, sig)
	if err != nil || r.Version != "0.88.0" {
		t.Fatalf("no root key: %+v, %v", r, err)
	}
	if _, err := VerifyTools(State{ReleaseKey: append(ed25519.PublicKey(nil), otherPub...)}, data, sig); ReasonOf(err) != ReasonKeyNotCurrent {
		t.Fatalf("another release key: %v", err)
	}
	if _, err := VerifyTools(State{}, data, sig); ReasonOf(err) != ReasonKeyNotCurrent {
		t.Fatalf("no key at all: %v", err)
	}
	revoked := state
	revoked.Revoked = []string{KeyID(releasePub)}
	if _, err := VerifyTools(revoked, data, sig); ReasonOf(err) != ReasonKeyRevoked {
		t.Fatalf("revoked: %v", err)
	}
	rdata, rsig := mustSignRelease(t, releasePriv, baseRelease())
	if _, err := Verify(state, BlockList{}, rdata, rsig); ReasonOf(err) != ReasonInvalidState {
		t.Fatalf("a client release without a root key: %v", err)
	}
}

func TestEachFileOfAToolsReleaseIsCheckedByNameAndDigest(t *testing.T) {
	r := baseTools()
	name := "reddington-tools-v0.88.0-linux-amd64"
	if err := CheckToolsFile(r, name, sha256.Sum256([]byte("linux"))); err != nil {
		t.Fatalf("the listed file was refused: %v", err)
	}
	wantReason(t, CheckToolsFile(r, name, sha256.Sum256([]byte("tampered"))), ReasonFileDigestMismatch)
	wantReason(t, CheckToolsFile(r, "reddington-tools-v0.88.0-freebsd-amd64", sha256.Sum256([]byte("linux"))), ReasonFileNotListed)
	r.Files[0].SHA256 = "not hex"
	wantReason(t, CheckToolsFile(r, r.Files[0].Name, sha256.Sum256(nil)), ReasonMalformed)
}

func TestAToolsReleaseIsRefusedForEveryReasonThatAppliesToIt(t *testing.T) {
	good, goodSig := mustSignTools(t, releasePriv, baseTools())
	mutated := func(f func(*ToolsRelease)) (data, sig []byte) {
		r := baseTools()
		sortToolsFiles(&r)
		f(&r)
		return signRaw(t, releasePriv, r)
	}
	revoked := baseState()
	revoked.Revoked = []string{KeyID(releasePub)}
	blockedKey := baseState()
	blockedKey.Blocked.KeyIDs = []string{KeyID(releasePub)}
	blockedVersion := baseState()
	blockedVersion.Blocked.Versions = []string{"0.88.0"}
	noKey := baseState()
	noKey.ReleaseKey = nil
	invalid := baseState()
	invalid.ReleaseKey = []byte{1, 2, 3}
	rootIsRelease := baseState()
	rootIsRelease.RootKey = append([]byte(nil), releasePub...)
	badRevoked := baseState()
	badRevoked.Revoked = []string{"not a key id"}

	cases := []struct {
		name   string
		state  State
		data   []byte
		sig    []byte
		reason Reason
	}{
		{"invalid state", invalid, good, goodSig, ReasonInvalidState},
		{"a root key that is the release key", rootIsRelease, good, goodSig, ReasonInvalidState},
		{"a malformed revoked key id", badRevoked, good, goodSig, ReasonInvalidState},
		{"revoked key", revoked, good, goodSig, ReasonKeyRevoked},
		{"blocked key", blockedKey, good, goodSig, ReasonKeyBlocked},
		{"no current key", noKey, good, goodSig, ReasonKeyNotCurrent},
		{"blocked version", blockedVersion, good, goodSig, ReasonVersionBlocked},
		{"signed by another key", baseState(), good, mustSign(otherPriv, good), ReasonBadSignature},
		{"altered after signing", baseState(), append([]byte(nil), strings.Replace(string(good), `"version":"0.88.0"`, `"version":"0.88.1"`, 1)...), goodSig, ReasonBadSignature},
		{"not json", baseState(), []byte("nope"), goodSig, ReasonMalformed},
	}
	data, sig := mutated(func(r *ToolsRelease) { r.KeyID = KeyID(otherPub) })
	cases = append(cases, struct {
		name   string
		state  State
		data   []byte
		sig    []byte
		reason Reason
	}{"a key that is not the current one", baseState(), data, sig, ReasonKeyNotCurrent})
	for name, f := range map[string]func(*ToolsRelease){
		"wrong type":         func(r *ToolsRelease) { r.Type = TypeRelease },
		"bad version":        func(r *ToolsRelease) { r.Version = "v0.88.0" },
		"suffixed version":   func(r *ToolsRelease) { r.Version = "0.88.0-rc.1" },
		"bad key id":         func(r *ToolsRelease) { r.KeyID = "abc" },
		"no files":           func(r *ToolsRelease) { r.Files = nil },
		"too many files":     func(r *ToolsRelease) { r.Files = make([]ToolsFile, maxToolsFiles+1) },
		"a path as a name":   func(r *ToolsRelease) { r.Files[0].Name = "../evil" },
		"a hidden name":      func(r *ToolsRelease) { r.Files[0].Name = ".hidden" },
		"a device name":      func(r *ToolsRelease) { r.Files[0].Name = "nul.exe" },
		"a short digest":     func(r *ToolsRelease) { r.Files[0].SHA256 = "ab" },
		"an upper-case hash": func(r *ToolsRelease) { r.Files[0].SHA256 = strings.ToUpper(r.Files[0].SHA256) },
		"unsorted files":     func(r *ToolsRelease) { r.Files[0], r.Files[1] = r.Files[1], r.Files[0] },
		"a repeated name":    func(r *ToolsRelease) { r.Files[1] = r.Files[0] },
		"names in two cases": func(r *ToolsRelease) {
			r.Files[1] = ToolsFile{Name: strings.ToUpper(r.Files[0].Name), SHA256: r.Files[1].SHA256}
		},
	} {
		f := f
		d, s := mutated(func(r *ToolsRelease) {
			// The files are sorted by name unless the case itself breaks the order.
			r.Files = append([]ToolsFile(nil), r.Files...)
			sortToolsFiles(r)
			f(r)
		})
		cases = append(cases, struct {
			name   string
			state  State
			data   []byte
			sig    []byte
			reason Reason
		}{name, baseState(), d, s, ReasonMalformed})
	}
	for _, tc := range cases {
		_, err := VerifyTools(tc.state, tc.data, tc.sig)
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if ReasonOf(err) != tc.reason {
			t.Errorf("%s: reason %q, want %q (%v)", tc.name, ReasonOf(err), tc.reason, err)
		}
	}
}

func sortToolsFiles(r *ToolsRelease) {
	for i := 1; i < len(r.Files); i++ {
		for j := i; j > 0 && r.Files[j-1].Name > r.Files[j].Name; j-- {
			r.Files[j-1], r.Files[j] = r.Files[j], r.Files[j-1]
		}
	}
}

func TestADraftThatDisagreesWithTheSigningKeyIsRefused(t *testing.T) {
	draft := baseTools()
	draft.KeyID = KeyID(otherPub)
	if _, err := PrepareToolsRelease(draft, releasePub); err == nil {
		t.Fatal("a draft with another key_id was prepared")
	}
	if _, err := PrepareToolsRelease(baseTools(), nil); err == nil {
		t.Fatal("a draft was prepared without a key")
	}
	prepared, err := PrepareToolsRelease(ToolsRelease{Version: "0.88.0", Files: baseTools().Files}, releasePub)
	if err != nil || prepared.Type != TypeToolsRelease || prepared.KeyID != KeyID(releasePub) {
		t.Fatalf("a bare draft: %+v, %v", prepared, err)
	}
	if _, _, err := SignToolsRelease(otherPriv, baseTools()); err == nil {
		t.Fatal("signed by a key that the key_id does not name")
	}
}

func TestADocumentOfOneTypeIsNeverTakenForAnother(t *testing.T) {
	rdata, rsig := mustSignRelease(t, releasePriv, baseRelease())
	if _, err := VerifyTools(baseState(), rdata, rsig); ReasonOf(err) != ReasonMalformed {
		t.Fatalf("a client release verified as a tools release: %v", err)
	}
	tdata, tsig := mustSignTools(t, releasePriv, baseTools())
	if _, err := Verify(baseState(), BlockList{}, tdata, tsig); ReasonOf(err) != ReasonMalformed {
		t.Fatalf("a tools release verified as a client release: %v", err)
	}
	if _, err := ParseRelease(tdata); err == nil {
		t.Fatal("a tools release parsed as a client release")
	}
	if _, err := ParseToolsRelease(rdata); err == nil {
		t.Fatal("a client release parsed as a tools release")
	}
	sdata, _ := mustSignStatement(t, rootPriv, keyChange())
	if _, err := ParseToolsRelease(sdata); err == nil {
		t.Fatal("a statement parsed as a tools release")
	}
}
