package releasesign

import (
	"crypto/ed25519"
	"testing"
)

// verifyCase differs from the valid baseline (baseState, an empty block list, baseRelease signed by the release key) in
// one thing, and names the reason Verify must give, or "" for an accept.
type verifyCase struct {
	name   string
	reason Reason
	build  func(t *testing.T) (State, BlockList, []byte, []byte)
}

// signed returns the baseline with mutate applied to the release before the release key signs it.
func signed(mutate func(*Release)) func(t *testing.T) (State, BlockList, []byte, []byte) {
	return func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		if mutate != nil {
			mutate(&r)
		}
		data, sig := mustSignRelease(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}
}

// withState returns the baseline with mutate applied to the state and the block list.
func withState(mutate func(*State, *BlockList)) func(t *testing.T) (State, BlockList, []byte, []byte) {
	return func(t *testing.T) (State, BlockList, []byte, []byte) {
		state, blocks := baseState(), BlockList{}
		mutate(&state, &blocks)
		data, sig := mustSignRelease(t, releasePriv, baseRelease())
		return state, blocks, data, sig
	}
}

var verifyCases = []verifyCase{
	{"the baseline is accepted", "", signed(nil)},
	{"a pre-release is accepted once opted in", "", func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Version, r.Channel = "0.72.1", ChannelPreRelease
		data, sig := mustSignRelease(t, releasePriv, r)
		state := baseState()
		state.PreReleases = true
		return state, BlockList{}, data, sig
	}},

	{"no root key", ReasonInvalidState, withState(func(s *State, _ *BlockList) { s.RootKey = nil })},
	{"a root key of the wrong size", ReasonInvalidState, withState(func(s *State, _ *BlockList) { s.RootKey = s.RootKey[:31] })},
	{"a release key of the wrong size", ReasonInvalidState, withState(func(s *State, _ *BlockList) {
		s.ReleaseKey = s.ReleaseKey[:16]
	})},
	{"the release key is the root key", ReasonInvalidState, withState(func(s *State, _ *BlockList) {
		s.ReleaseKey = append(ed25519.PublicKey(nil), rootPub...)
	})},
	{"a malformed revoked key id in the state", ReasonInvalidState, withState(func(s *State, _ *BlockList) {
		s.Revoked = []string{"not-a-key-id"}
	})},
	{"a malformed sticky block in the state", ReasonInvalidState, withState(func(s *State, _ *BlockList) {
		s.Blocked.Versions = []string{"v0.73.0"}
	})},

	{"a block list version that is not a version", ReasonInvalidBlockList, withState(func(_ *State, b *BlockList) {
		b.Versions = []string{"0.73"}
	})},
	{"a block list key id that is not a key id", ReasonInvalidBlockList, withState(func(_ *State, b *BlockList) {
		b.KeyIDs = []string{"ABC"}
	})},

	{"bytes that are not JSON", ReasonMalformed, func(t *testing.T) (State, BlockList, []byte, []byte) {
		return baseState(), BlockList{}, []byte("not json"), make([]byte, ed25519.SignatureSize)
	}},
	{"a release file with the wrong type", ReasonMalformed, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Type = TypeKeyChange
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},
	{"a release file with no clients", ReasonMalformed, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Clients = nil
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},
	{"a release file with clients out of order", ReasonMalformed, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Clients[0], r.Clients[1] = r.Clients[1], r.Clients[0]
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},
	{"a zip named after a Windows device", ReasonMalformed, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Clients[0].Name = "con.zip"
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},
	{"a zip whose stem is a Windows device", ReasonMalformed, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Clients[0].Name = "LPT1.client.zip"
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},
	{"two zips whose names differ only in case", ReasonMalformed, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Clients[0].Name = "Reddington-windows-amd64.zip"
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},
	{"a zip whose name only starts like a device is accepted", "", signed(func(r *Release) {
		r.Clients[0].Name = "console-linux-amd64.zip"
	})},
	{"a release file with sequence 0", ReasonMalformed, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Sequence = 0
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},
	{"a release file with a v prefix on the version", ReasonMalformed, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Version = "v0.73.0"
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},

	{"a signature by another key over a file naming the current key", ReasonBadSignature,
		func(t *testing.T) (State, BlockList, []byte, []byte) {
			data, _ := mustSignRelease(t, releasePriv, baseRelease())
			return baseState(), BlockList{}, data, ed25519.Sign(otherPriv, data)
		}},
	{"a truncated signature", ReasonBadSignature, func(t *testing.T) (State, BlockList, []byte, []byte) {
		data, sig := mustSignRelease(t, releasePriv, baseRelease())
		return baseState(), BlockList{}, data, sig[:63]
	}},
	{"no signature", ReasonBadSignature, func(t *testing.T) (State, BlockList, []byte, []byte) {
		data, _ := mustSignRelease(t, releasePriv, baseRelease())
		return baseState(), BlockList{}, data, nil
	}},
	{"a signature by the root key", ReasonBadSignature, func(t *testing.T) (State, BlockList, []byte, []byte) {
		data, _ := mustSignRelease(t, releasePriv, baseRelease())
		return baseState(), BlockList{}, data, ed25519.Sign(rootPriv, data)
	}},

	{"a release signed by a key that is not current", ReasonKeyNotCurrent, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.KeyID = KeyID(otherPub)
		data, sig := mustSignRelease(t, otherPriv, r)
		return baseState(), BlockList{}, data, sig
	}},
	{"a client with no current key", ReasonKeyNotCurrent, withState(func(s *State, _ *BlockList) { s.ReleaseKey = nil })},

	{"a release signed by a revoked key", ReasonKeyRevoked, withState(func(s *State, _ *BlockList) {
		s.Revoked = []string{KeyID(releasePub)}
	})},

	{"a key on the coordinator's block list", ReasonKeyBlocked, withState(func(_ *State, b *BlockList) {
		b.KeyIDs = []string{KeyID(releasePub)}
	})},
	{"a key on the sticky block list", ReasonKeyBlocked, withState(func(s *State, _ *BlockList) {
		s.Blocked.KeyIDs = []string{KeyID(releasePub)}
	})},

	{"a patch release labelled stable", ReasonChannelMismatch, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Version = "0.73.1"
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},
	{"a minor release labelled pre-release", ReasonChannelMismatch, func(t *testing.T) (State, BlockList, []byte, []byte) {
		r := baseRelease()
		r.Channel = ChannelPreRelease
		data, sig := signRaw(t, releasePriv, r)
		return baseState(), BlockList{}, data, sig
	}},

	{"a pre-release on a stable-only client", ReasonChannelNotOptedIn, signed(func(r *Release) {
		r.Version, r.Channel = "0.72.1", ChannelPreRelease
	})},

	{"a version on the coordinator's block list", ReasonVersionBlocked, withState(func(_ *State, b *BlockList) {
		b.Versions = []string{"0.73.0"}
	})},
	{"a version on the sticky block list", ReasonVersionBlocked, withState(func(s *State, _ *BlockList) {
		s.Blocked.Versions = []string{"0.73.0"}
	})},

	{"a sequence equal to the last accepted", ReasonSequenceNotHigher, signed(func(r *Release) { r.Sequence = 9 })},
	{"a sequence below the last accepted", ReasonSequenceNotHigher, signed(func(r *Release) { r.Sequence = 2 })},

	{"the installed version again", ReasonVersionNotNewer, signed(func(r *Release) { r.Version = "0.72.0" })},
	{"a version below the installed one", ReasonVersionNotNewer, signed(func(r *Release) { r.Version = "0.70.0" })},
	{"a major version below the installed one", ReasonVersionNotNewer, withState(func(s *State, _ *BlockList) {
		s.Installed = Version{Major: 1}
	})},
}

func TestVerifyRefusals(t *testing.T) {
	for _, tc := range verifyCases {
		t.Run(tc.name, func(t *testing.T) {
			state, blocks, data, sig := tc.build(t)
			r, err := Verify(state, blocks, data, sig)
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if _, perr := ParseRelease(data); perr != nil || r.Version == "" {
					t.Fatalf("accepted release does not parse back: %v", perr)
				}
				return
			}
			wantReason(t, err, tc.reason)
			if r.Version != "" || r.Clients != nil {
				t.Fatalf("a refusal returned a release: %+v", r)
			}
		})
	}
}

// Verify must not change the state or block list it is given.
func TestVerifyLeavesItsInputsAlone(t *testing.T) {
	state := baseState()
	state.Revoked = []string{KeyID(otherPub)}
	blocks := BlockList{Versions: []string{"0.71.0"}}
	data, sig := mustSignRelease(t, releasePriv, baseRelease())
	before := state.clone()
	if _, err := Verify(state, blocks, data, sig); err != nil {
		t.Fatal(err)
	}
	if state.RootSequence != before.RootSequence || state.ReleaseSequence != before.ReleaseSequence ||
		len(state.Revoked) != 1 || blocks.Versions[0] != "0.71.0" {
		t.Fatal("Verify changed its inputs")
	}
}
