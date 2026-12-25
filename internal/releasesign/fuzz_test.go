package releasesign

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// FuzzParseRelease: the parser never panics, a document it accepts re-encodes to exactly the same bytes, and Verify
// never accepts anything but the one document the release key signed.
func FuzzParseRelease(f *testing.F) {
	signedData, signedSig, err := SignRelease(releasePriv, baseRelease())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(signedData)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"type":"reddington-release-v1"}`))
	f.Add([]byte(`[]`))
	f.Add(append(append([]byte(nil), signedData...), '\n'))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseRelease(data)
		if err == nil {
			again, err := EncodeRelease(r)
			if err != nil || !bytes.Equal(again, data) {
				t.Fatalf("accepted bytes do not re-encode to themselves: %q -> %q (%v)", data, again, err)
			}
		} else if ReasonOf(err) == "" {
			t.Fatalf("an untyped error: %v", err)
		}
		if _, err := Verify(baseState(), BlockList{}, data, signedSig); err == nil && !bytes.Equal(data, signedData) {
			t.Fatalf("Verify accepted bytes the release key never signed: %q", data)
		}
	})
}

// FuzzParseStatement: the parser never panics, and a statement it accepts re-encodes to exactly the same bytes.
func FuzzParseStatement(f *testing.F) {
	for _, s := range []Statement{
		keyChange(),
		{Type: TypeRevoke, Sequence: 4, KeyID: KeyID(otherPub)},
		{Type: TypeUnblock, Sequence: 4, Version: "0.73.0"},
		{Type: TypeUnblock, Sequence: 4, KeyID: KeyID(otherPub)},
	} {
		data, err := EncodeStatement(s)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`{"sequence":1,"type":"reddington-unblock-v1"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseStatement(data)
		if err != nil {
			if ReasonOf(err) == "" {
				t.Fatalf("an untyped error: %v", err)
			}
			return
		}
		again, err := EncodeStatement(s)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("accepted bytes do not re-encode to themselves: %q -> %q (%v)", data, again, err)
		}
		// Any statement the fuzzer finds, signed by the root key, applies or is refused with a typed reason.
		if _, _, err := ApplyStatement(baseState(), data, ed25519.Sign(rootPriv, data)); err != nil && ReasonOf(err) == "" {
			t.Fatalf("an untyped error: %v", err)
		}
	})
}

// FuzzParseSignature: the signature file parser never panics, and what it accepts is 64 bytes that encode back.
func FuzzParseSignature(f *testing.F) {
	f.Add(EncodeSignature(mustSign(releasePriv, []byte("x"))))
	f.Add([]byte("AAAA"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		sig, err := ParseSignature(data)
		if err != nil {
			return
		}
		if len(sig) != ed25519.SignatureSize {
			t.Fatalf("accepted a %d-byte signature", len(sig))
		}
		back, err := ParseSignature(EncodeSignature(sig))
		if err != nil || !bytes.Equal(back, sig) {
			t.Fatal("the signature does not round trip")
		}
	})
}

// FuzzParseVersion: the version parser never panics, and a version it accepts has exactly the spelling it was given.
func FuzzParseVersion(f *testing.F) {
	for _, s := range []string{"0.72.0", "1.2.3", "v1.2.3", "01.2.3", "1.2.3-rc.1", "4294967296.0.0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseVersion(s)
		if err != nil {
			return
		}
		if v.String() != s {
			t.Fatalf("ParseVersion(%q) = %s", s, v)
		}
		next := v
		next.Patch++
		if next.Patch != 0 && (v.Compare(next) != -1 || next.Compare(v) != 1) {
			t.Fatalf("%s does not sort below %s", v, next)
		}
	})
}
