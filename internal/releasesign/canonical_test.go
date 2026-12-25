package releasesign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

// The canonical bytes of the sample release, written out by hand: keys sorted at every level, no white space.
func TestReleaseCanonicalBytesAreExact(t *testing.T) {
	data, err := EncodeRelease(baseRelease())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"channel":"stable","clients":[` +
		`{"name":"reddington-linux-amd64.zip","sha256":"` + hex64("a") + `"},` +
		`{"name":"reddington-windows-amd64.zip","sha256":"` + hex64("b") + `"}],` +
		`"key_id":"` + KeyID(releasePub) + `","sequence":10,"server_image":"sha256:` + hex64("c") + `",` +
		`"type":"reddington-release-v1","version":"0.73.0"}`
	if string(data) != want {
		t.Fatalf("canonical bytes\n got %s\nwant %s", data, want)
	}
}

// Re-encoding is stable: parse then encode gives the same bytes, and so does the generic canonical encoder over the
// decoded JSON, so a verifier in another language can rebuild the bytes from the document alone.
func TestReEncodingIsStable(t *testing.T) {
	docs := map[string][]byte{}
	var err error
	if docs["release"], err = EncodeRelease(baseRelease()); err != nil {
		t.Fatal(err)
	}
	for _, s := range []Statement{
		keyChange(),
		{Type: TypeRevoke, Sequence: 4, KeyID: KeyID(otherPub)},
		{Type: TypeUnblock, Sequence: 4, Version: "0.73.0"},
		{Type: TypeUnblock, Sequence: 4, KeyID: KeyID(otherPub)},
	} {
		if docs[s.Type+s.Version+s.KeyID], err = EncodeStatement(s); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range docs {
		var again []byte
		if strings.HasPrefix(name, "release") {
			r, err := ParseRelease(data)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			again, err = EncodeRelease(r)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			s, err := ParseStatement(data)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			again, err = EncodeStatement(s)
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(again, data) {
			t.Fatalf("%s: re-encoding changed the bytes\n%s\n%s", name, data, again)
		}
		var generic any
		if err := json.Unmarshal(data, &generic); err != nil {
			t.Fatal(err)
		}
		viaGeneric, err := protocol.CanonicalJSON(generic)
		if err != nil || !bytes.Equal(viaGeneric, data) {
			t.Fatalf("%s: the generic canonical encoder gives other bytes: %s (%v)", name, viaGeneric, err)
		}
	}
}

// Every other spelling of the same release is refused, so a signature covers exactly one byte string.
func TestNonCanonicalSpellingsAreRefused(t *testing.T) {
	canonical, err := EncodeRelease(baseRelease())
	if err != nil {
		t.Fatal(err)
	}
	c := string(canonical)
	body := strings.TrimSuffix(c, "}")
	indented, err := json.MarshalIndent(baseRelease(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	r := baseRelease()
	reordered, err := json.Marshal(struct {
		Version     string      `json:"version"`
		Type        string      `json:"type"`
		ServerImage string      `json:"server_image"`
		Sequence    uint64      `json:"sequence"`
		KeyID       string      `json:"key_id"`
		Clients     []ClientZip `json:"clients"`
		Channel     Channel     `json:"channel"`
	}{r.Version, r.Type, r.ServerImage, r.Sequence, r.KeyID, r.Clients, r.Channel})
	if err != nil {
		t.Fatal(err)
	}
	clients := c[strings.Index(c, `"clients":`):strings.Index(c, `,"key_id"`)]
	seq := func(spelling string) string { return strings.Replace(c, `"sequence":10`, `"sequence":`+spelling, 1) }
	cases := map[string]string{
		"indented":                       string(indented),
		"keys in another order":          string(reordered),
		"a space after the brace":        "{ " + c[1:],
		"a trailing newline":             c + "\n",
		"a leading byte order mark":      "\xef\xbb\xbf" + c,
		"a repeated key":                 body + `,"version":"0.73.0"}`,
		"an unknown field":               body + `,"notes":"hello"}`,
		"a field name in upper case":     strings.Replace(c, `"version":`, `"Version":`, 1),
		"an escaped character":           strings.Replace(c, `"0.73.0"`, `"0.73`+"\\"+`u002e0"`, 1),
		"a sequence as an exponent":      seq("1e1"),
		"a sequence as a fraction":       seq("10.0"),
		"a sequence with a leading zero": seq("010"),
		"a negative sequence":            seq("-10"),
		"a sequence as a string":         seq(`"10"`),
		"two documents":                  c + c,
		"an array":                       "[" + c + "]",
		"null clients":                   strings.Replace(c, clients, `"clients":null`, 1),
		"upper-case hex":                 strings.Replace(c, hex64("a"), strings.ToUpper(hex64("a")), 1),
		"empty":                          "",
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if doc == c {
				t.Fatal("the variant is the canonical form: the case tests nothing")
			}
			_, err := ParseRelease([]byte(doc))
			wantReason(t, err, ReasonMalformed)
			_, err = Verify(baseState(), BlockList{}, []byte(doc), mustSign(releasePriv, []byte(doc)))
			wantReason(t, err, ReasonMalformed)
		})
	}
}

// releaseFieldChanges changes each field of a release; clientFieldChanges each field of a client zip.
var (
	releaseFieldChanges = map[string]func(*Release){
		"Channel":     func(r *Release) { r.Channel = ChannelPreRelease },
		"Clients":     func(r *Release) { r.Clients = r.Clients[:1] },
		"KeyID":       func(r *Release) { r.KeyID = KeyID(otherPub) },
		"Sequence":    func(r *Release) { r.Sequence++ },
		"ServerImage": func(r *Release) { r.ServerImage = "sha256:" + hex64("d") },
		"Type":        func(r *Release) { r.Type = TypeKeyChange },
		"Version":     func(r *Release) { r.Version = "0.74.0" },
	}
	clientFieldChanges = map[string]func(*ClientZip){
		"Name":   func(z *ClientZip) { z.Name = "reddington-linux-arm64.zip" },
		"SHA256": func(z *ClientZip) { z.SHA256 = hex64("e") },
	}
	statementFieldChanges = map[string]func(*Statement){
		"Key":      func(s *Statement) { s.Key = EncodePublicKey(otherPub) },
		"KeyID":    func(s *Statement) { s.KeyID = KeyID(otherPub) },
		"Sequence": func(s *Statement) { s.Sequence++ },
		"Type":     func(s *Statement) { s.Type = TypeRevoke },
		"Version":  func(s *Statement) { s.Version = "0.74.0" },
	}
)

// requireEveryField fails when a struct field has no entry in changes, so a new field cannot go untested.
func requireEveryField(t *testing.T, v any, changes map[string]bool) {
	t.Helper()
	typ := reflect.TypeOf(v)
	for i := 0; i < typ.NumField(); i++ {
		if !changes[typ.Field(i).Name] {
			t.Errorf("%s.%s has no field change case", typ.Name(), typ.Field(i).Name)
		}
	}
	if typ.NumField() != len(changes) {
		t.Errorf("%s has %d fields and %d change cases", typ.Name(), typ.NumField(), len(changes))
	}
}

func names[F any](m map[string]F) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

// Changing any one field of a signed release, or of one of its client zips, breaks the signature.
func TestAnyReleaseFieldChangeBreaksTheSignature(t *testing.T) {
	requireEveryField(t, Release{}, names(releaseFieldChanges))
	requireEveryField(t, ClientZip{}, names(clientFieldChanges))
	_, sig := mustSignRelease(t, releasePriv, baseRelease())
	check := func(t *testing.T, r Release) {
		t.Helper()
		changed, err := protocol.CanonicalJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		if ed25519.Verify(releasePub, changed, sig) {
			t.Fatal("the signature still verifies after the change")
		}
		if _, err := Verify(baseState(), BlockList{}, changed, sig); err == nil {
			t.Fatal("Verify accepted a changed release")
		}
	}
	for field, change := range releaseFieldChanges {
		t.Run(field, func(t *testing.T) {
			r := baseRelease()
			change(&r)
			check(t, r)
		})
	}
	for field, change := range clientFieldChanges {
		for i := range baseRelease().Clients {
			t.Run(field, func(t *testing.T) {
				r := baseRelease()
				change(&r.Clients[i])
				check(t, r)
			})
		}
	}
}

// Changing any one field of a root-signed statement breaks the signature.
func TestAnyStatementFieldChangeBreaksTheSignature(t *testing.T) {
	requireEveryField(t, Statement{}, names(statementFieldChanges))
	base := Statement{Type: TypeUnblock, Sequence: 4, Version: "0.73.0"}
	_, sig := mustSignStatement(t, rootPriv, base)
	for field, change := range statementFieldChanges {
		t.Run(field, func(t *testing.T) {
			s := base
			change(&s)
			changed, err := protocol.CanonicalJSON(s)
			if err != nil {
				t.Fatal(err)
			}
			if ed25519.Verify(rootPub, changed, sig) {
				t.Fatal("the signature still verifies after the change")
			}
			if _, _, err := ApplyStatement(baseState(), changed, sig); err == nil {
				t.Fatal("ApplyStatement accepted a changed statement")
			}
		})
	}
}

// No single flipped bit, truncation or added byte anywhere in a signed release is ever accepted.
func TestNoByteChangeIsAccepted(t *testing.T) {
	data, sig := mustSignRelease(t, releasePriv, baseRelease())
	if _, err := Verify(baseState(), BlockList{}, data, sig); err != nil {
		t.Fatalf("the baseline is refused: %v", err)
	}
	for i := range data {
		for _, mask := range []byte{0x01, 0x02, 0x20, 0x80} {
			changed := append([]byte(nil), data...)
			changed[i] ^= mask
			if _, err := Verify(baseState(), BlockList{}, changed, sig); err == nil {
				t.Fatalf("accepted with byte %d xor %#x", i, mask)
			}
		}
		if _, err := Verify(baseState(), BlockList{}, data[:i], sig); err == nil {
			t.Fatalf("accepted truncated to %d bytes", i)
		}
	}
	if _, err := Verify(baseState(), BlockList{}, append(append([]byte(nil), data...), ' '), sig); err == nil {
		t.Fatal("accepted with a trailing space")
	}
	for i := range sig {
		changed := append([]byte(nil), sig...)
		changed[i] ^= 0x01
		_, err := Verify(baseState(), BlockList{}, data, changed)
		wantReason(t, err, ReasonBadSignature)
	}
}

func TestParseVersion(t *testing.T) {
	good := map[string]Version{
		"0.0.0":           {},
		"0.72.0":          {Minor: 72},
		"1.2.3":           {Major: 1, Minor: 2, Patch: 3},
		"4294967295.0.10": {Major: 4294967295, Patch: 10},
		"10.20.30":        {Major: 10, Minor: 20, Patch: 30},
	}
	for in, want := range good {
		got, err := ParseVersion(in)
		if err != nil || got != want || got.String() != in {
			t.Errorf("ParseVersion(%q) = %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "v0.72.0", "0.72", "0.72.0.1", "00.72.0", "0.072.0", "0.72.00", "0.72.0-rc.1",
		"0.72.0+build", "-1.0.0", "+1.0.0", "1..0", "1.0.", " 1.0.0", "1.0.0 ", "4294967296.0.0", "1.0.0x", "a.b.c",
		"\xef\xbc\x91.0.0", strings.Repeat("1", 40)} {
		if _, err := ParseVersion(in); err == nil {
			t.Errorf("ParseVersion(%q) accepted", in)
		}
	}
}

func TestVersionOrderAndChannel(t *testing.T) {
	order := []string{"0.0.0", "0.0.1", "0.1.0", "0.9.0", "0.10.0", "0.72.0", "0.72.1", "0.72.10", "0.73.0", "1.0.0"}
	for i := range order {
		for j := range order {
			a, _ := ParseVersion(order[i])
			b, _ := ParseVersion(order[j])
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := a.Compare(b); got != want {
				t.Errorf("%s vs %s = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
	channels := map[string]Channel{
		"0.72.0": ChannelStable, "1.0.0": ChannelStable, "0.0.0": ChannelStable,
		"0.72.1": ChannelPreRelease, "1.0.9": ChannelPreRelease,
	}
	for in, want := range channels {
		v, _ := ParseVersion(in)
		if v.Channel() != want {
			t.Errorf("%s is on %s, want %s", in, v.Channel(), want)
		}
	}
}

func TestKeyAndSignatureEncodings(t *testing.T) {
	text := EncodePublicKey(releasePub)
	got, err := ParsePublicKey(" " + text + "\n")
	if err != nil || KeyID(got) != KeyID(releasePub) {
		t.Fatalf("public key round trip: %v", err)
	}
	// The last base64 character carries two padding bits; a non-zero value there is a second spelling.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	alt := []byte(text)
	alt[len(alt)-2] = alphabet[strings.IndexByte(alphabet, text[len(text)-2])^1]
	if _, err := ParsePublicKey(string(alt)); err == nil {
		t.Fatal("a public key with non-zero padding bits parsed")
	}
	for _, bad := range []string{"", "AAAA", EncodePublicKey(releasePub[:31]), text + "AAAA"} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("ParsePublicKey(%q) accepted", bad)
		}
	}
	sig := mustSign(releasePriv, []byte("x"))
	back, err := ParseSignature(EncodeSignature(sig))
	if err != nil || !bytes.Equal(back, sig) {
		t.Fatalf("signature round trip: %v", err)
	}
	for _, bad := range []string{"", "AAAA", string(EncodeSignature(sig[:63])), string(EncodeSignature(sig)) + "AAAA"} {
		_, err := ParseSignature([]byte(bad))
		wantReason(t, err, ReasonBadSignature)
	}
	seed, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParseSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := PublicOf(priv)
	if err != nil || KeyID(derived) != KeyID(pub) {
		t.Fatal("the seed does not give back its public key")
	}
	if _, err := ParseSeed("bm90IGEgc2VlZA=="); err == nil || strings.Contains(err.Error(), "bm90") {
		t.Fatalf("a short seed parsed, or the error echoed it: %v", err)
	}
}

// A private key file never parses as a public key, and a bare 32-byte base64 value (the shape of a public key file)
// never parses as a private key, so the two files cannot be swapped by mistake.
func TestPrivateAndPublicKeyFilesCannotBeSwapped(t *testing.T) {
	seed, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicKey(seed); err == nil {
		t.Fatal("a private key file parsed as a public key")
	}
	if _, err := ParseSeed(EncodePublicKey(pub)); err == nil {
		t.Fatal("a public key file parsed as a private key")
	}
	bare := seed[strings.LastIndex(seed, ":")+1:]
	if _, err := ParseSeed(bare); err == nil {
		t.Fatal("a seed with no private key prefix parsed")
	}
	if _, err := ParseSeed(seed + "\n"); err != nil {
		t.Fatalf("a private key file with its newline: %v", err)
	}
}

// smallOrderKeys are encodings that no honest key has: the identity (01 and 31 zero bytes), the all-zero encoding
// (a point of order 4) and a y at or above the field prime (not canonical).
func smallOrderKeys() map[string]ed25519.PublicKey {
	identity := make([]byte, ed25519.PublicKeySize)
	identity[0] = 1
	tooBig := bytes.Repeat([]byte{0xff}, ed25519.PublicKeySize)
	tooBig[31] = 0x7f
	return map[string]ed25519.PublicKey{
		"identity":           identity,
		"all zero (order 4)": make([]byte, ed25519.PublicKeySize),
		"y above the prime":  tooBig,
	}
}

// A small-order or non-canonical public key is refused, as a parsed key, as a key change and in a state. With the
// identity as the release key, R = identity and S = 0 would verify over any message.
func TestSmallOrderKeysAreRefused(t *testing.T) {
	for name, key := range smallOrderKeys() {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePublicKey(EncodePublicKey(key)); err == nil {
				t.Fatal("ParsePublicKey accepted it")
			}
			data, sig := signRaw(t, rootPriv, Statement{Type: TypeKeyChange, Sequence: 4, Key: EncodePublicKey(key)})
			_, _, err := ApplyStatement(baseState(), data, sig)
			wantReason(t, err, ReasonMalformed)

			state := baseState()
			state.ReleaseKey = key
			r := baseRelease()
			r.KeyID = KeyID(key)
			rdata, _ := signRaw(t, releasePriv, r)
			forged := make([]byte, ed25519.SignatureSize)
			copy(forged, key[:1]) // R = the identity encoding when key is the identity, S = 0
			if name == "identity" && !ed25519.Verify(key, rdata, forged) {
				t.Fatal("the forgery this test guards against does not verify: the test checks nothing")
			}
			_, err = Verify(state, BlockList{}, rdata, forged)
			wantReason(t, err, ReasonInvalidState)
		})
	}
	for _, b := range []byte{1, 2, 3, 9, 200} {
		_, pub := testKey(b)
		if _, err := ParsePublicKey(EncodePublicKey(pub)); err != nil {
			t.Errorf("an honest key was refused: %v", err)
		}
	}
}

func TestPrepareRelease(t *testing.T) {
	draft := Release{
		Version:     "0.72.3",
		Sequence:    12,
		ServerImage: "sha256:" + hex64("c"),
		Clients: []ClientZip{
			{Name: "reddington-windows-amd64.zip", SHA256: hex64("b")},
			{Name: "reddington-linux-amd64.zip", SHA256: hex64("a")},
		},
	}
	r, err := PrepareRelease(draft, releasePub)
	if err != nil {
		t.Fatal(err)
	}
	if r.Type != TypeRelease || r.KeyID != KeyID(releasePub) || r.Channel != ChannelPreRelease ||
		r.Clients[0].Name != "reddington-linux-amd64.zip" {
		t.Fatalf("prepared %+v", r)
	}
	if draft.Clients[0].Name != "reddington-windows-amd64.zip" {
		t.Fatal("PrepareRelease reordered the draft's own slice")
	}
	wrongChannel := draft
	wrongChannel.Channel = ChannelStable
	_, err = PrepareRelease(wrongChannel, releasePub)
	wantReason(t, err, ReasonChannelMismatch)
	wrongKey := draft
	wrongKey.KeyID = KeyID(otherPub)
	if _, err := PrepareRelease(wrongKey, releasePub); err == nil {
		t.Fatal("a draft naming another key was prepared")
	}
	wrongType := draft
	wrongType.Type = TypeRevoke
	_, err = PrepareRelease(wrongType, releasePub)
	wantReason(t, err, ReasonMalformed)
	if _, _, err := SignRelease(otherPriv, r); err == nil {
		t.Fatal("SignRelease signed a release naming another key")
	}
}
