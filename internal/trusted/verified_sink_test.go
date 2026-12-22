package trusted

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/protocol"
)

type recordingVerifiedSink struct {
	submitted []protocol.ResultRow
	verified  []string
}

func (r *recordingVerifiedSink) Submit(row protocol.ResultRow) error {
	r.submitted = append(r.submitted, row)
	return nil
}

func (r *recordingVerifiedSink) SubmitVerified(project, hash, function string, size int, row protocol.ResultRow) error {
	r.verified = append(r.verified, fmt.Sprintf("%s %s %s %d %s", project, hash, function, size, row.Key))
	return nil
}

func TestAConfirmedFuncBytesMatchIsReportedWithItsFunction(t *testing.T) {
	dir, run, target := funcBytesSetup(t)
	sink := &recordingVerifiedSink{}
	res, err := run(&recordingRunner{}, &FuncBytes{
		Function: "ww_1", Target: target, FunctionsFile: filepath.Join(dir, "functions.toml"), Symbols: filepath.Join(dir, "symbols.toml"),
	}, WithSink(sink))
	if err != nil || res.AcceptedRows != 1 {
		t.Fatalf("Process: %v %+v", err, res)
	}
	if len(sink.verified) != 1 || sink.verified[0] != "p h ww_1 6 k" || len(sink.submitted) != 0 {
		t.Fatalf("verified %v, submitted %v: a func-bytes confirmation goes to SubmitVerified only", sink.verified, sink.submitted)
	}
}

func TestAServerSinkPostsTheSignedClaim(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var got struct {
		Claim     protocol.VerifiedClaim `json:"claim"`
		Signature []byte                 `json:"signature"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/verified" || r.Method != http.MethodPost || json.Unmarshal(body, &got) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"recorded":true}`))
	}))
	defer srv.Close()
	sink := &ServerVerifiedSink{ServerURL: srv.URL, Key: priv, Client: srv.Client()}
	if err := sink.SubmitVerified("p", strings.Repeat("a", 64), "ww_1", 9, protocol.ResultRow{Key: "rowkey"}); err != nil {
		t.Fatal(err)
	}
	want := protocol.VerifiedClaim{Project: "p", Hash: strings.Repeat("a", 64), Function: "ww_1", RowKey: "rowkey", Size: 9}
	if got.Claim != want {
		t.Fatalf("claim = %+v", got.Claim)
	}
	payload, _ := protocol.CanonicalJSON(got.Claim)
	if !ed25519.Verify(pub, payload, got.Signature) {
		t.Fatal("the claim signature does not verify under the verifier's key")
	}
	// A server that refuses is an error, and the plain Submit is not the way in.
	bad := &ServerVerifiedSink{ServerURL: srv.URL + "/nope", Key: priv, Client: srv.Client()}
	if err := bad.SubmitVerified("p", "h", "f", 0, protocol.ResultRow{Key: "k"}); err == nil {
		t.Error("a refusal was swallowed")
	}
	if err := sink.Submit(protocol.ResultRow{}); err == nil {
		t.Error("Submit without a function succeeded: a confirmation must name its function")
	}
}

func TestAnOpenFunctionsConfirmationCarriesTheSizeItsHeaderDeclared(t *testing.T) {
	gapList := strings.Join([]string{"[[function]]", "name = " + `"ww_1"`, "source = " + `"f.cpp"`, "address = " + `"0x00401000"`, "gap = 64", "flags = " + `"-3"`, ""}, "\n")
	sum := sha256.Sum256([]byte(gapList))
	pin := hex.EncodeToString(sum[:])
	patch := map[string][]byte{"f.cpp": []byte("// 0x00401000 OPEN flags=-3 size=9\nvoid f() {}\n")}
	dir, run, target := funcBytesSetupPatch(t, patch, func(c *config.Config) { c.Work.OpenSHA256 = pin })
	writeListText(t, filepath.Join(dir, "open.toml"), gapList)
	sink := &recordingVerifiedSink{}
	fb := &FuncBytes{Function: "ww_1", Target: target, FunctionsFile: filepath.Join(dir, "open.toml"), Symbols: filepath.Join(dir, "symbols.toml"), OpenList: true}
	if _, err := run(&recordingRunner{}, fb, WithSink(sink)); err != nil {
		t.Fatal(err)
	}
	if len(sink.verified) != 1 || sink.verified[0] != "p h ww_1 9 k" {
		t.Fatalf("verified %v: want the size the header declared", sink.verified)
	}
}
