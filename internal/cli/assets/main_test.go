package assets

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testSecret = "s3cr3t-token-value"

func zipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeManifest(t *testing.T, url string, data []byte, extra string) string {
	t.Helper()
	sum := sha256.Sum256(data)
	text := fmt.Sprintf(`[{"name":"tool.zip","url":%q,"sha256":%q,"size":%d,"unpack":"zip","unpack_include":["BC45/BIN"]%s}]`,
		url, hex.EncodeToString(sum[:]), len(data), extra)
	path := filepath.Join(t.TempDir(), "assets.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func serve(t *testing.T, data []byte, wantAuth string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wantAuth != "" && r.Header.Get("Authorization") != wantAuth {
			http.Error(w, "denied for "+r.Header.Get("Authorization"), http.StatusUnauthorized)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

var compilerZip = map[string]string{"BC45/BIN/BCC32.EXE": "compiler", "BC45/DOC/README": "docs", "OTHER/BIN/X.DLL": "other"}

func TestInstallUnpacksTheManifestRuleIntoTheDestination(t *testing.T) {
	data := zipBytes(t, compilerZip)
	srv := serve(t, data, "")
	dest := filepath.Join(t.TempDir(), "assets")
	var out, errOut bytes.Buffer
	a := &app{Client: srv.Client()}
	code := a.run([]string{"install", "-manifest", writeManifest(t, srv.URL+"/tool.zip", data, ""), "-dest", dest}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dest, "unpacked", "tool.zip", "BC45", "BIN", "BCC32.EXE")); err != nil {
		t.Fatalf("the compiler was not unpacked where the worker looks: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "unpacked", "tool.zip", "OTHER")); !os.IsNotExist(err) {
		t.Fatalf("a path outside the include rule was unpacked: %v", err)
	}
	for _, want := range []string{"asset tool.zip: ready", "asset tool.zip: unpacked at " + filepath.Join(dest, "unpacked", "tool.zip")} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout %q lacks %q", out.String(), want)
		}
	}
}

func TestInstallFailsOnAWrongHashAndLeavesNothing(t *testing.T) {
	data := zipBytes(t, compilerZip)
	srv := serve(t, []byte("not the pinned bytes, but as long as the pinned ones "+strings.Repeat("x", len(data))), "")
	dest := filepath.Join(t.TempDir(), "assets")
	var out, errOut bytes.Buffer
	code := (&app{Client: srv.Client()}).run([]string{"install", "-manifest", writeManifest(t, srv.URL+"/tool.zip", data, ""), "-dest", dest}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "size mismatch") && !strings.Contains(errOut.String(), "sha256 mismatch") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	if entries, _ := os.ReadDir(dest); len(entries) != 0 {
		t.Fatalf("the destination holds %v after a refused download", entries)
	}
}

func TestTheTokenComesFromTheNamedVariableAndIsNeverPrinted(t *testing.T) {
	data := zipBytes(t, compilerZip)
	srv := serve(t, data, "token "+testSecret)
	manifest := writeManifest(t, srv.URL+"/tool.zip", data, `,"token_env":"REDDINGTON_ASSET_HOST_TOKEN"`)
	dest := filepath.Join(t.TempDir(), "assets")

	var out, errOut bytes.Buffer
	a := &app{Client: srv.Client(), Getenv: func(k string) string {
		if k == "REDDINGTON_ASSET_HOST_TOKEN" {
			return testSecret
		}
		return ""
	}}
	if code := a.run([]string{"install", "-manifest", manifest, "-dest", dest}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	if strings.Contains(out.String()+errOut.String(), testSecret) {
		t.Fatalf("the token was printed: stdout %q stderr %q", out.String(), errOut.String())
	}

	// No variable: the error names the variable, not a value.
	out.Reset()
	errOut.Reset()
	missing := &app{Client: srv.Client(), Getenv: func(string) string { return "" }}
	code := missing.run([]string{"install", "-manifest", manifest, "-dest", filepath.Join(t.TempDir(), "other")}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "REDDINGTON_ASSET_HOST_TOKEN") {
		t.Fatalf("exit %d, stderr %q: the error must name the missing variable", code, errOut.String())
	}

	// A wrong token is refused by the server, and the error must not repeat the token.
	out.Reset()
	errOut.Reset()
	wrong := &app{Client: srv.Client(), Getenv: func(string) string { return "wrong-" + testSecret }}
	code = wrong.run([]string{"install", "-manifest", manifest, "-dest", filepath.Join(t.TempDir(), "third")}, &out, &errOut)
	if code != 1 || strings.Contains(out.String()+errOut.String(), testSecret) {
		t.Fatalf("exit %d, output %q %q", code, out.String(), errOut.String())
	}
}

func TestOnlyInstallsTheNamedAssetAndUnknownNamesFail(t *testing.T) {
	data := zipBytes(t, compilerZip)
	srv := serve(t, data, "")
	manifest := writeManifest(t, srv.URL+"/tool.zip", data, "")
	a := &app{Client: srv.Client()}
	var out, errOut bytes.Buffer
	if code := a.run([]string{"install", "-manifest", manifest, "-dest", filepath.Join(t.TempDir(), "a"), "-only", "tool.zip"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	errOut.Reset()
	if code := a.run([]string{"install", "-manifest", manifest, "-dest", filepath.Join(t.TempDir(), "b"), "-only", "nope.iso"}, &out, &errOut); code != 1 ||
		!strings.Contains(errOut.String(), "nope.iso") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
}

func TestBadArgumentsExitWithUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"unpack"}, {"install"}, {"install", "-manifest", "m.json"}, {"install", "-dest", "d"}} {
		var out, errOut bytes.Buffer
		if code := (&app{}).run(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut.String())
		}
	}
}

// The installer runs on a host that holds secrets, and its manifest may be edited: every download must be https and carry no
// credentials in the URL, and nothing may be fetched before that is checked.
func TestInstallRefusesAUrlThatIsNotPlainHTTPS(t *testing.T) {
	data := zipBytes(t, compilerZip)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; _, _ = w.Write(data) }))
	defer srv.Close()
	tls := serve(t, data, "")
	userinfo := strings.Replace(tls.URL, "https://", "https://user:pass@", 1)
	for name, url := range map[string]string{"plain http": srv.URL + "/tool.zip", "userinfo": userinfo + "/tool.zip", "file": "tool.zip"} {
		var out, errOut bytes.Buffer
		dest := filepath.Join(t.TempDir(), "assets")
		code := (&app{Client: tls.Client()}).run([]string{"install", "-manifest", writeManifest(t, url, data, ""), "-dest", dest}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "https") {
			t.Errorf("%s: exit %d, stderr %q, want a refusal that says https", name, code, errOut.String())
		}
		if strings.Contains(errOut.String(), "pass") {
			t.Errorf("%s: the error repeats the credentials: %q", name, errOut.String())
		}
		if entries, _ := os.ReadDir(dest); len(entries) != 0 {
			t.Errorf("%s: the destination holds %v", name, entries)
		}
	}
	if hits != 0 {
		t.Fatalf("the plain http server was contacted %d times", hits)
	}
}

func TestOnlyMustBeAPlainName(t *testing.T) {
	data := zipBytes(t, compilerZip)
	srv := serve(t, data, "")
	manifest := writeManifest(t, srv.URL+"/tool.zip", data, "")
	for _, name := range []string{"../tool.zip", "a/b", `a\b`, "..", "."} {
		var out, errOut bytes.Buffer
		code := (&app{Client: srv.Client()}).run([]string{"install", "-manifest", manifest, "-dest", filepath.Join(t.TempDir(), "x"), "-only", name}, &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "-only") {
			t.Errorf("-only %q: exit %d, stderr %q", name, code, errOut.String())
		}
	}
}
