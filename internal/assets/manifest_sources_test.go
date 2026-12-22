package assets

import (
	"context"
	"strings"
	"testing"
)

func entryJSON(name, extra string) string {
	return `{"name":"` + name + `","url":"https://example.org/` + name + `","sha256":"` + helloHash + `","size":5` + extra + `}`
}

func TestParseManifestNewFields(t *testing.T) {
	data := []byte(`[
		` + entryJSON("cd.iso", `,"unpack":"iso9660","unpack_include":["BC45\\BIN","BC45/LIB/"],"unpack_strip":0`) + `,
		{"name":"repo","kind":"archive","url":"https://forge.example/o/r/archive/abc123.tar.gz","sha256":"` + helloHash + `","size":5,
		 "token_env":"REDDINGTON_ASSET_FORGE_TOKEN","token_scheme":"Bearer"},
		` + entryJSON("tools.zip", `,"unpack":"zip","unpack_strip":2`) + `
	]`)
	got, err := ParseManifest(data)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if got[0].Unpack != UnpackISO9660 || got[0].Rule == nil ||
		strings.Join(got[0].Rule.Include, ",") != "BC45/BIN,BC45/LIB" || got[0].Rule.Strip != 0 {
		t.Fatalf("iso entry: %+v rule %+v", got[0], got[0].Rule)
	}
	repo := got[1]
	if repo.Kind != KindArchive || repo.Unpack != UnpackTarGz || repo.Rule == nil || repo.Rule.Strip != 1 ||
		repo.TokenEnv != "REDDINGTON_ASSET_FORGE_TOKEN" || repo.TokenScheme != TokenSchemeBearer {
		t.Fatalf("archive entry: %+v rule %+v", repo, repo.Rule)
	}
	if got[2].Rule == nil || got[2].Rule.Strip != 2 {
		t.Fatalf("zip entry: %+v", got[2])
	}
}

func TestParseManifestOldEntriesHaveNoNewFields(t *testing.T) {
	got, err := ParseManifest([]byte(`[` + entryJSON("plain.bin", ``) + `,` + entryJSON("old.zip", `,"unpack":"zip"`) + `]`))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range got {
		if m.Kind != "" || m.TokenEnv != "" || m.TokenScheme != "" || m.Rule != nil {
			t.Fatalf("new fields set on an old-style entry: %+v", m)
		}
	}
}

func TestParseManifestArchiveStripCanBeOverridden(t *testing.T) {
	got, err := ParseManifest([]byte(`[{"name":"r","kind":"archive","url":"https://f.example/r/archive/x.zip","sha256":"` +
		helloHash + `","size":5,"unpack_strip":0}]`))
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Unpack != UnpackZip || got[0].Rule != nil {
		t.Fatalf("explicit unpack_strip 0 must win over the archive default: %+v rule %+v", got[0], got[0].Rule)
	}
}

func TestParseManifestRejectsBadSourceAndUnpackFields(t *testing.T) {
	cases := []struct{ name, entry, want string }{
		{"unknown kind", entryJSON("a", `,"kind":"git"`), "kind"},
		{"unknown unpack", entryJSON("a", `,"unpack":"rar"`), "unpack"},
		{"token over http", `{"name":"a","url":"http://example.org/a","sha256":"` + helloHash + `","size":5,"token_env":"REDDINGTON_ASSET_T"}`, "https"},
		{"bad env name", entryJSON("a", `,"token_env":"1 BAD"`), "token_env"},
		{"scheme without env", entryJSON("a", `,"token_scheme":"bearer"`), "token_env"},
		{"unknown scheme", entryJSON("a", `,"token_env":"REDDINGTON_ASSET_T","token_scheme":"basic"`), "token_scheme"},
		{"archive that implies nothing", `{"name":"a","kind":"archive","url":"https://f.example/a/tarball/x","sha256":"` +
			helloHash + `","size":5}`, "archive"},
		{"include without unpack", entryJSON("a", `,"unpack_include":["x"]`), "unpack"},
		{"strip without unpack", entryJSON("a", `,"unpack_strip":1`), "unpack"},
		{"include traversal", entryJSON("a", `,"unpack":"zip","unpack_include":["../x"]`), "unpack_include"},
		{"include absolute", entryJSON("a", `,"unpack":"zip","unpack_include":["/"]`), "absolute"},
		{"include empty", entryJSON("a", `,"unpack":"zip","unpack_include":["./"]`), "empty"},
		{"negative strip", entryJSON("a", `,"unpack":"zip","unpack_strip":-1`), "unpack_strip"},
		{"huge strip", entryJSON("a", `,"unpack":"zip","unpack_strip":99`), "unpack_strip"},
		{"reserved name", entryJSON("unpacked", ``), "reserved"},
		{"reserved name any case", entryJSON("Unpacked", ``), "reserved"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseManifest([]byte(`[` + tc.entry + `]`))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v does not mention %q", err, tc.want)
			}
		})
	}
}

// A manifest chooses which environment variable its token is read from, and a manifest may come from a checkout someone else can
// edit. So the name is confined to the REDDINGTON_ASSET_ family: a manifest cannot make the installer read (and send away) the
// submission key, HOME, PATH or any other secret of the process.
func TestTokenEnvIsConfinedToTheAssetTokenFamily(t *testing.T) {
	refused := []string{"REDDINGTON_SUBMISSION_KEY", "REDDINGTON_SUBMISSION_KEY_FILE", "REDDINGTON_VERIFIER_SEED", "HOME", "PATH", "FORGE_TOKEN",
		"REDDINGTON_ASSET", "REDDINGTON_ASSET_", "REDDINGTON_ASSETX", "reddington_asset_token", "REDDINGTON_ASSET_token", "REDDINGTON_ASSET_A-B"}
	for _, name := range refused {
		_, err := ParseManifest([]byte(`[` + entryJSON("a", `,"token_env":"`+name+`"`) + `]`))
		if err == nil || !strings.Contains(err.Error(), "token_env") || !strings.Contains(err.Error(), "REDDINGTON_ASSET_") {
			t.Errorf("token_env %q: err = %v, want a refusal that names the REDDINGTON_ASSET_ family", name, err)
		}
	}
	for _, name := range []string{"REDDINGTON_ASSET_TOKEN", "REDDINGTON_ASSET_A1", "REDDINGTON_ASSET_STORAGE_TOKEN"} {
		if _, err := ParseManifest([]byte(`[` + entryJSON("a", `,"token_env":"`+name+`"`) + `]`)); err != nil {
			t.Errorf("token_env %q was refused: %v", name, err)
		}
	}
}

// An AssetManifest built in code, without ParseManifest, gets the same rule from the installer, and the variable is never read.
func TestTheInstallerNeverReadsAVariableOutsideTheAssetTokenFamily(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("x")
	read := false
	inst := Installer{App: "reddington-token-family", Fetcher: HTTPFetcher{},
		Getenv: func(string) string { read = true; return testSecret }}
	m := tokenManifest("https://storage.example.org/a", payload, "")
	m.TokenEnv = "REDDINGTON_SUBMISSION_KEY"
	_, err := inst.Install(context.Background(), "p", "h", m)
	if err == nil || !strings.Contains(err.Error(), "REDDINGTON_ASSET_") {
		t.Fatalf("err = %v, want a refusal that names the REDDINGTON_ASSET_ family", err)
	}
	if read {
		t.Fatal("the installer read the environment variable before refusing it")
	}
}
