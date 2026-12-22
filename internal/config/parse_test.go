package config

import (
	"strings"
	"testing"
)

func TestParseValidFixture(t *testing.T) {
	c, err := Parse(validTOML())
	if err != nil {
		t.Fatalf("Parse(valid fixture): %v", err)
	}
	if c.Project.ID != "body-harvest" {
		t.Fatalf("project.id = %q", c.Project.ID)
	}
	if c.Toolchain.CompilerDir != "tools/ido5.3_recomp" {
		t.Fatalf("toolchain.compiler_dir = %q", c.Toolchain.CompilerDir)
	}
	if c.Work.ShardCount != 512 {
		t.Fatalf("work.shard_count = %d", c.Work.ShardCount)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	tests := []struct {
		name string
		src  []byte
	}{
		{"unknown top-level table", append(validTOML(), []byte("\n[bogus]\nkey = 1\n")...)},
		{"unknown key in project", mustReplace(validFixtureTOML, "[project]\n", "[project]\nbogus = 1\n")},
		{"typo key", mustReplace(validFixtureTOML, "base_commit", "base_comit")},
		{"unknown key in work", mustReplace(validFixtureTOML, "shard_count = 512", "shard_count = 512\nwat = true")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse(tc.src)
			if err == nil {
				t.Fatalf("Parse accepted unknown field; config = %+v", c)
			}
			if !strings.Contains(strings.ToLower(err.Error()), "unknown") {
				t.Fatalf("error %q does not mention unknown field", err)
			}
		})
	}
}

func TestParseRejectsMalformedTOML(t *testing.T) {
	tests := []struct {
		name string
		src  []byte
	}{
		{"empty input", []byte("")},
		{"unterminated table", []byte("[project\nid = \"x\"\n")},
		{"wrong scalar type", mustReplace(validFixtureTOML, "shard_count = 512", `shard_count = "512"`)},
		{"duplicate key", mustReplace(validFixtureTOML, `id = "body-harvest"`, "id = \"body-harvest\"\nid = \"other\"")},
		{"trailing garbage", append(validTOML(), []byte("this is not toml\n")...)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if c, err := Parse(tc.src); err == nil {
				t.Fatalf("Parse accepted malformed TOML; config = %+v", c)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add(validTOML())
	f.Add([]byte("[project]\nid = 1\n"))
	f.Add([]byte("\xff\xfe\x00"))
	f.Add([]byte("[project]\nid = \"x\"\nid = \"y\"\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			if c != nil {
				t.Fatal("Parse returned both a config and an error")
			}
			return
		}
		if c == nil {
			t.Fatal("Parse returned neither a config nor an error")
		}
		if _, err := Canonical(c); err != nil {
			t.Fatalf("Canonical on parsed input: %v", err)
		}
		if _, err := ConfigHash(c); err != nil {
			t.Fatalf("ConfigHash on parsed input: %v", err)
		}
		_ = Validate(c)
	})
}
