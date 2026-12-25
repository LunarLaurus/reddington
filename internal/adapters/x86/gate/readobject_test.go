package gate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadObjectAcceptsTheDOSName(t *testing.T) {
	for _, name := range []string{"out.obj", scratchObject} {
		dir := t.TempDir()
		want := filepath.Join(dir, name)
		if _, err := readObject(want); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: no object: err = %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, strings.ToUpper(name)), []byte("upper"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := readObject(want); err != nil || string(got) != "upper" {
			t.Fatalf("%s: readObject = %q, %v", name, got, err)
		}
	}
}

// dosNameRunner is a compiler that creates its object under the DOS name, in capitals, as Anachron-R's Borland programs do.
type dosNameRunner struct{ stubRunner }

func (d *dosNameRunner) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	out, err := d.stubRunner.Run(ctx, name, args)
	for _, a := range args {
		if path, ok := strings.CutPrefix(a, "-o"); ok && err == nil {
			path = unwine(path)
			err = os.Rename(path, filepath.Join(filepath.Dir(path), strings.ToUpper(filepath.Base(path))))
		}
	}
	return out, err
}

// RunEnv runs as Run does, so the gate reaches the renaming however it starts the program.
func (d *dosNameRunner) RunEnv(ctx context.Context, name string, args, env []string) ([]byte, error) {
	d.env = env
	return d.Run(ctx, name, args)
}

func TestACompileFindsAnObjectWrittenUnderItsDOSName(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	v, err := Check(context.Background(), cfg, &dosNameRunner{stubRunner{object: omfWith(body)}})
	if err != nil || !v.Same {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
}

// The name asked for is preferred when both exist.
func TestReadObjectPrefersTheNameAskedFor(t *testing.T) {
	dir := t.TempDir()
	asked := filepath.Join(dir, "out.obj")
	for _, f := range []struct{ name, body string }{{"out.obj", "asked"}, {"OUT.OBJ", "upper"}} {
		if err := os.WriteFile(filepath.Join(dir, f.name), []byte(f.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if raw, err := os.ReadFile(asked); err != nil || string(raw) == "upper" {
		t.Skip("the file system does not tell out.obj from OUT.OBJ")
	}
	if got, err := readObject(asked); err != nil || string(got) != "asked" {
		t.Fatalf("readObject = %q, %v", got, err)
	}
}
