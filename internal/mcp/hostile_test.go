package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAHostilePacketCannotMakeTheBridgeReadOutsideTheCheckout(t *testing.T) {
	_, priv := testKey(t)
	for _, source := range []string{
		"/etc/passwd", "../outside.txt", "src/../../outside.txt", "..", `C:\Users\example\.ssh\id_ed25519`, `src\fn_a.cpp`, "C:/x/y.cpp",
		".", "src//fn_a.cpp", "src/./fn_a.cpp", "~/.ssh/id_ed25519",
	} {
		f := newFakeServer(t)
		f.packetSource = source
		scorer := &recordingScorer{outcome: "match"}
		b, _ := scoringBackend(t, f, scorer, fixedKey{priv})
		if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1"}); err == nil {
			t.Errorf("the packet path %q was accepted", source)
		}
		if _, ok := f.posts["/result"]; ok || len(scorer.keys) != 0 {
			t.Errorf("the packet path %q reached the scorer or the server", source)
		}
	}
}

func TestALinkThatLeavesTheCheckoutIsRefused(t *testing.T) {
	f := newFakeServer(t)
	_, priv := testKey(t)
	scorer := &recordingScorer{outcome: "match"}
	b, _ := scoringBackend(t, f, scorer, fixedKey{priv})
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "fn_a.cpp"), []byte("not for the gate"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Stand in for a link: the checkout's src directory resolves to somewhere else.
	old := evalSymlinks
	t.Cleanup(func() { evalSymlinks = old })
	evalSymlinks = func(p string) (string, error) {
		if filepath.Base(p) == "src" {
			return outside, nil
		}
		return old(p)
	}
	if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1"}); err == nil ||
		!strings.Contains(err.Error(), "outside") {
		t.Fatalf("a source that resolves outside the checkout: %v", err)
	}
	if _, ok := f.posts["/result"]; ok || len(scorer.keys) != 0 {
		t.Fatal("the escaped file was scored or sent")
	}
}

func TestAFileThatIsALinkIsRefused(t *testing.T) {
	f := newFakeServer(t)
	_, priv := testKey(t)
	scorer := &recordingScorer{outcome: "match"}
	b, _ := scoringBackend(t, f, scorer, fixedKey{priv})
	target := filepath.Join(b.Scoring.TreeDir, "src", "real.cpp")
	link := filepath.Join(b.Scoring.TreeDir, "src", "fn_a.cpp")
	if err := os.Rename(link, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	if _, err := b.Call("claim", map[string]any{"project": "ww", "function": "fn_a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": "L1"}); err == nil {
		t.Fatal("a source that is a symbolic link was scored")
	}
}
