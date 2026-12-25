package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"

	"reddington/internal/releasesign"
)

// isToolsDraft says whether a draft is a tools release: it names that type or holds a files list, which a client release
// does not have.
func isToolsDraft(raw []byte) bool {
	var probe struct {
		Type  string          `json:"type"`
		Files json.RawMessage `json:"files"`
	}
	_ = json.Unmarshal(raw, &probe) // a draft that is not JSON is refused by the strict decode that follows
	return probe.Type == releasesign.TypeToolsRelease || len(probe.Files) > 0
}

// signTools signs a tools release draft: the version and the files, with the type and key id filled in.
func signTools(priv ed25519.PrivateKey, pub ed25519.PublicKey, raw []byte, outPath string, stdout, stderr io.Writer) int {
	var draft releasesign.ToolsRelease
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&draft); err != nil {
		_, _ = fmt.Fprintln(stderr, "sign: the draft is not a tools release:", err)
		return 1
	}
	r, err := releasesign.PrepareToolsRelease(draft, pub)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sign:", err)
		return 1
	}
	data, sig, err := releasesign.SignToolsRelease(priv, r)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sign:", err)
		return 1
	}
	if err := writePair(outPath, data, sig); err != nil {
		_, _ = fmt.Fprintln(stderr, "sign:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "tools release: %s\nsignature: %s\nversion: %s\nfiles: %d\nkey_id: %s\n", outPath, outPath+".sig",
		r.Version, len(r.Files), r.KeyID)
	return 0
}

// verifyTools verifies a tools release against the state and checks each --binary against it. "accepted" is printed only
// after every check has passed.
func verifyTools(state releasesign.State, data, sig []byte, binaries []string, stdout, stderr io.Writer) int {
	if len(state.ReleaseKey) == 0 {
		_, _ = fmt.Fprintln(stderr, "verify: --release-key is required for a tools release file")
		return 2
	}
	r, err := releasesign.VerifyTools(state, data, sig)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "verify:", err)
		return 1
	}
	var report bytes.Buffer
	_, _ = fmt.Fprintf(&report, "accepted: tools release %s, %d files, key_id %s\n", r.Version, len(r.Files), r.KeyID)
	for _, path := range binaries {
		sum, err := sha256File(path)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "verify:", err)
			return 1
		}
		if err := releasesign.CheckToolsFile(r, filepath.Base(path), sum); err != nil {
			_, _ = fmt.Fprintln(stderr, "verify:", err)
			return 1
		}
		_, _ = fmt.Fprintf(&report, "file ok: %s\n", filepath.Base(path))
	}
	_, _ = stdout.Write(report.Bytes())
	return 0
}
