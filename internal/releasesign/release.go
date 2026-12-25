// Package releasesign is the security core of Reddington's planned auto-update: the signed release file, the root-signed
// statements that change, revoke and unblock release keys, and the pure functions that decide whether a client may
// accept either. It downloads nothing, installs nothing and keeps no state of its own: the caller supplies the trusted
// state and stores the new state these functions return. The format and every refusal are described in
// docs/release-signing.md.
package releasesign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"reddington/internal/protocol"
)

// TypeRelease is the type field of a release file. Each signed document carries its own type, so a signature over one
// kind of document can never be presented as another.
const TypeRelease = "reddington-release-v1"

const (
	// maxClients bounds the client zips one release lists.
	maxClients = 64
	// maxZipName bounds a client zip's file name.
	maxZipName = 128
	// imageDigestPrefix starts the server image digest, as a container registry writes it.
	imageDigestPrefix = "sha256:"
)

// ClientZip is one client archive of a release: its file name on the release page and the SHA-256 of its bytes.
type ClientZip struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// Release is the signed release file. Its canonical JSON (see decodeCanonical) is what the release key signs; the
// signature is a separate file.
type Release struct {
	// Channel is "stable" or "pre-release", and must be the one Version implies.
	Channel Channel `json:"channel"`
	// Clients lists every client zip, sorted by name, names unique.
	Clients []ClientZip `json:"clients"`
	// KeyID names the release key that signs this file.
	KeyID string `json:"key_id"`
	// Sequence rises with every release, across both channels.
	Sequence uint64 `json:"sequence"`
	// ServerImage is the digest of the server container image, "sha256:" and 64 hex characters.
	ServerImage string `json:"server_image"`
	// Type is TypeRelease.
	Type string `json:"type"`
	// Version is MAJOR.MINOR.PATCH with no prefix or suffix.
	Version string `json:"version"`
}

// ParseRelease reads a release file. It refuses anything but one valid release in canonical form, and a channel that
// disagrees with the version. It does not check a signature: Verify does.
func ParseRelease(data []byte) (Release, error) {
	r, version, err := decodeRelease(data)
	if err != nil {
		return Release{}, err
	}
	if err := checkChannel(r, version); err != nil {
		return Release{}, err
	}
	return r, nil
}

// decodeRelease is ParseRelease without the channel check, so Verify can check the signature before the content.
func decodeRelease(data []byte) (Release, Version, error) {
	var r Release
	if err := decodeCanonical(data, &r); err != nil {
		return Release{}, Version{}, err
	}
	version, err := validateRelease(r)
	if err != nil {
		return Release{}, Version{}, err
	}
	return r, version, nil
}

// validateRelease checks every field's form and returns the parsed version.
func validateRelease(r Release) (Version, error) {
	if r.Type != TypeRelease {
		return Version{}, refuse(ReasonMalformed, fmt.Sprintf("type must be %q", TypeRelease))
	}
	version, err := ParseVersion(r.Version)
	if err != nil {
		return Version{}, refuse(ReasonMalformed, err.Error())
	}
	if r.Channel != ChannelStable && r.Channel != ChannelPreRelease {
		return Version{}, refuse(ReasonMalformed, `channel must be "stable" or "pre-release"`)
	}
	if err := checkSequence(r.Sequence); err != nil {
		return Version{}, err
	}
	if !isKeyID(r.KeyID) {
		return Version{}, refuse(ReasonMalformed, "key_id must be 64 lower-case hex characters")
	}
	if !strings.HasPrefix(r.ServerImage, imageDigestPrefix) ||
		!isLowerHex(strings.TrimPrefix(r.ServerImage, imageDigestPrefix), sha256.Size*2) {
		return Version{}, refuse(ReasonMalformed, "server_image must be sha256: and 64 lower-case hex characters")
	}
	if len(r.Clients) == 0 || len(r.Clients) > maxClients {
		return Version{}, refuse(ReasonMalformed, fmt.Sprintf("clients must list 1 to %d zips", maxClients))
	}
	for i, zip := range r.Clients {
		if !isZipName(zip.Name) {
			return Version{}, refuse(ReasonMalformed, fmt.Sprintf("clients[%d].name is not a plain .zip file name", i))
		}
		if !isLowerHex(zip.SHA256, sha256.Size*2) {
			return Version{}, refuse(ReasonMalformed, fmt.Sprintf("clients[%d].sha256 must be 64 lower-case hex characters", i))
		}
		if i > 0 && r.Clients[i-1].Name >= zip.Name {
			return Version{}, refuse(ReasonMalformed, "clients must be sorted by name with no name repeated")
		}
	}
	// Byte order does not put names that differ only in case next to each other, so they are compared as a set.
	lowered := make(map[string]bool, len(r.Clients))
	for i, zip := range r.Clients {
		key := strings.ToLower(zip.Name)
		if lowered[key] {
			return Version{}, refuse(ReasonMalformed, fmt.Sprintf("clients[%d].name differs from another only in case, "+
				"and the two collide on a case-insensitive file system", i))
		}
		lowered[key] = true
	}
	return version, nil
}

// windowsDevices are the names Windows treats as devices whatever extension follows them.
var windowsDevices = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true}

// isWindowsDevice reports whether a file name's stem (up to its first dot, in any case) is a Windows device name:
// CON, PRN, AUX, NUL, or COM or LPT with one digit.
func isWindowsDevice(name string) bool {
	stem, _, _ := strings.Cut(strings.ToLower(name), ".")
	if windowsDevices[stem] {
		return true
	}
	return len(stem) == 4 && (strings.HasPrefix(stem, "com") || strings.HasPrefix(stem, "lpt")) &&
		stem[3] >= '0' && stem[3] <= '9'
}

// isZipName accepts a plain file name ending in .zip: letters, digits, dot, dash and underscore, not starting with a
// dot or a dash and not a Windows device name, so it can never be a path, an option, a hidden file or a device.
func isZipName(name string) bool {
	if len(name) <= len(".zip") || !strings.HasSuffix(name, ".zip") {
		return false
	}
	return isPlainName(name)
}

// isPlainName accepts a plain file name of at most maxZipName characters: letters, digits, dot, dash and underscore, not
// starting with a dot or a dash and not a Windows device name, so it can never be a path, an option, a hidden file or a
// device.
func isPlainName(name string) bool {
	if name == "" || len(name) > maxZipName {
		return false
	}
	if isWindowsDevice(name) {
		return false
	}
	if name[0] == '.' || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// checkChannel refuses a release whose channel is not the one its version implies.
func checkChannel(r Release, version Version) error {
	if want := version.Channel(); r.Channel != want {
		return refuse(ReasonChannelMismatch, fmt.Sprintf("version %s is a %s release, the file says %s", r.Version, want,
			r.Channel))
	}
	return nil
}

// EncodeRelease returns the canonical bytes of a release, after the same checks ParseRelease makes. Parsing the result
// gives r back.
func EncodeRelease(r Release) ([]byte, error) {
	version, err := validateRelease(r)
	if err != nil {
		return nil, err
	}
	if err := checkChannel(r, version); err != nil {
		return nil, err
	}
	data, err := protocol.CanonicalJSON(r)
	if err != nil {
		return nil, fmt.Errorf("encode release: %w", err)
	}
	return data, nil
}

// PrepareRelease completes a draft for signing by pub's key: it fills an empty type, key id and channel, and sorts the
// clients by name. A field the draft does fill must already agree, so a draft can never be signed as something its
// author did not write.
func PrepareRelease(draft Release, pub ed25519.PublicKey) (Release, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Release{}, errors.New("prepare release: no release public key")
	}
	r := draft
	r.Clients = append([]ClientZip(nil), draft.Clients...)
	sort.Slice(r.Clients, func(i, j int) bool { return r.Clients[i].Name < r.Clients[j].Name })
	if r.Type == "" {
		r.Type = TypeRelease
	}
	id := KeyID(pub)
	if r.KeyID == "" {
		r.KeyID = id
	} else if !sameKeyID(r.KeyID, id) {
		return Release{}, errors.New("prepare release: the draft's key_id is not the signing key's")
	}
	if r.Channel == "" {
		version, err := ParseVersion(r.Version)
		if err != nil {
			return Release{}, refuse(ReasonMalformed, err.Error())
		}
		r.Channel = version.Channel()
	}
	if _, err := EncodeRelease(r); err != nil {
		return Release{}, err
	}
	return r, nil
}

// SignRelease returns the canonical bytes of r and the release key's detached signature over them. r.KeyID must name
// priv's public key.
func SignRelease(priv ed25519.PrivateKey, r Release) (data, sig []byte, err error) {
	pub, err := PublicOf(priv)
	if err != nil {
		return nil, nil, err
	}
	if !sameKeyID(r.KeyID, KeyID(pub)) {
		return nil, nil, errors.New("sign release: key_id does not name the signing key")
	}
	data, err = EncodeRelease(r)
	if err != nil {
		return nil, nil, err
	}
	return data, ed25519.Sign(priv, data), nil
}

// CheckClientZip checks a downloaded client zip against the release: name must be listed and sum must be its SHA-256.
// The digests are compared in constant time.
func CheckClientZip(r Release, name string, sum [sha256.Size]byte) error {
	for _, zip := range r.Clients {
		if zip.Name != name {
			continue
		}
		want, err := hex.DecodeString(zip.SHA256)
		if err != nil || len(want) != sha256.Size {
			return refuse(ReasonMalformed, "the listed sha256 is not 32 hex bytes")
		}
		if subtle.ConstantTimeCompare(want, sum[:]) != 1 {
			return refuse(ReasonZipDigestMismatch, name)
		}
		return nil
	}
	return refuse(ReasonZipNotListed, name)
}
