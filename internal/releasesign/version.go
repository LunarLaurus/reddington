package releasesign

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Channel is the update channel a release is published on.
type Channel string

// The two channels. A client gets stable releases always and pre-releases only when it opts in.
const (
	ChannelStable     Channel = "stable"
	ChannelPreRelease Channel = "pre-release"
)

// maxVersionLength bounds a version string before it is parsed.
const maxVersionLength = 32

// Version is a release version, MAJOR.MINOR.PATCH. Reddington tags carry no pre-release or build suffix, so neither is
// accepted: one version has exactly one spelling, and a block list entry cannot be dodged by a second one.
type Version struct {
	Major, Minor, Patch uint32
}

// ParseVersion reads a version in its only accepted form: three decimal numbers joined by dots, with no leading zeros, no
// sign, no "v" prefix and no suffix. "0.72.0" is accepted; "v0.72.0", "0.72", "00.72.0" and "0.72.0-rc.1" are not.
func ParseVersion(s string) (Version, error) {
	if len(s) == 0 || len(s) > maxVersionLength {
		return Version{}, fmt.Errorf("version must be 1 to %d characters", maxVersionLength)
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", s)
	}
	var nums [3]uint32
	for i, part := range parts {
		n, err := parseComponent(part)
		if err != nil {
			return Version{}, fmt.Errorf("version %q: %w", s, err)
		}
		nums[i] = n
	}
	return Version{Major: nums[0], Minor: nums[1], Patch: nums[2]}, nil
}

// parseComponent reads one decimal component: digits only, no leading zero unless the number is zero.
func parseComponent(part string) (uint32, error) {
	if part == "" {
		return 0, errors.New("empty number")
	}
	for _, r := range part {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("%q is not a decimal number", part)
		}
	}
	if len(part) > 1 && part[0] == '0' {
		return 0, fmt.Errorf("%q has a leading zero", part)
	}
	n, err := strconv.ParseUint(part, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%q is out of range", part)
	}
	return uint32(n), nil
}

// String is the version's one accepted spelling.
func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// Compare returns -1, 0 or +1 as v is lower than, equal to or higher than o.
func (v Version) Compare(o Version) int {
	for _, pair := range [3][2]uint32{{v.Major, o.Major}, {v.Minor, o.Minor}, {v.Patch, o.Patch}} {
		switch {
		case pair[0] < pair[1]:
			return -1
		case pair[0] > pair[1]:
			return 1
		}
	}
	return 0
}

// Channel is the channel the version belongs on: a patch release (PATCH above zero) is a pre-release, and a minor or major
// release (PATCH zero) is stable.
func (v Version) Channel() Channel {
	if v.Patch != 0 {
		return ChannelPreRelease
	}
	return ChannelStable
}
