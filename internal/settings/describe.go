package settings

import (
	"errors"
	"flag"
)

// ErrDescribe is what Parse returns while Describe runs a command: the command ends where it would end on a bad
// argument, so it declares its flags and does nothing else.
var ErrDescribe = errors.New("settings: describing the flags, not parsing them")

// describing, when set, takes the flag set of the next command instead of parsing it. It is used on one goroutine, to
// print help before a command runs.
var describing *flag.FlagSet

// describeOn is true while Describe runs.
var describeOn bool

// Describe runs a command up to the point where it reads its flags and returns the flag set it declared, or nil when it
// read none. run must be the command itself: it gets ErrDescribe from Parse and must return on it, as on any parse error.
func Describe(run func()) *flag.FlagSet {
	describing, describeOn = nil, true
	defer func() { describeOn = false }()
	run()
	return describing
}

// Capture records fs and reports true while Describe runs. A command that calls fs.Parse itself returns when it does.
func Capture(fs *flag.FlagSet) bool {
	if !describeOn {
		return false
	}
	describing = fs
	return true
}
