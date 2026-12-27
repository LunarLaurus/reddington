//go:build !linux

package gate

import "io/fs"

// stamp is what must stay the same for a file found clean to be taken as unchanged. On this system the file
// information carries no change time a writer cannot set back, so no stamp is made and every file is read on every
// scan (see fileStamp).
type stamp struct {
	inodeChanged int64 // nanoseconds since 1970
}

// fileStamp returns false: this system gives no field that a rewrite of the file is sure to change, so a file found
// clean is never remembered.
func fileStamp(fs.FileInfo) (stamp, bool) {
	return stamp{}, false
}
