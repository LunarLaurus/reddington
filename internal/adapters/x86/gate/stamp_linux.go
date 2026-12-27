//go:build linux

package gate

import (
	"io/fs"
	"syscall"
	"time"
)

// stamp is what must stay the same for a file found clean to be taken as unchanged. The size and modification time can
// be set back by anyone who writes the file; on a local file system the inode's change time (ctime) and the device and
// inode numbers cannot, short of changing the clock, so a rewrite that restores the old size and time still gets a new
// stamp. A network or FUSE file system (CIFS, for one) may report a change time its client can set; a tree to be gated
// belongs on a local disk.
type stamp struct {
	size         int64
	modified     int64
	inodeChanged int64 // nanoseconds since 1970
	device       uint64
	inode        uint64
}

// fileStamp returns the stamp of a file, and false when the system did not give the fields it needs.
func fileStamp(info fs.FileInfo) (stamp, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return stamp{}, false
	}
	return stamp{
		size:     info.Size(),
		modified: info.ModTime().UnixNano(),
		// The fields are int32 on 32-bit systems and Dev is uint32 on some, so the conversions are needed there.
		inodeChanged: time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)).UnixNano(), //nolint:unconvert // see above
		device:       uint64(st.Dev),                                                //nolint:unconvert // see above
		inode:        st.Ino,
	}, true
}
