package x86fixture

import (
	"bytes"
	"fmt"
)

// COFFMember is one object of a synthetic COFF library.
type COFFMember struct {
	// Name is the member's name. A name of 15 characters or more goes in the long-name table.
	Name string
	// Data is the object.
	Data []byte
}

// COFFLibrary builds an ar archive the way Microsoft's LIB writes one: the signature, an empty first linker member, a
// long-name table when a name needs it, and the members, each padded to an even length.
func COFFLibrary(members ...COFFMember) []byte {
	var buf bytes.Buffer
	buf.WriteString("!<arch>\n")
	header := func(name string, size int) {
		fmt.Fprintf(&buf, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "", "", "100666", size)
	}
	pad := func(n int) {
		if n&1 == 1 {
			buf.WriteByte('\n')
		}
	}
	header("/", 4)
	buf.Write([]byte{0, 0, 0, 0})
	var long bytes.Buffer
	names := make([]string, len(members))
	for i, m := range members {
		names[i] = m.Name + "/"
		if len(m.Name) >= 16 {
			names[i] = fmt.Sprintf("/%d", long.Len())
			long.WriteString(m.Name + "\x00")
		}
	}
	if long.Len() > 0 {
		header("//", long.Len())
		buf.Write(long.Bytes())
		pad(long.Len())
	}
	for i, m := range members {
		header(names[i], len(m.Data))
		buf.Write(m.Data)
		pad(len(m.Data))
	}
	return buf.Bytes()
}
