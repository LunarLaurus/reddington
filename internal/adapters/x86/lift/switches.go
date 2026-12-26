package lift

import "strings"

// Switches are the switch sets worth trying a near miss under: a function of a program need not be built with the sets its
// neighbours were. It is empty for a compiler nothing is known of.
func (d Dialect) Switches() []string {
	switch {
	case strings.HasPrefix(d.Name, "borland"):
		return []string{"-3 -ps -G", "-3 -ps", "-3 -ps -O2", "-3 -ps -G -O2", "-4 -ps -G", "-3 -ps -G -d"}
	case strings.HasPrefix(d.Name, "msc"):
		return []string{"/G3 /Ox", "/G3 /Od", "/G3 /Os /Oe", "/G3 /Ot /Oi /Oe", "/G3 /Ox /Gs"}
	case strings.HasPrefix(d.Name, "msvc"):
		return []string{"/O2", "/O1", "/O2 /Oy-", "/O1 /Oy-", "/Od"}
	}
	return nil
}
