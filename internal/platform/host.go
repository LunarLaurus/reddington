package platform

import (
	"net"
	"strings"
)

// IsLoopbackHost reports whether host is the name "localhost" or a loopback IP address. It is the one check behind every
// place that allows plain http to the machine itself.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
