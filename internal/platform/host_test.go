package platform

import "testing"

func TestIsLoopbackHost(t *testing.T) {
	for _, host := range []string{"localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3", "::1"} {
		if !IsLoopbackHost(host) {
			t.Errorf("%q is loopback", host)
		}
	}
	for _, host := range []string{"", "example.com", "172.16.0.1", "0.0.0.0", "localhost.example.com"} {
		if IsLoopbackHost(host) {
			t.Errorf("%q is not loopback", host)
		}
	}
}
