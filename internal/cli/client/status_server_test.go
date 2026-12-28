package client

import (
	"net/http"
	"testing"
)

// The status page must not let a client hold a connection open by sending its
// request headers slowly (Slowloris), so the server needs a header deadline.
func TestStatusServerHasReadHeaderTimeout(t *testing.T) {
	srv := newStatusServer(http.NewServeMux())
	if srv.ReadHeaderTimeout <= 0 {
		t.Fatalf("ReadHeaderTimeout = %v, want a positive deadline", srv.ReadHeaderTimeout)
	}
}
