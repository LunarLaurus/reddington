package main

import (
	"fmt"
	"os"
)

// TunnelConfig returns the cloudflared ingress configuration for one project.
// Credentials are never embedded; cloudflared reads them from its own store.
func TunnelConfig(hostname, service string) string {
	return fmt.Sprintf(`tunnel: reddington
credentials-file: /etc/cloudflared/creds.json

ingress:
  - hostname: %s
    service: http://%s
  - service: http_status:404
`, hostname, service)
}

// WriteTunnelConfig writes the config idempotently: identical inputs yield
// byte-identical output.
func WriteTunnelConfig(path, hostname, service string) error {
	return os.WriteFile(path, []byte(TunnelConfig(hostname, service)), 0o644) //nolint:gosec // G306: the cloudflared container runs as another user and must be able to read this file; it holds no secret
}
