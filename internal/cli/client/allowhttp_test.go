package client

import "testing"

func TestServerURLOverPrivateHTTPNeedsTheOption(t *testing.T) {
	for _, raw := range []string{"http://172.16.0.5:7071", "http://coordinator:7071", "http://[fd00::5]:7071"} {
		if _, err := normalizeServerURL(raw); err == nil {
			t.Errorf("%s must be refused without the option", raw)
		}
		if _, err := normalizeServerURLWith(raw, true); err != nil {
			t.Errorf("%s must be accepted with the option: %v", raw, err)
		}
	}
	for _, raw := range []string{"http://8.8.8.8", "http://pah.example.com"} {
		if _, err := normalizeServerURLWith(raw, true); err == nil {
			t.Errorf("%s is a public host and always needs https", raw)
		}
	}
}

func TestAllowHTTPIsAFlagAndAVariable(t *testing.T) {
	opts, err := parseOptionsEnv([]string{"--allow-http"}, nil, func(string) string { return "" })
	if err != nil || !opts.AllowHTTP {
		t.Fatalf("%+v, %v", opts, err)
	}
	opts, err = parseOptionsEnv(nil, nil, func(name string) string {
		if name == "REDDINGTON_ALLOW_HTTP" {
			return "true"
		}
		return ""
	})
	if err != nil || !opts.AllowHTTP {
		t.Fatalf("%+v, %v", opts, err)
	}
}
