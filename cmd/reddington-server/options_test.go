package main

import (
	"path/filepath"
	"testing"
	"time"

	"reddington/internal/server"
	"reddington/internal/settings"
)

func envOf(pairs ...string) settings.Lookup {
	m := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return func(name string) string { return m[name] }
}

func writeConfig(t *testing.T, cfg server.Config) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.json")
	if err := server.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResolveRunPrecedence(t *testing.T) {
	path := writeConfig(t, server.Config{ListenAddress: "127.0.0.1:7100", LeaseTTLSeconds: 120})
	opts, err := resolveRun([]string{"--config", path}, envOf(), server.LoadConfig)
	if err != nil || opts.Config.ListenAddress != "127.0.0.1:7100" || opts.Config.LeaseTTLSeconds != 120 {
		t.Fatalf("the file must apply when nothing else is given: %+v, %v", opts.Config, err)
	}
	opts, err = resolveRun([]string{"--config", path}, envOf("REDDINGTON_LISTEN_ADDRESS", "0.0.0.0:7200"), server.LoadConfig)
	if err != nil || opts.Config.ListenAddress != "0.0.0.0:7200" || opts.Config.LeaseTTLSeconds != 120 {
		t.Fatalf("the environment must beat the file: %+v, %v", opts.Config, err)
	}
	opts, err = resolveRun([]string{"--config", path, "--listen", "0.0.0.0:7300"},
		envOf("REDDINGTON_LISTEN_ADDRESS", "0.0.0.0:7200"), server.LoadConfig)
	if err != nil || opts.Config.ListenAddress != "0.0.0.0:7300" {
		t.Fatalf("the flag must beat the environment: %+v, %v", opts.Config, err)
	}
}

func TestResolveRunReadsTheConfigPathFromTheEnvironmentAndKeepsDefaults(t *testing.T) {
	path := writeConfig(t, server.DefaultConfig())
	opts, err := resolveRun(nil, envOf("REDDINGTON_SERVER_CONFIG", path), server.LoadConfig)
	if err != nil || opts.ConfigPath != path {
		t.Fatalf("config path %q, %v", opts.ConfigPath, err)
	}
	if opts.Config.ReservedPorts != "" || opts.Config.ConnectTTLSeconds != 0 || opts.ShutdownTimeout != 10*time.Second ||
		opts.Config.ReadHeaderTimeout != 5*time.Second || opts.AdminTimeout != 10*time.Second {
		t.Fatalf("a default must not be written into the config: %+v", opts)
	}
}

func TestResolveRunNamesABadSetting(t *testing.T) {
	path := writeConfig(t, server.DefaultConfig())
	_, err := resolveRun([]string{"--config", path}, envOf("REDDINGTON_LEASE_TTL_SECONDS", "soon"), server.LoadConfig)
	if err == nil {
		t.Fatal("a bad number must fail")
	}
}

func TestResolveRunAppliesLimitsAndPorts(t *testing.T) {
	path := writeConfig(t, server.DefaultConfig())
	opts, err := resolveRun([]string{"--config", path, "--reserved-ports", "none", "--max-pending-per-ip", "9"}, envOf(), server.LoadConfig)
	if err != nil || opts.Config.ReservedPorts != "none" || opts.Config.MaxPendingPerIP != 9 {
		t.Fatalf("%+v, %v", opts.Config, err)
	}
}
