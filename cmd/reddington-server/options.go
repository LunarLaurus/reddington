package main

import (
	"flag"
	"strconv"
	"time"

	"reddington/internal/server"
	"reddington/internal/settings"
)

// runOptions is what a server run resolved: the config (with every setting that was given applied over the file) and the
// timeouts that are not part of the config file.
type runOptions struct {
	ConfigPath      string
	Config          *server.Config
	ShutdownTimeout time.Duration
	AdminTimeout    time.Duration
}

// configFileLayer serves the server config file as the lowest layer below the environment. The file is read on first use,
// from the config path the flag or the environment already named.
type configFileLayer struct {
	path *string
	load func(path string) (*server.Config, error)
	cfg  *server.Config
	err  error
	done bool
}

// read loads the file once.
func (l *configFileLayer) read() (*server.Config, error) {
	if !l.done {
		l.cfg, l.err = l.load(*l.path)
		l.done = true
	}
	return l.cfg, l.err
}

// get answers a setting's file key from the loaded file, or "" when the file cannot be read or does not hold it.
func (l *configFileLayer) get(key string) string {
	cfg, err := l.read()
	if err != nil {
		return ""
	}
	num := func(n int) string {
		if n > 0 {
			return strconv.Itoa(n)
		}
		return ""
	}
	switch key {
	case "listen_address":
		return cfg.ListenAddress
	case "reserved_ports":
		return cfg.ReservedPorts
	case "signing_key_path":
		return cfg.SigningKeyPath
	case "state_dir":
		return cfg.StateDir
	case "lease_ttl_seconds":
		return num(cfg.LeaseTTLSeconds)
	case "connect_ttl_seconds":
		return num(cfg.ConnectTTLSeconds)
	case "max_pending_per_ip":
		return num(cfg.MaxPendingPerIP)
	case "max_pending_total":
		return num(cfg.MaxPendingTotal)
	case "signature_window_seconds":
		return num(cfg.SignatureWindowSeconds)
	case "allow_http":
		if cfg.AllowHTTP {
			return "true"
		}
	}
	return ""
}

// serverValues are the resolved values of the settings that map onto the server config.
type serverValues struct {
	listen, signingKey, stateDir, reserved               string
	leaseTTL, connectTTL, perIP, pendingTotal, sigWindow int
	readHeader, shutdown                                 time.Duration
	allowHTTP                                            bool
}

// bindServerValues declares the config-backed settings on set, in the order the config path must be resolved first.
func bindServerValues(set *settings.Set, v *serverValues) {
	set.StringVar(&v.listen, settings.ServerListen)
	set.StringVar(&v.signingKey, settings.ServerSigningKey)
	set.StringVar(&v.stateDir, settings.ServerStateDir)
	set.StringVar(&v.reserved, settings.ServerReservedPorts)
	set.IntVar(&v.leaseTTL, settings.ServerLeaseTTL)
	set.IntVar(&v.connectTTL, settings.ServerConnectTTL)
	set.IntVar(&v.perIP, settings.ServerMaxPendingPerIP)
	set.IntVar(&v.pendingTotal, settings.ServerMaxPendingTotal)
	set.IntVar(&v.sigWindow, settings.ServerSignatureWindow)
	set.DurationVar(&v.readHeader, settings.ServerReadHeaderTimeout)
	set.DurationVar(&v.shutdown, settings.ServerShutdownTimeout)
	set.BoolVar(&v.allowHTTP, settings.ServerAllowHTTP)
}

// applyServerValues copies onto cfg every value a flag or the environment gave. A value that came from the file or from the
// default leaves the config as it was, so a saved file never gains a key nobody set.
func applyServerValues(cfg *server.Config, set *settings.Set, v serverValues) {
	given := func(spec settings.Spec) bool {
		src := set.Source(spec.Key)
		return src == "flag" || len(src) > 3 && src[:3] == "env"
	}
	if given(settings.ServerListen) {
		cfg.ListenAddress = v.listen
	}
	if given(settings.ServerSigningKey) {
		cfg.SigningKeyPath = v.signingKey
	}
	if given(settings.ServerStateDir) {
		cfg.StateDir = v.stateDir
	}
	if given(settings.ServerReservedPorts) {
		cfg.ReservedPorts = v.reserved
	}
	if given(settings.ServerLeaseTTL) {
		cfg.LeaseTTLSeconds = v.leaseTTL
	}
	if given(settings.ServerConnectTTL) {
		cfg.ConnectTTLSeconds = v.connectTTL
	}
	if given(settings.ServerMaxPendingPerIP) {
		cfg.MaxPendingPerIP = v.perIP
	}
	if given(settings.ServerMaxPendingTotal) {
		cfg.MaxPendingTotal = v.pendingTotal
	}
	if given(settings.ServerSignatureWindow) {
		cfg.SignatureWindowSeconds = v.sigWindow
	}
	if given(settings.ServerAllowHTTP) {
		cfg.AllowHTTP = v.allowHTTP
	}
	cfg.ReadHeaderTimeout = v.readHeader
}

// resolveRun parses the server's own arguments and returns the resolved run. load reads (or creates) the config file.
func resolveRun(args []string, env settings.Lookup, load func(string) (*server.Config, error)) (runOptions, error) {
	defaultPath, err := server.DefaultConfigPath()
	if err != nil {
		return runOptions{}, err
	}
	fs := flag.NewFlagSet("reddington-server", flag.ExitOnError)
	var opts runOptions
	var values serverValues
	layer := &configFileLayer{path: &opts.ConfigPath, load: load}
	set := settings.New(fs, env, settings.Layer{Name: "config file", Get: layer.get})
	set.StringVar(&opts.ConfigPath, settings.ServerConfig.WithDefault(defaultPath))
	bindServerValues(set, &values)
	set.DurationVar(&opts.AdminTimeout, settings.ServerAdminTimeout)
	if err := set.Parse(args); err != nil {
		return runOptions{}, err
	}
	cfg, err := layer.read()
	if err != nil {
		return runOptions{}, err
	}
	applyServerValues(cfg, set, values)
	opts.Config, opts.ShutdownTimeout = cfg, values.shutdown
	return opts, nil
}
