package settings

// Settings of the maintainer tools under scripts/. They are for whoever publishes or deploys a Reddington instance, so
// nothing about one deployment is built in.
var (
	// DeployHostname is the public hostname a tunnel config routes.
	DeployHostname = define(Spec{Key: "deploy.hostname", Command: "deploy", Flag: "hostname", Env: "REDDINGTON_TUNNEL_HOSTNAME",
		Help: "the public hostname the tunnel serves, for example coordinator.example.org (required)"})
	// DeployService is the upstream the tunnel forwards to.
	DeployService = define(Spec{Key: "deploy.service", Command: "deploy", Flag: "service", Env: "REDDINGTON_TUNNEL_SERVICE",
		Default: "reddington-server:7071", Help: "upstream service as host:port"})
	// DeployWriteConfig is the file the tunnel config is written to.
	DeployWriteConfig = define(Spec{Key: "deploy.write_config", Command: "deploy", Flag: "write-config", FlagOnly: "a per-run argument",
		Help: "path to write the tunnel config"})
)
