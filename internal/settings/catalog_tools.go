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

	// ExportAuthorName is the author and committer name of a release commit.
	ExportAuthorName = define(Spec{Key: "export.author_name", Command: "export", Flag: "author-name", Env: "REDDINGTON_EXPORT_AUTHOR_NAME",
		Help: "author and committer name of the release commit (required to publish)"})
	// ExportAuthorEmail is the author and committer email of a release commit.
	ExportAuthorEmail = define(Spec{Key: "export.author_email", Command: "export", Flag: "author-email", Env: "REDDINGTON_EXPORT_AUTHOR_EMAIL",
		Help: "author and committer email of the release commit, a no-reply address (required to publish)"})
	// ExportRules is the rules directory.
	ExportRules = define(Spec{Key: "export.rules", Command: "export", Flag: "rules", Env: "REDDINGTON_EXPORT_RULES",
		Default: "release/github", Help: "the rules directory"})
	// ExportPrivate is the private patterns file.
	ExportPrivate = define(Spec{Key: "export.private", Command: "export", Flag: "private", Env: "REDDINGTON_EXPORT_PRIVATE_PATTERNS",
		EnvAliases: []string{"EXPORT_PRIVATE_PATTERNS"}, DefaultDoc: "<home>/.claude/private-patterns.txt",
		Help: "the private patterns file, or none"})
	// ExportGuard is the private-text guard script.
	ExportGuard = define(Spec{Key: "export.guard", Command: "export", Flag: "guard", Env: "REDDINGTON_EXPORT_GUARD",
		EnvAliases: []string{"PRIVATE_GUARD"}, DefaultDoc: "<home>/.claude/hooks/private-guard.py",
		Help: "the private-text guard script run on the release commit before the push"})
	// ExportRepo is the git repository to export from.
	ExportRepo = define(Spec{Key: "export.repo", Command: "export", Flag: "repo", Env: "REDDINGTON_EXPORT_REPO", Default: ".",
		Help: "the git repository to export from"})
	// ExportTarget is the shared repository a release is pushed to.
	ExportTarget = define(Spec{Key: "export.target", Command: "export", Flag: "target", Env: "REDDINGTON_EXPORT_TARGET",
		Help: "the git URL or path of the shared repository"})
	// ExportRef is the tag or commit to export.
	ExportRef = define(Spec{Key: "export.ref", Command: "export", Flag: "ref", FlagOnly: "a per-run argument", Help: "the tag or commit to export"})
	// ExportOut is the export directory.
	ExportOut = define(Spec{Key: "export.out", Command: "export", Flag: "out", FlagOnly: "a per-run argument", Help: "an empty directory for the export"})
	// ExportFrom is the export directory to publish.
	ExportFrom = define(Spec{Key: "export.from", Command: "export", Flag: "from", FlagOnly: "a per-run argument", Help: "the export directory to publish"})
	// ExportTag is the release tag.
	ExportTag = define(Spec{Key: "export.tag", Command: "export", Flag: "tag", FlagOnly: "a per-run argument", Help: "the release tag vMAJOR.MINOR.PATCH"})
)
