package settings

import (
	"fmt"
	"strings"
)

// referenceIntro is the fixed text at the top of the reference document.
const referenceIntro = `# Settings reference

This file is generated from the setting declarations in internal/settings. Do not edit it: change the declaration and run
go run ./scripts/settingsdoc > docs/settings.md. A test fails when the two differ.

## How a value is chosen

A setting is read from the first place that has it:

1. the command-line flag,
2. the environment variable (an empty variable counts as unset),
3. a file layer, where the setting has a file key (the server's JSON config file, the client's local settings file),
4. the default.

Every environment variable starts with REDDINGTON_ and is upper case with underscores. Where a setting once had another
variable name, the older name still works and is listed as an alias; the REDDINGTON_ name wins when both are set.

A bad value stops the command with an error that names the setting and where the value came from. A secret setting is never
printed: not in --help, not in a log, not in an error.

A setting marked flag only has no variable or file key on purpose: it is a per-run argument, an explicit opt-in or a check
that must not be loosened from outside the command line. Setting its variable has no effect.

## Credentials are not settings

A token or key is never the value of a setting. A setting names where a credential lives, and the code that needs it reads it
there:

- The PR token comes from the file named by --pr-token-file (mode 600), else the environment variable named by
  --pr-token-env, else, only with --pr-use-keyring, from the OS keyring. The token never appears in a setting dump, --help,
  a log, an error, a PR body or a result.
- The landing bot's forge token comes from the mode 600 file named by --token-file, else the environment variable named by
  --token-env. It reaches only the forge and git, through the environment, and never a project tool, a command line, a log, a
  pull request or the ledger. The verifier's seed for refusals comes from the mode 600 file named by --verifier-seed-file.
- The submission key comes from --submission-key, REDDINGTON_SUBMISSION_KEY or a mode 600 --submission-key-file, the
  contributor key from --contributor-key-file (or the default key file), and the verifier seed from
  REDDINGTON_VERIFIER_SEED. The OS keyring is read only with --use-keyring. reddington-worker keygen --seed-file FILE
  makes a new seed file and prints its public key.
  Those variables hold the key itself, as they always did, and are marked secret below.

Mode 600 means owner-only. A credential file that another account can read is refused. On Linux and macOS that is any
group or other permission bit. On Windows, where a new file inherits its folder's ACL, it is a DACL that is not protected
or that allows anyone but you; the refusal names the icacls command that fixes it.

## Variable families

Two families of variables are not single settings:

| Variable | Meaning |
|---|---|
| REDDINGTON_COMPILER_<PROFILE> | the program that runs one compiler profile, the profile name in upper case with every other character an underscore (msc-7.0 is REDDINGTON_COMPILER_MSC_7_0) |
| REDDINGTON_ASSET_<NAME> | the token an asset manifest names with token_env; a manifest may name only this family, so no setting uses it |

## Container entrypoint variables

The worker image's entrypoint scripts read a few variables of their own and turn them into flags. They are not settings of a
command, and the commands ignore them: REDDINGTON_PROJECT_REPO, REDDINGTON_LOOP_SLEEP,
REDDINGTON_FUNCTION_BATCH, REDDINGTON_NICE, REDDINGTON_ASSET_MANIFEST, REDDINGTON_COMPILER_ASSET, REDDINGTON_COMPILER_SUBDIR
and REDDINGTON_SUBMISSION_KEY_FILE (a Docker secret the entrypoint reads into REDDINGTON_SUBMISSION_KEY). The server image sets
REDDINGTON_CONFIG for its entrypoint, which passes it as --config; the server itself reads REDDINGTON_SERVER_CONFIG. Where a
setting has the same name as one of these (REDDINGTON_PROJECT_ID, REDDINGTON_CONTRIBUTOR_ID, REDDINGTON_GENERATOR,
REDDINGTON_CONTRIBUTOR_KEY_FILE, REDDINGTON_SUBMISSION_KEY), it keeps the meaning the entrypoint gives it.

## Plain http

Reddington requires https for a server URL. --allow-http (REDDINGTON_ALLOW_HTTP) accepts an http server.url when its host is a
loopback, private (RFC 1918, RFC 4193) or link-local IP address, localhost or a name of one label (a compose service name).
Traffic to such a server is not encrypted. Manifests, leases and results stay Ed25519-signed, so what they say cannot be
changed on the way, but anyone on the network can read them. project.repo always requires https.
`

// Markdown renders the reference document of every declared setting.
func Markdown() string {
	var b strings.Builder
	b.WriteString(referenceIntro)
	command := ""
	for _, sp := range Catalog() {
		if sp.Command != command {
			command = sp.Command
			fmt.Fprintf(&b, "\n## %s\n\n", heading(command))
			b.WriteString("| Setting | Flag | Variable | Default | Type | Description |\n|---|---|---|---|---|---|\n")
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", sp.Key, flagCell(sp), envCell(sp), defaultCell(sp), typeCell(sp), helpCell(sp))
	}
	return b.String()
}

func heading(command string) string {
	if command == "shared" {
		return "Settings several commands share"
	}
	return command
}

func flagCell(sp Spec) string {
	if sp.Flag == "" {
		return "none"
	}
	return "--" + sp.Flag
}

func envCell(sp Spec) string {
	if sp.FlagOnly != "" {
		return "flag only: " + sp.FlagOnly
	}
	if sp.Env == "" {
		return "none"
	}
	cell := sp.Env
	for _, alias := range sp.EnvAliases {
		cell += " (alias " + alias + ")"
	}
	if sp.FileKey != "" {
		cell += "; file key " + sp.FileKey
	}
	return cell
}

func defaultCell(sp Spec) string {
	switch {
	case sp.Secret:
		return "none (secret)"
	case sp.Default != "":
		return sp.Default
	case sp.DefaultDoc != "":
		return sp.DefaultDoc
	}
	return "empty"
}

func typeCell(sp Spec) string {
	if sp.Secret {
		return sp.Kind.String() + ", secret"
	}
	return sp.Kind.String()
}

func helpCell(sp Spec) string { return strings.ReplaceAll(sp.Help, "|", "/") }
