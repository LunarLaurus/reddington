package settings

// Settings of reddington-release, the release signing tool. Every one is a per-run argument: the tool reads and writes
// only the files it is named, and no environment variable or settings file can point it at another key.
var (
	// ReleaseKeygenPrivateKey is where keygen writes the new private key.
	ReleaseKeygenPrivateKey = define(Spec{Key: "release.keygen_private_key", Command: "reddington-release keygen",
		Flag: "private-key", FlagOnly: "a per-run argument: each key gets its own file",
		Help: "the new owner-only file (mode 600, or on Windows a protected DACL for your account alone) the Ed25519 private key seed is written to; an existing file is never replaced (required)"})
	// ReleaseKeygenPublicKey is where keygen writes the new public key.
	ReleaseKeygenPublicKey = define(Spec{Key: "release.keygen_public_key", Command: "reddington-release keygen",
		Flag: "public-key", FlagOnly: "a per-run argument: each key gets its own file",
		Help: "the new owner-only file the public key is written to, in base64; an existing file is never replaced (required)"})

	// ReleaseSignKey is the release key's private key file.
	ReleaseSignKey = define(Spec{Key: "release.sign_key", Command: "reddington-release sign", Flag: "key",
		FlagOnly: "a per-run argument", Help: "the release key's private key file, as keygen wrote it (required)"})
	// ReleaseSignDraft is the draft release file.
	ReleaseSignDraft = define(Spec{Key: "release.sign_draft", Command: "reddington-release sign", Flag: "draft",
		FlagOnly: "a per-run argument",
		Help:     "the draft release JSON: version, sequence, clients and server_image; type, key_id and channel are filled in (required)"})
	// ReleaseSignOut is where sign writes the release file.
	ReleaseSignOut = define(Spec{Key: "release.sign_out", Command: "reddington-release sign", Flag: "out",
		FlagOnly: "a per-run argument",
		Help:     "the new file the canonical release file is written to; the signature goes to the same name plus .sig (required)"})

	// ReleaseVerifyFile is the release file or root-signed statement to verify.
	ReleaseVerifyFile = define(Spec{Key: "release.verify_file", Command: "reddington-release verify", Flag: "file",
		FlagOnly: "a per-run argument", Help: "the release file or root-signed statement to verify (required)"})
	// ReleaseVerifySignature is its detached signature.
	ReleaseVerifySignature = define(Spec{Key: "release.verify_signature", Command: "reddington-release verify",
		Flag: "signature", FlagOnly: "a per-run argument", Help: "the detached signature file (default: --file plus .sig)"})
	// ReleaseVerifyRootKey is the root public key file.
	ReleaseVerifyRootKey = define(Spec{Key: "release.verify_root_key", Command: "reddington-release verify",
		Flag: "root-key", FlagOnly: "a per-run argument", Help: "the root public key file (required for a client release or a root-signed statement; a tools release needs only --release-key)"})
	// ReleaseVerifyReleaseKey is the current release public key file.
	ReleaseVerifyReleaseKey = define(Spec{Key: "release.verify_release_key", Command: "reddington-release verify",
		Flag: "release-key", FlagOnly: "a per-run argument",
		Help: "the current release public key file (required for a release file)"})
	// ReleaseVerifyInstalled is the version the check treats as installed.
	ReleaseVerifyInstalled = define(Spec{Key: "release.verify_installed", Command: "reddington-release verify",
		Flag: "installed", FlagOnly: "a per-run argument", Default: "0.0.0",
		Help: "the version to treat as installed; the release must be above it"})
	// ReleaseVerifyReleaseSequence is the release sequence the check treats as last accepted.
	ReleaseVerifyReleaseSequence = define(Spec{Key: "release.verify_release_sequence", Command: "reddington-release verify",
		Flag: "release-sequence", Kind: KindInt, FlagOnly: "a per-run argument", Default: "0",
		Help: "the release sequence to treat as last accepted; the release must be above it"})
	// ReleaseVerifyRootSequence is the root sequence the check treats as last applied.
	ReleaseVerifyRootSequence = define(Spec{Key: "release.verify_root_sequence", Command: "reddington-release verify",
		Flag: "root-sequence", Kind: KindInt, FlagOnly: "a per-run argument", Default: "0",
		Help: "the root sequence to treat as last applied; a statement must be exactly one above it"})
	// ReleaseVerifyPreReleases opts the check into the pre-release channel.
	ReleaseVerifyPreReleases = define(Spec{Key: "release.verify_pre_releases", Command: "reddington-release verify",
		Flag: "pre-releases", Kind: KindBool, FlagOnly: "a per-run argument",
		Help: "verify as a client opted into pre-releases"})
	// ReleaseVerifyZip names client zips to check against the release file.
	ReleaseVerifyZip = define(Spec{Key: "release.verify_zip", Command: "reddington-release verify", Flag: "zip",
		Kind: KindList, FlagOnly: "a per-run argument",
		Help: "a client zip to check against the release file by name and SHA-256 (repeatable)"})
	// ReleaseVerifyBinary names files to check against a tools release file.
	ReleaseVerifyBinary = define(Spec{Key: "release.verify_binary", Command: "reddington-release verify", Flag: "binary",
		Kind: KindList, FlagOnly: "a per-run argument",
		Help: "a file to check against a tools release file by name and SHA-256 (repeatable)"})

	// ReleaseRootSignKey is the root key's private key file.
	ReleaseRootSignKey = define(Spec{Key: "release.root_sign_key", Command: "reddington-release root-sign",
		Flag: "root-key", FlagOnly: "a per-run argument", Help: "the root key's private key file (required)"})
	// ReleaseRootSignType is the statement type.
	ReleaseRootSignType = define(Spec{Key: "release.root_sign_type", Command: "reddington-release root-sign",
		Flag: "type", FlagOnly: "a per-run argument", Help: "key-change, revoke or unblock (required)"})
	// ReleaseRootSignSequence is the statement's sequence number.
	ReleaseRootSignSequence = define(Spec{Key: "release.root_sign_sequence", Command: "reddington-release root-sign",
		Flag: "sequence", Kind: KindInt, FlagOnly: "a per-run argument",
		Help: "the statement's sequence number, exactly one above the last root-signed statement's (required)"})
	// ReleaseRootSignNewKey is the new release public key file for a key change.
	ReleaseRootSignNewKey = define(Spec{Key: "release.root_sign_new_key", Command: "reddington-release root-sign",
		Flag: "new-key", FlagOnly: "a per-run argument", Help: "key-change: the new release public key file"})
	// ReleaseRootSignKeyID names the key revoked or unblocked.
	ReleaseRootSignKeyID = define(Spec{Key: "release.root_sign_key_id", Command: "reddington-release root-sign",
		Flag: "key-id", FlagOnly: "a per-run argument", Help: "revoke or unblock: the key id of the release key"})
	// ReleaseRootSignVersion names the version unblocked.
	ReleaseRootSignVersion = define(Spec{Key: "release.root_sign_version", Command: "reddington-release root-sign",
		Flag: "version", FlagOnly: "a per-run argument", Help: "unblock: the version to unblock"})
	// ReleaseRootSignOut is where root-sign writes the statement.
	ReleaseRootSignOut = define(Spec{Key: "release.root_sign_out", Command: "reddington-release root-sign", Flag: "out",
		FlagOnly: "a per-run argument",
		Help:     "the new file the statement is written to; the signature goes to the same name plus .sig (required)"})
)
