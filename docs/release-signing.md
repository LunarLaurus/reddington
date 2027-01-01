# Release signing

This is the security core of the planned auto-update: the signed release file, the root-signed statements that change,
revoke and unblock release keys, and the checks a client makes before it trusts either. It is built as the library
`internal/releasesign` and the command `reddington-release`.

`reddington --update` installs new releases of the `reddington` binary from the signed list of those binaries
([Command line](CLI.md#updating)). That list is the one signed file CI makes
([below](#the-reddington-binary-release)). Nothing else of the auto-update is built. No release file of client zips and
server image is signed by CI or installed by a client, nothing rolls a release back, and the coordinator does not
advertise one or publish a block list. See [Not built](#not-built).

## Keys

| Key | Signs | Held | Built into the client |
|---|---|---|---|
| Release key | Release files | By the signing step, never by the project's own CI | Yes, the first one. Later ones arrive by root-signed key change |
| Root key | Key changes, revocations and unblocks | Offline, by the maintainer, used by hand and rarely | Yes, as a constant |

Both are Ed25519 keys (Go standard library). The server's own key, which signs the coordinator's manifest, is a third,
separate key.

A key file holds one line. A public key file is the standard padded base64 of the 32 key bytes (44 characters). A
private key file is the fixed prefix `reddington-private-key-v1:` followed by the standard padded base64 of the 32-byte
seed. Every command that wants a public key refuses a file with that prefix, and every command that wants a private
key requires it, so the two files cannot be swapped: a private key can never be signed into a public key change.
`reddington-release keygen` writes both files owner-only and never prints the private key. On Linux and macOS the files
have mode 600. On Windows, where a new file otherwise inherits its folder's ACL, each gets a DACL that is protected from
inheritance and allows the current user alone, set in the call that creates the file and read back after writing. A
file that is not owner-only is removed and keygen fails. On Windows the folder must be on an NTFS volume. `sign` and
`root-sign` do not check a key file's permissions, so keep a private key file owner-only wherever it is copied.

A public key must be the canonical encoding of a curve point whose order is not a divisor of 8. A key file, a key
change and the trusted state all refuse anything else. The Go standard library checks neither, and with a small-order
key such as the identity point, a signature made without any private key verifies. Every honest key passes.

A key is named by its **key id**: the lower-case hex SHA-256 of the 32 public key bytes, 64 characters.

## The release file

One JSON object with exactly these fields:

| Field | Value |
|---|---|
| `type` | `reddington-release-v1` |
| `version` | `MAJOR.MINOR.PATCH`, decimal, no leading zeros, no `v` prefix and no suffix (`0.73.0`) |
| `channel` | `stable` or `pre-release`, and it must be the one the version implies |
| `sequence` | An integer from 1 to 2^53-1 that rises with every release, on both channels |
| `key_id` | The key id of the release key that signs the file |
| `clients` | 1 to 64 objects, each `name` (a plain file name ending in `.zip`, whose stem is not a Windows device name such as `CON`, `NUL` or `LPT1`) and `sha256` (64 lower-case hex), sorted by `name`, names unique even ignoring case |
| `server_image` | The server container image digest, `sha256:` and 64 lower-case hex |

**Channel.** A patch release (PATCH above 0) is a pre-release; a minor or major release (PATCH 0) is stable. Every client
gets stable releases. Only a client opted into pre-releases gets pre-releases. A file whose `channel` is not the one its
version implies is refused.

Reddington's tags are `vMAJOR.MINOR.PATCH`; the file holds the same three numbers without the `v`, as `VERSION` does.
Suffixed versions such as `0.73.0-rc.1` are refused: no tag has used one, and a second spelling of one version could slip
past a block list.

### Canonical bytes

The signature covers the file's bytes, and a file is accepted only in its one canonical form:

- UTF-8 JSON, one object, nothing before or after it (no byte order mark, no trailing newline).
- No white space outside strings.
- Object keys sorted by byte value at every level.
- Integers in plain decimal: no sign, no leading zero, no fraction, no exponent.
- Every string is plain printable ASCII with no escapes. The field rules above allow nothing else.
- No field other than those listed, and no field twice.

This is the encoding of `protocol.CanonicalJSON` (see [Protocol](protocol.md)). A parser decodes the file, re-encodes
it, and refuses it unless the two byte strings are equal. That one rule refuses unknown fields, repeated keys, field
names in another case, other spellings of a number or string, white space and trailing data.

Sample (the key id and digests are examples):

```json
{"channel":"stable","clients":[{"name":"reddington-v0.75.0-linux-amd64.zip","sha256":"1d3f5a7c9e2b4d6f8a0c2e4b6d8f0a1c3e5b7d9f2a4c6e8b0d1f3a5c7e9b2d4f"},{"name":"reddington-v0.75.0-windows-amd64.zip","sha256":"9b2e6f0d4c8a1e3b5d7f9a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b1d3f5a7c9e2b"}],"key_id":"b7d3b2be48ec970bde7472f583ff9a072d2b03fa467cc1cadc0b0371dfb01423","sequence":12,"server_image":"sha256:4f1c0e2b9a7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170f6e5d4c","type":"reddington-release-v1","version":"0.75.0"}
```

### The signature file

The detached signature is a separate file, by convention the release file's name plus `.sig`: one line of standard
padded base64 of the 64 Ed25519 signature bytes, over the release file's exact bytes.

```text
V/4R82Qz8e+pb6Fmw37Zb0alBrZ22T2sZ23cDuFgPCLCo6mMVrhLcbZ7fGAoDaJTYuZNHj5BVdiRL2Um7I4iCQ==
```

## Root-signed statements

The root key signs three kinds of statement, each its own canonical JSON object with a detached signature, encoded by the
same rules as the release file. Only the fields of its type are present.

| `type` | Fields | Effect |
|---|---|---|
| `reddington-key-change-v1` | `key` (base64 public key), `sequence` | The new key becomes the current release key. The old key is no longer current |
| `reddington-revoke-v1` | `key_id`, `sequence` | The key is revoked for good. Revoking the current key leaves no current key until a key change |
| `reddington-unblock-v1` | `key_id` or `version` (exactly one), `sequence` | That entry is removed from the client's block list |

`sequence` counts root-signed statements, across all three types, from 1 with no number skipped. A client applies a
statement only when its sequence is exactly one above the last one it applied. A higher one is refused as
`sequence-gap` and changes nothing: the client must first apply the missing statements, in order. So a feed that drops
or reorders a statement cannot make a client skip a revocation. It can only hold every later statement back, which is
visible. A statement refused for its content (a key change to a revoked key or to the root key) does not use up its
number, so a corrected statement is signed with the same number.

The same rule binds the signer. If a published statement skips a number, every client refuses it as `sequence-gap`, and
every statement after it, until the missing number is signed and published. To cure it, sign the missing sequence. When
there is nothing else to say at that number, sign an unblock of an entry that is not blocked (for example a version that
was never released): it changes nothing but takes the number, so the statements after it apply.

```json
{"key_id":"b7d3b2be48ec970bde7472f583ff9a072d2b03fa467cc1cadc0b0371dfb01423","sequence":1,"type":"reddington-revoke-v1"}
```

Each document carries its own `type`, and the parsers check it, so a signature over one kind of document is never
accepted as another (domain separation), even if a key were misused.

## What a client trusts

The library keeps no state of its own. The caller holds a `State` and passes it in; the functions return a new `State` and
never change the one they are given.

| Field | Meaning |
|---|---|
| `RootKey` | The built-in root public key |
| `RootSequence` | The sequence of the last root-signed statement applied |
| `ReleaseKey` | The current release key (empty after it is revoked) |
| `Revoked` | Every revoked key id |
| `Blocked` | Every block list entry seen and not cleared by a root-signed unblock |
| `Installed` | The version running now |
| `ReleaseSequence` | The sequence of the installed release |
| `PreReleases` | The opt-in to pre-releases |

The functions:

- `Verify(state, blocks, release, signature)` decides whether the release may be installed. `blocks` is the block list from
  the coordinator's manifest, which the caller verifies with the project's pinned server key first. It is pure: no clock,
  file or network.
- `RecordInstall(state, release)` records an accepted release once it runs. A release that is accepted but fails to
  install leaves the state as it was, so it can be retried.
- `ObserveBlockList(state, blocks)` adds the coordinator's entries to `Blocked`. It only ever adds.
- `ApplyStatement(state, statement, signature)` verifies a root-signed statement and applies it.
- `CheckClientZip(release, name, sha256)` checks a downloaded zip against the release file, comparing digests in constant
  time.

## Refusals

Every refusal is a typed `*Refusal` whose `Reason` works with `errors.Is`. `Verify` runs its checks in this order and
reports the first that fails:

| Order | Reason | Refused when | Threat it stops |
|---|---|---|---|
| 1 | `invalid-state` | The trusted state has no 32-byte root key, a release key equal to the root key, or a malformed entry | A client that would otherwise guess; it fails closed |
| 2 | `invalid-block-list` | A block list entry is not a version or a key id | A malformed entry being skipped, which would unblock it |
| 3 | `malformed` | The file is not one valid release in canonical form | Parser confusion, and two byte forms of one release |
| 4 | `key-revoked` | `key_id` names a revoked key | A stolen release key that was revoked |
| 5 | `key-blocked` | `key_id` is on the block list | A key the watcher flagged before a revocation is signed |
| 6 | `key-not-current` | `key_id` is not the current release key, or there is none | A replaced key still in an attacker's hands |
| 7 | `bad-signature` | The signature does not verify with the current release key | A forged or altered file, a fake client zip list |
| 8 | `channel-mismatch` | `channel` is not the one the version implies | A patch release pushed to every client as stable |
| 9 | `channel-not-opted-in` | A pre-release reaches a client that did not opt in | Untested builds reaching every volunteer |
| 10 | `version-blocked` | The version is on the block list | A release made outside the pipeline with a valid key |
| 11 | `sequence-not-higher` | `sequence` is at or below the installed release's | Replaying an old signed release (a rollback attack) |
| 12 | `version-not-newer` | The version is at or below the installed one | A downgrade to an old, vulnerable client |

`ApplyStatement` and `CheckClientZip` refuse with these, checked in this order:

| Function | Reason | Refused when | Threat it stops |
|---|---|---|---|
| `ApplyStatement` | `invalid-state` | As for `Verify` | A client that would otherwise guess |
| `ApplyStatement` | `malformed` | The bytes are not one valid statement in canonical form, or hold a field its type does not use | Parser confusion, and a release file passed off as a statement |
| `ApplyStatement` | `bad-signature` | The signature does not verify with the root key | Anyone but the root key holder changing, revoking or unblocking keys |
| `ApplyStatement` | `sequence-not-higher` | `sequence` is at or below the last one applied | Replaying an old key change to bring back a replaced key |
| `ApplyStatement` | `sequence-gap` | `sequence` is more than one above the last one applied (retryable once the missing ones are applied) | A feed that drops or reorders a revocation so the client never applies it |
| `ApplyStatement` | `key-is-root` | A key change names the root key | The offline root key being put to daily release signing |
| `ApplyStatement` | `key-revoked` | A key change names a revoked key | A revoked key coming back into use |
| `CheckClientZip` | `zip-not-listed` | The zip's name is not in the release file | An extra download the release never named |
| `CheckClientZip` | `zip-digest-mismatch` | The zip's SHA-256 is not the listed one | A swapped or corrupted zip on the release page |

These reasons are the refusals. The signing side (`sign` and `root-sign`, and `PrepareRelease`, `SignRelease` and the key
file parsers in the library) returns plain errors for operator mistakes such as a missing field or a malformed key file.

## The block list

The coordinator's watcher puts a version or a key on the block list in its signed manifest when it finds a release the
pipeline did not make. A coordinator can add an entry but cannot clear one: `ObserveBlockList` only adds, so a manifest
that drops an entry leaves it blocked. Only a root-signed unblock clears it.

To clear an entry, first remove it from the coordinator's list, then sign the unblock. While the coordinator still lists
it, `Verify` refuses it and the next `ObserveBlockList` adds it back. A key change does not clear a block: a blocked key
or version needs its own unblock.

## The command

```sh
reddington-release keygen --private-key release.key --public-key release.pub
reddington-release sign --key release.key --draft draft.json --out release.json
reddington-release verify --file release.json --root-key root.pub --release-key release.pub --installed 0.74.0 \
    --zip reddington-v0.75.0-linux-amd64.zip
reddington-release root-sign --root-key root.key --type revoke --sequence 1 --key-id <key id> --out revoke.json
reddington-release verify --file revoke.json --root-key root.pub
```

- `keygen` writes two new owner-only files and prints the public key and its key id. It never replaces a file.
- `sign` reads a draft (the release fields in any order and layout; at least `version`, `sequence`, `clients` and
  `server_image`; no other field), fills in `type`,
  `key_id` and `channel`, sorts the clients, and writes the canonical release file and its `.sig`. A draft field that is
  filled in must agree.
- `verify` checks a release file or a statement against the state the flags give (installed `0.0.0` and sequences 0 by
  default), and checks any `--zip` against the release file. It prints `accepted` only after every check, the zips
  included, has passed. It is not a full client check: it takes no revoked keys and no block list, it checks only the
  zips named with `--zip`, and it does not check the server image. Do not use it as a pipeline gate on its own.
- `root-sign` writes a key change (`--new-key`), a revocation (`--key-id`) or an unblock (`--key-id` or `--version`) and
  its `.sig`.

Every output file is new and owner-only (mode 600, or the owner-only DACL on Windows); a refusal exits 1 and names the reason. The flags are listed in
[Settings](settings.md).

## The reddington binary release

A release of the mirror also carries the one `reddington` binary (see [Command line](CLI.md)) for contributors and the
projects' own CI:
Windows amd64, Linux amd64 and macOS arm64. They are listed in a second kind of signed file, because a client release lists
zips and a server image and a tools release lists neither. It has its own `type`, `reddington-tools-release-v1`, so a
signature over one is never taken for the other, and the same release key signs it:

| Field | Value |
|---|---|
| `type` | `reddington-tools-release-v1` |
| `version` | `MAJOR.MINOR.PATCH`, as for a client release |
| `key_id` | The key id of the release key that signs the file |
| `files` | 1 to 16 objects, each `name` (a plain file name: letters, digits, dot, dash and underscore, not starting with a dot or a dash, not a Windows device name) and `sha256` (64 lower-case hex), sorted by `name`, names unique even ignoring case |

The bytes are canonical in the same way (see [Canonical bytes](#canonical-bytes)), and the detached `.sig` holds one line of
base64. There is no channel, sequence or installed version: a project names the release it pins, so nothing rolls forward or
back by this file. The root key is not needed: a state with the release key alone is valid for `VerifyTools` (a client release
still needs the root key in its state). `VerifyTools` refuses, in this order, an invalid state, a file that is not one valid tools release in
canonical form, a revoked key, a blocked key, a key that is not the current release key, a bad signature and a blocked
version; `CheckToolsFile` refuses a file that is not listed (`file-not-listed`) or whose SHA-256 is not the listed one
(`file-digest-mismatch`).

`.gitea/workflows/mirror-sync.yml` builds the binaries when it publishes a tag (and, in a dry run, only builds them):
`go build -trimpath -buildvcs=false
-ldflags "-s -w -buildid= -X main.version=X.Y.Z"` with `CGO_ENABLED=0`, twice, failing if a byte differs, so the
same sources and Go toolchain give the same bytes (the runner uses the Go version of `go.mod`; another toolchain gives other
bytes, so the signed list is the one to trust, not a local rebuild). It then signs `reddington-vX.Y.Z-release.json` with the key of the
secret `RELEASE_SIGNING_KEY` (a private key file's one line; it is written to an owner-only temporary file for that step and
deleted at its end) and puts on a GitHub Release of the mirror, through `scripts/toolsrelease`:

```text
reddington-vX.Y.Z-linux-amd64          reddington-vX.Y.Z-linux-amd64.sha256
reddington-vX.Y.Z-darwin-arm64         reddington-vX.Y.Z-darwin-arm64.sha256
reddington-vX.Y.Z-windows-amd64.exe    reddington-vX.Y.Z-windows-amd64.exe.sha256
reddington-vX.Y.Z-signatures.zip       reddington-vX.Y.Z-signatures.zip.sha256
reddington-vX.Y.Z-release.json         reddington-vX.Y.Z-release.json.sig
```

`signatures.zip` holds the committed [signature stores](../signatures/README.md) and is listed in the signed file like a
binary. Check it the same way (`--binary reddington-vX.Y.Z-signatures.zip`) and unpack it in the folder of the binary, so
that `identify` and `survey` find `signatures/` beside it. `--update` replaces the binary only; download the zip of a new
release to have its stores.

The release is created as a draft, every file is uploaded, and only then is it published, so a failed run leaves no half
release. A tag that is already published with these files is left alone, and one with other files is refused: a published
release is never changed.

### Verifying a reddington download

**The release public key** is committed in this repository as `release/release-key.pub` (one line, the standard base64 of the
32 key bytes), and so is on the mirror at the same path in every release. Pin it by copying that file into your repository, or
by fetching it from the mirror at the same commit you pin your build from, and check it against its key id:

```text
lONXxW7IoE3fjgouPCSa/RR535n+Mm41RiOyt1hqwXE=
key_id 9e66290c8ba43acee7c6dacd00633d64f31fd8992dc6198edf3eea49fef419e5
```

(`reddington-release verify` prints the `key_id` of what it accepted.) A test keeps the file and this id the same. A key
change is announced by a root-signed statement and a new file here; until then, any release file whose `key_id` is another is
refused.

You need that public key and a `reddington-release` built from the same pinned source (`go build ./cmd/reddington-release`). The root key is not needed for a tools release; it joins with
the auto-update chain. Download the binary for your platform, the release file and its `.sig` from the release page, then:

```sh
reddington-release verify --file reddington-v1.0.0-release.json --release-key release.pub \
    --binary reddington-v1.0.0-linux-amd64
sha256sum -c reddington-v1.0.0-linux-amd64.sha256
```

The same command on a client release file or a root-signed statement still needs `--root-key`, and is refused without it.

`verify` prints `accepted: tools release 1.0.0, 4 files, key_id ...` and `file ok: <name>` for each `--binary`, and prints
nothing of the kind when anything fails (exit 1, with the reason). It checks the signature of the file against the release
key, and the file you give against the digest the signed list holds, so a binary swapped on the release page is refused. The
`.sha256` file is a convenience that agrees with the list; the signed list is what is trusted. `--zip` and the sequence flags
do not apply to a tools release.

## Not built

- The client side of a client release: checking for one, downloading it with the volunteer's forge token, the hand-over
  between the old and the new binary, rollback, and storing the trusted state. (`reddington --update` covers only the
  `reddington` binary release above, from GitHub.)
- The coordinator side: reading the newest signed release, advertising it, the watcher and the block list in the signed
  manifest.
- The signing step that holds the release key and signs the release file for the client zips CI already builds
  (`scripts/releasezips`), the export that attaches both to the GitHub release, and the server updater that deploys only
  an image digest a signed release covers. (The tools release above is signed and attached by the mirror job.)
