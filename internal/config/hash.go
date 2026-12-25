package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/pelletier/go-toml/v2"
)

// HashVersion is the version of the config hash defined in this file. Version 2 hashes the identity fields only (see
// identityBytes). Version 1, the hash of the whole config, is retired: only old ledger rows still carry it, and a row
// that records no version is a version 1 row.
const HashVersion = 2

// identityProject is the part of [project] that names the work.
type identityProject struct {
	ID   string `toml:"id"`
	Repo string `toml:"repo"`
}

// identityROM is the ROM pin of a ROM project. The name is a label and is not hashed.
type identityROM struct {
	SHA256 []string `toml:"sha256"`
}

// identityTarget is the executable pin of a target project. The name is a label and is not hashed.
type identityTarget struct {
	Kind   string   `toml:"kind"`
	SHA256 []string `toml:"sha256"`
}

// identityToolchain is the toolset: which compiler, its exact bytes and the other build inputs. Where and how the
// tools run (mode, runner, compiler_dir) is left out.
type identityToolchain struct {
	CompilerID        string   `toml:"compiler_id"`
	CompilerDirSHA256 string   `toml:"compiler_dir_sha256"`
	ExtraAssets       []string `toml:"extra_assets"`
}

// identityBuild is how results are made and judged.
type identityBuild struct {
	Command       string `toml:"command"`
	VerifyCommand string `toml:"verify_command"`
	MatchGate     string `toml:"match_gate"`
}

// identityWork is what job keys and shards are computed from. The generators and the pinned lists are left out.
type identityWork struct {
	ShardCount int    `toml:"shard_count"`
	Salt       string `toml:"salt"`
}

// identity is the document that is hashed. Its fields are the "yes" rows of the hash v2 field table; a field of
// Config that is not here cannot change the hash. The version is part of the bytes, so a v2 hash can never equal the
// hash of the same bytes under another version.
type identity struct {
	HashVersion int               `toml:"hash_version"`
	Project     identityProject   `toml:"project"`
	ROM         *identityROM      `toml:"rom,omitempty"`
	Target      *identityTarget   `toml:"target,omitempty"`
	Toolchain   identityToolchain `toml:"toolchain"`
	Build       identityBuild     `toml:"build"`
	Work        identityWork      `toml:"work"`
}

// nonNil returns a copy of s that is never nil, so an absent list and an empty one serialise alike.
func nonNil(s []string) []string {
	return append([]string{}, s...)
}

// identityOf copies the identity fields out of a Config.
func identityOf(c *Config) identity {
	id := identity{
		HashVersion: HashVersion,
		Project:     identityProject{ID: c.Project.ID, Repo: c.Project.Repo},
		Toolchain: identityToolchain{
			CompilerID:        c.Toolchain.CompilerID,
			CompilerDirSHA256: c.Toolchain.CompilerDirSHA256,
			ExtraAssets:       nonNil(c.Toolchain.ExtraAssets),
		},
		Build: identityBuild{Command: c.Build.Command, VerifyCommand: c.Build.VerifyCommand, MatchGate: c.Build.MatchGate},
		Work:  identityWork{ShardCount: c.Work.ShardCount, Salt: c.Work.Salt},
	}
	if c.Target != nil {
		id.Target = &identityTarget{Kind: c.Target.Kind, SHA256: nonNil(c.Target.Hashes)}
	} else {
		id.ROM = &identityROM{SHA256: nonNil(c.ROM.Hashes)}
	}
	return id
}

// canonicalBytes serialises the identity fields of a Config through a struct, in declaration order, so that input key
// order, comments and whitespace cannot affect the result. These are exactly the bytes that configHash hashes.
func canonicalBytes(c *Config) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("config: cannot canonicalise nil config")
	}
	b, err := toml.Marshal(identityOf(c))
	if err != nil {
		return nil, fmt.Errorf("config: marshal canonical toml: %w", err)
	}
	return b, nil
}

// configHash is the lowercase hex SHA-256 of the canonical TOML bytes (hash version 2).
func configHash(c *Config) (string, error) {
	b, err := canonicalBytes(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
