package shard

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"sort"
)

// keyVersion is the domain tag for both job and candidate keys. A change to
// the hash layout must bump it so old keys can never be read as new ones.
const keyVersion = "v1"

// writeField prefixes a variable-length byte string with its eight-byte
// big-endian length. The prefix makes concatenated fields unambiguous and
// keeps hashes stable across platforms and Go versions.
func writeField(h hash.Hash, b []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(b)))
	_, _ = h.Write(size[:])
	_, _ = h.Write(b)
}

func writeCount(h hash.Hash, n int) {
	var size [8]byte
	// Two's complement of the index is the encoding the pinned job keys use; n is a count, never negative.
	binary.BigEndian.PutUint64(size[:], uint64(int64(n))) //nolint:gosec // G115: a count or index, never negative
	_, _ = h.Write(size[:])
}

func writeString(h hash.Hash, s string) {
	writeField(h, []byte(s))
}

// JobKey derives the stable identity of one shard of one generated job.
// Layout: v1, projectID, configHash, generator, salt, shardIndex, each
// length-prefixed; the result is the lowercase hex SHA-256 digest.
func JobKey(projectID, configHash, generator, salt string, shardIndex int) string {
	h := sha256.New()
	writeString(h, keyVersion)
	writeString(h, projectID)
	writeString(h, configHash)
	writeString(h, generator)
	writeString(h, salt)
	writeCount(h, shardIndex)
	return hex.EncodeToString(h.Sum(nil))
}

// CandidateKey hashes a candidate's identity without transmitting file bodies.
// It mirrors the reference driver semantics: SHA-256 of the version tag v1,
// salt, function name, then the base and candidate file sets in that order.
// Each set is its count followed by sorted (path, contents) pairs. Paths sort
// by byte order; contents are length-prefixed, so no separator can be forged
// by a file path or body. The result is lowercase hex.
func CandidateKey(salt, funcName string, base, candidate map[string][]byte) string {
	h := sha256.New()
	writeString(h, keyVersion)
	writeString(h, salt)
	writeString(h, funcName)
	writeFiles(h, "base", base)
	writeFiles(h, "candidate", candidate)
	return hex.EncodeToString(h.Sum(nil))
}

func writeFiles(h hash.Hash, tag string, files map[string][]byte) {
	writeString(h, tag)
	writeCount(h, len(files))
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		writeString(h, path)
		writeField(h, files[path])
	}
}
