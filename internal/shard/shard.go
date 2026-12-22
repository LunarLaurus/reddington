// Package shard defines deterministic work partition and compact result rows.
// Every client regenerates the same ordered candidate list and keeps positions
// where pos % shardCount == shardIndex; no central work-unit database exists.
package shard

import "fmt"

// ShardIndexes returns the positions owned by one shard. It fails closed on
// invalid shard geometry rather than silently returning an empty partition.
func ShardIndexes(n, index, total int) ([]int, error) {
	if total <= 0 {
		return nil, fmt.Errorf("shard: total must be positive, got %d", total)
	}
	if index < 0 || index >= total {
		return nil, fmt.Errorf("shard: index %d outside [0,%d)", index, total)
	}
	if n < 0 {
		return nil, fmt.Errorf("shard: item count must be non-negative, got %d", n)
	}
	positions := make([]int, 0)
	for pos := 0; pos < n && pos >= 0; pos++ {
		if pos%total == index {
			positions = append(positions, pos)
		}
	}
	return positions, nil
}
