package x86gate

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/libmatch"
)

// readCheckTable reads the address and name columns of a table to check a result against; lines that start with # are
// comments. A kind filter keeps only the rows whose kind column equals it, and needs that column.
func readCheckTable(path, kind string) ([]libmatch.TableRow, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a table the operator names
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r := csv.NewReader(f)
	r.Comment = '#'
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: no rows", path)
	}
	col := map[string]int{}
	for i, c := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(c))] = i
	}
	ai, aok := col["address"]
	ni, nok := col["name"]
	if !aok || !nok {
		return nil, fmt.Errorf("%s: no address and name columns in %v", path, rows[0])
	}
	ki, kok := col["kind"]
	if kind != "" && !kok {
		return nil, fmt.Errorf("%s: --check-kind %s, but the table has no kind column", path, kind)
	}
	var out []libmatch.TableRow
	for _, row := range rows[1:] {
		if max(ai, ni) >= len(row) || (kind != "" && ki >= len(row)) {
			return nil, errors.New(path + ": a row is too short")
		}
		if kind != "" && strings.TrimSpace(row[ki]) != kind {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(row[ai])), "0x"), 16, 32)
		if err != nil {
			return nil, fmt.Errorf("%s: address %q: %w", path, row[ai], err)
		}
		out = append(out, libmatch.TableRow{Address: uint32(v), Name: row[ni]}) //nolint:gosec // G115: ParseUint limited to 32 bits
	}
	return out, nil
}

// reportCheck prints the verdict of a check: OK or DIFFERENT first, then a line for each found row the table lacks or names
// otherwise, then the counts. It returns the exit code: 0 when OK, 1 when DIFFERENT.
func reportCheck(stdout io.Writer, c libmatch.Check, tablePath string) int {
	verdict := "OK"
	if !c.OK() {
		verdict = "DIFFERENT"
	}
	_, _ = fmt.Fprintln(stdout, verdict)
	if c.Found == 0 {
		_, _ = fmt.Fprintln(stdout, "nothing was compared: libmatch found no function")
	}
	for _, d := range c.Differences {
		if len(d.Names) == 0 {
			_, _ = fmt.Fprintf(stdout, "0x%08x %s: not in %s\n", d.Row.Address, d.Row.Name, tablePath)
			continue
		}
		_, _ = fmt.Fprintf(stdout, "0x%08x %s: %s has %s there\n", d.Row.Address, d.Row.Name, tablePath, strings.Join(d.Names, ", "))
	}
	_, _ = fmt.Fprintf(stdout, "%d rows found, %d of them in the table, %d rows only the table has\n", c.Found,
		c.Found-len(c.Differences), c.OnlyInTable)
	if verdict == "OK" {
		return 0
	}
	return 1
}
