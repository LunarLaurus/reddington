package gate

import "golang.org/x/arch/x86/x86asm"

// Wrong16 says where 16-bit code has what the target has not: a weight at the offset of each instruction that is not in
// the common order of the two, less for one that differs in its registers only, and some at the instruction before which
// the target has one more. A search tries its rewrites on the statements whose lines these offsets come from.
func Wrong16(cand []byte, candCovered []bool, target []byte, targetCovered []bool) map[int]float64 {
	a := decode(cand, candCovered, nil, 16)
	b := decode(target, targetCovered, nil, 16)
	at := make([]int, 0, len(a))
	for pos := 0; len(at) < len(a); {
		in, err := x86asm.Decode(cand[pos:], 16)
		if err != nil || in.Len < 1 {
			break
		}
		at = append(at, pos)
		pos += in.Len
	}
	out := map[int]float64{}
	n, m := len(at), len(b)
	if n == 0 || n*m > maxAlignCells {
		return out
	}
	// table[i][j] is the LCS length of a[i:] and b[j:].
	table := make([][]int, n+1)
	for i := range table {
		table[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i].token == b[j].token {
				table[i][j] = table[i+1][j+1] + 1
			} else {
				table[i][j] = max(table[i+1][j], table[i][j+1])
			}
		}
	}
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i].token == b[j].token:
			if local, eval := registerRow(a[i].regs, b[j].regs); local+eval > 0 {
				out[at[i]]++
			}
			i, j = i+1, j+1
		case table[i+1][j] >= table[i][j+1]:
			out[at[i]] += 4
			i++
		default:
			out[at[i]] += 2
			j++
		}
	}
	for ; i < n; i++ {
		out[at[i]] += 4
	}
	if j < m {
		out[at[n-1]] += 2
	}
	return out
}
