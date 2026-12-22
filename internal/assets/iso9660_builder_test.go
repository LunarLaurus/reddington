package assets

import (
	"encoding/binary"
	"unicode/utf16"
)

// A minimal ISO 9660 image writer for tests. It builds a primary tree from the
// short names and, when asked, a Joliet tree from the long names, both over the
// same file data. Nothing here comes from a real disc.

// isoNode is one directory or file of a synthetic image.
type isoNode struct {
	long     string // Joliet name
	short    string // primary name, without the ";1" version
	dir      bool
	data     []byte
	children []*isoNode

	// Hostile-image knobs.
	pointTo *isoNode // a directory record that points at another directory's extent
	flags   byte     // extra directory-record flags, for example 0x80 (multi-extent)
}

func isoDir(long, short string, kids ...*isoNode) *isoNode {
	return &isoNode{long: long, short: short, dir: true, children: kids}
}

func isoFile(long, short string, data []byte) *isoNode {
	return &isoNode{long: long, short: short, data: data}
}

const isoTestSector = 2048

// buildISO lays out the image. root is the unnamed root directory.
func buildISO(root *isoNode, withJoliet bool) []byte {
	trees := 1
	if withJoliet {
		trees = 2
	}
	// Flatten the directories, parents before children.
	var dirs []*isoNode
	parent := map[*isoNode]*isoNode{root: root}
	var collect func(n *isoNode)
	collect = func(n *isoNode) {
		dirs = append(dirs, n)
		for _, c := range n.children {
			if c.dir && c.pointTo == nil {
				parent[c] = n
				collect(c)
			}
		}
	}
	collect(root)

	// Sizes first: a directory's byte length depends only on its names.
	type key struct {
		n *isoNode
		t int
	}
	lba := map[key]uint32{}
	size := map[key]uint32{}
	next := uint32(19)
	// Each tree gets a little-endian and a big-endian path table sector, so the
	// image is also acceptable to strict readers such as libarchive.
	pathTable := map[int]uint32{}
	for t := 0; t < trees; t++ {
		pathTable[t] = next
		next += 2
	}
	for t := 0; t < trees; t++ {
		for _, d := range dirs {
			b := dirBytes(d, t, 0, 0, func(*isoNode) (uint32, uint32) { return 0, 0 })
			lba[key{d, t}], size[key{d, t}] = next, uint32(len(b))
			next += uint32(len(b) / isoTestSector)
		}
	}
	fileLBA := map[*isoNode]uint32{}
	var files []*isoNode
	var walk func(n *isoNode)
	walk = func(n *isoNode) {
		for _, c := range n.children {
			if c.dir {
				if c.pointTo == nil {
					walk(c)
				}
				continue
			}
			files = append(files, c)
			fileLBA[c] = next
			next += uint32((len(c.data) + isoTestSector - 1) / isoTestSector)
		}
	}
	walk(root)

	image := make([]byte, int(next)*isoTestSector)
	putDescriptor := func(sector int, kind byte, escape string, t int) {
		d := image[sector*isoTestSector : (sector+1)*isoTestSector]
		d[0] = kind
		copy(d[1:6], "CD001")
		d[6] = 1
		copy(d[88:], escape)
		binary.LittleEndian.PutUint32(d[80:], next)
		binary.BigEndian.PutUint32(d[84:], next)
		binary.LittleEndian.PutUint16(d[128:], isoTestSector)
		binary.BigEndian.PutUint16(d[130:], isoTestSector)
		copy(d[156:190], dirRecord([]byte{0}, lba[key{root, t}], size[key{root, t}], true, 0))
		binary.LittleEndian.PutUint16(d[120:], 1) // volume set size
		binary.BigEndian.PutUint16(d[122:], 1)
		binary.LittleEndian.PutUint16(d[124:], 1) // volume sequence number
		binary.BigEndian.PutUint16(d[126:], 1)
		binary.LittleEndian.PutUint32(d[132:], 10) // path table size
		binary.BigEndian.PutUint32(d[136:], 10)
		binary.LittleEndian.PutUint32(d[140:], pathTable[t])
		binary.BigEndian.PutUint32(d[148:], pathTable[t]+1)
		d[881] = 1 // file structure version
		// A path table with only the root entry.
		rootLBA := lba[key{root, t}]
		l := image[int(pathTable[t])*isoTestSector:]
		l[0] = 1
		binary.LittleEndian.PutUint32(l[2:], rootLBA)
		binary.LittleEndian.PutUint16(l[6:], 1)
		m := image[int(pathTable[t]+1)*isoTestSector:]
		m[0] = 1
		binary.BigEndian.PutUint32(m[2:], rootLBA)
		binary.BigEndian.PutUint16(m[6:], 1)
	}
	putDescriptor(16, 1, "", 0)
	term := 17
	if withJoliet {
		putDescriptor(17, 2, "%/E", 1)
		term = 18
	}
	image[term*isoTestSector] = 255
	copy(image[term*isoTestSector+1:], "CD001")
	image[term*isoTestSector+6] = 1

	for t := 0; t < trees; t++ {
		for _, d := range dirs {
			childInfo := func(c *isoNode) (uint32, uint32) {
				if c.dir {
					target := c
					if c.pointTo != nil {
						target = c.pointTo
					}
					return lba[key{target, t}], size[key{target, t}]
				}
				return fileLBA[c], uint32(len(c.data))
			}
			b := dirBytes(d, t, lba[key{d, t}], lba[key{parent[d], t}], childInfo)
			copy(image[int(lba[key{d, t}])*isoTestSector:], b)
		}
	}
	for _, f := range files {
		copy(image[int(fileLBA[f])*isoTestSector:], f.data)
	}
	return image
}

// dirBytes serialises one directory for tree t (0 primary, 1 Joliet). Records
// never straddle a sector; the rest of the sector is zero.
func dirBytes(d *isoNode, t int, self, up uint32, childInfo func(*isoNode) (uint32, uint32)) []byte {
	var recs [][]byte
	recs = append(recs, dirRecord([]byte{0}, self, 0, true, 0), dirRecord([]byte{1}, up, 0, true, 0))
	for _, c := range d.children {
		l, s := childInfo(c)
		recs = append(recs, dirRecord(recordName(c, t), l, s, c.dir, c.flags))
	}
	var out []byte
	for _, r := range recs {
		if len(out)%isoTestSector+len(r) > isoTestSector {
			out = append(out, make([]byte, isoTestSector-len(out)%isoTestSector)...)
		}
		out = append(out, r...)
	}
	if rem := len(out) % isoTestSector; rem != 0 || len(out) == 0 {
		out = append(out, make([]byte, isoTestSector-rem)...)
	}
	// The "." record carries the directory's own size.
	binary.LittleEndian.PutUint32(out[10:], uint32(len(out)))
	binary.BigEndian.PutUint32(out[14:], uint32(len(out)))
	return out
}

func recordName(n *isoNode, t int) []byte {
	if t == 1 {
		units := utf16.Encode([]rune(n.long))
		b := make([]byte, 2*len(units))
		for i, u := range units {
			binary.BigEndian.PutUint16(b[2*i:], u)
		}
		return b
	}
	if n.dir {
		return []byte(n.short)
	}
	return []byte(n.short + ";1")
}

// dirRecord builds one directory record with both-endian fields.
func dirRecord(name []byte, lba, size uint32, isDir bool, flags byte) []byte {
	length := 33 + len(name)
	if len(name)%2 == 0 {
		length++
	}
	b := make([]byte, length)
	b[0] = byte(length)
	binary.LittleEndian.PutUint32(b[2:], lba)
	binary.BigEndian.PutUint32(b[6:], lba)
	binary.LittleEndian.PutUint32(b[10:], size)
	binary.BigEndian.PutUint32(b[14:], size)
	b[25] = flags
	if isDir {
		b[25] |= 0x02
	}
	binary.LittleEndian.PutUint16(b[28:], 1)
	binary.BigEndian.PutUint16(b[30:], 1)
	b[32] = byte(len(name))
	copy(b[33:], name)
	return b
}
