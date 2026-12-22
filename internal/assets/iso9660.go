package assets

import (
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"unicode/utf16"
)

// This file is a small reader for ISO 9660 CD images: the plain format plus the
// Joliet supplementary volume descriptor, which carries long mixed-case names.
// Rock Ridge is not read. The reader works on an io.ReaderAt and never loads the
// image: it reads the volume descriptors and one directory at a time, and file
// contents are streamed through io.SectionReader.
//
// The image is untrusted. Every extent is bounds-checked against the image
// size, every directory is visited at most once (so a loop or a shared
// directory is an error), and every name is checked as a single path component.

const (
	// isoDescriptorSize is the size of one volume descriptor, and the logical
	// sector size that the descriptors start on. It is fixed by the format.
	isoDescriptorSize = 2048
	// isoFirstDescriptor is the sector of the first volume descriptor.
	isoFirstDescriptor = 16
	// isoMaxDescriptors bounds the scan for the terminator descriptor.
	isoMaxDescriptors = 64
	// isoMaxDirBytes caps the size of one directory read into memory.
	isoMaxDirBytes = 16 << 20
	// isoMaxDepth caps directory nesting. The format asks for 8; Joliet images
	// in the wild go deeper.
	isoMaxDepth = 64
	// isoMinRecord is the length of a directory record with an empty name.
	isoMinRecord = 33
)

// ISOImage is an opened ISO 9660 image.
type ISOImage struct {
	r         io.ReaderAt
	size      int64
	blockSize int64
	root      isoRecord
	joliet    bool
}

// ISOEntry is one file or directory in an image.
type ISOEntry struct {
	// Path is slash-separated with no leading slash. The ";1" version suffix
	// is removed, and so is the trailing dot of a plain ISO name with no
	// extension.
	Path string
	// Size is the file size in bytes; it is the directory size for a directory.
	Size  int64
	IsDir bool

	offset int64
}

// isoRecord is one parsed directory record.
type isoRecord struct {
	offset int64 // byte offset of the data
	size   int64
	isDir  bool
	name   []byte
}

// OpenISO reads the volume descriptors of an image of the given size. It
// prefers the Joliet tree when the image has one and falls back to the primary
// tree. It reads a few kilobytes, never the image.
func OpenISO(r io.ReaderAt, size int64) (*ISOImage, error) {
	if size < (isoFirstDescriptor+1)*isoDescriptorSize {
		return nil, fmt.Errorf("iso9660: image is %d bytes, too small to hold a volume descriptor", size)
	}
	im := &ISOImage{r: r, size: size}
	var primary, supplementary []byte
	for i := int64(0); i < isoMaxDescriptors; i++ {
		off := (isoFirstDescriptor + i) * isoDescriptorSize
		if off+isoDescriptorSize > size {
			return nil, fmt.Errorf("iso9660: no volume descriptor terminator before the end of the image")
		}
		buf := make([]byte, isoDescriptorSize)
		if err := im.readAt(buf, off); err != nil {
			return nil, fmt.Errorf("iso9660: read volume descriptor: %w", err)
		}
		if string(buf[1:6]) != "CD001" {
			return nil, fmt.Errorf("iso9660: sector %d has no CD001 signature, this is not an ISO 9660 image",
				isoFirstDescriptor+i)
		}
		switch buf[0] {
		case 1:
			if primary == nil {
				primary = buf
			}
		case 2:
			if supplementary == nil && isJolietEscape(buf[88:120]) {
				supplementary = buf
			}
		case 255:
			i = isoMaxDescriptors
		}
	}
	chosen := primary
	if supplementary != nil {
		chosen, im.joliet = supplementary, true
	}
	if chosen == nil {
		return nil, fmt.Errorf("iso9660: no primary volume descriptor")
	}
	bs := int64(binary.LittleEndian.Uint16(chosen[128:130]))
	if bs != int64(binary.BigEndian.Uint16(chosen[130:132])) || bs < 512 || bs&(bs-1) != 0 {
		return nil, fmt.Errorf("iso9660: bad logical block size %d", bs)
	}
	im.blockSize = bs
	root, err := im.parseRecord(chosen[156:190])
	if err != nil {
		return nil, fmt.Errorf("iso9660: root directory record: %w", err)
	}
	if !root.isDir {
		return nil, fmt.Errorf("iso9660: root record is not a directory")
	}
	im.root = root
	return im, nil
}

// Joliet reports whether the long-name (Joliet) tree is in use.
func (im *ISOImage) Joliet() bool { return im.joliet }

// Walk visits every entry under the root, directories before their contents,
// in directory order. fn may return fs.SkipDir for a directory to skip its
// contents; any other error stops the walk and is returned.
func (im *ISOImage) Walk(fn func(ISOEntry) error) error {
	visited := map[int64]bool{im.root.offset: true}
	return im.walkDir(im.root, "", 1, visited, fn)
}

// Entries lists the whole image. It is convenient for small images and tests;
// use Walk for large ones.
func (im *ISOImage) Entries() ([]ISOEntry, error) {
	var out []ISOEntry
	err := im.Walk(func(e ISOEntry) error {
		out = append(out, e)
		return nil
	})
	return out, err
}

// Open returns a streaming reader over a file's contents.
func (im *ISOImage) Open(e ISOEntry) (io.Reader, error) {
	if e.IsDir {
		return nil, fmt.Errorf("iso9660: %s is a directory", e.Path)
	}
	return io.NewSectionReader(im.r, e.offset, e.Size), nil
}

func (im *ISOImage) walkDir(dir isoRecord, prefix string, depth int, visited map[int64]bool, fn func(ISOEntry) error) error {
	if depth > isoMaxDepth {
		return fmt.Errorf("iso9660: directories nest deeper than %d levels at %q", isoMaxDepth, prefix)
	}
	recs, err := im.readDir(dir)
	if err != nil {
		return fmt.Errorf("iso9660: directory %q: %w", prefix, err)
	}
	seen := make(map[string]bool, len(recs))
	for _, rec := range recs {
		name, err := im.decodeName(rec.name, rec.isDir)
		if err != nil {
			return fmt.Errorf("iso9660: directory %q: %w", prefix, err)
		}
		if seen[name] {
			// A file stored in several versions: the first (highest) wins.
			continue
		}
		seen[name] = true
		path := name
		if prefix != "" {
			path = prefix + "/" + name
		}
		entry := ISOEntry{Path: path, Size: rec.size, IsDir: rec.isDir, offset: rec.offset}
		err = fn(entry)
		if err == fs.SkipDir {
			continue
		}
		if err != nil {
			return err
		}
		if !rec.isDir {
			continue
		}
		if visited[rec.offset] {
			return fmt.Errorf("iso9660: directory %q points back at a directory already read (loop or shared directory)", path)
		}
		visited[rec.offset] = true
		if err := im.walkDir(rec, path, depth+1, visited, fn); err != nil {
			return err
		}
	}
	return nil
}

// readDir reads one directory into memory and parses its records, skipping the
// "." and ".." entries.
func (im *ISOImage) readDir(dir isoRecord) ([]isoRecord, error) {
	if dir.size > isoMaxDirBytes {
		return nil, fmt.Errorf("directory is %d bytes, over the %d byte limit", dir.size, isoMaxDirBytes)
	}
	data := make([]byte, dir.size)
	if err := im.readAt(data, dir.offset); err != nil {
		return nil, err
	}
	var out []isoRecord
	pos := 0
	bs := int(im.blockSize)
	for pos < len(data) {
		length := int(data[pos])
		if length == 0 {
			// Records never straddle a block; zero means "next block".
			pos = (pos/bs + 1) * bs
			continue
		}
		if pos+length > len(data) {
			return nil, fmt.Errorf("record at byte %d runs past the end of the directory", pos)
		}
		rec, err := im.parseRecord(data[pos : pos+length])
		if err != nil {
			return nil, fmt.Errorf("record at byte %d: %w", pos, err)
		}
		pos += length
		if len(rec.name) == 1 && (rec.name[0] == 0 || rec.name[0] == 1) {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

// parseRecord decodes one directory record and bounds-checks its extent.
func (im *ISOImage) parseRecord(b []byte) (isoRecord, error) {
	if len(b) < isoMinRecord || int(b[0]) > len(b) || int(b[0]) < isoMinRecord {
		return isoRecord{}, fmt.Errorf("record is too short")
	}
	nameLen := int(b[32])
	if isoMinRecord+nameLen > int(b[0]) {
		return isoRecord{}, fmt.Errorf("name runs past the end of the record")
	}
	lba := binary.LittleEndian.Uint32(b[2:6])
	size := binary.LittleEndian.Uint32(b[10:14])
	if lba != binary.BigEndian.Uint32(b[6:10]) || size != binary.BigEndian.Uint32(b[14:18]) {
		return isoRecord{}, fmt.Errorf("little-endian and big-endian fields disagree")
	}
	flags := b[25]
	if flags&0x80 != 0 {
		return isoRecord{}, fmt.Errorf("multi-extent files are not supported")
	}
	if b[26] != 0 || b[27] != 0 {
		return isoRecord{}, fmt.Errorf("interleaved files are not supported")
	}
	rec := isoRecord{
		offset: (int64(lba) + int64(b[1])) * im.blockSize, // skip any extended attribute blocks
		size:   int64(size),
		isDir:  flags&0x02 != 0,
		name:   b[isoMinRecord : isoMinRecord+nameLen],
	}
	if rec.size > 0 && rec.offset+rec.size > im.size {
		return isoRecord{}, fmt.Errorf("data at byte %d, %d bytes long, runs past the end of the %d byte image",
			rec.offset, rec.size, im.size)
	}
	return rec, nil
}

// decodeName turns a record name into one safe path component.
func (im *ISOImage) decodeName(raw []byte, isDir bool) (string, error) {
	var name string
	if im.joliet {
		if len(raw)%2 != 0 {
			return "", fmt.Errorf("joliet name has an odd length")
		}
		units := make([]uint16, len(raw)/2)
		for i := range units {
			units[i] = binary.BigEndian.Uint16(raw[2*i:])
		}
		name = string(utf16.Decode(units))
	} else {
		name = string(raw)
	}
	if !isDir {
		if i := strings.LastIndexByte(name, ';'); i >= 0 && allDigits(name[i+1:]) {
			name = name[:i]
		}
		if !im.joliet && len(name) > 1 && strings.HasSuffix(name, ".") {
			name = name[:len(name)-1]
		}
	}
	if err := checkComponent(name); err != nil {
		return "", fmt.Errorf("name %q: %w", name, err)
	}
	return name, nil
}

// checkComponent rejects anything that is not one plain path component.
func checkComponent(s string) error {
	if s == "" || s == "." || s == ".." {
		return fmt.Errorf("not a usable file name")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ':' || r == 0xFFFD {
			return fmt.Errorf("contains a character that is not allowed in a name")
		}
	}
	return nil
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// isJolietEscape reports whether the escape-sequence field names a Joliet level.
func isJolietEscape(b []byte) bool {
	for i := 0; i+3 <= len(b); i++ {
		if b[i] == '%' && b[i+1] == '/' && (b[i+2] == '@' || b[i+2] == 'C' || b[i+2] == 'E') {
			return true
		}
	}
	return false
}

// readAt fills buf from off, treating a short read at the very end as success.
func (im *ISOImage) readAt(buf []byte, off int64) error {
	if len(buf) == 0 {
		return nil
	}
	if off < 0 || off+int64(len(buf)) > im.size {
		return fmt.Errorf("read of %d bytes at %d runs past the end of the %d byte image", len(buf), off, im.size)
	}
	n, err := im.r.ReadAt(buf, off)
	if n == len(buf) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}
