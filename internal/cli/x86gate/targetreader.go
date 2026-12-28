package x86gate

import (
	"errors"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/pe"
)

// readerOf opens a target program of either kind and returns the function that reads its bytes at an address: a virtual
// address for a 32-bit Windows program (PE), segment<<16 | offset for a 16-bit one (NE). A file that is neither is
// reported with the PE reader's error, which names the 32-bit form the tool was built for.
func readerOf(data []byte) (census.Reader, error) {
	img, err := pe.Parse(data)
	if err == nil {
		return img.ReadAt, nil
	}
	if nimg, nerr := ne.Parse(data); nerr == nil {
		return nimg.ReadAt, nil
	} else if !errors.Is(nerr, ne.ErrNotNE) {
		return nil, nerr
	}
	return nil, err
}
