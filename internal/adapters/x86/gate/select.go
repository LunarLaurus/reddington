package gate

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"

	"reddington/internal/adapters/x86/object"
)

// addressSpelledSymbol is a list entry's symbol that names the function by its address, as every generated list does.
var addressSpelledSymbol = regexp.MustCompile(`^fn_[0-9a-fA-F]{8}$`)

// withHeader records what fn's own header line says: where it stands among the headers of its source file, and how many bytes
// of the file's unnamed code the compiler's symbol holds behind it. Compile has already checked that the source lies inside
// the scratch tree, so reading it again here reads the same file. A source that cannot be read, or has no header for the
// address, leaves both unknown; a behind= that is not a plain number is an error.
func withHeader(fn Function) (Function, error) {
	src, err := os.ReadFile(fn.Source) //nolint:gosec // G304: the source path was checked to lie inside the scratch tree
	if err != nil {
		return fn, nil
	}
	if index, total, found := HeaderOrdinal(src, fn.Address); found {
		fn.Ordinal, fn.Total = index, total
	}
	behind, found, err := HeaderBehind(src, fn.Address)
	if err != nil {
		return fn, err
	}
	if found {
		fn.Behind = behind
	}
	return fn, nil
}

// Select finds the function fn describes in the object: its Symbol, else its Name, else the object's only function. A symbol spelled
// fn_XXXXXXXX that is not in the object also gives the object's only function (see addressSpelledSymbol).
func Select(obj *object.Object, fn Function) (object.Function, error) {
	symbol := fn.Symbol
	if symbol == "" {
		symbol = fn.Name
	}
	if m := cleanupSymbol.FindStringSubmatch(symbol); m != nil {
		parent, err := obj.Find(m[1])
		if err != nil {
			return object.Function{}, err
		}
		index, err := strconv.Atoi(m[2])
		if err != nil {
			return object.Function{}, fmt.Errorf("%w: %w", object.ErrNotFound, err)
		}
		return selectCleanup(obj, parent, index)
	}
	f, err := obj.Find(symbol)
	if errors.Is(err, object.ErrNotFound) && (fn.Symbol == "" || addressSpelledSymbol.MatchString(fn.Symbol)) {
		// No symbol was declared, or the symbol is spelled with the address (fn_XXXXXXXX) and the compiler gave the function another
		// name, as it does for a destructor or a constructor: a source file that defines exactly one function is that function.
		// Two or more, or none, stay refused; the error says how many there were.
		if all, lerr := obj.Functions(); lerr == nil && len(all) == 1 {
			return all[0], nil
		}
		if f, ok := onlyStartupOfSize(obj, fn); ok {
			return f, nil
		}
	}
	if errors.Is(err, object.ErrNotFound) && fn.Symbol == "" && fn.Ordinal > 0 && fn.Total > 1 {
		// A class member in a whole-file module has no declared symbol, and the compiler's own name for it is not one the list
		// can know. The file holds one header per function in address order, which is the order the compiler writes its
		// functions, so the function at the header's position is the one. Only when the counts agree: a file whose headers and
		// object disagree is never guessed at.
		all, lerr := obj.Functions()
		switch {
		case lerr != nil:
			return f, err
		case len(all) != fn.Total:
			return f, fmt.Errorf("the source has %d function headers but the object defines %d functions, so the function at "+
				"position %d cannot be picked by position", fn.Total, len(all), fn.Ordinal)
		}
		return all[fn.Ordinal-1], nil
	}
	return f, err
}

// onlyStartupOfSize is the start-up or exit function of a file that defines no other code, a file of static objects, when
// exactly one of them has the declared size: such a file always holds both, and the size tells them apart.
func onlyStartupOfSize(obj *object.Object, fn Function) (object.Function, bool) {
	if all, err := obj.Functions(); err != nil || len(all) != 0 || fn.Size <= 0 {
		return object.Function{}, false
	}
	startups, err := obj.Startups()
	if err != nil {
		return object.Function{}, false
	}
	var hit []object.Function
	for _, f := range startups {
		if len(f.Bytes) == fn.Size {
			hit = append(hit, f)
		}
	}
	if len(hit) != 1 {
		return object.Function{}, false
	}
	return hit[0], true
}

// resolveOpenSize gives an open function (a gap and no size) the size its source header declares. It refuses a source with no
// size=, with a bad one, or with one larger than the gap. A matched function keeps its listed size.
func resolveOpenSize(fn Function) (Function, error) {
	if fn.Size > 0 || fn.Gap == 0 {
		return fn, nil
	}
	if err := checkSourcePath(fn.Source); err != nil {
		return fn, err
	}
	if err := checkInsideTree(fn.Source); err != nil {
		return fn, err
	}
	src, err := os.ReadFile(fn.Source) //nolint:gosec // G304: the source path was checked to lie inside the scratch tree
	if err != nil {
		return fn, fmt.Errorf("read source: %w", err)
	}
	size, found, err := HeaderSize(src)
	if err != nil {
		return fn, &RefusedError{Token: "a source header the gate cannot accept: " + err.Error()}
	}
	if !found {
		return fn, &RefusedError{Token: "a source header with no size=: an open function declares its size there"}
	}
	if size > fn.Gap {
		return fn, &RefusedError{Token: fmt.Sprintf("a declared size of %d, larger than the gap of %d to the next function", size, fn.Gap)}
	}
	fn.Size = size
	return fn, nil
}
