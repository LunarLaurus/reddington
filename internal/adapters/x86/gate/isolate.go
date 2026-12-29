package gate

import (
	"os"
	"path/filepath"
	"strings"
)

// Names inside one compile's scratch directory. The prefix is the one makeScratch gives the directory, so a scan of the
// tree skips them and no project file can be mistaken for them.
const (
	scratchPrefix = ".x86gate-"
	scratchObject = scratchPrefix + "out.obj"
	scratchTmp    = scratchPrefix + "tmp"
)

// isolation is where one compile works: the directory it runs in, the object it writes and the temporary directory it is
// pointed at, so that compiles running at once never share a file name.
type isolation struct {
	// workDir is the directory the compiler runs in. Empty means the gate's own current directory.
	workDir string
	// objPath is the host path the object is read from after the compile.
	objPath string
	// objArg is the path the compiler is given for the object: objPath, or its name inside workDir.
	objArg string
	// tmpEnv is TMP, TEMP and TMPDIR, naming this compile's temporary directory as the program sees it.
	tmpEnv []string
	// tmpDir is the value of TMP and TEMP: this compile's temporary directory as the program sees it.
	tmpDir string
	// tmpHost is the host path of the same directory, absolute.
	tmpHost string
}

// isolate prepares the scratch directory dir of one compile. Two compilers started in one directory use the same temporary
// file names (the recompiled Visual C++ fails with C1083 on 'D:\a00001gl'), so each compile gets its own temporary
// directory, named in TMP, TEMP and TMPDIR.
//
// A recompiled compiler sees only its current directory, as drive D:, and puts its temporary files there when it is not
// told otherwise. With perDir (the runner can set a working directory) such a compile runs inside dir, which holds a link
// to every top-level entry of the tree, so the relative source and include paths stay valid, and its temporary directory
// is D:\.x86gate-tmp. Where the links cannot be made, or the runner cannot set a directory, the compile runs in the tree
// as before and only its temporary directory is its own.
//
// mode is "native" or "wine"; wine is given the Windows form of a path.
func isolate(dir, mode string, recompiled, perDir bool) (isolation, error) {
	if recompiled && perDir && linkTree(".", dir) == nil {
		iso := isolation{workDir: dir, objPath: filepath.Join(dir, scratchObject), objArg: scratchObject}
		return withTmp(dir, iso, scratchTmp, drivePath(mode, scratchTmp))
	}
	iso := isolation{objPath: filepath.Join(dir, "out.obj"), objArg: filepath.Join(dir, "out.obj")}
	if recompiled {
		return withTmp(dir, iso, "tmp", drivePath(mode, filepath.ToSlash(filepath.Join(dir, "tmp"))))
	}
	abs, err := filepath.Abs(filepath.Join(dir, "tmp"))
	if err != nil {
		return isolation{}, err
	}
	if mode == "wine" {
		abs = WinePath(abs)
	}
	return withTmp(dir, iso, "tmp", abs)
}

// shortSource and shortObject are the 8.3 names a program that opens only such names is given. They are capitals because
// such a program writes its names that way, and a file system that keeps case would not find another spelling.
const (
	shortSource = "S.ASM"
	shortObject = "OUT.OBJ"
)

// isolateShort runs the program in dir beside a copy of src, so that every name it is given fits 8.3. The source takes no
// other file (see the family's CheckSource), so nothing else of the tree is needed there.
func isolateShort(dir, mode string, recompiled bool, src string) (isolation, string, error) {
	data, err := os.ReadFile(src) //nolint:gosec // G304: the source path was checked to lie inside the scratch tree
	if err != nil {
		return isolation{}, "", err
	}
	//nolint:gosec // G703: dir is the gate's own scratch directory and the name a constant
	if err := os.WriteFile(filepath.Join(dir, shortSource), data, 0o600); err != nil {
		return isolation{}, "", err
	}
	iso := isolation{workDir: dir, objPath: filepath.Join(dir, shortObject), objArg: shortObject}
	tmp := drivePath(mode, "tmp")
	if !recompiled {
		if tmp, err = filepath.Abs(filepath.Join(dir, "tmp")); err != nil {
			return isolation{}, "", err
		}
		if mode == "wine" {
			tmp = WinePath(tmp)
		}
	}
	iso, err = withTmp(dir, iso, "tmp", tmp)
	return iso, shortSource, err
}

// withTmp makes the temporary directory name inside dir and records value, the path the program sees for it, in TMP and
// TEMP. TMPDIR is read by the host's own tools (and wine), so it holds the host path of the same directory.
func withTmp(dir string, iso isolation, name, value string) (isolation, error) {
	host, err := filepath.Abs(filepath.Join(dir, name))
	if err != nil {
		return isolation{}, err
	}
	if err := os.MkdirAll(host, 0o700); err != nil {
		return isolation{}, err
	}
	iso.tmpEnv = []string{"TMP=" + value, "TEMP=" + value, "TMPDIR=" + host}
	iso.tmpDir = value
	iso.tmpHost = host
	return iso, nil
}

// drivePath writes rel (forward slashes), a path under the current directory, as a recompiled program sees it on its drive
// D:, with slashes natively and backslashes under wine.
func drivePath(mode, rel string) string {
	p := "D:/" + strings.TrimPrefix(rel, "/")
	if mode == "wine" {
		return strings.ReplaceAll(p, "/", `\`)
	}
	return p
}

// linkEntry makes link refer to target. It is a variable so that a test on a host without symbolic links can replace it.
var linkEntry = os.Symlink

// linkTree links every top-level entry of the tree at root into dir, except the gate's own scratch names and .git, in any
// case: on a file system that folds case a tree entry named .X86GATE-OUT.OBJ would be the compile's own object, and a tree
// entry is never to be read as compiler output. When one link fails it removes the ones it made, so the caller can fall
// back to the tree itself.
func linkTree(root, dir string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var made []string
	for _, e := range entries {
		if strings.HasPrefix(strings.ToLower(e.Name()), scratchPrefix) || strings.EqualFold(e.Name(), ".git") {
			continue
		}
		link := filepath.Join(dir, e.Name())
		target, err := filepath.Abs(filepath.Join(root, e.Name()))
		if err == nil {
			err = linkEntry(target, link)
		}
		if err != nil {
			for _, l := range made {
				_ = os.Remove(l)
			}
			return err
		}
		made = append(made, link)
	}
	return nil
}
