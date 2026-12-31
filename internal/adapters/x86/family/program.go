package family

import (
	"bytes"
	"strings"
)

// Program is one file that can run a profile's compiler: either the original compiler or an Anachron-R build of it (a
// native recompilation, named after the compiler with "-r", for example msc7-r.exe or bcc502-r.exe).
type Program struct {
	// Path is the program's path under the compiler directory, with forward slashes, for example "BIN/BCC32.EXE".
	Path string
	// Recompiled is what the program is taken to be when the file cannot be read to tell. A file that can be read is
	// identified by its hash (Known) or by Anachron-R's own markers (LooksRecompiled) instead.
	Recompiled bool
}

// KnownProgram is a compiler program the project has measured, recorded by the SHA-256 of the file.
type KnownProgram struct {
	// SHA256 is the file's hash in lower-case hex.
	SHA256 string
	// Family is the family package the program belongs to.
	Family string
	// Profile is the one profile the program is, or empty when the file is shared by several (the cl.exe of every
	// Visual C++ 6.0 build is the same; their code generators differ).
	Profile string
	// Recompiled is true for an Anachron-R build and false for the original compiler.
	Recompiled bool
	// Note says what was measured.
	Note string
}

// Known lists the compiler programs the project has measured. A program on this list is identified by its hash: the gate
// then knows which family and, where the file says, which profile it is, and whether it is a recompiled build. A program
// that is not on it is still run; whether it is recompiled is read from the file (LooksRecompiled).
var Known = []KnownProgram{
	{SHA256: "74c917af621ad5b80429d9e514fcac5fc8a38e18a1e2eaddb190303e4c732328", Family: "msc16", Profile: "msc-7.0",
		Recompiled: true, Note: "msc7.exe, the Windows x64 build of C 7.0 made by C7-R's CI (now Anachron-R), used for SIMANTW.EXE"},
	{SHA256: "4363ef014e69e724116b8445d86682983d787aeb038fd2d646466633ef805f62", Family: "borland", Profile: "",
		Note: "BCC32.EXE whose banner reads Borland C++ 4.5, used for WIDGET.EXE"},
	{SHA256: "d9220fdfaf355c81f26e7b03c5dc628ec72ff81c99dc38ed98b1ad4bdbbb309c", Family: "msvc", Profile: "",
		Note: "CL.EXE 12.00.8168 from the Visual Studio 6.0 disc; the Visual C++ 6.0 profiles share it"},
	{SHA256: "bf9f9c74f756fed96e13f7f9a4273495c7dde0a1fb968e3ef6d760ad6d73dfeb", Family: "msvc", Profile: "msvc-5.0-sp3",
		Note: "cl.exe 11.00.7022 of Visual C++ 5.0 SP3"},
	// The 4.x compilers stamp no object in a way that tells them apart, and 4.2 carries the same file names as 4.1, so
	// their drivers are told apart by hash.
	{SHA256: "f097e736bb04d38391c8b524945d58809ec4c42e97c056eca6f40bba2de910c3", Family: "msvc", Profile: "msvc-4.0",
		Note: "CL.EXE of Visual C++ 4.0"},
	{SHA256: "899f0f597f01d496a4bdfb8e0185a0a3ba68967d98079589e80de192fc035703", Family: "msvc", Profile: "msvc-4.1",
		Note: "CL.EXE 10.10.6038 of Visual C++ 4.1"},
	{SHA256: "c5bf7ad84482e8a54d5753fcbd3e648d8a1192f5ca8b8cf1f5d23b651750585f", Family: "msvc", Profile: "msvc-4.2",
		Note: "CL.EXE of Visual C++ 4.2"},
}

// LookupKnown returns the measured program whose hash is sha (lower-case hex).
func LookupKnown(sha string) (KnownProgram, bool) {
	for _, k := range Known {
		if k.SHA256 == sha {
			return k, true
		}
	}
	return KnownProgram{}, false
}

// recompiledMarkers are strings every Anachron-R program carries and no original compiler of the period can: the
// Unicorn emulator's entry point (each build runs what it could not lift through Unicorn) and the variables its runtime
// reads.
var recompiledMarkers = [][]byte{[]byte("uc_open"), []byte("MSC7_PROFILE"), []byte("MSC7_TRACE")}

// LooksRecompiled reports whether a program's bytes are an Anachron-R build rather than an original compiler. It reads the
// file and does not run it: a recompiled compiler prints the same banner as the original.
func LooksRecompiled(raw []byte) bool {
	for _, m := range recompiledMarkers {
		if bytes.Contains(raw, m) {
			return true
		}
	}
	return false
}

// ProgramEnv is the environment variable through which a profile's compiler program can be named, for example
// REDDINGTON_COMPILER_MSC_7_0 for "msc-7.0": the profile's name in upper case, with every other character an underscore.
func ProgramEnv(profileID string) string {
	var b strings.Builder
	b.WriteString("REDDINGTON_COMPILER_")
	for _, r := range strings.ToUpper(profileID) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
