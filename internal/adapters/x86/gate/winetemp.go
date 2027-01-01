package gate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// scratchBatch is the batch file of one wine compile, inside its scratch directory.
const scratchBatch = scratchPrefix + "run.bat"

// maxBatchLine is the longest line of a batch file that is accepted. The Windows command interpreter documents 8191
// characters; wine's cmd already warns "Line in Batch processing possibly truncated" at that length and runs the rest
// of a longer line as a command of its own (measured: 175 of 300 arguments arrived, then "Can't recognize ..."), so
// one character less is the limit here.
const maxBatchLine = 8190

var (
	// errBatchNonASCII is returned for a path or argument with a character outside ASCII; see batchText.
	errBatchNonASCII = errors.New("a non-ASCII character cannot be passed to a wine compile through a batch file")
	// errBatchLineTooLong is returned when the compiler's command line is longer than maxBatchLine.
	errBatchLineTooLong = errors.New("the compiler command line is too long for a batch file")
)

// wineTempBatch writes the batch file that runs one wine compile and returns the wine command that runs it.
//
// TMP and TEMP set in the environment of wine itself never reach the Windows program: wine gives every program the
// TMP and TEMP of its prefix (C:\users\example\Temp), one directory for all compiles that share the prefix, and a Microsoft
// compiler names its intermediate files there, so two compiles running at once take each other's (C1083, or the other
// compile's object). Variables set by the Windows command interpreter do reach the program, so the compile runs from a
// batch file that sets them first. A batch file, not "cmd /c" with the command in an argument: wine passes a quote in an
// argument to cmd as \", which cmd does not understand, so a path with a space could not be written.
//
// dir is the scratch directory, tmp the compile's own temporary directory as the Windows program sees it, and args the
// program and its arguments in Windows form, as buildCommand makes them.
func wineTempBatch(dir, tmp string, args []string, then ...*expansion) (string, []string, error) {
	if tmp == "" || len(args) == 0 {
		return "", nil, errors.New("a wine compile needs a temporary directory and a program")
	}
	sets, line, err := batchCompile(tmp, args)
	if err != nil {
		return "", nil, err
	}
	// exit /b hands the compiler's own exit code to wine; without it the batch file ends with the code of its last line.
	more, err := batchThen(then)
	if err != nil {
		return "", nil, err
	}
	if more != "" {
		// A failed compile keeps its exit code and messages: nothing runs after it.
		more = `if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%` + "\r\n" + more
	}
	text := "@echo off\r\n" + sets + line + "\r\n" + more + "exit /b %ERRORLEVEL%\r\n"
	abs, err := filepath.Abs(filepath.Join(dir, scratchBatch))
	if err != nil {
		return "", nil, err
	}
	if err := os.WriteFile(abs, []byte(text), 0o600); err != nil {
		return "", nil, fmt.Errorf("write %s: %w", scratchBatch, err)
	}
	return "wine", []string{WinePath(abs)}, nil
}

// batchThen writes the command lines that preprocess the sources. They hold no "if": wine's interpreter reports a
// syntax error for a conditional command with switches such as /I.
func batchThen(then []*expansion) (string, error) {
	var lines string
	for _, e := range then {
		if e == nil {
			continue
		}
		words := make([]string, len(e.args))
		for i, a := range e.args {
			var err error
			if words[i], err = batchWord(a, i == 0); err != nil {
				return "", err
			}
		}
		line := strings.Join(words, " ")
		if e.redirect != "" {
			to, err := batchWord(e.redirect, false)
			if err != nil {
				return "", err
			}
			line += " >" + to
		}
		if len(line) > maxBatchLine {
			return "", fmt.Errorf("%w: %d characters, the limit is %d", errBatchLineTooLong, len(line), maxBatchLine)
		}
		lines += line + "\r\n"
	}
	return lines, nil
}

// batchCompile writes the lines that set TMP and TEMP for one compile and the compiler's command line.
func batchCompile(tmp string, args []string) (sets, line string, err error) {
	for _, name := range []string{"TMP", "TEMP"} {
		set, err := batchSet(name, tmp)
		if err != nil {
			return "", "", err
		}
		sets += set + "\r\n"
	}
	words := make([]string, len(args))
	for i, a := range args {
		if words[i], err = batchWord(a, i == 0); err != nil {
			return "", "", err
		}
	}
	line = strings.Join(words, " ")
	if len(line) > maxBatchLine {
		return "", "", fmt.Errorf("%w: %d characters, the limit is %d", errBatchLineTooLong, len(line), maxBatchLine)
	}
	return sets, line, nil
}

// batchSet writes the line that sets the variable name to value. The quotes keep a space and the characters & | < > ^ in
// the value; it holds no quote of its own.
func batchSet(name, value string) (string, error) {
	v, err := batchText(value)
	if err != nil {
		return "", err
	}
	return `set "` + name + "=" + v + `"`, nil
}

// batchWord writes one word of the program's command line for a batch file, quoted so that the command interpreter reads
// it as one word and the program, which splits its command line by the usual Windows rules, receives it as one argument.
//
// The interpreter hands the text after the program name to the program as it stands, so an argument is quoted only for
// what the interpreter itself acts on: a space or tab, an empty word, and & | < > ^. A comma, semicolon, equals sign,
// parenthesis, @ and ! are left bare: a tool that reads its own command line, such as the MASM assembler with
// "src.asm,out.obj;", would otherwise see the quotes. The program name (program true) is also quoted for , ; = ( ) @
// and !, because the interpreter splits or rejects the name at them before it starts the program.
func batchWord(arg string, program bool) (string, error) {
	text, err := batchText(arg)
	if err != nil {
		return "", err
	}
	special := " \t&|<>^"
	if program {
		special += "()@!,;="
	}
	if text != "" && !strings.ContainsAny(text, special) {
		return text, nil
	}
	// Backslashes just before the closing quote would escape it for the program, so they are doubled.
	trail := len(text) - len(strings.TrimRight(text, `\`))
	return `"` + text + strings.Repeat(`\`, trail) + `"`, nil
}

// batchText makes s fit a batch file. A quote is refused: the program can receive one as \", but each quote flips the
// interpreter's own idea of what is quoted, so a later & or | in the line would act as a command (and no Windows file
// name holds a quote). Every control character below 0x20 is refused too, except the tab (a line break and NUL end
// or split a line, and 0x1A ends a file for the Windows interpreter; a tab inside quotes reaches the program
// unchanged, and a word that holds one is always quoted). So is a non-ASCII character: the interpreter reads the
// file in the OEM code page, not UTF-8, and would give the program other characters (wine's does, and "chcp 65001"
// does not change that). A percent sign is doubled, because a batch file reads %NAME% as a variable.
func batchText(s string) (string, error) {
	if strings.Contains(s, `"`) {
		return "", fmt.Errorf("a quote cannot be passed to a wine compile: %q", s)
	}
	for _, r := range s {
		if r < ' ' && r != '\t' {
			return "", fmt.Errorf("a control character (0x%02X) cannot be passed to a wine compile: %q", r, s)
		}
		if r > unicode.MaxASCII {
			return "", fmt.Errorf("%w: %q", errBatchNonASCII, s)
		}
	}
	return strings.ReplaceAll(s, "%", "%%"), nil
}
