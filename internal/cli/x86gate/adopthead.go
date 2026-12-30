package x86gate

// What a converted source needs ahead of it so that its compiler takes the names a decompiler gave it. These are rules
// of the compiler family, not of a game.

import (
	"regexp"
	"strings"
)

// boolNames are the words of a type that a compiler older than bool does not know.
var boolNames = regexp.MustCompile(`\b(bool|true|false)\b`)

// windowsNames are types that only the system's headers declare; soundNames need the multimedia header as well.
var (
	windowsNames = regexp.MustCompile(`\b(tag[A-Z]+|HWND|HDC|HINSTANCE|HMODULE|HANDLE|HRSRC|HGLOBAL|HBITMAP|HBRUSH|HFONT|HPEN|HPALETTE|` +
		`HMENU|HICON|HCURSOR|HRGN|HGDIOBJ|DWORD|WORD|BYTE|BOOL|UINT|SHORT|LONG|WPARAM|LPARAM|LRESULT|LPVOID|LPCVOID|LPSTR|LPCSTR|` +
		`LPRECT|LPPOINT|LPDWORD|COLORREF|MMRESULT)\b`)
	soundNames = regexp.MustCompile(`\b(MMRESULT|HWAVEOUT|HMIDIOUT|wave[A-Z]\w*|midi[A-Z]\w*|mci[A-Z]\w*|timeGetTime)\b`)
	calledName = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\(`)
)

// borlandNames are types of the system's headers that are asked for under Borland alone, where declaring one again or
// leaving it out stops the compile.
var borlandNames = regexp.MustCompile(`\b(ATOM|BITMAPINFO|BITMAPINFOHEADER|DEVMODEA|HHOOK|MSG|PAINTSTRUCT|POINT|RECT|SIZE|WNDCLASSA)\b`)

// borlandHeaders is head, the system includes of a Borland draft, with windows.h added where text or a name Borland
// needs it for asks.
func borlandHeaders(head, text string) string {
	if strings.Contains(head, "#include <windows.h>") || strings.Contains(text, "#include <windows.h>") ||
		!borlandNames.MatchString(text) && !strings.Contains(text, "tagRECT") {
		return head
	}
	return "#include <windows.h>\n" + head
}

// windowsType reports a type that the system's headers declare.
func windowsType(name string) bool {
	return windowsNames.FindString(name) == name || soundNames.FindString(name) == name
}

// mfcClasses are classes of MFC that a decompiler names; mfcHeaders declare them.
var mfcClasses = func() map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Fields("CArchive CBitmap CBrush CButton CByteArray CClientDC CCmdTarget CComboBox CDC CDialog CDocument " +
		"CDWordArray CEdit CException CFile CFont CFrameWnd CGdiObject CImageList CListBox CMapStringToPtr CMemFile CMenu CObArray " +
		"CObList CObject CPaintDC CPalette CPen CPoint CPtrArray CPtrList CRect CRgn CScrollBar CSize CStatic CStatusBar CStdioFile " +
		"CString CTime CTimeSpan CToolBar CView CWinApp CWindowDC CWinThread CWnd CWordArray") {
		out[n] = true
	}
	return out
}()

var (
	mfcHeaders = []string{"afxwin.h", "afxext.h", "afxcoll.h", "afxcmn.h", "afxdlgs.h", "afxtempl.h", "afxmt.h"}
	classWord  = regexp.MustCompile(`\bC[A-Z]\w*\b`)
)

// usesMFC reports whether the program imports from a library of MFC.
func usesMFC(slots map[uint32]string) bool {
	for _, full := range slots {
		if strings.HasPrefix(strings.ToLower(full), "mfc") {
			return true
		}
	}
	return false
}

// mfcIncludes includes MFC's headers, which bring the system's, in a text that names one of its classes.
func mfcIncludes(text string) string {
	for _, name := range classWord.FindAllString(text, -1) {
		if mfcClasses[name] {
			out := "#define _AFXDLL\n"
			for _, h := range mfcHeaders {
				out += "#include <" + h + ">\n"
			}
			return out
		}
	}
	return ""
}

// boolFor defines what text says of bool, for a compiler that has none. It is "" when text says nothing of it.
func boolFor(text string) string {
	if !boolNames.MatchString(text) {
		return ""
	}
	return "#define bool unsigned char\n#define true 1\n#define false 0\n"
}

// systemHeaders includes the system's headers in a text that names their types or calls a function the program
// imports by name. A text that includes it already, or declares the import itself, is left alone.
func systemHeaders(text string, imports map[string]bool, mfc bool) string {
	if strings.Contains(text, "#include <windows.h>") || strings.Contains(text, "__declspec(dllimport)") {
		return ""
	}
	if mfc {
		if out := mfcIncludes(text); out != "" {
			return out
		}
	}
	needs := windowsNames.MatchString(text) || soundNames.MatchString(text)
	for _, m := range calledName.FindAllStringSubmatch(text, -1) {
		needs = needs || imports[m[1]]
	}
	switch {
	case !needs:
		return ""
	case soundNames.MatchString(text):
		return "#include <windows.h>\n#include <mmsystem.h>\n"
	}
	return "#include <windows.h>\n"
}

// importedNames are the names a program imports, from "library!name" by slot.
func importedNames(slots map[uint32]string) map[string]bool {
	out := map[string]bool{}
	for _, full := range slots {
		out[full[strings.IndexByte(full, '!')+1:]] = true
	}
	return out
}
