package scaffold

import (
	"embed"
	"io/fs"
	"path"
	"strings"
)

// history holds every earlier version of the Owned templates from before the scaffold recorded what it wrote, one
// folder for each file (historyDir). The set is closed: a project scaffolded since has WrittenFile and needs none.
//
//go:embed all:history
var history embed.FS

// historyDir is the folder of history that holds name's earlier templates.
func historyDir(name string) string {
	return path.Join("history", strings.ReplaceAll(strings.TrimPrefix(name, "."), "/", "__"))
}

// earlierContent is the hash of every file an earlier template would have written under name for this project. A file
// that has one of these hashes is as Reddington wrote it. A program's tools/progress.py is made from the template
// tools/progress.py with that program's values. A template with a value this version no longer fills is left out, so
// its file is kept.
func earlierContent(o Options, name string) map[string]bool {
	template, v := name, values(o, 0)
	for _, p := range o.Programs {
		if name == programProgressFile(p) {
			template, v = "tools/progress.py", programValues(p)
		}
	}
	entries, err := fs.ReadDir(history, historyDir(template))
	if err != nil {
		return nil // no earlier version of this file
	}
	hashes := map[string]bool{}
	for _, e := range entries {
		body, err := history.ReadFile(path.Join(historyDir(template), e.Name()))
		if err != nil {
			continue
		}
		if out, err := fill(map[string][]byte{template: body}, v); err == nil {
			hashes[contentHash(out[template])] = true
		}
	}
	return hashes
}
