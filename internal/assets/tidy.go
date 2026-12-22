package assets

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/platform"
)

// TidyReport is the dry-run preview and the result of an actual tidy-up.
type TidyReport struct {
	Removed        []string `json:"removed"`
	Preserved      []string `json:"preserved,omitempty"`
	ReclaimedBytes int64    `json:"reclaimed_bytes"`
}

// assetsRoot derives the one subtree Tidy is allowed to touch. It uses the
// platform helper rather than reimplementing path policy here.
func assetsRoot(app string) (string, error) {
	probe, err := platform.AssetDir(app, "probe", "probe", "probe")
	if err != nil {
		return "", err
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(probe))), nil
}

// isUnpackedDir reports whether a slash-separated path under the asset root is
// "<project>/<config hash>/unpacked".
func isUnpackedDir(key string) bool {
	parts := strings.Split(key, "/")
	return len(parts) == 3 && parts[2] == unpackedDirName
}

// tidyUnpacked handles one "unpacked" directory. Each child is one unit: an
// unpacked tree is removed or kept whole, together with its stamp file, and is
// kept exactly when its asset is kept. A directory left by an interrupted
// unpack is never kept. The unpacked directory itself is removed by the caller
// once empty.
func tidyUnpacked(path, key string, dryRun bool, keep map[string]bool, report *TidyReport) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	parts := strings.Split(key, "/")
	for _, entry := range entries {
		unitKey := key + "/" + entry.Name()
		name := entry.Name()
		abandoned := strings.HasPrefix(name, unpackTempPrefix)
		if !entry.IsDir() && strings.HasPrefix(name, unpackStampPrefix) && strings.HasSuffix(name, unpackStampSuffix) {
			name = strings.TrimSuffix(strings.TrimPrefix(name, unpackStampPrefix), unpackStampSuffix)
		}
		kept := !abandoned && keep != nil &&
			(keep[unitKey] || keep[name] || keep[parts[0]+"/"+parts[1]+"/"+name])
		if kept {
			report.Preserved = append(report.Preserved, unitKey)
			continue
		}
		var size int64
		err := filepath.WalkDir(filepath.Join(path, entry.Name()), func(_ string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.Type().IsRegular() {
				info, err := d.Info()
				if err != nil {
					return err
				}
				size += info.Size()
			}
			return nil
		})
		if err != nil {
			return err
		}
		report.ReclaimedBytes += size
		report.Removed = append(report.Removed, unitKey)
		if !dryRun {
			if err := os.RemoveAll(filepath.Join(path, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// Tidy removes only files under <user data dir>/<app>/assets. State, logs,
// identity and the local settings file are never candidates. keep accepts an
// asset name or a slash-separated project/hash/name path. With dryRun set it
// only reports what would be removed and how many bytes would be reclaimed.
func Tidy(app string, dryRun bool, keep map[string]bool) (TidyReport, error) {
	report := TidyReport{Removed: []string{}, Preserved: []string{}}
	root, err := assetsRoot(app)
	if err != nil {
		return report, err
	}
	info, err := os.Stat(root)
	if os.IsNotExist(err) {
		return report, nil
	}
	if err != nil {
		return report, fmt.Errorf("inspect asset cache: %w", err)
	}
	if !info.IsDir() {
		return report, fmt.Errorf("asset cache %q is not a directory", root)
	}
	// Deletions go through a root-scoped handle, so a path that is swapped for a
	// link while the walk runs cannot make a removal leave the asset cache.
	cache, err := os.OpenRoot(root)
	if err != nil {
		return report, fmt.Errorf("open asset cache: %w", err)
	}
	defer func() { _ = cache.Close() }()

	var dirs []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if d.IsDir() {
			dirs = append(dirs, path)
			if isUnpackedDir(key) {
				if err := tidyUnpacked(path, key, dryRun, keep, &report); err != nil {
					return err
				}
				return fs.SkipDir
			}
			return nil
		}
		if keep != nil && (keep[key] || keep[d.Name()]) {
			report.Preserved = append(report.Preserved, key)
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		report.ReclaimedBytes += fi.Size()
		report.Removed = append(report.Removed, key)
		if dryRun {
			return nil
		}
		return cache.Remove(rel)
	})
	if err != nil {
		return report, fmt.Errorf("tidy assets: %w", err)
	}
	if !dryRun {
		sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
		for _, dir := range dirs {
			if dir == root {
				continue
			}
			entries, err := os.ReadDir(dir)
			if err == nil && len(entries) == 0 {
				_ = os.Remove(dir)
			}
		}
	}
	sort.Strings(report.Removed)
	sort.Strings(report.Preserved)
	return report, nil
}
