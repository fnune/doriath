package session

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHostKindReportsADanglingSymlinkAsMissing(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"to-dir":     dir,
		"to-file":    file,
		"to-nothing": filepath.Join(dir, "missing"),
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{
		"to-dir":     "dir",
		"to-file":    "other",
		"to-nothing": "",
	} {
		if got := (osHost{}).Kind(filepath.Join(dir, name)); got != want {
			t.Errorf("Kind(%s) = %q, want %q", name, got, want)
		}
	}
}
