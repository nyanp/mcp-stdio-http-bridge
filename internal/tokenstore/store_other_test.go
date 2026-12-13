//go:build !windows

package tokenstore

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestDefaultDirIsPerUserNextToTheExecutable(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(filepath.Dir(exe), "mcp-bridge-data", strconv.Itoa(os.Getuid()), "auth")
	if got, err := DefaultDir(); got != want || err != nil {
		t.Errorf("DefaultDir = %q, %v; want %q", got, err, want)
	}
}

// Save makes the user's directory and auth owner-only, including when they
// already exist with looser permissions.
func TestPlaintextFilesAreOwnerOnly(t *testing.T) {
	for _, existing := range []bool{false, true} {
		userDir := filepath.Join(t.TempDir(), "mcp-bridge-data", strconv.Itoa(os.Getuid()))
		dir := filepath.Join(userDir, "auth")
		if existing {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{userDir, dir} {
				if err := os.Chmod(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}
		s := New(dir)
		if err := s.Save(serverURL, []byte("secret")); err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]os.FileMode{
			userDir:           0o700 | os.ModeDir,
			dir:               0o700 | os.ModeDir,
			s.file(serverURL): 0o600,
		} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode() != want {
				t.Errorf("existing=%v: %s mode = %v, want %v", existing, path, info.Mode(), want)
			}
		}
	}
}
