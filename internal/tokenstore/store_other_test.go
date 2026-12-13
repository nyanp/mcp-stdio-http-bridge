//go:build !windows

package tokenstore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPlaintextFilesAreOwnerOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "auth")
	s := New(dir)
	if err := s.Save(serverURL, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700 | os.ModeDir, s.file(serverURL): 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != want {
			t.Errorf("%s mode = %v, want %v", path, info.Mode(), want)
		}
	}
}
