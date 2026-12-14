//go:build !windows

package config

import (
	"os"
	"strconv"
	"testing"
)

func currentUserID(t *testing.T) string { return strconv.Itoa(os.Getuid()) }

func checkPrivate(t *testing.T, dir string) {
	t.Helper()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Errorf("%s has mode %v, want a directory with mode 0700", dir, fi.Mode())
	}
}

var linkKinds = map[string]func(t *testing.T, link, target string){
	"symlink": func(t *testing.T, link, target string) {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	},
}

func checkLoose(t *testing.T, dir string) {
	t.Helper()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Errorf("%s has mode %v, want 0755 unchanged", dir, fi.Mode())
	}
}

func loosen(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func denyWrite(t *testing.T, dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
}
