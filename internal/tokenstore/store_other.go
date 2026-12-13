//go:build !windows

package tokenstore

import (
	"os"
	"path/filepath"
	"strconv"
)

func currentUser() (string, error) { return strconv.Itoa(os.Getuid()), nil }

// insecurePlaintextFiles keeps records unencrypted in mode 0600 files. It
// exists so tests and development builds run outside Windows. The Windows
// build, the only one that ships, never compiles it.
type insecurePlaintextFiles struct{}

var platformFiles insecurePlaintextFiles

func (insecurePlaintextFiles) seal(data []byte) ([]byte, error) { return data, nil }

func (insecurePlaintextFiles) open(data []byte) ([]byte, error) { return data, nil }

// mkdir makes dir and its parent mode 0700, even if they already existed.
func (insecurePlaintextFiles) mkdir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(dir)), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func (insecurePlaintextFiles) write(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
