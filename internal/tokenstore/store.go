// Package tokenstore saves one opaque sign-in record per server URL, so that
// only the current user can read it.
package tokenstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrUnreadable reports a saved record that exists but cannot be decrypted,
// such as a corrupted file or one written by another Windows user.
var ErrUnreadable = errors.New("saved sign-in cannot be decrypted")

// DefaultDir returns the directory for saved sign-ins,
// <exe dir>/mcp-bridge-data/<user>/auth, where <user> is the current user's
// SID on Windows and uid elsewhere. It creates nothing.
func DefaultDir() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", fmt.Errorf("find the executable: %w", err)
	}
	user, err := currentUser()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), "mcp-bridge-data", user, "auth"), nil
}

// Store keeps records in one directory. The file name is the hex SHA-256 of
// the key, so keys never appear on disk.
type Store struct {
	dir string
	err error
}

func New(dir string) *Store { return &Store{dir: dir} }

// Default returns the store in DefaultDir. If DefaultDir fails, every
// operation returns its error.
func Default() *Store {
	dir, err := DefaultDir()
	return &Store{dir: dir, err: err}
}

// Load returns the record saved for key. The error wraps os.ErrNotExist when
// there is none and ErrUnreadable when it cannot be decrypted.
func (s *Store) Load(key string) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	sealed, err := os.ReadFile(s.file(key))
	if err != nil {
		return nil, err
	}
	data, err := platformFiles.open(sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreadable, err)
	}
	return data, nil
}

// Save replaces the record for key atomically. It creates the store's
// directory and that directory's parent, which holds one user's data, so
// that only the current user can open them. It creates any missing
// directory above them with default permissions, because other users of the
// same executable keep their own data there.
func (s *Store) Save(key string, data []byte) error {
	if s.err != nil {
		return s.err
	}
	sealed, err := platformFiles.seal(data)
	if err != nil {
		return err
	}
	if err := platformFiles.mkdir(s.dir); err != nil {
		return fmt.Errorf("create the sign-in directory: %w", err)
	}
	return platformFiles.write(s.file(key), sealed)
}

// Delete removes the record for key and reports whether one existed.
func (s *Store) Delete(key string) (bool, error) {
	if s.err != nil {
		return false, s.err
	}
	err := os.Remove(s.file(key))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) file(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:]))
}
