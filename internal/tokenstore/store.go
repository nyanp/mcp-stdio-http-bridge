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

// Store keeps records in one directory. The file name is the hex SHA-256 of
// the key, so keys never appear on disk.
type Store struct{ dir string }

func New(dir string) *Store { return &Store{dir: dir} }

// Load returns the record saved for key. The error wraps os.ErrNotExist when
// there is none and ErrUnreadable when it cannot be decrypted.
func (s *Store) Load(key string) ([]byte, error) {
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

// Save replaces the record for key atomically.
func (s *Store) Save(key string, data []byte) error {
	sealed, err := platformFiles.seal(data)
	if err != nil {
		return err
	}
	if err := platformFiles.mkdir(s.dir); err != nil {
		return err
	}
	return platformFiles.write(s.file(key), sealed)
}

// Delete removes the record for key and reports whether one existed.
func (s *Store) Delete(key string) (bool, error) {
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
