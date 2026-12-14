//go:build !windows

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"syscall"
)

func userID() (string, error) { return strconv.Itoa(os.Getuid()), nil }

func checkOwner(_ string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read its owner")
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("it belongs to uid %d, not the current user", st.Uid)
	}
	return nil
}

func restrictToUser(dir string) error { return os.Chmod(dir, 0o700) }
