//go:build !windows

package config

import (
	"os"
	"strconv"
)

func userID() (string, error) { return strconv.Itoa(os.Getuid()), nil }

func restrictToUser(dir string) error { return os.Chmod(dir, 0o700) }
