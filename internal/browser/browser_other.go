//go:build !windows

// Package browser opens sign-in pages in the user's default browser.
package browser

import "errors"

// Open always fails outside Windows, the only platform the bridge ships for.
func Open(string) error {
	return errors.New("no browser opener on this platform")
}
