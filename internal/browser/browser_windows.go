// Package browser opens sign-in pages in the user's default browser.
package browser

import (
	"errors"
	"net/url"

	"golang.org/x/sys/windows"
)

// Open opens an https URL in the default browser. ShellExecute gets the URL
// as the file to open, so no shell parses it.
func Open(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return errors.New("refusing to open a URL that is not https")
	}
	file, err := windows.UTF16PtrFromString(rawURL)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, windows.StringToUTF16Ptr("open"), file, nil, nil, windows.SW_SHOWNORMAL)
}
