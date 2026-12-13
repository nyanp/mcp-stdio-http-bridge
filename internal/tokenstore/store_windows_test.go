//go:build windows

package tokenstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDPAPIFileIsEncryptedAndOwnerOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "auth")
	s := New(dir)
	plain := []byte(`{"token":{"access":"access-token-value"}}`)
	if err := s.Save(serverURL, plain); err != nil {
		t.Fatal(err)
	}
	onDisk, err := os.ReadFile(s.file(serverURL))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(onDisk, []byte("access-token-value")) {
		t.Error("the file on disk contains the plaintext")
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	for path, want := range map[string]string{
		dir:               "D:P(A;OICI;FA;;;" + sid + ")",
		s.file(serverURL): "D:P(A;;FA;;;" + sid + ")",
	} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if got := sd.String(); got != want {
			t.Errorf("%s DACL = %s, want %s", path, got, want)
		}
	}
}

func TestCorruptedFileIsUnreadable(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "auth"))
	if err := s.Save(serverURL, []byte("record")); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(s.file(serverURL))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"flipped byte": append(append([]byte(nil), sealed[:len(sealed)-1]...), sealed[len(sealed)-1]^0xff),
		"truncated":    sealed[:len(sealed)/2],
		"empty":        nil,
		"plaintext":    []byte(`{"token":{}}`),
	} {
		if err := os.WriteFile(s.file(serverURL), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(serverURL); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: Load = %v, want ErrUnreadable", name, err)
		}
	}
}
