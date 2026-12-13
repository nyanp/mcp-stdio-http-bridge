//go:build windows

package tokenstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDefaultDirIsPerUserNextToTheExecutable(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(filepath.Dir(exe), "mcp-bridge-data", currentSID(t), "auth")
	if got, err := DefaultDir(); got != want || err != nil {
		t.Errorf("DefaultDir = %q, %v; want %q", got, err, want)
	}
}

// Save creates the shared mcp-bridge-data directory with inherited
// permissions, and the user's directory, the auth directory, and the record
// with a protected DACL that grants only the current user.
func TestDPAPIFileIsEncryptedAndOwnerOnly(t *testing.T) {
	sid := currentSID(t)
	shared := filepath.Join(t.TempDir(), "mcp-bridge-data")
	userDir := filepath.Join(shared, sid)
	dir := filepath.Join(userDir, "auth")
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

	for path, want := range map[string]string{
		userDir:           "D:P(A;OICI;FA;;;" + sid + ")",
		dir:               "D:P(A;OICI;FA;;;" + sid + ")",
		s.file(serverURL): "D:P(A;;FA;;;" + sid + ")",
	} {
		if got, want := dacl(t, path), canonical(t, want); got != want {
			t.Errorf("%s DACL = %s, want %s", path, got, want)
		}
	}
	if got := dacl(t, shared); strings.HasPrefix(got, "D:P") {
		t.Errorf("%s DACL = %s, want inherited permissions", shared, got)
	}
}

func currentSID(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

// canonical writes sddl the way Windows does, which names well-known SIDs
// by alias, such as LA for the built-in Administrator.
func canonical(t *testing.T, sddl string) string {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func dacl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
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
