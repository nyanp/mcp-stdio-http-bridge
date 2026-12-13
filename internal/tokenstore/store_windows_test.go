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
// with a protected DACL that grants only the current user. Directories that
// already exist get the same DACL.
func TestDPAPIFileIsEncryptedAndOwnerOnly(t *testing.T) {
	sid := currentSID(t)
	for _, existing := range []bool{false, true} {
		shared := filepath.Join(t.TempDir(), "mcp-bridge-data")
		userDir := filepath.Join(shared, sid)
		dir := filepath.Join(userDir, "auth")
		if existing {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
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
				t.Errorf("existing=%v: %s DACL = %s, want %s", existing, path, got, want)
			}
		}
		if got := dacl(t, shared); strings.HasPrefix(got, "D:P") {
			t.Errorf("existing=%v: %s DACL = %s, want inherited permissions", existing, shared, got)
		}
	}
}

// Save refuses a user directory that another account owns, because that
// account could change its permissions back at any time.
func TestSaveRefusesDirectoryOwnedByAnotherAccount(t *testing.T) {
	userDir := filepath.Join(t.TempDir(), "mcp-bridge-data", currentSID(t))
	if err := os.MkdirAll(userDir, 0o755); err != nil {
		t.Fatal(err)
	}
	other, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	enablePrivilege(t, "SeRestorePrivilege")
	if err := windows.SetNamedSecurityInfo(userDir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, other, nil, nil, nil); err != nil {
		t.Skipf("cannot give the directory another owner, which needs SeRestorePrivilege: %v", err)
	}
	before := dacl(t, userDir)
	err = New(filepath.Join(userDir, "auth")).Save(serverURL, []byte("record"))
	if err == nil || !strings.Contains(err.Error(), "not the current user") {
		t.Errorf("Save = %v, want an error about the owner", err)
	}
	if after := dacl(t, userDir); after != before {
		t.Errorf("DACL changed from %s to %s", before, after)
	}
	if _, err := os.Stat(filepath.Join(userDir, "auth")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("auth directory: %v, want it not created", err)
	}
}

// enablePrivilege enables name in the process token, if the token has it,
// until the test ends.
func enablePrivilege(t *testing.T, name string) {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		t.Fatal(err)
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		t.Fatal(err)
	}
	set := func(attrs uint32) error {
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: attrs}
		return windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil)
	}
	if err := set(windows.SE_PRIVILEGE_ENABLED); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		set(0)
		token.Close()
	})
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

// dacl returns path's DACL in SDDL. It drops the auto-inherited flag that
// SetNamedSecurityInfo adds, which changes nothing in a protected DACL.
func dacl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(sd.String(), "D:PAI(", "D:P(", 1)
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
