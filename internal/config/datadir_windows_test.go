package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const everyone = "*S-1-1-0"

func tokenUser(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid
}

func currentUserID(t *testing.T) string { return tokenUser(t).String() }

func checkPrivate(t *testing.T, dir string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s owner: %s", dir, owner)
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("%s inherits ACEs from its parent", dir)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		t.Fatalf("%s has no ACEs, want one for the current user", dir)
	}
	user := tokenUser(t)
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		t.Logf("%s ACE %d: type %d, flags %#x, mask %#x, %s", dir, i, ace.Header.AceType, ace.Header.AceFlags, ace.Mask, sid)
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !sid.Equals(user) {
			t.Errorf("%s ACE %d is type %d for %s, want an allow ACE for %s", dir, i, ace.Header.AceType, sid, user)
		}
	}
}

var linkKinds = map[string]func(t *testing.T, link, target string){
	"symlink": func(t *testing.T, link, target string) {
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create a symlink without Developer Mode or elevation: %v", err)
		}
	},
	"junction": func(t *testing.T, link, target string) {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v\n%s", err, out)
		}
	},
}

func checkLoose(t *testing.T, dir string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED != 0 {
		t.Errorf("%s has a protected DACL, want its inherited ACEs unchanged", dir)
	}
}

func loosen(t *testing.T, dir string) {
	t.Helper()
	icacls(t, dir, "/inheritance:e", "/grant", everyone+":(OI)(CI)F")
}

func denyWrite(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "mcp-bridge-data"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func icacls(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %v: %v\n%s", args, err, out)
	}
}
