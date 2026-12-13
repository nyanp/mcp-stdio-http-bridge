//go:build windows

package tokenstore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dpapiFiles encrypts records with DPAPI for the current user and creates
// the directory and files with a protected DACL that grants only that user.
type dpapiFiles struct{}

var platformFiles dpapiFiles

var entropy = []byte("mcp-bridge sign-in record")

func (dpapiFiles) seal(data []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptProtectData(blob(data), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("CryptProtectData: %w", err)
	}
	return takeBlob(&out), nil
}

func (dpapiFiles) open(sealed []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(sealed), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("CryptUnprotectData: %w", err)
	}
	return takeBlob(&out), nil
}

// mkdir creates dir and its parent, the user's directory, owned by and open
// only to the current user. A directory that already exists must be owned
// by the current user or the Administrators group, which an elevated
// process makes the owner and which can take any folder anyway. It gets the
// same protected DACL.
func (dpapiFiles) mkdir(dir string) error {
	userDir := filepath.Dir(dir)
	if err := os.MkdirAll(filepath.Dir(userDir), 0o755); err != nil {
		return err
	}
	me, err := currentUserSID()
	if err != nil {
		return err
	}
	sa, err := currentUserOnly("OICI")
	if err != nil {
		return err
	}
	dacl, _, err := sa.SecurityDescriptor.DACL()
	if err != nil {
		return err
	}
	for _, d := range []string{userDir, dir} {
		p, err := windows.UTF16PtrFromString(d)
		if err != nil {
			return err
		}
		err = windows.CreateDirectory(p, sa)
		if err == nil {
			continue
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return &os.PathError{Op: "mkdir", Path: d, Err: err}
		}
		sd, err := windows.GetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return &os.PathError{Op: "read the owner of", Path: d, Err: err}
		}
		owner, _, err := sd.Owner()
		if err != nil {
			return &os.PathError{Op: "read the owner of", Path: d, Err: err}
		}
		if !owner.Equals(me) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return fmt.Errorf("%s is owned by %s, not the current user; delete it and try again", d, owner)
		}
		if err := windows.SetNamedSecurityInfo(d, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			return &os.PathError{Op: "restrict access to", Path: d, Err: err}
		}
	}
	return nil
}

func (dpapiFiles) write(path string, data []byte) error {
	sa, err := currentUserOnly("")
	if err != nil {
		return err
	}
	suffix := make([]byte, 8)
	rand.Read(suffix)
	tmp := path + "." + hex.EncodeToString(suffix) + ".tmp"
	p, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return &os.PathError{Op: "create", Path: tmp, Err: err}
	}
	f := os.NewFile(uintptr(h), tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// currentUserOnly returns attributes whose protected DACL grants full access
// to the current user and nobody else. inherit is the ACE inheritance flags.
func currentUserOnly(inherit string) (*windows.SecurityAttributes, error) {
	sid, err := currentUser()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;%s;FA;;;%s)", inherit, sid))
	if err != nil {
		return nil, fmt.Errorf("security descriptor: %w", err)
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

// currentUser returns the current user's SID string.
func currentUser() (string, error) {
	sid, err := currentUserSID()
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}

func currentUserSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("current user: %w", err)
	}
	return user.User.Sid, nil
}

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func takeBlob(b *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(b.Data)))
	return append([]byte(nil), unsafe.Slice(b.Data, b.Size)...)
}
