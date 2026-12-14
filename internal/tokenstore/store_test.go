package tokenstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const serverURL = "https://customer.example.com/mcp"

func TestRoundTripOverwriteDelete(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "auth")
	s := New(dir)
	if _, err := s.Load(serverURL); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load before Save = %v, want ErrNotExist", err)
	}
	for _, want := range []string{`{"token":"first"}`, `{"token":"second"}`} {
		if err := s.Save(serverURL, []byte(want)); err != nil {
			t.Fatal(err)
		}
		got, err := s.Load(serverURL)
		if err != nil || string(got) != want {
			t.Fatalf("Load = %q, %v; want %q", got, err, want)
		}
	}
	if err := s.Save("https://other.example.com/mcp", []byte("other")); err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte(serverURL))
	other := sha256.Sum256([]byte("https://other.example.com/mcp"))
	assertFiles(t, dir, hex.EncodeToString(sum[:]), hex.EncodeToString(other[:]))

	if existed, err := s.Delete(serverURL); !existed || err != nil {
		t.Fatalf("Delete = %v, %v; want true, nil", existed, err)
	}
	if existed, err := s.Delete(serverURL); existed || err != nil {
		t.Fatalf("second Delete = %v, %v; want false, nil", existed, err)
	}
	if _, err := s.Load(serverURL); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load after Delete = %v, want ErrNotExist", err)
	}
	if got, err := s.Load("https://other.example.com/mcp"); err != nil || string(got) != "other" {
		t.Fatalf("other record = %q, %v", got, err)
	}
}

func assertFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Name()] = true
	}
	if len(got) != len(want) {
		t.Errorf("files = %v, want %v", got, want)
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("files = %v, want %v", got, want)
		}
	}
}
