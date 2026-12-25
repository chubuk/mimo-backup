package ui

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestUI(input string) (*UI, *bytes.Buffer) {
	out := &bytes.Buffer{}
	return &UI{in: bufio.NewReader(strings.NewReader(input)), out: out}, out
}

func TestAskWithDefault(t *testing.T) {
	u, _ := newTestUI("\n")
	got, err := u.Ask("куда писать", "/media/usb")
	if err != nil {
		t.Fatal(err)
	}
	if got != "/media/usb" {
		t.Fatalf("got %q", got)
	}
}

func TestAskExplicit(t *testing.T) {
	u, _ := newTestUI("/tmp/x\n")
	got, err := u.Ask("куда писать", "/media/usb")
	if err != nil {
		t.Fatal(err)
	}
	if got != "/tmp/x" {
		t.Fatalf("got %q", got)
	}
}

func TestConfirm(t *testing.T) {
	tests := []struct {
		in   string
		def  bool
		want bool
	}{
		{"\n", true, true},
		{"\n", false, false},
		{"y\n", false, true},
		{"n\n", true, false},
		{"да\n", false, true},
	}
	for _, tt := range tests {
		u, _ := newTestUI(tt.in)
		got, err := u.Confirm("вопрос", tt.def)
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Fatalf("Confirm(%q, %v) = %v", tt.in, tt.def, got)
		}
	}
}

func TestChoose(t *testing.T) {
	u, _ := newTestUI("2\n")
	idx, err := u.Choose("что делаем", []string{"backup", "restore"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if idx != 1 {
		t.Fatalf("idx = %d", idx)
	}

	u2, _ := newTestUI("\n")
	idx, err = u2.Choose("что делаем", []string{"backup", "restore"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if idx != 1 {
		t.Fatalf("default idx = %d", idx)
	}

	u3, _ := newTestUI("9\n")
	if _, err := u3.Choose("что делаем", []string{"backup", "restore"}, 0); err == nil {
		t.Fatalf("out-of-range accepted")
	}
}

func TestReadPasswordNotTTY(t *testing.T) {
	// No terminal attached (test stdin): ReadPassword must refuse instead
	// of silently reading the password with echo on.
	u, out := newTestUI("abc12\n")
	_, err := u.ReadPassword("пароль")
	if !errors.Is(err, ErrNotTTY) {
		t.Fatalf("err = %v, want ErrNotTTY", err)
	}
	if !strings.Contains(out.String(), "пароль") {
		t.Fatalf("prompt not printed")
	}
}

func TestReadPasswordNewMismatchLoops(t *testing.T) {
	// First pair mismatched, second matches — driven without a terminal.
	u, _ := newTestUI("")
	lines := []string{"abc12", "abc13", "abc12", "abc12"}
	i := 0
	next := func() (string, error) { l := lines[i]; i++; return l, nil }
	pw, err := u.passwordLoop(next, next)
	if err != nil {
		t.Fatal(err)
	}
	if pw != "abc12" {
		t.Fatalf("pw = %q", pw)
	}
}

func TestReadPasswordNewInvalidLoops(t *testing.T) {
	// "ab cd" invalid, then "abc12" twice.
	u, _ := newTestUI("")
	lines := []string{"ab cd", "abc12", "abc12"}
	i := 0
	next := func() (string, error) { l := lines[i]; i++; return l, nil }
	pw, err := u.passwordLoop(next, next)
	if err != nil {
		t.Fatal(err)
	}
	if pw != "abc12" {
		t.Fatalf("pw = %q", pw)
	}
}

// Bug D: secrets containers must be classified before the generic .tar.gz
// suffix, and non-artifacts (manifest.json) must be ignored.
func TestDiscoverInClassifiesSecretsFirst(t *testing.T) {
	d := t.TempDir()
	for _, n := range []string{
		"mimo-backup-a-20260101-000000.tar.gz",
		"mimo-backup-a-20260101-000000.mimosec",
		"mimo-backup-a-20260101-000000-secrets.tar.gz",
		"mimo-backup-a-20260101-000000-secrets.mimosec",
		"mimo-backup-a-20260101-000000.manifest.json",
	} {
		if err := os.WriteFile(filepath.Join(d, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	kinds := map[string]string{}
	for _, a := range discoverIn([]string{d}) {
		kinds[filepath.Base(a.Path)] = a.Kind
	}
	want := map[string]string{
		"mimo-backup-a-20260101-000000.tar.gz":          "main",
		"mimo-backup-a-20260101-000000.mimosec":         "main",
		"mimo-backup-a-20260101-000000-secrets.tar.gz":  "secrets",
		"mimo-backup-a-20260101-000000-secrets.mimosec": "secrets",
	}
	for n, w := range want {
		if kinds[n] != w {
			t.Errorf("%s: kind = %q, want %q", n, kinds[n], w)
		}
	}
	if _, ok := kinds["mimo-backup-a-20260101-000000.manifest.json"]; ok {
		t.Error("manifest.json classified as an archive")
	}
}
