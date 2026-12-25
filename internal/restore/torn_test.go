package restore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chubuk/mimo-backup/internal/archive"
	"github.com/chubuk/mimo-backup/internal/manifest"
)

// archFile describes one archive entry. A torn entry carries the short
// read (data) zero-padded to the walked size; tornShaOld emulates a
// pre-1.3.3 manifest whose per-file sha did not cover the pad.
type archFile struct {
	rel     string
	data    string
	pad     int    // zero padding appended to the tar entry (0 = normal)
	tornSha bool   // manifest sha over data only (old backup bug)
	mangle  string // non-empty: manifest sha replaced with this garbage
}

// buildTornArchive writes a plain tar.gz + sidecar manifest into dir and
// returns the archive path. Entries are added exactly as the backup does:
// AddFile hashes the stream (pad included since 1.3.3), and the manifest
// is the last tar entry.
func buildTornArchive(t *testing.T, dir string, fs []archFile) string {
	t.Helper()
	src := filepath.Join(dir, "torn.tar.gz")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w, err := archive.NewWriter(f, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	m := manifest.New()
	for _, af := range fs {
		size := int64(len(af.data) + af.pad)
		sha, torn, err := w.AddFile("home/"+af.rel, strings.NewReader(af.data), size, 0o644, now)
		if err != nil {
			t.Fatal(err)
		}
		if torn != (af.pad > 0) {
			t.Fatalf("%s: torn=%v, want %v", af.rel, torn, af.pad > 0)
		}
		switch {
		case af.mangle != "":
			sha = af.mangle
		case af.tornSha:
			// Pre-1.3.3 bug: the manifest hashed only the short read.
			sum := sha256.Sum256([]byte(af.data))
			sha = hex.EncodeToString(sum[:])
		}
		m.Files = append(m.Files, manifest.FileEntry{
			Path: "home/" + af.rel, Type: "file", Size: size,
			SHA256: sha, Mode: "0644", MTime: now,
		})
		m.Totals.Files++
		m.Totals.Bytes += size
		if af.pad > 0 {
			m.Torn = append(m.Torn, "home/"+af.rel)
		}
	}
	var mbuf bytes.Buffer
	if err := m.Encode(&mbuf); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.AddFile("manifest.json", bytes.NewReader(mbuf.Bytes()), int64(mbuf.Len()), 0o644, now); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// Sidecar manifest next to the archive (authoritative for plain tars).
	sc, err := os.Create(strings.TrimSuffix(src, ".tar.gz") + ".manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	if err := m.Encode(sc); err != nil {
		t.Fatal(err)
	}
	return src
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// verify --full must pass an archive whose torn entry carries the old
// (pad-less) manifest sha — the mismatch is the documented torn behavior.
func TestVerifyFullToleratesTornMismatch(t *testing.T) {
	dir := t.TempDir()
	src := buildTornArchive(t, dir, []archFile{
		{rel: "x.txt", data: "short", pad: 10, tornSha: true},
		{rel: "y.txt", data: "normal"},
	})
	if err := Verify(Options{Src: src, Full: true, NoProgress: true, Log: quietLogger()}); err != nil {
		t.Fatalf("verify --full must tolerate torn mismatch: %v", err)
	}
}

// A non-torn checksum mismatch stays a hard failure (no silent skips).
func TestVerifyFullAbortsNonTornMismatch(t *testing.T) {
	dir := t.TempDir()
	src := buildTornArchive(t, dir, []archFile{
		{rel: "y.txt", data: "normal", mangle: strings.Repeat("a", 64)},
	})
	err := Verify(Options{Src: src, Full: true, NoProgress: true, Log: quietLogger()})
	if !isVerifyErr(err) {
		t.Fatalf("want ErrVerify, got %v", err)
	}
}

// Merge restore writes the torn entry as-is (data + zero pad) and succeeds.
func TestRestoreMergeToleratesOldTorn(t *testing.T) {
	dir := t.TempDir()
	src := buildTornArchive(t, dir, []archFile{
		{rel: "x.txt", data: "short", pad: 10, tornSha: true},
	})
	home := t.TempDir()
	o := Options{
		Src: src, Home: home, Merge: true, SkipProcGate: true,
		NoProgress: true, SkipSecrets: true, Log: quietLogger(),
	}
	if err := Restore(o); err != nil {
		t.Fatalf("merge restore of a torn archive: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(home, "x.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := "short" + strings.Repeat("\x00", 10)
	if string(b) != want {
		t.Fatalf("torn content = %q, want %q", b, want)
	}
}

// OnVerifyMismatch decides non-torn mismatches: keep=true continues (the
// written archive version stays), keep=false or an error aborts.
func TestOnVerifyMismatchKeepAndAbort(t *testing.T) {
	dir := t.TempDir()
	src := buildTornArchive(t, dir, []archFile{
		{rel: "a.txt", data: "hello", mangle: strings.Repeat("b", 64)},
	})

	asked := 0
	keepHome := t.TempDir()
	o := Options{
		Src: src, Home: keepHome, Merge: true, SkipProcGate: true,
		NoProgress: true, SkipSecrets: true, Log: quietLogger(),
		OnVerifyMismatch: func(p, want, got string) (bool, error) {
			asked++
			return true, nil
		},
	}
	if err := Restore(o); err != nil {
		t.Fatalf("keep=true must continue: %v", err)
	}
	if asked != 1 {
		t.Fatalf("hook consulted %d times, want 1", asked)
	}
	if b, _ := os.ReadFile(filepath.Join(keepHome, "a.txt")); string(b) != "hello" {
		t.Fatalf("kept file content = %q", b)
	}

	abortHome := t.TempDir()
	o = Options{
		Src: src, Home: abortHome, Merge: true, SkipProcGate: true,
		NoProgress: true, SkipSecrets: true, Log: quietLogger(),
		OnVerifyMismatch: func(p, want, got string) (bool, error) {
			return false, nil
		},
	}
	if err := Restore(o); !isVerifyErr(err) {
		t.Fatalf("keep=false must abort with ErrVerify, got %v", err)
	}

	errHome := t.TempDir()
	o = Options{
		Src: src, Home: errHome, Merge: true, SkipProcGate: true,
		NoProgress: true, SkipSecrets: true, Log: quietLogger(),
		OnVerifyMismatch: func(p, want, got string) (bool, error) {
			return false, io.ErrUnexpectedEOF
		},
	}
	if err := Restore(o); err == nil {
		t.Fatal("hook error must abort the restore")
	}
}

// A DB torn at backup time must not reach the three-way merge: the size
// check would pass but sqlite would see a zero-padded tail. The refusal
// leaves the target DB untouched.
func TestRunDBMergeRefusesTornDB(t *testing.T) {
	home := t.TempDir()
	rel := ".local/share/mimocode/mimocode.db"
	p := filepath.Join(home, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("TARGET-DB"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &manifest.Manifest{
		DB:   manifest.DB{ArchivePath: "home/.local/share/mimocode/mimocode.db"},
		Torn: []string{"home/.local/share/mimocode/mimocode.db"},
	}
	o := Options{Home: home, Log: quietLogger()}
	if err := runDBMerge(o, m, nil); err != nil {
		t.Fatalf("torn DB must be a soft refusal, got %v", err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "TARGET-DB" {
		t.Fatalf("target DB touched: %q", b)
	}
}

func isVerifyErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), ErrVerify.Error())
}
