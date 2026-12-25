package restore

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/chubuk/mimo-backup/internal/manifest"
)

func TestValidatePolicy(t *testing.T) {
	for _, ok := range []string{"newer", "archive", "target", "ask"} {
		if err := ValidatePolicy(ok); err != nil {
			t.Errorf("ValidatePolicy(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "keep-both", "NEWER"} {
		if err := ValidatePolicy(bad); err == nil {
			t.Errorf("ValidatePolicy(%q) must fail", bad)
		}
	}
}

// LWW: target strictly newer keeps its version; a tie resolves to the
// archive (the restoring side's source of truth).
func TestConflictNewerLWW(t *testing.T) {
	arch := time.Now()
	older := arch.Add(-time.Hour)
	newer := arch.Add(time.Hour)

	s := &mergeSession{policy: PolicyNewer}
	act, err := s.conflict("p", &arch, &older)
	if err != nil || act != "archive" {
		t.Fatalf("archive newer: %q, %v", act, err)
	}
	act, err = s.conflict("p", &arch, &newer)
	if err != nil || act != "target" {
		t.Fatalf("target newer: %q, %v", act, err)
	}
	act, err = s.conflict("p", &arch, &arch) // tie
	if err != nil || act != "archive" {
		t.Fatalf("tie: %q, %v", act, err)
	}
	// Missing mtime on either side: archive wins.
	act, err = s.conflict("p", nil, &arch)
	if err != nil || act != "archive" {
		t.Fatalf("no arch mtime: %q, %v", act, err)
	}
}

func TestConflictAskBatches(t *testing.T) {
	asked := 0
	s := &mergeSession{policy: PolicyAsk, ask: func(p string) (string, error) {
		asked++
		return "target-all", nil
	}}
	act, err := s.conflict("a", nil, nil)
	if err != nil || act != "target" {
		t.Fatalf("first ask: %q, %v", act, err)
	}
	// The batch answer switched the policy: no further asks.
	act, err = s.conflict("b", nil, nil)
	if err != nil || act != "target" {
		t.Fatalf("after batch: %q, %v", act, err)
	}
	if asked != 1 {
		t.Fatalf("asked %d times, want 1", asked)
	}
}

func TestConflictAskAbort(t *testing.T) {
	s := &mergeSession{policy: PolicyAsk, ask: func(p string) (string, error) {
		return "abort", nil
	}}
	_, err := s.conflict("p", nil, nil)
	if err == nil {
		t.Fatal("abort must produce an error (input ended)")
	}
}

// The DB snapshot is never overwritten by the file merge — it has its own
// three-way mode.
func TestIsDBSnapshot(t *testing.T) {
	if !isDBSnapshot(&manifest.Manifest{}, "home/.local/share/mimocode/mimocode.db") {
		t.Fatal("default DB path not detected")
	}
	if isDBSnapshot(&manifest.Manifest{}, "home/.local/share/mimocode/memory/MEMORY.md") {
		t.Fatal("false positive on user data")
	}
	m := &manifest.Manifest{DB: manifest.DB{ArchivePath: "home/custom/db.sqlite"}}
	if !isDBSnapshot(m, "home/custom/db.sqlite") {
		t.Fatal("manifest ArchivePath not detected")
	}
}

// Regression (1.3.0 merge): List with a nil Log must not panic when
// resolveManifest logs the two-pass note — callers without a logger (old
// cmdList) reached a nil slog.Logger. Guard added in List.
func TestListNilLogNoPanic(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "plain.tar.gz")
	if err := os.WriteFile(src, []byte("not an archive"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := List(Options{Src: src}) // nil Log on purpose
	if err == nil {
		t.Fatal("expected an error for a non-archive source")
	}
}
