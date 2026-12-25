package gens

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGenerationLifecycle(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.NewGeneration("/media/usb/x.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if g.Meta.Status != StatusInProgress {
		t.Fatalf("status = %s", g.Meta.Status)
	}

	j, err := g.OpenJournal()
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Record(ExtractedEntry{Path: ".local/share/mimocode/mimocode.db", Type: "file", SHA256: "abc"}); err != nil {
		t.Fatal(err)
	}
	if err := j.Record(ExtractedEntry{Path: ".config/mimocode", Type: "dir", Created: true}); err != nil {
		t.Fatal(err)
	}
	j.Close()

	entries, err := g.Extracted()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].SHA256 != "abc" || !entries[1].Created {
		t.Fatalf("entries = %+v", entries)
	}

	if err := g.SetStatus(StatusApplied); err != nil {
		t.Fatal(err)
	}
	// Reload from disk: meta must persist.
	gs, err := s.Generations()
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) != 1 || gs[0].Meta.Status != StatusApplied {
		t.Fatalf("reloaded = %+v", gs)
	}

	latest, err := s.Latest()
	if err != nil || latest == nil || latest.ID() != g.ID() {
		t.Fatalf("latest = %v, %v", latest, err)
	}
	// Rolled-back generations are not rollbackable.
	if err := g.SetStatus(StatusRolledBack); err != nil {
		t.Fatal(err)
	}
	latest, err = s.Latest()
	if err != nil {
		t.Fatal(err)
	}
	if latest != nil {
		t.Fatalf("latest after rollback = %v, want nil", latest)
	}
}

func TestDisplacedAndPrune(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	g1, _ := s.NewGeneration("a")
	g2, _ := s.NewGeneration("b")
	// Real flow: both restores finished before the newer one prunes.
	_ = g1.SetStatus(StatusApplied)
	_ = g2.SetStatus(StatusApplied)

	// Fake displaced data for both.
	for _, g := range []*Generation{g1, g2} {
		p := g.DisplacedPath(".config/mimocode")
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "x.json"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !g1.HasDisplaced() || !g2.HasDisplaced() {
		t.Fatal("displaced not detected")
	}

	pruned, err := s.PruneDisplaced(g2.ID())
	if err != nil {
		t.Fatal(err)
	}
	if len(pruned) != 1 || pruned[0] != g1.ID() {
		t.Fatalf("pruned = %v", pruned)
	}
	if g1.HasDisplaced() {
		t.Fatal("g1 displaced survived prune")
	}
	if !g2.HasDisplaced() {
		t.Fatal("g2 displaced must be kept")
	}
	// The pruned generation must be marked: rollback refuses it (B-2).
	gs, _ := s.Generations()
	for _, g := range gs {
		if g.Meta.ID == g1.ID() && !g.Meta.Pruned {
			t.Fatal("pruned flag not set on g1")
		}
		if g.Meta.ID == g2.ID() && g.Meta.Pruned {
			t.Fatal("pruned flag set on the keeper")
		}
	}
}

// B-1: the newest in-progress generation is a rollback candidate.
func TestLatestIncludesInProgress(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	g1, _ := s.NewGeneration("a")
	_ = g1.SetStatus(StatusApplied)
	g2, _ := s.NewGeneration("b") // in-progress: interrupted restore
	latest, err := s.Latest()
	if err != nil || latest == nil || latest.ID() != g2.ID() {
		t.Fatalf("latest = %v, %v; want in-progress %s", latest, err, g2.ID())
	}
}

// In-progress generations without displaced data and older than the sweep
// age are dead weight; everything else survives SweepStale.
func TestSweepStale(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewGeneration("a"); err != nil {
		t.Fatal(err)
	}
	stale, _ := s.NewGeneration("b")
	stale.Meta.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := stale.SaveMeta(); err != nil {
		t.Fatal(err)
	}
	withData, _ := s.NewGeneration("c")
	if err := os.MkdirAll(withData.DisplacedPath(".x"), 0o755); err != nil {
		t.Fatal(err)
	}
	swept, err := s.SweepStale(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(swept) != 1 || swept[0] != stale.ID() {
		t.Fatalf("swept = %v, want [%s]", swept, stale.ID())
	}
	gs, _ := s.Generations()
	for _, g := range gs {
		if g.Meta.ID == stale.ID() {
			if g.Meta.Status != StatusFailed {
				t.Fatal("stale generation not marked failed")
			}
			continue
		}
		if g.Meta.Status != StatusInProgress {
			t.Fatalf("%s status = %s, want in-progress", g.Meta.ID, g.Meta.Status)
		}
	}
}

// PruneDisplaced never touches in-progress generations: their displaced
// trees are the rollback insurance for an interrupted restore.
func TestPruneDisplacedSkipsInProgress(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	g1, _ := s.NewGeneration("a") // stays in-progress
	g2, _ := s.NewGeneration("b")
	_ = g2.SetStatus(StatusApplied)
	for _, g := range []*Generation{g1, g2} {
		p := g.DisplacedPath(".config/mimocode")
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "x.json"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pruned, err := s.PruneDisplaced(g2.ID())
	if err != nil {
		t.Fatal(err)
	}
	if len(pruned) != 0 {
		t.Fatalf("pruned = %v, want none (g1 is in-progress)", pruned)
	}
	if !g1.HasDisplaced() {
		t.Fatal("in-progress displaced was pruned")
	}
}

func TestLockStore(t *testing.T) {
	home := t.TempDir()
	release, err := LockStore(home)
	if err != nil {
		t.Fatal(err)
	}
	_, err = LockStore(home)
	if !errors.Is(err, ErrStoreLocked) {
		t.Fatalf("err = %v, want ErrStoreLocked", err)
	}
	release()
	again, err := LockStore(home)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	again()
}

// A rename failure that is not EXDEV must not fall back to copy-then-remove:
// merging into an existing dst and deleting the source loses data.
func TestMoveTreeNonExdevErrorKeepsSource(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a"), []byte("A"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(base, "dst") // non-empty dst blocks the rename
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "b"), []byte("B"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := MoveTree(src, dst); err == nil {
		t.Fatal("MoveTree must fail on non-empty dst, not merge")
	}
	if _, err := os.Stat(filepath.Join(src, "a")); err != nil {
		t.Fatal("source destroyed on non-EXDEV rename error")
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "b")); string(b) != "B" {
		t.Fatal("destination content was modified")
	}
}

// copyTree must preserve full directory modes (setgid included), directory
// mtimes, file modes and symlinks.
func TestCopyTreeMetadata(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src", "sub")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, os.FileMode(0o750)|os.ModeSetgid); err != nil { // chmod bypasses umask
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "f"), []byte("DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("f", filepath.Join(src, "ln")); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-24 * time.Hour).Round(time.Second)
	if err := os.Chtimes(src, old, old); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(base, "dst")
	if err := copyTree(filepath.Join(base, "src"), dst); err != nil {
		t.Fatal(err)
	}

	fi, err := os.Lstat(filepath.Join(dst, "sub"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o750 || fi.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("dir mode = %s, want 0750+setgid", fi.Mode())
	}
	if !fi.ModTime().Equal(old) {
		t.Fatalf("dir mtime = %v, want %v", fi.ModTime(), old)
	}
	fi, err = os.Lstat(filepath.Join(dst, "sub", "f"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %s, want 0600", fi.Mode())
	}
	fi, err = os.Lstat(filepath.Join(dst, "sub", "ln"))
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink not preserved: %v", err)
	}
}

func TestCleanupRetention(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	var gs []*Generation
	for i := 0; i < 5; i++ {
		g, err := s.NewGeneration("src")
		if err != nil {
			t.Fatal(err)
		}
		_ = g.SetStatus(StatusApplied)
		gs = append(gs, g)
	}
	removed, _, err := s.Cleanup(2, false, false)
	if err != nil {
		t.Fatal(err)
	}
	// keep 2 newest + nothing displaced → 3 removed.
	if len(removed) != 3 {
		t.Fatalf("removed = %v", removed)
	}
	all, _ := s.Generations()
	if len(all) != 2 {
		t.Fatalf("left = %d", len(all))
	}

	// Cleanup must not touch a generation that still holds displaced data.
	g, _ := s.NewGeneration("c")
	_ = g.SetStatus(StatusApplied)
	p := g.DisplacedPath(".x")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	removed, _, err = s.Cleanup(1, true, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range removed {
		if id == g.ID() {
			t.Fatal("cleanup removed the displaced rollback point")
		}
	}
}

func TestMoveTreeRenameAndCopy(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src", ".config", "mimocode")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.json"), []byte("A"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.json", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(base, "dst", ".config", "mimocode")
	if err := MoveTree(src, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("src survived move")
	}
	b, err := os.ReadFile(filepath.Join(dst, "a.json"))
	if err != nil || string(b) != "A" {
		t.Fatalf("content = %q, %v", b, err)
	}
	fi, err := os.Lstat(filepath.Join(dst, "link"))
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink not preserved: %v", err)
	}
}
