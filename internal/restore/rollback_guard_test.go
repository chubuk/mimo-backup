package restore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/chubuk/mimo-backup/internal/gens"
)

// seedDisplacedGen creates the newest generation holding per-file displaced
// originals (contents placed into the displaced/ tree), as a merge restore
// would leave it.
func seedDisplacedGen(t *testing.T, home string, displaced map[string]string) {
	t.Helper()
	release, err := gens.LockStore(home)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	store, err := gens.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	g, err := store.NewGeneration("test.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	jr, err := g.OpenJournal()
	if err != nil {
		t.Fatal(err)
	}
	for rel, content := range displaced {
		disp := g.DisplacedPath(rel)
		if err := os.MkdirAll(filepath.Dir(disp), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(disp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := jr.Record(gens.ExtractedEntry{Path: rel, Type: "file", Displaced: true}); err != nil {
			t.Fatal(err)
		}
	}
	if err := jr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g.SaveMeta(); err != nil {
		t.Fatal(err)
	}
}

func setCurrent(t *testing.T, home, rel, content string) {
	t.Helper()
	p := filepath.Join(home, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, home, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A merge that displaced the target's db-wal/-shm but NOT the db itself
// (the incident 2026-12-25 failure) must not have those stale sidecars
// resurrected by a rollback: beside the current db they re-break mimo.
// The rest of the displaced set still comes back.
func TestRollbackSkipsOrphanDBSidecars(t *testing.T) {
	home := t.TempDir()
	const dbDir = ".local/share/mimocode"
	setCurrent(t, home, dbDir+"/mimocode.db-wal", "CURRENT-WAL")
	setCurrent(t, home, dbDir+"/mimocode.db-shm", "CURRENT-SHM")
	setCurrent(t, home, ".config/mimocode/AGENTS.md", "MERGED-AGENTS")

	seedDisplacedGen(t, home, map[string]string{
		dbDir + "/mimocode.db-wal":   "OLD-WAL",
		dbDir + "/mimocode.db-shm":   "OLD-SHM",
		".config/mimocode/AGENTS.md": "OLD-AGENTS",
	})

	if err := Rollback(RollbackOptions{Home: home, Yes: true, SkipProcGate: true}); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got := mustRead(t, home, dbDir+"/mimocode.db-wal"); got != "CURRENT-WAL" {
		t.Fatalf("orphan wal resurrected: %q", got)
	}
	if got := mustRead(t, home, dbDir+"/mimocode.db-shm"); got != "CURRENT-SHM" {
		t.Fatalf("orphan shm resurrected: %q", got)
	}
	if got := mustRead(t, home, ".config/mimocode/AGENTS.md"); got != "OLD-AGENTS" {
		t.Fatalf("displaced original not restored: %q", got)
	}
}

// A three-way DB merge displaces the trio together — that set is consistent
// and rollback must return all three files.
func TestRollbackRestoresConsistentDBTrio(t *testing.T) {
	home := t.TempDir()
	const dbDir = ".local/share/mimocode"
	files := map[string]string{
		dbDir + "/mimocode.db":     "OLD-DB",
		dbDir + "/mimocode.db-wal": "OLD-WAL",
		dbDir + "/mimocode.db-shm": "OLD-SHM",
	}
	seedDisplacedGen(t, home, files)
	for rel := range files {
		setCurrent(t, home, rel, "CURRENT-"+rel)
	}

	if err := Rollback(RollbackOptions{Home: home, Yes: true, SkipProcGate: true}); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	for rel, want := range files {
		if got := mustRead(t, home, rel); got != want {
			t.Fatalf("%s = %q, want %q", rel, got, want)
		}
	}
}
