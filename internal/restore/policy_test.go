package restore

import (
	"testing"

	"github.com/chubuk/mimo-backup/internal/manifest"
)

func TestIsMachineLocalBoundaries(t *testing.T) {
	machine := []string{
		"home/.mimocode",
		"home/.mimocode/bin/mimo",
		"home/.mimocode/node_modules/@mimo-ai/plugin/dist/index.js",
		"home/.cache/mimocode",
		"home/.cache/mimocode/bin/rg",
		"home/.config/mimocode/node_modules/x/y.node",
		// Project-level plugin deps are machine-local too (Q-4): native
		// modules built for the source platform break plugins on the target.
		"home/projects/alpha/.mimocode/node_modules/x/y.node",
		"home/projects/alpha/.mimocode/node_modules",
	}
	for _, p := range machine {
		if !isMachineLocal(p) {
			t.Errorf("%s must be machine-local", p)
		}
	}
	user := []string{
		"home/.mimocode2/bin/mimo",               // prefix boundary
		"home/.cache/mimocode-other/version",     // prefix boundary
		"home/.config/mimocode/mimocode.jsonc",   // config itself is user data
		"home/.config/mimocode/node_modules2/x",  // prefix boundary
		"home/projects/alpha/.mimocode/settings", // project-local config
		"home/projects/alpha/.mimocode/plans/x",  // project-local data
		"home/projects/alpha/.mimocode/skills",   // project-local data
		"home/.local/share/mimocode/mimocode.db",
	}
	for _, p := range user {
		if isMachineLocal(p) {
			t.Errorf("%s must NOT be machine-local", p)
		}
	}
}

// The manifest advertises what restore skips; it must not drift from the
// policy actually applied by the restore code.
func TestRestoreSkipDefaultMatchesMachineLocal(t *testing.T) {
	m := manifest.New()
	listed := map[string]bool{}
	for _, p := range m.RestoreSkipDefault {
		listed[p] = true
	}
	for _, p := range machineLocalRoots {
		if !listed[p] {
			t.Errorf("RestoreSkipDefault is missing %q", p)
		}
	}
}

// Machine-local archive entries must not become restore roots — otherwise the
// displacement step would move a working installation away.
func TestRestoreRootsExcludeMachineLocal(t *testing.T) {
	m := manifest.New()
	m.Files = []manifest.FileEntry{
		{Path: "home/.mimocode", Type: "dir"},
		{Path: "home/.mimocode/bin/mimo", Type: "file"},
		{Path: "home/.cache/mimocode/version", Type: "file"},
		{Path: "home/.config/mimocode/node_modules/x/y.node", Type: "file"},
		{Path: "home/.local/share/mimocode/mimocode.db", Type: "file"},
		{Path: "home/.local/share/mimocode/memory", Type: "dir"},
	}
	roots := restoreRoots(m, Options{})
	if len(roots) == 0 {
		t.Fatal("expected user data roots")
	}
	for _, r := range roots {
		if isMachineLocal("home/" + r) {
			t.Errorf("machine-local root would be displaced: %s", r)
		}
	}
	// Control: user data is still a restore root.
	found := false
	for _, r := range roots {
		if r == ".local/share/mimocode/mimocode.db" || r == ".local/share/mimocode/memory" {
			found = true
		}
	}
	if !found {
		t.Fatalf("user data lost from the root set: %v", roots)
	}
	if leaves, _, _ := writeSet(m, Options{}); len(leaves) == 0 {
		t.Fatal("write set is empty: user files would not be restored")
	}
}
