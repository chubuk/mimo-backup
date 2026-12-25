package backup

import "testing"

// Git commit-message drafts are excluded: they are rewritten by every git
// operation and a file shrinking mid-backup tears its entry on nearly every
// run (incident 2026-12-25, COMMIT_EDITMSG checksum mismatch).
func TestIsTransientGitEditMsg(t *testing.T) {
	for _, p := range []string{
		"home/projects/alpha/.git/COMMIT_EDITMSG",
		"home/projects/alpha/.git/MERGE_MSG",
		"home/projects/alpha/.git/TAG_EDITMSG",
		"home/mimo-backup/.git/COMMIT_EDITMSG",
	} {
		if !isTransient(p, "COMMIT_EDITMSG") {
			t.Fatalf("%s not excluded as transient", p)
		}
	}
	// Same name outside .git is ordinary data.
	if isTransient("home/notes/COMMIT_EDITMSG", "COMMIT_EDITMSG") {
		t.Fatal("false positive outside .git")
	}
}
