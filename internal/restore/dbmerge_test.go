package restore

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeDB creates a SQLite file with a schema and seed statements.
func makeDB(t *testing.T, path, schema string, seeds ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	for _, q := range seeds {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

// dbRows reads table contents as "pk → col=value" strings.
func dbRows(t *testing.T, path, table string) map[string]string {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query("SELECT id, name FROM " + qIdent(table))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			t.Fatal(err)
		}
		out[id] = name
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

const itemsSchema = "CREATE TABLE items (id TEXT PRIMARY KEY, name TEXT)"

// Three-way: archive-only changes apply, target-only changes stay, rows the
// archive deleted (and the target didn't touch) are removed, both-sides-new
// rows land in the result.
func TestMergeDBThreeWay(t *testing.T) {
	dir := t.TempDir()
	theirs, ours, base := filepath.Join(dir, "theirs.sqlite"), filepath.Join(dir, "ours.sqlite"), filepath.Join(dir, "base.sqlite")
	makeDB(t, base, itemsSchema,
		"INSERT INTO items VALUES ('a','v1'),('b','v1'),('c','v1')")
	makeDB(t, theirs, itemsSchema,
		"INSERT INTO items VALUES ('a','v2'),('b','v1'),('d','new-arch')") // a updated, c deleted, d added
	makeDB(t, ours, itemsSchema,
		"INSERT INTO items VALUES ('a','v1'),('b','v3'),('c','v1'),('e','new-ours')") // b updated, e added

	result := filepath.Join(dir, "merged.sqlite")
	rep, err := mergeDB(dbMergeOptions{Theirs: theirs, Ours: ours, Base: base, Result: result})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Applied {
		t.Fatalf("not applied: %+v", rep)
	}
	got := dbRows(t, result, "items")
	want := map[string]string{"a": "v2", "b": "v3", "d": "new-arch", "e": "new-ours"}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("row %s = %q, want %q (all: %v)", id, got[id], w, got)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("rows = %v, want %v", got, want)
	}
}

// Conflicting rows follow the per-table policy; the default (report-only)
// keeps the target's version and lists the PKs.
func TestMergeDBConflictPolicies(t *testing.T) {
	build := func(t *testing.T, dir string) (theirs, ours, base string) {
		theirs, ours, base = filepath.Join(dir, "theirs.sqlite"), filepath.Join(dir, "ours.sqlite"), filepath.Join(dir, "base.sqlite")
		makeDB(t, base, itemsSchema, "INSERT INTO items VALUES ('a','v1')")
		makeDB(t, theirs, itemsSchema, "INSERT INTO items VALUES ('a','arch')")
		makeDB(t, ours, itemsSchema, "INSERT INTO items VALUES ('a','ours')")
		return theirs, ours, base
	}

	dir := t.TempDir()
	theirs, ours, base := build(t, dir)
	result := filepath.Join(dir, "m.sqlite")
	rep, err := mergeDB(dbMergeOptions{Theirs: theirs, Ours: ours, Base: base, Result: result})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Applied || rep.Tables[0].ReportOnly != 1 || len(rep.Tables[0].ConflictPKs) != 1 {
		t.Fatalf("report-only expected: %+v", rep)
	}
	if got := dbRows(t, result, "items")["a"]; got != "ours" {
		t.Fatalf("report-only row = %q, want ours", got)
	}

	rep2, err := mergeDB(dbMergeOptions{
		Theirs: theirs, Ours: ours, Base: base,
		Result:   filepath.Join(dir, "m2.sqlite"),
		Policies: map[string]string{"items": DBTheirsWins},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rep2.Applied || rep2.Tables[0].TookTheirs != 1 {
		t.Fatalf("theirs-wins expected: %+v", rep2)
	}
	if got := dbRows(t, filepath.Join(dir, "m2.sqlite"), "items")["a"]; got != "arch" {
		t.Fatalf("theirs-wins row = %q, want arch", got)
	}

	rep3, err := mergeDB(dbMergeOptions{
		Theirs: theirs, Ours: ours, Base: base,
		Result:   filepath.Join(dir, "m3.sqlite"),
		Policies: map[string]string{"items": DBOursWins},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rep3.Applied || rep3.Tables[0].KeptOurs != 1 {
		t.Fatalf("ours-wins expected: %+v", rep3)
	}
	if got := dbRows(t, filepath.Join(dir, "m3.sqlite"), "items")["a"]; got != "ours" {
		t.Fatalf("ours-wins row = %q, want ours", got)
	}
}

// Schema mismatch refuses the whole merge; the target DB is untouched.
func TestMergeDBSchemaMismatch(t *testing.T) {
	dir := t.TempDir()
	theirs, ours, base := filepath.Join(dir, "theirs.sqlite"), filepath.Join(dir, "ours.sqlite"), filepath.Join(dir, "base.sqlite")
	makeDB(t, base, itemsSchema, "INSERT INTO items VALUES ('a','v1')")
	makeDB(t, theirs, "CREATE TABLE items (id TEXT PRIMARY KEY, name TEXT, extra TEXT)",
		"INSERT INTO items VALUES ('a','arch','x')")
	makeDB(t, ours, itemsSchema, "INSERT INTO items VALUES ('a','ours')")

	rep, err := mergeDB(dbMergeOptions{
		Theirs: theirs, Ours: ours, Base: base,
		Result: filepath.Join(dir, "m.sqlite"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Applied || rep.Aborted == "" || len(rep.SchemaDiff) == 0 {
		t.Fatalf("schema abort expected: %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(dir, "m.sqlite")); !os.IsNotExist(err) {
		t.Fatal("result file created despite schema abort")
	}
}

// Tables without PRIMARY KEY are report-only and never merged.
func TestMergeDBNoPKTable(t *testing.T) {
	dir := t.TempDir()
	theirs, ours := filepath.Join(dir, "theirs.sqlite"), filepath.Join(dir, "ours.sqlite")
	makeDB(t, theirs, "CREATE TABLE log (msg TEXT)", "INSERT INTO log VALUES ('arch')")
	makeDB(t, ours, "CREATE TABLE log (msg TEXT)", "INSERT INTO log VALUES ('ours')")

	rep, err := mergeDB(dbMergeOptions{
		Theirs: theirs, Ours: ours,
		Result: filepath.Join(dir, "m.sqlite"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Applied || len(rep.NoPKTables) != 1 || rep.NoPKTables[0] != "log" {
		t.Fatalf("no-PK report expected: %+v", rep)
	}
	// The no-PK table was not merged: the result keeps the target's rows.
	res, err := sql.Open("sqlite", filepath.Join(dir, "m.sqlite")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	var msg string
	if err := res.QueryRow("SELECT msg FROM log").Scan(&msg); err != nil {
		t.Fatal(err)
	}
	if msg != "ours" {
		t.Fatalf("no-PK table merged anyway: %q", msg)
	}
}

// Two-way (no base): archive additions apply, differing rows are conflicts
// (report-only keeps the target's), deletions are undetectable.
func TestMergeDBTwoWay(t *testing.T) {
	dir := t.TempDir()
	theirs, ours := filepath.Join(dir, "theirs.sqlite"), filepath.Join(dir, "ours.sqlite")
	makeDB(t, theirs, itemsSchema, "INSERT INTO items VALUES ('a','arch'),('d','new')")
	makeDB(t, ours, itemsSchema, "INSERT INTO items VALUES ('a','ours')")

	result := filepath.Join(dir, "m.sqlite")
	rep, err := mergeDB(dbMergeOptions{Theirs: theirs, Ours: ours, Result: result})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Applied {
		t.Fatalf("not applied: %+v", rep)
	}
	got := dbRows(t, result, "items")
	if got["a"] != "ours" || got["d"] != "new" || len(got) != 2 {
		t.Fatalf("two-way rows = %v", got)
	}
}

// FK violations abort: the target is never replaced with a broken DB.
func TestMergeDBFKViolation(t *testing.T) {
	dir := t.TempDir()
	fkSchema := "CREATE TABLE items (id TEXT PRIMARY KEY, name TEXT);" +
		"CREATE TABLE refs (id TEXT PRIMARY KEY, item TEXT REFERENCES items(id))"
	theirs, ours, base := filepath.Join(dir, "theirs.sqlite"), filepath.Join(dir, "ours.sqlite"), filepath.Join(dir, "base.sqlite")
	makeDB(t, base, fkSchema,
		"INSERT INTO items VALUES ('x','v1')",
		"INSERT INTO refs VALUES ('r1','x')")
	makeDB(t, theirs, fkSchema,
		// Archive deleted the parent row but has its own refs state.
		"INSERT INTO refs VALUES ('r1','x')")
	// Delete the parent in theirs (without touching refs — trigger-less).
	{
		db, err := sql.Open("sqlite", theirs)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec("PRAGMA foreign_keys=OFF"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("DELETE FROM items WHERE id='x'"); err != nil {
			t.Fatal(err)
		}
	}
	makeDB(t, ours, fkSchema,
		"INSERT INTO items VALUES ('x','v1')",
		"INSERT INTO refs VALUES ('r1','x')")

	rep, err := mergeDB(dbMergeOptions{Theirs: theirs, Ours: ours, Base: base, Result: filepath.Join(dir, "m.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Applied || rep.Aborted == "" || !strings.Contains(rep.Aborted, "внешних ключ") {
		t.Fatalf("FK abort expected: %+v", rep)
	}
	// The target's own DB must be untouched.
	if got := dbRows(t, ours, "items")["x"]; got != "v1" {
		t.Fatalf("target DB modified by aborted merge: %q", got)
	}
}
