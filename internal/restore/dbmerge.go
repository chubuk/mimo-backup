// DB three-way merge for mimocode.db (restore --merge).
//
// Inputs:
//
//	theirs — the archive's snapshot (extracted to a temp file by the caller),
//	ours   — the target's live DB (mimo is stopped by the proc gate),
//	base   — the pre-divergence state: the displaced DB of the newest
//	         generation that holds one (may be absent → two-way fallback:
//	         additions and updates apply, deletions are not detectable).
//
// Rules (plan §5):
//   - schema mismatch (sqlite_master) → the whole DB merge is refused with a
//     report and the DB is left untouched (DDL is not merged);
//   - only tables with a PRIMARY KEY merge; the rest are report-only;
//   - rows are matched by PK (never rowid) — the anti-duplicates guarantee;
//   - non-conflicting row changes apply; conflicting rows follow the
//     per-table policy (default report-only: the row keeps the target's
//     version and is listed for the user);
//   - triggers are dropped for the apply and recreated afterwards;
//   - FK stays off during the apply; PRAGMA foreign_key_check at the end —
//     violations abort the merge (the target is never replaced).
package restore

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/chubuk/mimo-backup/internal/archive"
	"github.com/chubuk/mimo-backup/internal/gens"
	"github.com/chubuk/mimo-backup/internal/manifest"
	_ "modernc.org/sqlite" // pure-Go SQLite driver (keeps the build cgo-free)
)

// DB conflict policies (--db-policy table=policy).
const (
	DBTheirsWins = "theirs-wins"
	DBOursWins   = "ours-wins"
	DBReportOnly = "report-only"
)

// dbPolicies is the set accepted by --db-policy.
var dbPolicies = []string{DBTheirsWins, DBOursWins, DBReportOnly}

// ValidateDBPolicy reports whether s is a known DB conflict policy.
func ValidateDBPolicy(s string) error {
	for _, p := range dbPolicies {
		if p == s {
			return nil
		}
	}
	return fmt.Errorf("неизвестная политика --db-policy %q (допустимо: %s)", s, strings.Join(dbPolicies, ", "))
}

// DBTableReport summarizes one table's merge outcome.
type DBTableReport struct {
	Table       string
	Added       int // строк взято из архива
	Updated     int // обновлено из архива
	Deleted     int // удалено по версии архива
	Unchanged   int
	TookTheirs  int // конфликтов разрешено в пользу архива
	KeptOurs    int // конфликтов разрешено в пользу цели
	ReportOnly  int // конфликтов оставлено цели и перечислено (report-only)
	ConflictPKs []string
	NoPK        bool // таблица без PRIMARY KEY — не сливается
}

// DBMergeReport is the outcome of one DB merge (or the reason it refused).
type DBMergeReport struct {
	Applied    bool
	Aborted    string // причина отказа (схема/FK) — БД не тронута
	SchemaDiff []string
	NoPKTables []string
	Tables     []DBTableReport
}

// Totals sums the per-table counters.
func (r *DBMergeReport) Totals() (added, updated, deleted, conflicts int) {
	for _, t := range r.Tables {
		added += t.Added
		updated += t.Updated
		deleted += t.Deleted
		conflicts += t.TookTheirs + t.KeptOurs + t.ReportOnly
	}
	return added, updated, deleted, conflicts
}

// dbChange is one planned row operation.
type dbChange struct {
	key      string
	row      map[string]any // theirs' row; nil = deletion
	theirsOp string         // "insert" | "update" | "delete"
	oursOp   string         // "" (цель не меняла) | "insert" | "update" | "delete"
}

// dbMergeOptions configures one DB merge run.
type dbMergeOptions struct {
	Theirs   string // архивный снапшот БД (временный файл)
	Ours     string // текущая БД цели
	Base     string // общая база ("" → two-way)
	Result   string // путь результата (временный; подмена — на вызывающем)
	Policies map[string]string
	Default  string
	DryRun   bool
}

// mergeDB performs the three-way merge and returns the report. On
// Applied=true the merged DB sits at opts.Result (the caller replaces the
// target atomically); otherwise the DB is untouched.
func mergeDB(opts dbMergeOptions) (*DBMergeReport, error) {
	rep := &DBMergeReport{}

	oursConn, err := sql.Open("sqlite", opts.Ours+"?mode=ro")
	if err != nil {
		return nil, fmt.Errorf("открыть БД цели: %w", err)
	}
	defer oursConn.Close()
	if err := oursConn.Ping(); err != nil {
		return nil, fmt.Errorf("БД цели не читается: %w", err)
	}

	theirsConn, err := sql.Open("sqlite", opts.Theirs+"?mode=ro")
	if err != nil {
		return nil, fmt.Errorf("открыть БД архива: %w", err)
	}
	defer theirsConn.Close()
	if err := theirsConn.Ping(); err != nil {
		return nil, fmt.Errorf("БД архива не читается: %w", err)
	}

	var baseConn *sql.DB
	if opts.Base != "" {
		baseConn, err = sql.Open("sqlite", opts.Base+"?mode=ro")
		if err != nil {
			return nil, fmt.Errorf("открыть базу: %w", err)
		}
		defer baseConn.Close()
	}

	// Schema check: ours vs theirs must match exactly (DDL is not merged).
	schemaOurs, err := readSchema(oursConn)
	if err != nil {
		return nil, err
	}
	schemaTheirs, err := readSchema(theirsConn)
	if err != nil {
		return nil, err
	}
	if diff := schemaDiff(schemaOurs, schemaTheirs); len(diff) > 0 {
		rep.Aborted = "схемы различаются (DDL не мержится)"
		rep.SchemaDiff = diff
		return rep, nil
	}

	tables, err := listTables(oursConn)
	if err != nil {
		return nil, err
	}

	var mergedConn *sql.DB
	if !opts.DryRun {
		// ours (incl. its WAL, seen by the read connection) → clean copy to
		// build the result on.
		if _, err := oursConn.Exec("VACUUM INTO '" + sqlQuote(opts.Result) + "'"); err != nil {
			return nil, fmt.Errorf("копия БД цели: %w", err)
		}
		mergedConn, err = sql.Open("sqlite", opts.Result)
		if err != nil {
			return nil, fmt.Errorf("открыть результат: %w", err)
		}
		defer mergedConn.Close()
		if _, err := mergedConn.Exec("PRAGMA foreign_keys=OFF"); err != nil {
			return nil, err
		}
		triggers, err := dropTriggers(mergedConn)
		if err != nil {
			return nil, err
		}
		defer restoreTriggers(mergedConn, triggers)
	}

	for _, t := range tables {
		tr, err := mergeTable(opts, t, baseConn, oursConn, theirsConn, mergedConn)
		if err != nil {
			return nil, fmt.Errorf("таблица %s: %w", t, err)
		}
		rep.Tables = append(rep.Tables, tr)
		if tr.NoPK {
			rep.NoPKTables = append(rep.NoPKTables, t)
		}
	}

	if opts.DryRun {
		return rep, nil
	}

	// FK validation on the result: violations abort — the target is never
	// replaced with a referentially broken DB.
	if viol := foreignKeyViolations(mergedConn); len(viol) > 0 {
		rep.Aborted = "нарушения внешних ключей в результате (" + strings.Join(firstN(viol, 5), ", ") + ")"
		return rep, nil
	}
	// Leave a sidecar-free, compacted file for the atomic rename.
	if _, err := mergedConn.Exec("PRAGMA journal_mode=DELETE"); err != nil {
		return nil, err
	}
	if _, err := mergedConn.Exec("VACUUM"); err != nil {
		return nil, err
	}
	if err := mergedConn.Close(); err != nil {
		return nil, err
	}
	rep.Applied = true
	return rep, nil
}

func sqlQuote(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

// dbObject is one sqlite_master row relevant to the schema check.
type dbObject struct {
	Type string
	Name string
	SQL  string
}

func readSchema(conn *sql.DB) ([]dbObject, error) {
	rows, err := conn.Query(`SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name`)
	if err != nil {
		return nil, fmt.Errorf("схема: %w", err)
	}
	defer rows.Close()
	var out []dbObject
	for rows.Next() {
		var o dbObject
		var sqlv sql.NullString
		if err := rows.Scan(&o.Type, &o.Name, &sqlv); err != nil {
			return nil, err
		}
		o.SQL = sqlv.String
		out = append(out, o)
	}
	return out, rows.Err()
}

func schemaDiff(a, b []dbObject) []string {
	ma := map[string]string{}
	for _, o := range a {
		ma[o.Type+"/"+o.Name] = o.SQL
	}
	var diff []string
	mb := map[string]bool{}
	for _, o := range b {
		key := o.Type + "/" + o.Name
		mb[key] = true
		if old, ok := ma[key]; !ok {
			diff = append(diff, "только в архиве: "+o.Type+" "+o.Name)
		} else if old != o.SQL {
			diff = append(diff, "изменён: "+o.Type+" "+o.Name)
		}
	}
	for _, o := range a {
		if !mb[o.Type+"/"+o.Name] {
			diff = append(diff, "только на цели: "+o.Type+" "+o.Name)
		}
	}
	sort.Strings(diff)
	return diff
}

func listTables(conn *sql.DB) ([]string, error) {
	rows, err := conn.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// qIdent quotes an identifier for SQL.
func qIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// tableInfo carries the columns and the PK order of one table.
type tableInfo struct {
	Cols   []string
	PKCols []string // in PK order (pk=1..n)
}

func readTableInfo(conn *sql.DB, table string) (*tableInfo, error) {
	rows, err := conn.Query("PRAGMA table_info(" + qIdent(table) + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	info := &tableInfo{}
	type pkCol struct {
		name string
		ord  int
	}
	var pks []pkCol
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		info.Cols = append(info.Cols, name)
		if pk > 0 {
			pks = append(pks, pkCol{name, pk})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(pks, func(i, j int) bool { return pks[i].ord < pks[j].ord })
	for _, c := range pks {
		info.PKCols = append(info.PKCols, c.name)
	}
	return info, nil
}

// loadRows reads a whole table keyed by its PK tuple. Values keep their
// driver representation ([]byte stays []byte for faithful re-inserts);
// keys are built from typed value strings.
func loadRows(conn *sql.DB, table string, info *tableInfo) (map[string]map[string]any, error) {
	quoted := make([]string, len(info.Cols))
	for i, c := range info.Cols {
		quoted[i] = qIdent(c)
	}
	rows, err := conn.Query("SELECT " + strings.Join(quoted, ", ") + " FROM " + qIdent(table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	vals := make([]any, len(info.Cols))
	ptrs := make([]any, len(info.Cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	out := map[string]map[string]any{}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := map[string]any{}
		keyParts := make([]string, 0, len(info.PKCols))
		for i, c := range info.Cols {
			row[c] = vals[i]
			for _, pk := range info.PKCols {
				if pk == c {
					keyParts = append(keyParts, valueKey(vals[i]))
				}
			}
		}
		out[strings.Join(keyParts, "\x00")] = row
	}
	return out, rows.Err()
}

// valueKey renders a value as a typed, collision-free string. NOTE: NUL
// bytes inside text/blob PK values would break the join separator —
// acceptable for id-like primary keys.
func valueKey(v any) string {
	switch x := v.(type) {
	case nil:
		return "\x01nil"
	case []byte:
		return "\x01b:" + string(x)
	case string:
		return "\x01s:" + x
	case int64:
		return fmt.Sprintf("\x01i:%d", x)
	case float64:
		return fmt.Sprintf("\x01f:%v", x)
	default:
		return fmt.Sprintf("\x01o:%v", x)
	}
}

func unkey(s string) any {
	switch {
	case s == "\x01nil":
		return nil
	case strings.HasPrefix(s, "\x01b:"):
		return []byte(strings.TrimPrefix(s, "\x01b:"))
	case strings.HasPrefix(s, "\x01s:"):
		return strings.TrimPrefix(s, "\x01s:")
	case strings.HasPrefix(s, "\x01i:"):
		var v int64
		fmt.Sscanf(strings.TrimPrefix(s, "\x01i:"), "%d", &v)
		return v
	case strings.HasPrefix(s, "\x01f:"):
		var v float64
		fmt.Sscanf(strings.TrimPrefix(s, "\x01f:"), "%g", &v)
		return v
	}
	return s
}

// rowsEqual compares rows by normalized value (bytes vs string are equal).
func rowsEqual(a, b map[string]any) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !valuesEqual(va, vb) {
			return false
		}
	}
	return true
}

func valuesEqual(a, b any) bool {
	if ab, ok := a.([]byte); ok {
		if bb, ok2 := b.([]byte); ok2 {
			return string(ab) == string(bb)
		}
		return string(ab) == fmt.Sprint(b)
	}
	if bb, ok := b.([]byte); ok {
		return fmt.Sprint(a) == string(bb)
	}
	return a == b
}

// mergeTable computes and applies one table's three-way diff.
func mergeTable(opts dbMergeOptions, table string, baseConn, oursConn, theirsConn, mergedConn *sql.DB) (DBTableReport, error) {
	tr := DBTableReport{Table: table}
	info, err := readTableInfo(theirsConn, table)
	if err != nil {
		return tr, err
	}
	if len(info.PKCols) == 0 {
		tr.NoPK = true
		return tr, nil
	}
	theirs, err := loadRows(theirsConn, table, info)
	if err != nil {
		return tr, err
	}
	ours, err := loadRows(oursConn, table, info)
	if err != nil {
		return tr, err
	}
	var base map[string]map[string]any
	if baseConn != nil {
		base, err = loadRows(baseConn, table, info)
		if err != nil {
			return tr, err
		}
	}

	policy := opts.Default
	if policy == "" {
		policy = DBReportOnly
	}
	if p, ok := opts.Policies[table]; ok {
		policy = p
	}

	var plan []dbChange
	seen := map[string]bool{}
	for key, trow := range theirs {
		seen[key] = true
		brow, inBase := base[key]
		orow, inOurs := ours[key]
		var theirsOp string
		switch {
		case !inBase:
			theirsOp = "insert"
		case rowsEqual(brow, trow):
			theirsOp = ""
		default:
			theirsOp = "update"
		}
		if theirsOp == "" {
			continue // the archive didn't touch this row
		}
		var oursOp string
		switch {
		case !inBase && inOurs:
			oursOp = "insert"
		case inBase && !inOurs:
			oursOp = "delete"
		case inBase && inOurs && !rowsEqual(brow, orow):
			oursOp = "update"
		}
		switch {
		case theirsOp == "delete":
			if !inOurs {
				tr.Deleted++ // the target deleted it too: no-op
				continue
			}
			plan = append(plan, dbChange{key: key, row: nil, theirsOp: "delete", oursOp: oursOp})
		case !inOurs:
			if theirsOp == "insert" {
				// New in the archive, absent on the target: apply.
				tr.Added++
				plan = append(plan, dbChange{key: key, row: trow, theirsOp: "insert"})
			} else {
				// Updated in the archive, deleted on the target: conflict.
				plan = append(plan, dbChange{key: key, row: trow, theirsOp: theirsOp, oursOp: "delete"})
			}
		case rowsEqual(orow, trow):
			tr.Unchanged++ // both sides converged
		case oursOp == "":
			// Only the archive changed it.
			tr.Updated++
			plan = append(plan, dbChange{key: key, row: trow, theirsOp: theirsOp})
		default:
			// Both changed it differently: conflict.
			plan = append(plan, dbChange{key: key, row: trow, theirsOp: theirsOp, oursOp: oursOp})
		}
	}
	// Rows deleted in the archive and untouched on the target (needs a base).
	for key := range ours {
		if seen[key] || base == nil {
			continue
		}
		if _, inBase := base[key]; inBase {
			tr.Deleted++
			plan = append(plan, dbChange{key: key, row: nil, theirsOp: "delete"})
		}
	}

	tr.ConflictPKs = []string{}
	for _, ch := range plan {
		if ch.oursOp == "" {
			// The target didn't touch this row: theirs wins outright.
			if !opts.DryRun {
				if err := applyDBChange(mergedConn, table, info, ch); err != nil {
					return tr, err
				}
			}
			continue
		}
		// Conflict: the per-table policy decides.
		switch policy {
		case DBTheirsWins:
			if !opts.DryRun {
				if err := applyDBChange(mergedConn, table, info, ch); err != nil {
					return tr, err
				}
			}
			tr.TookTheirs++
		case DBOursWins:
			tr.KeptOurs++
		default: // report-only
			tr.ReportOnly++
			tr.ConflictPKs = append(tr.ConflictPKs, displayKey(ch.key))
		}
	}
	sort.Strings(tr.ConflictPKs)
	return tr, nil
}

// displayKey strips the type prefixes of a composite key for the report.
func displayKey(key string) string {
	parts := strings.Split(key, "\x00")
	for i, p := range parts {
		parts[i] = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(p, "\x01b:"), "\x01s:"), "\x01i:")
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

// applyDBChange writes one row change into the merged DB.
func applyDBChange(conn *sql.DB, table string, info *tableInfo, ch dbChange) error {
	if ch.row == nil { // deletion
		_, err := conn.Exec("DELETE FROM "+qIdent(table)+" WHERE "+pkWhere(info), pkArgs(info, ch.key)...)
		return err
	}
	cols := make([]string, 0, len(info.Cols))
	args := make([]any, 0, len(info.Cols))
	for _, c := range info.Cols {
		cols = append(cols, qIdent(c))
		args = append(args, ch.row[c])
	}
	if ch.theirsOp == "insert" {
		ph := make([]string, len(cols))
		for i := range cols {
			ph[i] = "?"
		}
		_, err := conn.Exec("INSERT INTO "+qIdent(table)+" ("+strings.Join(cols, ", ")+") VALUES ("+strings.Join(ph, ", ")+")", args...)
		return err
	}
	sets := make([]string, 0, len(cols))
	for _, c := range cols {
		sets = append(sets, c+"=?")
	}
	args = append(args, pkArgs(info, ch.key)...)
	_, err := conn.Exec("UPDATE "+qIdent(table)+" SET "+strings.Join(sets, ", ")+" WHERE "+pkWhere(info), args...)
	return err
}

func pkWhere(info *tableInfo) string {
	parts := make([]string, len(info.PKCols))
	for i, c := range info.PKCols {
		parts[i] = qIdent(c) + "=?"
	}
	return strings.Join(parts, " AND ")
}

func pkArgs(info *tableInfo, key string) []any {
	parts := strings.Split(key, "\x00")
	args := make([]any, len(info.PKCols))
	for i := range args {
		args[i] = unkey(parts[i])
	}
	return args
}

func dropTriggers(conn *sql.DB) ([]dbObject, error) {
	objs, err := readSchema(conn)
	if err != nil {
		return nil, err
	}
	var triggers []dbObject
	for _, o := range objs {
		if o.Type != "trigger" || o.SQL == "" {
			continue
		}
		triggers = append(triggers, o)
		if _, err := conn.Exec("DROP TRIGGER " + qIdent(o.Name)); err != nil {
			return triggers, err
		}
	}
	return triggers, nil
}

func restoreTriggers(conn *sql.DB, triggers []dbObject) {
	if conn == nil {
		return
	}
	for _, t := range triggers {
		_, _ = conn.Exec(t.SQL)
	}
}

func foreignKeyViolations(conn *sql.DB) []string {
	rows, err := conn.Query("PRAGMA foreign_key_check")
	if err != nil {
		return []string{"foreign_key_check: " + err.Error()}
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var table string
		var rowid int64
		var parent, fkid any
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return append(out, err.Error())
		}
		out = append(out, fmt.Sprintf("%s rowid=%d", table, rowid))
	}
	return out
}

// ---------------------------------------------------------------------------
// Orchestration inside restore --merge

// runDBMerge orchestrates the three-way DB merge after a successful file
// merge: extract theirs to a temp file, find the base (displaced DB of the
// newest generation), merge, and replace the target's DB atomically with
// per-file displaced insurance. Refusals (schema/FK) are reported and leave
// the DB untouched; only infrastructure errors return an error.
func runDBMerge(o Options, m *manifest.Manifest, g *gens.Generation) error {
	if o.NoDBMerge || m.DB.ArchivePath == "" {
		return nil
	}
	rel, err := archive.HomeRel(m.DB.ArchivePath)
	if err != nil {
		return nil // odd archive path — do not touch
	}
	ours := filepath.Join(o.Home, filepath.FromSlash(rel))
	log := o.Log

	// A DB torn at backup time (mid-rewrite) carries a zero-padded tail: the
	// size check below would pass but sqlite would see garbage. Refuse early
	// with a clear message — the target DB stays untouched.
	for _, t := range m.Torn {
		if t == m.DB.ArchivePath {
			log.Warn("БД в архиве усечена при бэкапе (torn) — трёхстороннее слияние пропущено, целевая БД не тронута")
			return nil
		}
	}

	var cleanup []string
	defer func() {
		for _, p := range cleanup {
			os.Remove(p)
		}
	}()

	if _, err := os.Stat(ours); os.IsNotExist(err) {
		// Fresh machine: the archive's DB is the only version — write it
		// through the journal like any other file.
		return writeDBFromArchive(o, m, g, ours, rel)
	}

	theirs, err := extractArchiveDB(o, m, filepath.Dir(ours))
	if err != nil {
		return err
	}
	cleanup = append(cleanup, theirs)
	result := theirs + ".merged"
	cleanup = append(cleanup, result)

	// Snapshot ours (+ sidecars) before any sqlite driver touches it:
	// modernc.org/sqlite deletes a closed database's -wal/-shm when its
	// header turns out invalid — and the target's own sidecars must never
	// be deleted by a failed probe (the wal may hold committed rows). The
	// originals are only ever moved by the displace step below.
	snapDir, snap, err := snapshotOurs(ours)
	if err != nil {
		return err
	}
	defer os.RemoveAll(snapDir)

	opts := dbMergeOptions{
		Theirs: theirs, Ours: snap, Base: gens.LatestDisplacedOf(o.Home, rel),
		Result: result, Policies: o.DBPolicies, Default: DBReportOnly,
	}
	rep, err := mergeDB(opts)
	if err != nil {
		return fmt.Errorf("слияние БД: %w", err)
	}
	logDBReport(log, rep, opts.Base != "")
	if !rep.Applied {
		return nil // отказ (схема/FK) — БД не тронута, отчёт выведен
	}

	// Atomic replace with per-file displaced insurance for db/-wal/-shm.
	jr, err := g.OpenJournal()
	if err != nil {
		return err
	}
	defer jr.Close()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		p := ours + suffix
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		if err := displacePerFile(g, jr, o.Home, rel+suffix); err != nil {
			return err
		}
	}
	if err := os.Rename(result, ours); err != nil {
		return fmt.Errorf("подмена БД: %w", err)
	}
	if err := syncDirPath(filepath.Dir(ours)); err != nil {
		return err
	}
	sum, _, err := archive.HashFile(ours)
	if err != nil {
		return err
	}
	return jr.RecordWritten(gens.ExtractedEntry{Path: rel, Type: "file", SHA256: sum})
}

// snapshotOurs copies ours (+ its -wal/-shm when present) into a temp
// directory next to it and returns (dir, snapshot db path). The merge reads
// the frozen copy — mimo is stopped (process gate), so the copy is
// consistent with what a direct read would have seen.
func snapshotOurs(ours string) (string, string, error) {
	dir, err := os.MkdirTemp(filepath.Dir(ours), ".db-ours-*.snap")
	if err != nil {
		return "", "", err
	}
	snap := filepath.Join(dir, "db.sqlite")
	if err := copyFileSync(ours, snap); err != nil {
		os.RemoveAll(dir)
		return "", "", err
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(ours + suf); err != nil {
			continue
		}
		if err := copyFileSync(ours+suf, snap+suf); err != nil {
			os.RemoveAll(dir)
			return "", "", err
		}
	}
	return dir, snap, nil
}

func copyFileSync(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// writeDBFromArchive restores the archive's DB on a machine that has none.
func writeDBFromArchive(o Options, m *manifest.Manifest, g *gens.Generation, ours, rel string) error {
	theirs, err := extractArchiveDB(o, m, filepath.Dir(ours))
	if err != nil {
		return err
	}
	defer os.Remove(theirs)

	jr, err := g.OpenJournal()
	if err != nil {
		return err
	}
	defer jr.Close()
	if err := jr.Record(gens.ExtractedEntry{Path: rel, Type: "file", Intent: true}); err != nil {
		return err
	}
	if err := os.Rename(theirs, ours); err != nil {
		return err
	}
	if err := syncDirPath(filepath.Dir(ours)); err != nil {
		return err
	}
	sum, _, err := archive.HashFile(ours)
	if err != nil {
		return err
	}
	return jr.RecordWritten(gens.ExtractedEntry{Path: rel, Type: "file", SHA256: sum})
}

// extractArchiveDB streams the archive's DB snapshot into a temp file in
// dir (so the later rename stays on one filesystem).
func extractArchiveDB(o Options, m *manifest.Manifest, dir string) (string, error) {
	f, err := openSource(o.Src, o.Passphrase)
	if err != nil {
		return "", err
	}
	defer f.Close()
	tr, closer, err := archive.ReadCloser(f)
	if err != nil {
		return "", err
	}
	defer closer.Close()
	tmp, err := os.CreateTemp(dir, ".db-theirs-*.sqlite")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	matched := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			tmp.Close()
			os.Remove(name)
			return "", err
		}
		if hdr.Name != m.DB.ArchivePath {
			continue
		}
		matched = true
		n, err := io.Copy(tmp, tr)
		if err != nil {
			tmp.Close()
			os.Remove(name)
			return "", err
		}
		if m.DB.Bytes > 0 && n != m.DB.Bytes {
			tmp.Close()
			os.Remove(name)
			return "", fmt.Errorf("%w: БД в архиве усечена (%d из %d байт)", ErrVerify, n, m.DB.Bytes)
		}
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			os.Remove(name)
			return "", err
		}
		break
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	if !matched {
		os.Remove(name)
		return "", fmt.Errorf("БД %s не найдена в архиве", m.DB.ArchivePath)
	}
	return name, nil
}

// logDBReport surfaces the merge outcome; every refusal keeps the DB intact.
func logDBReport(log *slog.Logger, rep *DBMergeReport, hasBase bool) {
	if rep.Aborted != "" {
		log.Warn("БД не слита — цель не тронута", "reason", rep.Aborted,
			"diff", strings.Join(firstN(rep.SchemaDiff, 10), "; "))
		return
	}
	for _, t := range rep.Tables {
		if t.NoPK {
			log.Warn("БД: таблица без PRIMARY KEY — не слита", "table", t.Table)
			continue
		}
		if t.ReportOnly > 0 {
			log.Warn("БД: конфликты оставлены на цели (report-only)", "table", t.Table,
				"rows", t.ReportOnly, "pks", strings.Join(firstN(t.ConflictPKs, 10), ", "))
		}
		log.Info("БД таблица", "table", t.Table,
			"added", t.Added, "updated", t.Updated, "deleted", t.Deleted,
			"conflicts_theirs", t.TookTheirs, "conflicts_ours", t.KeptOurs)
	}
	added, updated, deleted, conflicts := rep.Totals()
	log.Info("БД: слияние завершено", "base", hasBase,
		"added", added, "updated", updated, "deleted", deleted, "conflicts", conflicts)
}

// planDBMergeDryRun logs what the DB merge would do, without writing.
func planDBMergeDryRun(o Options, m *manifest.Manifest) {
	if o.NoDBMerge || m.DB.ArchivePath == "" {
		return
	}
	rel, err := archive.HomeRel(m.DB.ArchivePath)
	if err != nil {
		return
	}
	ours := filepath.Join(o.Home, filepath.FromSlash(rel))
	if _, err := os.Stat(ours); os.IsNotExist(err) {
		o.Log.Info("БД: на цели отсутствует — будет записана из архива", "path", rel)
		return
	}
	theirs, err := extractArchiveDB(o, m, os.TempDir())
	if err != nil {
		o.Log.Warn("БД: план недоступен", "err", err)
		return
	}
	defer os.Remove(theirs)
	base := gens.LatestDisplacedOf(o.Home, rel)
	rep, err := mergeDB(dbMergeOptions{
		Theirs: theirs, Ours: ours, Base: base,
		Policies: o.DBPolicies, Default: DBReportOnly, DryRun: true,
	})
	if err != nil {
		o.Log.Warn("БД: план недоступен", "err", err)
		return
	}
	logDBReport(o.Log, rep, base != "")
}
