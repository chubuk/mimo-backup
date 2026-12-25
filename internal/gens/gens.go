// Package gens stores restore generations under ~/.mimo-backup: displaced
// trees, the extracted-entry journal, status metadata, and the shared event
// log. A generation is the unit of rollback: restore creates one, rollback
// consumes one, cleanup prunes old ones.
package gens

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Layout under the store root (~/.mimo-backup):
//
//	generations/<id>/            id = UTC timestamp
//	  meta.json                  source, status, displaced roots, git commits
//	  displaced/<home-rel path>  trees taken aside before restore
//	  extracted.jsonl            every entry the restore wrote
//	settings-repo/               git copies of tracked settings (see vcs)
//	journal.jsonl                shared event log (restore/rollback/cleanup)
const (
	DirName        = ".mimo-backup"
	generationsDir = "generations"
	settingsRepo   = "settings-repo"
	eventLogName   = "journal.jsonl"
	metaName       = "meta.json"
	extractedName  = "extracted.jsonl"
	displacedName  = "displaced"
	lockName       = "lock"
)

// Status is the lifecycle state of a generation.
type Status string

const (
	StatusInProgress Status = "in-progress"
	StatusApplied    Status = "applied"
	StatusFailed     Status = "failed"
	StatusRolledBack Status = "rolled-back"
)

// Meta is the generation descriptor (meta.json).
type Meta struct {
	ID                string            `json:"id"`
	CreatedAt         time.Time         `json:"created_at"`
	Source            string            `json:"source"`
	Status            Status            `json:"status"`
	DisplacedRoots    []string          `json:"displaced_roots"`
	DirMTimes         map[string]string `json:"dir_mtimes,omitempty"` // home-rel → RFC3339Nano
	PreRestoreCommit  string            `json:"pre_restore_commit,omitempty"`
	PostRestoreCommit string            `json:"post_restore_commit,omitempty"`
	PreRollbackCommit string            `json:"pre_rollback_commit,omitempty"`
	// Pruned marks a generation whose displaced trees were removed by
	// PruneDisplaced: its journal alone can no longer drive a rollback.
	Pruned bool `json:"pruned,omitempty"`
}

// ExtractedEntry is one entry a restore wrote (or created) under $HOME.
type ExtractedEntry struct {
	Path    string `json:"path"` // home-relative
	Type    string `json:"type"` // "file" | "dir" | "symlink"
	Created bool   `json:"created,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Link    string `json:"link,omitempty"`
	// Intent marks the write-ahead record made before the entry is created.
	// Intent entries carry no hash; they exist so a crash can never leave an
	// unjournaled file behind. Rollback deletes them like any other entry
	// (removal is idempotent) but the conflict report skips them.
	Intent bool `json:"intent,omitempty"`
	// Displaced marks a per-file shelter: the target's version of Path was
	// moved into the generation's displaced/ tree before the archive's
	// version was written (merge mode). Rollback restores these instead of
	// deleting them.
	Displaced bool `json:"displaced,omitempty"`
}

// Event is one line of the shared journal.jsonl.
type Event struct {
	Event string    `json:"event"` // restore | rollback | cleanup | prune
	Gen   string    `json:"gen,omitempty"`
	At    time.Time `json:"at"`
	Note  string    `json:"note,omitempty"`
}

// Store is the ~/.mimo-backup root.
type Store struct {
	root string
}

// Open creates (if needed) and returns the store for a home directory.
func Open(home string) (*Store, error) {
	root := filepath.Join(home, DirName)
	if err := os.MkdirAll(filepath.Join(root, generationsDir), 0o700); err != nil {
		return nil, fmt.Errorf("mimo-backup store: %w", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, err
	}
	return &Store{root: root}, nil
}

// ErrStoreLocked reports that another mimo-backup process holds the store
// lock (exit 2 semantics: a mutating command is already running).
var ErrStoreLocked = errors.New("другой процесс mimo-backup работает")

// LockStore takes an exclusive non-blocking flock on <store>/lock so that
// restore / rollback / cleanup / fix-nested never interleave in the store.
// The returned release func unlocks and closes the lock file.
func LockStore(home string) (release func(), err error) {
	root := filepath.Join(home, DirName)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("mimo-backup store: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(root, lockName), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("mimo-backup lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: %s занят", ErrStoreLocked, filepath.Join(root, lockName))
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// Root returns the store root (~/.mimo-backup).
func (s *Store) Root() string { return s.root }

// SettingsRepo returns the git settings-repo path inside the store.
func (s *Store) SettingsRepo() string { return filepath.Join(s.root, settingsRepo) }

// NewGeneration creates the next generation directory and its meta.json.
// The ID is a UTC timestamp, unique per second: the directory itself is the
// atomic claim (os.Mkdir EEXIST → suffix _N), so two concurrent callers can
// never share an id.
func (s *Store) NewGeneration(source string) (*Generation, error) {
	base := time.Now().UTC().Format("20060102-150405")
	id := base
	for n := 1; ; n++ {
		err := os.Mkdir(filepath.Join(s.root, generationsDir, id), 0o700)
		if err == nil {
			break
		}
		if !os.IsExist(err) {
			return nil, err
		}
		id = fmt.Sprintf("%s_%d", base, n)
	}
	if err := os.MkdirAll(filepath.Join(s.root, generationsDir, id, displacedName), 0o700); err != nil {
		return nil, err
	}
	g := &Generation{dir: filepath.Join(s.root, generationsDir, id), store: s}
	g.Meta = Meta{
		ID:        id,
		CreatedAt: time.Now().UTC(),
		Source:    source,
		Status:    StatusInProgress,
	}
	if err := g.SaveMeta(); err != nil {
		return nil, err
	}
	return g, nil
}

// Generations returns all generations sorted by id (oldest first).
func (s *Store) Generations() ([]*Generation, error) {
	ents, err := os.ReadDir(filepath.Join(s.root, generationsDir))
	if err != nil {
		return nil, err
	}
	var out []*Generation
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		g, err := s.load(e.Name())
		if err != nil {
			continue // corrupt meta: skip, Cleanup can drop it
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta.ID < out[j].Meta.ID })
	return out, nil
}

// Latest returns the newest generation that rollback can consume: applied,
// failed, or in-progress (an interrupted restore whose displaced trees are
// still its rollback insurance), or nil when the stack is empty.
func (s *Store) Latest() (*Generation, error) {
	gs, err := s.Generations()
	if err != nil {
		return nil, err
	}
	for i := len(gs) - 1; i >= 0; i-- {
		switch gs[i].Meta.Status {
		case StatusApplied, StatusFailed, StatusInProgress:
			return gs[i], nil
		}
	}
	return nil, nil
}

// StaleSweepAge bounds how long an in-progress generation without displaced
// data is left alone: younger ones may predate the store lock (a live
// restore), older ones are definitively dead weight.
const StaleSweepAge = time.Hour

// LatestDisplacedOf returns the displaced copy of rel held by the newest
// generation, without creating the store (read-only — safe for dry-run).
// Generation ids sort chronologically, so a reverse scan finds the newest.
func LatestDisplacedOf(home, rel string) string {
	dir := filepath.Join(home, DirName, generationsDir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() > ents[j].Name() })
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name(), displacedName, filepath.FromSlash(rel))
		if _, err := os.Lstat(p); err == nil {
			return p
		}
	}
	return ""
}

// SweepStale marks stale in-progress generations (no displaced data, older
// than maxAge) as failed. Call it only while holding the store lock — under
// the lock any in-progress generation belongs to a dead process.
func (s *Store) SweepStale(maxAge time.Duration) ([]string, error) {
	gs, err := s.Generations()
	if err != nil {
		return nil, err
	}
	var swept []string
	for _, g := range gs {
		if g.Meta.Status != StatusInProgress || g.HasDisplaced() {
			continue
		}
		if time.Since(g.Meta.CreatedAt) < maxAge {
			continue
		}
		if err := g.SetStatus(StatusFailed); err != nil {
			return swept, err
		}
		swept = append(swept, g.Meta.ID)
	}
	return swept, nil
}

func (s *Store) load(id string) (*Generation, error) {
	dir := filepath.Join(s.root, generationsDir, id)
	b, err := os.ReadFile(filepath.Join(dir, metaName))
	if err != nil {
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m.ID == "" {
		m.ID = id
	}
	return &Generation{dir: dir, store: s, Meta: m}, nil
}

// LogEvent appends one event to the shared journal.
func (s *Store) LogEvent(e Event) error {
	e.At = time.Now().UTC()
	f, err := os.OpenFile(filepath.Join(s.root, eventLogName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// PruneDisplaced drops displaced trees of every finished generation except
// keepID, marking them meta-only (Meta.Pruned): their journals can no longer
// drive a rollback, and Rollback refuses such generations. In-progress
// generations are never pruned — their displaced trees are the rollback
// insurance for an interrupted restore. Returns the pruned ids.
func (s *Store) PruneDisplaced(keepID string) ([]string, error) {
	gs, err := s.Generations()
	if err != nil {
		return nil, err
	}
	var pruned []string
	for _, g := range gs {
		if g.Meta.ID == keepID || g.Meta.Status == StatusInProgress {
			continue
		}
		if !g.HasDisplaced() {
			continue
		}
		if err := os.RemoveAll(g.DisplacedDir()); err != nil {
			return pruned, err
		}
		if err := os.MkdirAll(g.DisplacedDir(), 0o700); err != nil {
			return pruned, err
		}
		g.Meta.Pruned = true
		if err := g.SaveMeta(); err != nil {
			return pruned, err
		}
		pruned = append(pruned, g.Meta.ID)
	}
	return pruned, nil
}

// Cleanup removes generations per the retention policy: keep the newest
// `keep` (default 3) and every generation that still holds displaced data
// at the top of the stack; --all keeps only the newest. With dryRun it only
// reports. Returns removed ids and warnings about displaced trees that
// still hold user data.
func (s *Store) Cleanup(keep int, all, dryRun bool) (removed []string, warnings []string, err error) {
	if keep <= 0 {
		keep = 3
	}
	gs, err := s.Generations()
	if err != nil {
		return nil, nil, err
	}
	// The newest generation with displaced data is the rollback point —
	// never remove it here.
	protect := map[string]bool{}
	for i := len(gs) - 1; i >= 0; i-- {
		if gs[i].HasDisplaced() {
			protect[gs[i].Meta.ID] = true
			break
		}
	}
	if all {
		if len(gs) > 0 {
			protect[gs[len(gs)-1].Meta.ID] = true
		}
	}
	for i, g := range gs {
		fromEnd := len(gs) - i // 1 = newest
		if protect[g.Meta.ID] {
			continue
		}
		if !all && fromEnd <= keep {
			continue
		}
		if g.HasDisplaced() {
			warnings = append(warnings, fmt.Sprintf("поколение %s содержит отодвинутые данные — проверьте перед удалением", g.Meta.ID))
		}
		if !dryRun {
			if err := os.RemoveAll(g.dir); err != nil {
				return removed, warnings, err
			}
		}
		removed = append(removed, g.Meta.ID)
	}
	return removed, warnings, nil
}

// Generation is one restore/rollback unit.
type Generation struct {
	dir   string
	store *Store
	Meta  Meta
}

// ID returns the generation id.
func (g *Generation) ID() string { return g.Meta.ID }

// Dir returns the generation directory.
func (g *Generation) Dir() string { return g.dir }

// DisplacedDir returns the displaced-trees directory.
func (g *Generation) DisplacedDir() string { return filepath.Join(g.dir, displacedName) }

// DisplacedPath maps a home-relative path to its displaced location.
func (g *Generation) DisplacedPath(rel string) string {
	return filepath.Join(g.DisplacedDir(), filepath.FromSlash(rel))
}

// HasDisplaced reports whether the generation still holds displaced data.
func (g *Generation) HasDisplaced() bool {
	ents, err := os.ReadDir(g.DisplacedDir())
	if err != nil {
		return false
	}
	return len(ents) > 0
}

// SaveMeta writes meta.json atomically (tmp + rename + fsync).
func (g *Generation) SaveMeta() error {
	b, err := json.MarshalIndent(g.Meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(g.dir, metaName), b, 0o600)
}

// SetStatus updates the status and persists meta.json.
func (g *Generation) SetStatus(st Status) error {
	g.Meta.Status = st
	return g.SaveMeta()
}

// Journal is the append-only extracted.jsonl of one generation.
type Journal struct {
	f *os.File
	w *bufio.Writer
}

// OpenJournal opens the extracted journal for appending.
func (g *Generation) OpenJournal() (*Journal, error) {
	f, err := os.OpenFile(filepath.Join(g.dir, extractedName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &Journal{f: f, w: bufio.NewWriter(f)}, nil
}

// Record appends one entry and fsyncs it (crash-safe write-ahead).
func (j *Journal) Record(e ExtractedEntry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := j.w.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("extracted journal: %w", err)
	}
	if err := j.w.Flush(); err != nil {
		return fmt.Errorf("extracted journal: %w", err)
	}
	return j.f.Sync()
}

// RecordWritten appends the final entry for a fully written path. It is not
// fsynced: the preceding intent record carries the crash guarantee — losing
// this line costs only the hash in rollback's conflict report, not the
// ability to delete the file.
func (j *Journal) RecordWritten(e ExtractedEntry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := j.w.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("extracted journal: %w", err)
	}
	return j.w.Flush()
}

// Close flushes and closes the journal.
func (j *Journal) Close() error {
	if err := j.w.Flush(); err != nil {
		return err
	}
	return j.f.Close()
}

// Extracted reads all recorded entries (oldest first).
func (g *Generation) Extracted() ([]ExtractedEntry, error) {
	f, err := os.Open(filepath.Join(g.dir, extractedName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []ExtractedEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e ExtractedEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("extracted journal: %w", err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// MoveTree renames src to dst (creating parents), falling back to a
// metadata-preserving copy across filesystems (EXDEV only — other rename
// errors must not trigger the destructive copy-then-remove path), then
// fsyncs the destination parent.
func MoveTree(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	// An empty leftover directory would block the rename; drop it.
	if fi, err := os.Stat(dst); err == nil && fi.IsDir() {
		if ents, err := os.ReadDir(dst); err == nil && len(ents) == 0 {
			_ = os.Remove(dst)
		}
	}
	err := os.Rename(src, dst)
	if err == nil {
		return syncDir(filepath.Dir(dst))
	}
	// copy-then-remove merges src into an existing dst before the source is
	// deleted: only a genuine cross-device rename justifies it.
	if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	if err := copyTree(src, dst); err != nil {
		return err
	}
	if err := os.RemoveAll(src); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dst))
}

// copyTree recreates src at dst preserving full modes (setuid/setgid/sticky
// included), mtimes and symlinks. Files are streamed (never buffered whole)
// and fsynced before the caller removes the source.
func copyTree(src, dst string) error {
	type dirMTime struct {
		path string
		mod  time.Time
	}
	var dirs []dirMTime
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if err := os.Mkdir(target, 0o700); err != nil && !os.IsExist(err) {
				return err
			}
			// Mkdir's argument is masked by umask, and Perm() alone would
			// drop setuid/setgid/sticky — chmod the full mode instead.
			if err := os.Chmod(target, info.Mode()); err != nil {
				return err
			}
			dirs = append(dirs, dirMTime{target, info.ModTime()})
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if err := os.Symlink(link, target); err != nil {
				return err
			}
		case info.Mode().IsRegular():
			if err := copyFilePreserving(p, target, info); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Directory mtimes deepest first: touching a parent bumps its mtime.
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Chtimes(dirs[i].path, dirs[i].mod, dirs[i].mod)
	}
	return nil
}

// copyFilePreserving streams src into dst preserving the full mode and mtime.
func copyFilePreserving(src, dst string, info fs.FileInfo) error {
	s, err := os.Open(src)
	if err != nil {
		return err
	}
	defer s.Close()
	t, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(t, s); err != nil {
		t.Close()
		os.Remove(dst)
		return err
	}
	if err := t.Sync(); err != nil {
		t.Close()
		os.Remove(dst)
		return err
	}
	if err := t.Close(); err != nil {
		os.Remove(dst)
		return err
	}
	if err := os.Chmod(dst, info.Mode()); err != nil {
		return err
	}
	return os.Chtimes(dst, info.ModTime(), info.ModTime())
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
