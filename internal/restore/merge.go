// merge-restore: per-entry conflict resolution against an already populated
// target home. Unlike the default restore (whole roots displaced and
// replaced), --merge writes only what differs and keeps the target's own
// files unless policy says otherwise. Every overwrite shelters the original
// in the generation's displaced/ tree first (crash-safe protocol: move →
// fsync → journal → overwrite), so merge is fully rollbackable.
package restore

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/chubuk/mimo-backup/internal/archive"
	"github.com/chubuk/mimo-backup/internal/gens"
	"github.com/chubuk/mimo-backup/internal/manifest"
	"github.com/chubuk/mimo-backup/internal/ui"
)

// Merge conflict policies (--on-conflict).
const (
	// PolicyNewer: last-write-wins by mtime (machine clock skew is warned
	// about in the dry-run report).
	PolicyNewer = "newer"
	// PolicyArchive: the archive's version always wins.
	PolicyArchive = "archive"
	// PolicyTarget: the target's version always wins.
	PolicyTarget = "target"
	// PolicyAsk: ask per conflict (interactive only).
	PolicyAsk = "ask"
)

// validPolicies is the set accepted by --on-conflict.
var validPolicies = []string{PolicyNewer, PolicyArchive, PolicyTarget, PolicyAsk}

// ValidatePolicy reports whether s is a known conflict policy.
func ValidatePolicy(s string) error {
	for _, p := range validPolicies {
		if p == s {
			return nil
		}
	}
	return fmt.Errorf("неизвестная политика --on-conflict %q (допустимо: %s)", s, strings.Join(validPolicies, ", "))
}

// mergeReport is the per-entry plan of a merge (dry-run output).
type mergeReport struct {
	Write     []string // будет записано (цели нет)
	Overwrite []string // будет перезаписано (конфликт по политике)
	Skip      []string // совпадает по sha256
	Keep      []string // конфликт, остаётся версия цели
	Dirs      []string // каталоги созданы (на появление не влияют)
	Skipped   []string // skip-политика (machine-local, rc, secrets)
	DBDropped bool     // БД пропущена (слияние БД — отдельный режим)
}

// defaultPolicy returns the conflict policy when --on-conflict was omitted:
// interactive runs ask per conflict, scripts get mtime-LWW.
func defaultPolicy(chooseModeSet bool) string {
	if chooseModeSet {
		return PolicyAsk
	}
	return PolicyNewer
}

// MergeDryRun prints the per-entry plan without writing anything and without
// creating a generation.
func MergeDryRun(o Options, m *manifest.Manifest) error {
	policy := o.OnConflict
	if policy == "" {
		policy = defaultPolicy(o.ChooseMode != nil)
	}
	if err := ValidatePolicy(policy); err != nil {
		return err
	}
	sess := &mergeSession{home: o.Home, policy: policy, rep: &mergeReport{}, ask: o.AskConflict,
		torn: tornSet(m), onVerifyMismatch: o.OnVerifyMismatch, log: o.Log}
	if err := sess.stream(o, m); err != nil {
		return err
	}
	sess.rep.printReport(o.Log, policy)
	reportTornAndMismatches(o.Log, sess.tornSeen, sess.mismatchKept)
	if sess.rep.DBDropped {
		o.Log.Info("БД и её журналы (db, -wal, -shm) пропущены: файловое слияние их не трогает — базу сольёт three-way merge")
		if o.NoDBMerge {
			o.Log.Warn("three-way merge БД отключён (--no-db-merge): база останется локальной")
		} else {
			planDBMergeDryRun(o, m)
		}
	}
	o.Log.Info("dry-run: слияние пропущено")
	return nil
}

// tornSet builds the canonical-name lookup of the manifest's torn entries.
func tornSet(m *manifest.Manifest) map[string]bool {
	t := map[string]bool{}
	for _, p := range m.Torn {
		t[p] = true
	}
	return t
}

// reportTornAndMismatches logs the end-of-run counters for torn entries and
// kept checksum mismatches. It uses the logger (not the progress bar): the
// bar is a no-op in quiet mode and after Finish, and these warnings must
// never be lost.
func reportTornAndMismatches(log *slog.Logger, tornSeen, mismatchKept int) {
	if tornSeen > 0 {
		log.Warn("усечённые при бэкапе записи (torn) восстановлены как есть — их содержимое может быть неполным",
			"count", tornSeen)
	}
	if mismatchKept > 0 {
		log.Warn("файлы с несошедшейся checksum оставлены в версии из архива (см. отчёт выше)",
			"count", mismatchKept)
	}
}

func (r *mergeReport) printReport(log *slog.Logger, policy string) {
	log.Info("план слияния",
		"политика", policy,
		"будет_записано", len(r.Write),
		"будет_перезаписано", len(r.Overwrite),
		"совпадает", len(r.Skip),
		"остаётся_версия_цели", len(r.Keep),
		"skip-политика", len(r.Skipped))
	for _, g := range []struct {
		title string
		paths []string
	}{
		{"записать", r.Write},
		{"перезаписать", r.Overwrite},
		{"оставить цель", r.Keep},
	} {
		if len(g.paths) == 0 {
			continue
		}
		sort.Strings(g.paths)
		log.Info(g.title, "count", len(g.paths), "paths", strings.Join(firstN(g.paths, 10), ", "))
	}
}

// mergeSession carries the state of one merge pass over the archive.
type mergeSession struct {
	home   string
	policy string // effective policy; ask answers with "-all" may switch it
	ask    func(path string) (string, error)
	g      *gens.Generation // nil in dry-run
	jr     *gens.Journal    // nil in dry-run
	rec    *dirRecorder     // shared parent-dir bookkeeping
	rep    *mergeReport
	log    *slog.Logger
	// torn paths from the manifest (canonical archive names); entries the
	// backup caught mid-rewrite — they are written as-is with a warning.
	torn     map[string]bool
	tornSeen int
	// onVerifyMismatch decides non-torn checksum mismatches (nil = abort).
	onVerifyMismatch func(path, want, got string) (bool, error)
	mismatchKept     int
}

// MergeRestore applies the archive per merge policy into a fresh generation.
// The caller has already created the generation (in-progress) and holds the
// store lock.
func MergeRestore(o Options, m *manifest.Manifest, g *gens.Generation) error {
	policy := o.OnConflict
	if policy == "" {
		policy = defaultPolicy(o.ChooseMode != nil)
	}
	if err := ValidatePolicy(policy); err != nil {
		return err
	}
	jr, err := g.OpenJournal()
	if err != nil {
		return err
	}
	defer jr.Close()

	sess := &mergeSession{
		home: o.Home, policy: policy, ask: o.AskConflict,
		g: g, jr: jr, rec: &dirRecorder{journal: jr, base: o.Home, seen: map[string]bool{}},
		rep: &mergeReport{}, log: o.Log,
		torn: tornSet(m), onVerifyMismatch: o.OnVerifyMismatch,
	}
	if err := sess.stream(o, m); err != nil {
		return err
	}
	sess.rep.printReport(o.Log, policy)
	reportTornAndMismatches(o.Log, sess.tornSeen, sess.mismatchKept)
	if sess.rep.DBDropped {
		o.Log.Info("БД и её журналы (db, -wal, -shm) пропущены: файловое слияние их не трогает — базу сольёт three-way merge")
		if o.NoDBMerge {
			o.Log.Warn("three-way merge БД отключён (--no-db-merge): wal/shm из архива не применялись, база останется локальной")
		}
	}
	return nil
}

// stream walks the archive once and applies every entry per policy. In
// dry-run (s.g == nil) decisions are only recorded.
func (s *mergeSession) stream(o Options, m *manifest.Manifest) error {
	f, err := openSource(o.Src, o.Passphrase)
	if err != nil {
		return err
	}
	defer f.Close()
	tr, closer, err := archive.ReadCloser(f)
	if err != nil {
		return err
	}
	defer closer.Close()

	barTotal := m.Totals.Bytes
	barFiles := m.Totals.Files
	for _, e := range m.Files {
		if e.Type == "file" && skipEntry(e.Path, m, o) {
			barTotal -= e.Size
			barFiles--
		}
	}
	bar := ui.NewBar(os.Stderr, s.log, "Слияние", barTotal, barFiles)
	if o.NoProgress {
		bar.SetQuiet()
	}
	ui.HandleSignals(bar)
	defer bar.Abort()

	if s.rec == nil {
		s.rec = &dirRecorder{base: s.home, seen: map[string]bool{}}
		if s.g != nil {
			s.rec.journal = s.jr
		}
	}

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			err = nil
			break
		}
		if err != nil {
			return fmt.Errorf("%w: повреждённый архив: %v", ErrVerify, err)
		}
		if hdr.Name == "manifest.json" {
			continue
		}
		rel, err := archive.HomeRel(hdr.Name)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrVerify, err)
		}
		if rel == "." {
			continue
		}
		full, err := archive.SafeJoin(s.home, rel)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrVerify, err)
		}
		if skipEntry(archiveName(rel), m, o) {
			s.rep.Skipped = append(s.rep.Skipped, rel)
			continue
		}
		// Canonical name, not the raw tar entry: "home/./x" cleans to "x" on
		// extraction, and the guard must not be escapable the same way.
		if isDBTrio(m, archiveName(rel)) {
			s.rep.DBDropped = true
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := s.rec.Ensure(rel, full); err != nil {
				return err
			}
			_, statErr := os.Stat(full)
			created := os.IsNotExist(statErr)
			if err := os.MkdirAll(full, 0o755); err != nil {
				return err
			}
			s.rep.Dirs = append(s.rep.Dirs, rel)
			if s.jr != nil {
				if err := s.jr.Record(gens.ExtractedEntry{Path: rel, Type: "dir", Created: created}); err != nil {
					return err
				}
			}
		case tar.TypeSymlink:
			if err := s.applySymlink(rel, hdr.Linkname); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := s.applyFile(o, m, rel, hdr.Name, bar, tr); err != nil {
				return err
			}
		}
	}

	// Manifest completeness: every non-skipped entry must have been seen.
	if err := checkMergeCompleteness(o, m, s.rep); err != nil {
		return err
	}
	bar.Finish()
	return nil
}

// checkMergeCompleteness mirrors extract's missing-entry check: a truncated
// archive must fail the merge, not silently restore a subset.
func checkMergeCompleteness(o Options, m *manifest.Manifest, rep *mergeReport) error {
	seen := map[string]bool{}
	for _, group := range [][]string{rep.Write, rep.Overwrite, rep.Skip, rep.Keep, rep.Dirs} {
		for _, p := range group {
			// Keep entries may carry a " (reason)" suffix.
			if i := strings.Index(p, " ("); i >= 0 {
				p = p[:i]
			}
			seen[archiveName(p)] = true
		}
	}
	var missing []string
	for _, e := range m.Files {
		if seen[e.Path] {
			continue
		}
		if skipEntry(e.Path, m, o) || isDBTrio(m, e.Path) {
			continue
		}
		missing = append(missing, e.Path)
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: в архиве отсутствуют файлы манифеста: %s…", ErrVerify, strings.Join(firstN(missing, 5), ", "))
	}
	return nil
}

// applySymlink resolves one archived symlink against the target.
func (s *mergeSession) applySymlink(rel, linkname string) error {
	p := filepath.Join(s.home, filepath.FromSlash(rel))
	fi, err := os.Lstat(p)
	switch {
	case os.IsNotExist(err):
		return s.writeSymlink(rel, linkname)
	case err != nil:
		return fmt.Errorf("слияние %s: %w", rel, err)
	case fi.Mode()&os.ModeSymlink != 0:
		if link, rErr := os.Readlink(p); rErr == nil && link == linkname {
			s.rep.Skip = append(s.rep.Skip, rel)
			return nil
		}
	default:
		// Regular file/dir at a symlink path: archive wins only by policy.
		act, err := s.conflict(rel, nil, targetMtimeOf(fi))
		if err != nil {
			return err
		}
		if act != "archive" {
			s.rep.Keep = append(s.rep.Keep, rel)
			return nil
		}
	}
	return s.overwriteSymlink(rel, linkname)
}

func (s *mergeSession) writeSymlink(rel, linkname string) error {
	s.rep.Write = append(s.rep.Write, rel)
	if s.g == nil {
		return nil
	}
	full := filepath.Join(s.home, filepath.FromSlash(rel))
	if err := s.rec.Ensure(rel, full); err != nil {
		return err
	}
	os.Remove(full)
	if err := os.Symlink(linkname, full); err != nil {
		return err
	}
	return s.jr.Record(gens.ExtractedEntry{Path: rel, Type: "symlink", Link: linkname})
}

// overwriteSymlink displaces the target's link (if any) and writes the
// archive's one.
func (s *mergeSession) overwriteSymlink(rel, linkname string) error {
	s.rep.Overwrite = append(s.rep.Overwrite, rel)
	if s.g == nil {
		return nil
	}
	full := filepath.Join(s.home, filepath.FromSlash(rel))
	if _, err := os.Lstat(full); err == nil {
		if err := s.displaceOld(rel); err != nil {
			return err
		}
	}
	if err := s.rec.Ensure(rel, full); err != nil {
		return err
	}
	os.Remove(full)
	if err := os.Symlink(linkname, full); err != nil {
		return err
	}
	return s.jr.Record(gens.ExtractedEntry{Path: rel, Type: "symlink", Link: linkname})
}

// applyFile resolves one archived regular file against the target and either
// writes it (per policy) or keeps the target's version.
func (s *mergeSession) applyFile(o Options, m *manifest.Manifest, rel, rawName string, bar *ui.Bar, tr *tar.Reader) error {
	want, listed := manifestFile(m, rawName)
	p := filepath.Join(s.home, filepath.FromSlash(rel))
	fi, err := os.Lstat(p)
	switch {
	case os.IsNotExist(err):
		return s.writeNew(o, m, rel, rawName, bar, tr, want, listed)
	case err != nil:
		return fmt.Errorf("слияние %s: %w", rel, err)
	case fi.IsDir():
		// A directory where the archive has a file: refusing is the only safe
		// answer — displacing a whole tree per-file is out of scope.
		bar.Log(fmt.Sprintf("конфликт: на месте %s каталог — файл не записан", rel))
		s.rep.Keep = append(s.rep.Keep, rel+" (на месте каталог)")
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return err
		}
		return nil
	case !fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0:
		s.rep.Keep = append(s.rep.Keep, rel+" (цель не файл)")
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return err
		}
		return nil
	}
	// Regular file or symlink at the target path.
	targetIsFile := false
	if fi.Mode().IsRegular() {
		targetIsFile = true
		sum, _, err := archive.HashFile(p)
		if err != nil {
			return fmt.Errorf("слияние %s: цель не прочитана: %w", rel, err)
		}
		if listed && sum == want.SHA256 {
			s.rep.Skip = append(s.rep.Skip, rel)
			bar.Add(fi.Size())
			if _, err := io.Copy(io.Discard, tr); err != nil {
				return err
			}
			return nil
		}
	}
	var wantMtime *time.Time
	if listed {
		t := want.MTime
		wantMtime = &t
	}
	act, err := s.conflict(rel, wantMtime, targetMtimeOf(fi))
	if err != nil {
		return err
	}
	if act != "archive" {
		s.rep.Keep = append(s.rep.Keep, rel)
		if targetIsFile {
			bar.Add(fi.Size())
		}
		bar.NextFile()
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return err
		}
		return nil
	}
	// Archive wins: shelter the target's version, then write.
	if s.g != nil {
		if err := s.displaceOld(rel); err != nil {
			return err
		}
	}
	return s.writeNew(o, m, rel, rawName, bar, tr, want, listed)
}

// conflict resolves a differing-content case. Returns "archive" or "target".
// The newer policy is mtime-LWW with ties resolving to the archive (it is
// the restoring side's source of truth). The ask policy consults
// o.AskConflict and may batch-switch the policy ("…-all").
func (s *mergeSession) conflict(rel string, wantMtime, targetMtime *time.Time) (string, error) {
	switch s.policy {
	case PolicyArchive:
		return "archive", nil
	case PolicyTarget:
		return "target", nil
	case PolicyNewer:
		if wantMtime != nil && targetMtime != nil {
			if targetMtime.After(*wantMtime) {
				return "target", nil
			}
			return "archive", nil // tie → archive
		}
		// Missing mtime on either side: no reliable LWW signal — the archive
		// (what the user asked to restore) wins.
		return "archive", nil
	case PolicyAsk:
		if s.ask == nil {
			return "target", nil
		}
		dec, err := s.ask(rel)
		if err != nil {
			return "", err
		}
		switch dec {
		case "archive":
			return "archive", nil
		case "target":
			return "target", nil
		case "archive-all":
			s.policy = PolicyArchive
			return "archive", nil
		case "target-all":
			s.policy = PolicyTarget
			return "target", nil
		default:
			return "", ui.ErrInputEnded
		}
	}
	return "target", nil
}

func targetMtimeOf(fi os.FileInfo) *time.Time {
	if fi == nil {
		return nil
	}
	t := fi.ModTime()
	return &t
}

// writeNew writes the archive's file version with the write-ahead journal
// protocol (intent before creation, hash after the write).
func (s *mergeSession) writeNew(o Options, m *manifest.Manifest, rel, rawName string, bar *ui.Bar, tr *tar.Reader, want manifest.FileEntry, listed bool) error {
	s.rep.Write = append(s.rep.Write, rel)
	arch := archiveName(rel)
	if s.torn[arch] {
		// The backup caught this file mid-rewrite: the entry carries the
		// short read zero-padded to the walked size. It is restored as-is —
		// warn through the logger, the progress bar drops quiet/finished output.
		s.tornSeen++
		s.log.Warn("файл усечён при бэкапе (torn) — восстановлен с нулевой набивкой", "path", rel)
	}
	if s.g == nil {
		// Dry-run: drain the entry so the stream stays consistent.
		n, err := io.Copy(io.Discard, tr)
		if err != nil {
			return err
		}
		bar.Add(n)
		return nil
	}
	full := filepath.Join(s.home, filepath.FromSlash(rel))
	if err := s.rec.Ensure(rel, full); err != nil {
		return err
	}
	if err := s.jr.Record(gens.ExtractedEntry{Path: rel, Type: "file", Intent: true}); err != nil {
		return err
	}
	out, err := archive.CreateFileSafe(s.home, full, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, cErr := io.Copy(io.MultiWriter(out, h, bar), tr)
	if cErr != nil {
		out.Close()
		return fmt.Errorf("%w: чтение %s: %v", ErrVerify, rawName, cErr)
	}
	if err := out.Close(); err != nil {
		return err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if err := s.jr.RecordWritten(gens.ExtractedEntry{Path: rel, Type: "file", SHA256: sum}); err != nil {
		return err
	}
	if listed && want.SHA256 != "" && sum != want.SHA256 {
		if s.torn[arch] {
			// Old-archive torn entry: the pad was not hashed at backup time,
			// so a mismatch is the documented torn behavior, not corruption.
			return nil
		}
		if s.onVerifyMismatch != nil {
			// The file is already on disk and journaled: "skip" means "keep
			// the just-written archive version" (recorded in the report).
			keep, hErr := s.onVerifyMismatch(rawName, want.SHA256, sum)
			if hErr != nil {
				return hErr
			}
			if keep {
				s.mismatchKept++
				s.log.Warn("checksum не совпала — оставлена записанная версия из архива",
					"path", rel, "want", want.SHA256, "got", sum)
				return nil
			}
		}
		return fmt.Errorf("%w: %s (ожидался %s, получен %s)", ErrVerify, rawName, want.SHA256, sum)
	}
	return nil
}

// displaceOld shelters the target's version of rel in the generation's
// displaced/ tree: move → fsync → journal → (caller writes the new version).
func (s *mergeSession) displaceOld(rel string) error {
	return displacePerFile(s.g, s.jr, s.home, rel)
}

// displacePerFile moves the target's version of rel into the generation's
// displaced/ tree and journals it. Protocol: move → fsync file → fsync dir →
// journal (fsynced) → only then the caller overwrites.
func displacePerFile(g *gens.Generation, journal *gens.Journal, home, rel string) error {
	src := filepath.Join(home, filepath.FromSlash(rel))
	disp := g.DisplacedPath(rel)
	if err := os.MkdirAll(filepath.Dir(disp), 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	entry := gens.ExtractedEntry{Path: rel, Displaced: true}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		link, err := os.Readlink(src)
		if err != nil {
			return err
		}
		entry.Type = "symlink"
		entry.Link = link
	case fi.Mode().IsRegular():
		sum, _, err := archive.HashFile(src)
		if err != nil {
			return fmt.Errorf("displace %s: %w", rel, err)
		}
		entry.Type = "file"
		entry.SHA256 = sum
	default:
		return fmt.Errorf("displace %s: нерегулярный файл не переносится", rel)
	}
	if err := os.Rename(src, disp); err != nil {
		return fmt.Errorf("displace %s: %w", rel, err)
	}
	// Durability: the moved file's data and the displaced/ directory entry
	// must hit the disk before the journal notes the shelter.
	if entry.Type == "file" {
		if f, err := os.Open(disp); err == nil {
			_ = f.Sync()
			_ = f.Close()
		}
	}
	if err := syncDirPath(filepath.Dir(disp)); err != nil {
		return err
	}
	return journal.Record(entry)
}

// manifestFile finds the manifest entry for a raw archive name.
func manifestFile(m *manifest.Manifest, name string) (manifest.FileEntry, bool) {
	for i := range m.Files {
		if m.Files[i].Path == name {
			return m.Files[i], true
		}
	}
	return manifest.FileEntry{}, false
}

// isDBSnapshot reports whether an archive entry is the mimocode.db snapshot.
// The DB has its own merge mode (three-way by primary key); overwriting it
// with the archive version would destroy target-only rows.
func isDBSnapshot(m *manifest.Manifest, name string) bool {
	if m.DB.ArchivePath != "" && name == m.DB.ArchivePath {
		return true
	}
	return name == "home/.local/share/mimocode/mimocode.db"
}

// isDBTrio reports whether an archive entry belongs to the mimocode DB trio
// (db, -wal, -shm). In merge mode the three-way DB merge owns all three: the
// file pass must never write or ask about them — a foreign -wal/-shm applied
// beside the target's own db corrupts the database (incident 2026-12-25:
// "PRAGMA journal_mode = WAL" after a merge restore from a cold-copy archive).
func isDBTrio(m *manifest.Manifest, name string) bool {
	if isDBSnapshot(m, name) {
		return true
	}
	for _, p := range []string{m.DB.ArchivePath, "home/.local/share/mimocode/mimocode.db"} {
		if p != "" && (name == p+"-wal" || name == p+"-shm") {
			return true
		}
	}
	return false
}

// mergeSecretDecision applies the conflict policy to a differing secrets
// entry (small payloads: policy defaults follow the file merge).
func mergeSecretDecision(o Options, rel string, fi os.FileInfo, archMtime time.Time) (string, error) {
	policy := o.OnConflict
	if policy == "" {
		policy = defaultPolicy(o.ChooseMode != nil)
	}
	switch policy {
	case PolicyArchive:
		return "archive", nil
	case PolicyTarget:
		return "target", nil
	case PolicyNewer:
		if fi.ModTime().After(archMtime) {
			return "target", nil
		}
		return "archive", nil
	case PolicyAsk:
		if o.AskConflict == nil {
			return "target", nil
		}
		return o.AskConflict(rel)
	}
	return "target", nil
}

func hashBytes(b []byte) []byte {
	h := sha256.New()
	h.Write(b)
	return h.Sum(nil)
}

func syncDirPath(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
