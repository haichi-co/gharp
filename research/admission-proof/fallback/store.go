package fallback

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // the driver the broker's stores use

	"gharp.local/admissionproof/budget"
)

// State is where one run attempt stands. A row is written before the request
// it announces, so that a restart never loses track of a cancelled run.
type State string

const (
	StateCancelling State = "cancelling"  // cancel intended, maybe sent
	StateCancelSent State = "cancel_sent" // GitHub accepted the cancel
	StateRerunning  State = "rerunning"   // re-run intended, maybe sent
	StateVerifying  State = "verifying"   // a new attempt exists

	StateMoved      State = "moved"
	StateCancelled  State = "cancelled"
	StateReturned   State = "returned_to_self_hosted"
	StateIncomplete State = "incomplete"
	StateAbandoned  State = "abandoned"
	StateCapped     State = "capped"
)

func (s State) active() bool {
	return s == StateCancelling || s == StateCancelSent || s == StateRerunning || s == StateVerifying
}

// Record is one handled run attempt.
type Record struct {
	RepoID, RunID, Attempt int64
	Repo                   string
	State                  State
	Action                 Action
	Jobs                   []string // names of the jobs that were waiting
	Rerun                  bool     // a re-run was accepted: counts as a move
	Tries                  int      // cycles without progress in this state
	Note                   string
	Updated                time.Time
}

// Store is the timer's own SQLite file. It shares nothing with the broker's.
type Store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS runs (repo_id INTEGER, run_id INTEGER, attempt INTEGER, repo TEXT, state TEXT, action TEXT,
  jobs TEXT, rerun INTEGER, tries INTEGER, note TEXT, updated INTEGER, PRIMARY KEY (repo_id, run_id, attempt));
CREATE TABLE IF NOT EXISTS held (job_id INTEGER PRIMARY KEY, queued_at INTEGER, seen INTEGER);
CREATE TABLE IF NOT EXISTS notices (repo TEXT PRIMARY KEY, message TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS config (one INTEGER PRIMARY KEY CHECK (one = 1), content BLOB);
CREATE TABLE IF NOT EXISTS budget (account TEXT PRIMARY KEY, record TEXT);
CREATE TABLE IF NOT EXISTS routes (repo TEXT PRIMARY KEY, current TEXT, wanted TEXT, seen INTEGER);`

// OpenStore opens or creates the file.
func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("fallback state %s: %w", path, err)
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) put(r Record) error {
	jobs, err := json.Marshal(r.Jobs)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR REPLACE INTO runs VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		r.RepoID, r.RunID, r.Attempt, r.Repo, r.State, r.Action, string(jobs), r.Rerun, r.Tries, r.Note, r.Updated.Unix())
	return err
}

func (s *Store) delete(r Record) error {
	_, err := s.db.Exec(`DELETE FROM runs WHERE repo_id=? AND run_id=? AND attempt=?`, r.RepoID, r.RunID, r.Attempt)
	return err
}

// Records returns every row, oldest first.
func (s *Store) Records() ([]Record, error) {
	rows, err := s.db.Query(`SELECT repo_id,run_id,attempt,repo,state,action,jobs,rerun,tries,note,updated FROM runs ORDER BY updated, run_id, attempt`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		var jobs string
		var updated int64
		if err = rows.Scan(&r.RepoID, &r.RunID, &r.Attempt, &r.Repo, &r.State, &r.Action, &jobs, &r.Rerun, &r.Tries, &r.Note, &updated); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(jobs), &r.Jobs); err != nil {
			return nil, err
		}
		r.Updated = time.Unix(updated, 0).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// history reports what is already known about one run.
func (s *Store) history(repoID, runID, attempt int64) (seen bool, moves int, err error) {
	err = s.db.QueryRow(`SELECT COALESCE(SUM(attempt=?),0), COALESCE(SUM(rerun),0) FROM runs WHERE repo_id=? AND run_id=?`,
		attempt, repoID, runID).Scan(&seen, &moves)
	return seen, moves, err
}

// hold notes a job that is waiting on an approval or a concurrency group.
func (s *Store) hold(jobID int64, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO held VALUES (?,0,?) ON CONFLICT(job_id) DO UPDATE SET queued_at=0, seen=excluded.seen`, jobID, now.Unix())
	return err
}

// queuedSince is GitHub's creation time of the job, unless the job was seen
// held back: then the wait starts when it was first seen queued.
func (s *Store) queuedSince(jobID int64, created, now time.Time) (time.Time, error) {
	var at int64
	err := s.db.QueryRow(`SELECT queued_at FROM held WHERE job_id=?`, jobID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return created, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	if at == 0 {
		at = now.Unix()
	}
	_, err = s.db.Exec(`UPDATE held SET queued_at=?, seen=? WHERE job_id=?`, at, now.Unix(), jobID)
	return time.Unix(at, 0), err
}

// notify records a problem of one repository and says whether it is new.
func (s *Store) notify(repo, message string, now time.Time) (bool, error) {
	result, err := s.db.Exec(`INSERT OR IGNORE INTO notices VALUES (?,?,?)`, repo, message, now.Unix())
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// clearNotice forgets the repository's problem, or only the given one.
func (s *Store) clearNotice(repo, message string) error {
	_, err := s.db.Exec(`DELETE FROM notices WHERE repo=? AND (?='' OR message=?)`, repo, message, message)
	return err
}

// clearNoticeAfterAction forgets only the given action-target notice if no
// other record in the repository can still require a cancel or re-run.
func (s *Store) clearNoticeAfterAction(r Record, message string) error {
	_, err := s.db.Exec(`DELETE FROM notices WHERE repo=? AND message=? AND NOT EXISTS (
		SELECT 1 FROM runs WHERE repo_id=? AND (state IN (?,?) OR (state=? AND action!=?))
	)`, r.Repo, message, r.RepoID, StateCancelling, StateRerunning, StateCancelSent, ActionCancel)
	return err
}

// Notices returns the standing problems, one line each.
func (s *Store) Notices() ([]string, error) {
	rows, err := s.db.Query(`SELECT repo, message FROM notices ORDER BY repo`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var repo, message string
		if err = rows.Scan(&repo, &message); err != nil {
			return nil, err
		}
		out = append(out, repo+": "+message)
	}
	return out, rows.Err()
}

// prune forgets finished rows and held jobs long after GitHub would still list
// them: a run can be re-run for 30 days.
func (s *Store) prune(now time.Time) error {
	old := now.Add(-45 * 24 * time.Hour).Unix()
	if _, err := s.db.Exec(`DELETE FROM runs WHERE updated < ?`, old); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM held WHERE seen < ?`, old)
	return err
}

// lastConfig is the last file that parsed, kept so a bad file after a restart
// does not leave the timer without settings.
func (s *Store) lastConfig() ([]byte, error) {
	var content []byte
	err := s.db.QueryRow(`SELECT content FROM config`).Scan(&content)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return content, err
}

func (s *Store) saveConfig(content []byte) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO config VALUES (1, ?)`, content)
	return err
}

// budgetRecord is what is kept of one account; the zero value if nothing is.
func (s *Store) budgetRecord(account string) (budget.Record, error) {
	var text string
	var record budget.Record
	err := s.db.QueryRow(`SELECT record FROM budget WHERE account=?`, account).Scan(&text)
	if errors.Is(err, sql.ErrNoRows) {
		return record, nil
	}
	if err != nil {
		return record, err
	}
	return record, json.Unmarshal([]byte(text), &record)
}

func (s *Store) saveBudgetRecord(account string, record budget.Record) error {
	text, err := json.Marshal(record)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR REPLACE INTO budget VALUES (?,?)`, account, string(text))
	return err
}

// saveRoute notes GHARP_ROUTE as last seen; "" means the variable is unset.
func (s *Store) saveRoute(repo, current, wanted string, now time.Time) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO routes VALUES (?,?,?,?)`, repo, current, wanted, now.Unix())
	return err
}

// clearBudgetNotices forgets the problems of the budget feature: their names,
// unlike a repository's, contain a space.
func (s *Store) clearBudgetNotices() error {
	_, err := s.db.Exec(`DELETE FROM notices WHERE instr(repo,' ')>0`)
	return err
}
