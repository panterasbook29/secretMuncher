package store

// Finding is one secret location reported by a scanner.
type Finding struct {
	ID         int64
	RepoID     int64
	Scanner    string
	Rule       string
	SecretHash string
	Secret     string
	File       string
	Commit     string
	Author     string
	Email      string
	Date       string
	Line       int
	Match      string
	OnBranch   int
	InHead     int
	Context    string
	FoundAt    string
	Ctx        string // locctx.Ctx JSON, "" until computed
	Extra      string // scanner details JSON (TruffleHog decoder, raw_v2)
}

// AddFinding stores a finding and reports whether it is new.
func (s *Store) AddFinding(f Finding) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`INSERT OR IGNORE INTO finding(repo_id,scanner,rule,secret_hash,secret,file,commit_sha,author,email,date,line,match,on_branch,in_head,context,found_at,ctx,extra)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.RepoID, f.Scanner, f.Rule, f.SecretHash, f.Secret, f.File, f.Commit, f.Author, f.Email, f.Date, f.Line, f.Match, f.OnBranch, f.InHead, f.Context, now(), f.Ctx, f.Extra)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// Findings lists findings, all repos when repoID is 0.
func (s *Store) Findings(repoID int64) ([]Finding, error) {
	q := `SELECT id,repo_id,scanner,rule,secret_hash,secret,file,commit_sha,author,email,date,line,match,on_branch,in_head,context,found_at,ctx,extra FROM finding`
	var args []any
	if repoID != 0 {
		q += ` WHERE repo_id=?`
		args = append(args, repoID)
	}
	rows, err := s.db.Query(q+` ORDER BY secret_hash, repo_id, date`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		if err := rows.Scan(&f.ID, &f.RepoID, &f.Scanner, &f.Rule, &f.SecretHash, &f.Secret, &f.File, &f.Commit, &f.Author, &f.Email, &f.Date, &f.Line, &f.Match, &f.OnBranch, &f.InHead, &f.Context, &f.FoundAt, &f.Ctx, &f.Extra); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// UpdateFindingLocation stores the reachability, HEAD presence and context path.
func (s *Store) UpdateFindingLocation(id int64, onBranch, inHead int, context string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE finding SET on_branch=?, in_head=?, context=? WHERE id=?`, onBranch, inHead, context, id)
	return err
}

// UpdateFindingCtx stores the triage context (locctx.Ctx JSON) of a finding,
// and in_head when it is known (-2 leaves it unchanged).
func (s *Store) UpdateFindingCtx(id int64, ctx string, inHead int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if inHead == -2 {
		_, err := s.db.Exec(`UPDATE finding SET ctx=? WHERE id=?`, ctx, id)
		return err
	}
	_, err := s.db.Exec(`UPDATE finding SET ctx=?, in_head=? WHERE id=?`, ctx, inHead, id)
	return err
}

// ContextCounts returns, per secret hash, how many locations have a context file.
func (s *Store) ContextCounts() (map[string]int, error) {
	rows, err := s.db.Query(`SELECT secret_hash, COUNT(*) FROM finding WHERE context <> '' GROUP BY secret_hash`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var h string
		var n int
		if err := rows.Scan(&h, &n); err != nil {
			return nil, err
		}
		out[h] = n
	}
	return out, rows.Err()
}

// MirrorStats counts the repos with a full mirror by the scope they were
// mirrored under, and their total size in KB (GitHub's size, an estimate).
func (s *Store) MirrorStats() (count map[string]int, totalKB float64, err error) {
	rows, err := s.db.Query(`SELECT COALESCE(json_extract(data,'$.mirrored_scope'),''), COUNT(*), COALESCE(SUM(json_extract(data,'$.size_kb')),0)
		FROM entity WHERE kind='repo' AND json_extract(data,'$.mirror_path') IS NOT NULL GROUP BY 1`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	count = map[string]int{}
	for rows.Next() {
		var scope string
		var n int
		var kb float64
		if err := rows.Scan(&scope, &n, &kb); err != nil {
			return nil, 0, err
		}
		count[scope] += n
		totalKB += kb
	}
	return count, totalKB, rows.Err()
}
