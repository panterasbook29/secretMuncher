package store

// Match is one observed fact that a person and an account are the same human.
type Match struct {
	PersonID    int64
	AccountID   int64
	Collector   string
	Feature     string
	Value       string
	Points      float64
	URL         string
	RetrievedAt string
}

// AddMatch records identity evidence. Duplicate rows update points and URL.
func (s *Store) AddMatch(m Match) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO match(person_id,account_id,collector,feature,value,points,url,retrieved_at)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(person_id,account_id,collector,feature,value) DO UPDATE SET points=excluded.points, url=excluded.url`,
		m.PersonID, m.AccountID, m.Collector, m.Feature, m.Value, m.Points, m.URL, now())
	return err
}

// Matches lists identity evidence. With accountID or personID non-zero it is
// filtered to that entity.
func (s *Store) Matches(personID, accountID int64) ([]Match, error) {
	q := `SELECT person_id,account_id,collector,feature,value,points,url,retrieved_at FROM match WHERE 1=1`
	var args []any
	if personID != 0 {
		q += ` AND person_id=?`
		args = append(args, personID)
	}
	if accountID != 0 {
		q += ` AND account_id=?`
		args = append(args, accountID)
	}
	rows, err := s.db.Query(q+` ORDER BY person_id, account_id, ABS(points) DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Match
	for rows.Next() {
		var m Match
		if err := rows.Scan(&m.PersonID, &m.AccountID, &m.Collector, &m.Feature, &m.Value, &m.Points, &m.URL, &m.RetrievedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// HasMatch reports whether any identity evidence mentions the account.
func (s *Store) HasMatch(accountID int64) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM match WHERE account_id=?`, accountID).Scan(&n)
	return n > 0, err
}

// SetEdge adds (on=true) or removes an edge and reports whether anything changed.
func (s *Store) SetEdge(src, dst int64, rel string, on bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := `INSERT OR IGNORE INTO edge(src,dst,rel) VALUES(?,?,?)`
	if !on {
		q = `DELETE FROM edge WHERE src=? AND dst=? AND rel=?`
	}
	res, err := s.db.Exec(q, src, dst, rel)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// EvidenceByCollector lists every evidence row written by one collector.
func (s *Store) EvidenceByCollector(collector string) ([]Evidence, error) {
	rows, err := s.db.Query(`SELECT id,entity_id,collector,feature,value,points,url,retrieved_at FROM evidence WHERE collector=?`, collector)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Evidence
	for rows.Next() {
		var e Evidence
		if err := rows.Scan(&e.ID, &e.EntityID, &e.Collector, &e.Feature, &e.Value, &e.Points, &e.URL, &e.RetrievedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteEvidence removes one evidence row by id.
func (s *Store) DeleteEvidence(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM evidence WHERE id=?`, id)
	return err
}

// DeleteMatchesBy removes every match row one collector wrote for a person.
func (s *Store) DeleteMatchesBy(personID int64, collector string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM match WHERE person_id=? AND collector=?`, personID, collector)
	return err
}

// ResetJobs forgets the given collectors' jobs on an entity so they run again.
func (s *Store) ResetJobs(entityID int64, collectors ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range collectors {
		if _, err := s.db.Exec(`DELETE FROM job WHERE entity_id=? AND collector=?`, entityID, c); err != nil {
			return err
		}
	}
	return nil
}

// AbortJob marks a job interrupted (Ctrl-C, shutdown) without spending an attempt.
func (s *Store) AbortJob(collector string, entityID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE job SET state='interrupted', attempts=MAX(attempts-1,0), finished_at=? WHERE collector=? AND entity_id=?`, now(), collector, entityID)
	return err
}

// DeleteGaps removes every gap recorded by a collector.
func (s *Store) DeleteGaps(collector string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM gap WHERE collector=?`, collector)
	return err
}
