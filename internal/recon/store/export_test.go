package store

// SaveShown saves the baseline with an empty run log.
func (s *Store) SaveShown(rows []ShownRow) error { return s.SaveShownLogging(rows, RunLog{}) }
