package engagement

// String names a state in test failure messages.
func (s State) String() string {
	switch s {
	case Exists:
		return "exists"
	case Foreign:
		return "foreign"
	default:
		return "absent"
	}
}
