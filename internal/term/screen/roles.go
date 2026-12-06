package screen

// Roles in palette.Setup, which the chrome of nyx's full-screen programs is drawn in. Paired
// roles apply to the selected row first and other rows second.
const (
	RolePointer  = "pointer"   // the selection arrow
	RoleName     = "name"      // a key's, setting's or procedure's name; the active tab; work under way
	RoleNameDim  = "name-dim"  // the same, when not selected
	RoleValue    = "value"     // a key or a setting's value
	RoleValueDim = "value-dim" // the same, when not selected
	RoleFaint    = "faint"     // an unset key, the rule under the tabs, a skipped procedure
	RoleHelp     = "help"      // explanatory text and what a key does
	RoleKey      = "key"       // a key to press
	RoleGood     = "good"      // an accepted key, a save
	RoleBad      = "bad"       // a rejected key, an invalid value
	RoleCaution  = "caution"   // an unsaved change, a test that could not check
)

// Pick is on when cond holds, and off otherwise.
func Pick(cond bool, on, off string) string {
	if cond {
		return on
	}
	return off
}
