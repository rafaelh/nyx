package findings

import (
	"slices"
	"testing"
)

// Every category of the severity table is defined with a report class, so none falls back to
// the unknown category's, and every type class names a type of its category in the table.
func TestCategories_HaveClasses(t *testing.T) {
	t.Parallel()
	for _, name := range Categories() {
		if !slices.ContainsFunc(categories, func(c category) bool { return c.name == name }) {
			t.Errorf("category %s is in the severity table but not in categories", name)
		}
	}
	for _, c := range categories {
		if c.class.VulnType == "" {
			t.Errorf("category %s has no report class", c.name)
		}
		for typ, tc := range c.types {
			if tc.VulnType == "" {
				t.Errorf("type %s %s has no VulnType", c.name, typ)
			}
			if !slices.ContainsFunc(table, func(r Row) bool { return r.Category == c.name && r.Type == typ }) {
				t.Errorf("type %s %s has a class but is not in the severity table", c.name, typ)
			}
		}
	}
}
