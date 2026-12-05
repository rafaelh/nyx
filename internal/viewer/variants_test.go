package viewer

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// A page's variants stay out of its table line, and its detail lists one a line.
func TestVariants_ListedInTheDetailOnly(t *testing.T) {
	t.Parallel()
	res := build(tabs{
		"Web": {
			results.NewCSV("urls.csv", append(dated("url", "host", "status", "title", "challenge", "found_by", "technologies"), "variants"),
				append(current("https://a.example.com/day.php", "a.example.com", "200", "Calendar", "", "archived-pages", ""),
					"http://a.example.com/day.php?date=20080404 ?date=20080405")),
		},
	})
	h := open(t, res, atSize(120, 30))
	h.toTab("Web")
	screentest.MustNotHave(t, h.bodyText(), "20080404")

	i := openDetail(t, h, "Web", "day.php", 10)
	got := strings.Join(detail(h, i, 10), "\n")
	screentest.MustHave(t, got, "variants: http://a.example.com/day.php?date=20080404", "?date=20080405")
	if strings.Contains(got, "20080404 ?date") {
		t.Errorf("the variants share a line:\n%s", got)
	}
}
