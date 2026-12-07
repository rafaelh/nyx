package results

import "testing"

// FindingOfRow reads a risk row as FindingsOf lists it, including the detail made of a file's
// other columns when it has no detail column, and reads a row that is no longer current too.
func TestFindingOfRow_IsTheFindingFindingsOfLists(t *testing.T) {
	t.Parallel()
	ports := csvSection(t, "risk-ports.csv", defaultHeader(t, "risk-ports.csv"),
		fields{"severity": "high", "ip": "192.0.2.7", "port": "23", "hostnames": "a.example.com", "current": "true"},
		fields{"severity": "low", "ip": "192.0.2.8", "port": "22", "current": "false"},
	)
	email := csvSection(t, "risk-email.csv", defaultHeader(t, "risk-email.csv"),
		fields{"severity": "medium", "root": "example.com", "type": "dmarc-missing", "detail": "no DMARC record", "current": "true"},
	)
	listed := FindingsOf([]Tab{{Sections: []Section{ports, email}}})

	if got, want := FindingOfRow(ports, ports.Rows[0]), listed.Of("192.0.2.7")[0]; got != want {
		t.Errorf("FindingOfRow(ports row) = %+v, FindingsOf lists %+v", got, want)
	}
	if got, want := FindingOfRow(email, email.Rows[0]), listed.Of("example.com")[0]; got != want {
		t.Errorf("FindingOfRow(email row) = %+v, FindingsOf lists %+v", got, want)
	}
	old := FindingOfRow(ports, ports.Rows[1])
	if old.Severity != "low" || old.Category != "ports" || old.Detail == "" {
		t.Errorf("FindingOfRow of a row no longer current = %+v, want its severity, category and detail", old)
	}
}
