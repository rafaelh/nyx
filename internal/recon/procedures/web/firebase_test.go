package web

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The database URLs of both domains are read, however a page or script writes them, and a string
// that only resembles one is not.
func TestFirebaseHosts(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		body string
		want []string
	}{
		// What is a reference.
		"the default region": {`databaseURL: "https://acme-app.firebaseio.com"`, []string{"acme-app.firebaseio.com"}},
		"another region": {`databaseURL: "https://acme-app.europe-west1.firebasedatabase.app"`,
			[]string{"acme-app.europe-west1.firebasedatabase.app"}},
		"escaped slashes": {`{"databaseURL":"https:\/\/acme-app.firebaseio.com\/users"}`, []string{"acme-app.firebaseio.com"}},
		"escaped slashes, another region": {`{"databaseURL":"https:\/\/acme-app.asia-southeast1.firebasedatabase.app"}`,
			[]string{"acme-app.asia-southeast1.firebasedatabase.app"}},
		"upper case": {`"HTTPS://ACME-App.FirebaseIO.com" 'https://Acme.Europe-West1.FirebaseDatabase.APP'`,
			[]string{"acme-app.firebaseio.com", "acme.europe-west1.firebasedatabase.app"}},
		"a trailing path": {`fetch("https://acme-app.firebaseio.com/users/1.json?print=pretty")`, []string{"acme-app.firebaseio.com"}},
		"a trailing path, another region": {`fetch('https://acme-app.europe-west1.firebasedatabase.app/users.json')`,
			[]string{"acme-app.europe-west1.firebasedatabase.app"}},
		"the end of the body": {`https://acme-app.firebaseio.com`, []string{"acme-app.firebaseio.com"}},
		"a space after it":    {`see https://acme-app.firebaseio.com for data`, []string{"acme-app.firebaseio.com"}},
		"a tag after it":      {`<code>https://acme-app.firebaseio.com</code>`, []string{"acme-app.firebaseio.com"}},
		"digits":              {"`https://project-1234567890.firebaseio.com`", []string{"project-1234567890.firebaseio.com"}},
		"one named twice": {`"https://acme-app.firebaseio.com" "https://ACME-APP.firebaseio.com/a" "https:\/\/acme-app.firebaseio.com"`,
			[]string{"acme-app.firebaseio.com"}},

		// What is not.
		"the SDK's placeholder":                  {`"https://<YOUR FIREBASE>.firebaseio.com"`, nil},
		"the SDK's placeholder without a scheme": {`Use <YOUR FIREBASE>.firebaseio.com instead`, nil},
		"a template placeholder":                 {"`https://${projectId}.firebaseio.com`", nil},
		"no name":                                {`"https://.firebaseio.com"`, nil},
		"the bare domains":                       {`"https://firebaseio.com" "https://firebasedatabase.app"`, nil},
		"a longer host":                          {`"https://x.firebaseio.com.evil.com/"`, nil},
		"a longer host, another region":          {`"https://x.europe-west1.firebasedatabase.app.evil.com/"`, nil},
		"a longer last label":                    {`"https://x.firebaseio.community" "https://x.firebaseio.com-evil.net"`, nil},
		"no region":                              {`"https://acme-app.firebasedatabase.app"`, nil},
		"another Firebase service":               {`"https://acme-app.firebaseapp.com" "https://firestore.googleapis.com"`, nil},
		"nothing":                                {``, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, cut := firebaseHosts([]byte(tc.body))
			if got = slices.Sorted(slices.Values(got)); !slices.Equal(got, tc.want) {
				t.Errorf("hosts in %s = %v, want %v", tc.body, got, tc.want)
			}
			if cut {
				t.Errorf("the hosts in %s are reported cut", tc.body)
			}
		})
	}
}

// One response gives at most five databases, and the caller is told when it named more. A
// repeated database counts once.
func TestFirebaseHosts_FivePerResponse(t *testing.T) {
	t.Parallel()
	named := func(n int) (body string, hosts []string) {
		var b strings.Builder
		for i := range n {
			host := fmt.Sprintf("acme-%d.firebaseio.com", i)
			hosts = append(hosts, host)
			fmt.Fprintf(&b, "%q %q\n", "https://"+host, "https://"+strings.ToUpper(host)+"/a")
		}
		return b.String(), hosts
	}

	body, hosts := named(5)
	got, cut := firebaseHosts([]byte(body))
	if got = slices.Sorted(slices.Values(got)); !slices.Equal(got, hosts) || cut {
		t.Errorf("five databases, each named twice: %v, cut %v, want all five and not cut", got, cut)
	}

	body, hosts = named(6)
	got, cut = firebaseHosts([]byte(body))
	if !cut {
		t.Error("six databases are not reported cut")
	}
	seen := map[string]bool{}
	for _, h := range got {
		if !slices.Contains(hosts, h) {
			t.Errorf("%s is not one of the databases named", h)
		}
		seen[h] = true
	}
	if len(got) != 5 || len(seen) != 5 {
		t.Errorf("six databases give %v, want five distinct ones", got)
	}
}
