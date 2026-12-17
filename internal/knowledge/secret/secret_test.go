package secret_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/knowledge/secret"
)

// Each pattern finds its kind, and the line that holds it is listed as it was.
func TestScan_Finds(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, kind string }{
		{"ACME_DB_PASS=hunter2-prod", secret.Password},
		{"export ACME_DB_PASS='hunter2-prod' # db", secret.Password},
		{`  "dbPassword": "s3cr3t!x",`, secret.Password},
		{"password: Tr0ub4dor&3", secret.Password},
		{"db.passwd = 'abcd1234'", secret.Password},
		{"$smtp_pass = \"mailpass99\";", secret.Password},
		{`db_password: "!Passw0rd"`, secret.Password},
		{"client_secret := \"0a1b2c3d4e5f\"", secret.Secret},
		{"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG", secret.Secret},
		{"SECRET_KEY = 'django-insecure-abc'", secret.Secret},
		{"secretKey: q9w8e7r6", secret.Secret},
		{":api_token => 'tok_1234abcd'", secret.Token},
		{"https://api.example.com/?access_token=abcd1234&x=1", secret.Token},
		{"aws_access_key_id = AKIAIOSFODNN7EXAMPLE", secret.AWSAccessKey},
		{"key ASIAY34FZKBOKMUTVV7A here", secret.AWSAccessKey},
		// A line cut before the value's end still holds a secret.
		{`token: "ghp_abcdefghijklmnop…`, secret.Token},
		{"…_DB_PASS=hunter2-prod", secret.Password},
	} {
		got := secret.Scan(c.in)
		if !slices.Equal(got.Kinds, []string{c.kind}) || !slices.Equal(got.Lines, []string{c.in}) {
			t.Errorf("Scan(%q) = %v %q, want [%s] and the line", c.in, got.Kinds, got.Lines, c.kind)
		}
	}
}

// Names that are not a secret's, and values that are placeholders, templates, code or too short,
// are not secrets.
func TestScan_NotSecrets(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"PASSWORD_MIN_LENGTH=12345678",
		"TOKEN_URL=https://auth.example.com/token",
		"bypass=enabled",
		"compass: north-east",
		"csrf_token = 'abcdef123456'",
		"password=",
		"password: abc",
		"password: ${DB_PASS}",
		"password: \"{{ vault_db_password }}\"",
		"password = os.getenv('DB_PASS')",
		"password = process.env.DB_PASS",
		"password: <your password>",
		"password=changeme123",
		"DB_PASSWORD=your_password_here",
		"password: '********'",
		"password: true",
		"\"password\": \"password\"",
		"token: null",
		"if password == 'letmein1':",
		"password = @password",
		"SECRET_NAME=prod/db",
		"https://www.example.com:8443/login",
		"AKIAIOSFODNN7EXAMPLEX", // too long for a key ID
		"grant_type=password",
		"token_type: bearer",
		"password: !vault |",
		"MasterUserPassword: !Ref DbPassword",
	} {
		if got := secret.Scan(in); got.Kinds != nil || got.Lines != nil {
			t.Errorf("Scan(%q) = %v %q, want nothing", in, got.Kinds, got.Lines)
		}
	}
}

// A private-key header is a private key, whether the key's body follows it, ends in the snippet
// or is cut off; only the header's line is listed. A public key is no secret.
func TestScan_PrivateKey(t *testing.T) {
	t.Parallel()
	in := strings.Join([]string{
		"host: vpn.example.com",
		"key: |",
		"  -----BEGIN RSA PRIVATE KEY-----",
		"  MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn",
		"  -----END RSA PRIVATE KEY-----",
		"user: deploy",
	}, "\n")
	got := secret.Scan(in)
	if !slices.Equal(got.Kinds, []string{secret.PrivateKey}) || !slices.Equal(got.Lines, []string{"  -----BEGIN RSA PRIVATE KEY-----"}) {
		t.Errorf("Scan = %v %q", got.Kinds, got.Lines)
	}
	for _, in := range []string{
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA",
		`"key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\n"`,
		"-----BEGIN PGP PRIVATE KEY BLOCK-----",
	} {
		if got := secret.Scan(in); !slices.Equal(got.Kinds, []string{secret.PrivateKey}) {
			t.Errorf("Scan(%q) = %v", in, got.Kinds)
		}
	}
	if got := secret.Scan("-----BEGIN PUBLIC KEY-----\nMIIBIjANBg"); got.Kinds != nil {
		t.Errorf("a public key is no secret: %v", got.Kinds)
	}
}

// Several secrets in one text have their kinds listed once and sorted, and only the lines that
// held one are listed.
func TestScan_Several(t *testing.T) {
	t.Parallel()
	in := "db: app.example.com\nDB_PASS=hunter2-prod\nDB_USER=app\nAPI_TOKEN=tok_abcd1234 OTHER_TOKEN=tok_efgh5678"
	got := secret.Scan(in)
	if !slices.Equal(got.Kinds, []string{secret.Password, secret.Token}) {
		t.Errorf("kinds = %v", got.Kinds)
	}
	if !slices.Equal(got.Lines, []string{"DB_PASS=hunter2-prod", "API_TOKEN=tok_abcd1234 OTHER_TOKEN=tok_efgh5678"}) {
		t.Errorf("lines = %q", got.Lines)
	}
}
