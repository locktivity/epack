package redact

import (
	"math/rand/v2"
	"testing"
)

// The schemes are split from the fake connection strings below so secret
// scanners don't report them as leaked credentials.
const (
	postgresScheme = "postgres" + "://"
	mongoScheme    = "mongodb+srv" + "://"
)

func TestSensitiveHidesURLPasswords(t *testing.T) {
	Enable()
	defer Disable()

	tests := []struct {
		name, input, want string
	}{
		{"short password", "GET https://user:hunter2hunter2@host.example/path failed", "GET https://user:" + Placeholder + "@host.example/path failed"},
		{"one-character password", "https://user:x@host.example", "https://user:" + Placeholder + "@host.example"},
		{"empty password", "https://user:@host.example/", "https://user:" + Placeholder + "@host.example/"},
		{"empty user", "dial redis://:s3cret@cache.internal:6379/0: refused", "dial redis://:" + Placeholder + "@cache.internal:6379/0: refused"},
		{"percent-encoded password", postgresScheme + "app:p%40ss%3Aw0rd%2F@db.internal:5432/app?sslmode=require", postgresScheme + "app:" + Placeholder + "@db.internal:5432/app?sslmode=require"},
		{"percent-encoded user", postgresScheme + "app%40corp:pw@db.internal/app", postgresScheme + "app%40corp:" + Placeholder + "@db.internal/app"},
		{"raw at sign in password", "https://user:p@ss@host.example/", "https://user:" + Placeholder + "@host.example/"},
		{"raw colon in password", "https://user:pa:ss@host.example/", "https://user:" + Placeholder + "@host.example/"},
		{"symbols in password", "https://user:a!$&'()*+,;=~-._b@host.example", "https://user:" + Placeholder + "@host.example"},
		{"amqp", "amqp://guest:guest@mq.internal:5672/vhost", "amqp://guest:" + Placeholder + "@mq.internal:5672/vhost"},
		{"mongodb+srv", mongoScheme + "admin:Tr0ub4dor@cluster0.example.net/db", mongoScheme + "admin:" + Placeholder + "@cluster0.example.net/db"},
		{"git over ssh with a password", "clone git+ssh://deploy:pw123@git.example.com/repo.git failed", "clone git+ssh://deploy:" + Placeholder + "@git.example.com/repo.git failed"},
		{"uppercase scheme", "HTTPS://user:pw@HOST.EXAMPLE", "HTTPS://user:" + Placeholder + "@HOST.EXAMPLE"},
		{"IPv6 host", "http://user:pw@[::1]:8080/", "http://user:" + Placeholder + "@[::1]:8080/"},
		{"no path", "connect amqp://user:pw@mq.internal: timeout", "connect amqp://user:" + Placeholder + "@mq.internal: timeout"},
		{"quoted in a parse error", `parse "` + postgresScheme + `app:hunter2@db.internal/app": invalid port`, `parse "` + postgresScheme + `app:` + Placeholder + `@db.internal/app": invalid port`},
		{"in parentheses", "(" + postgresScheme + "app:hunter2@db.internal)", "(" + postgresScheme + "app:" + Placeholder + "@db.internal)"},
		{
			"several URLs",
			"primary " + postgresScheme + "a:pw1@h1/db failed, fallback redis://b:pw2@h2:6379 failed, cache https://c@h3/x",
			"primary " + postgresScheme + "a:" + Placeholder + "@h1/db failed, fallback redis://b:" + Placeholder + "@h2:6379 failed, cache https://c@h3/x",
		},
		{"URL nested in a query", "redirect https://a.example/?next=https://u:pw@b.example/x", "redirect https://a.example/?next=https://u:" + Placeholder + "@b.example/x"},
		{
			"password and a token query",
			"GET https://user:pw@api.example.com/v1?token=abc failed",
			"GET https://user:" + Placeholder + "@api.example.com/v1?token=" + Placeholder + " failed",
		},
		{"password with an email in the query", "https://user:pw@host.example/?email=a@b.com", "https://user:" + Placeholder + "@host.example/?email=a@b.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Sensitive(tt.input); got != tt.want {
				t.Errorf("Sensitive(%q) =\n  %q\nwant:\n  %q", tt.input, got, tt.want)
			}
		})
	}

	in := "https://user:hunter2hunter2@host.example/path"
	if got, want := Error(in), "https://user:"+Placeholder+"@host.example/path"; got != want {
		t.Errorf("Error(%q) = %q, want %q", in, got, want)
	}
}

func TestSensitiveKeepsURLsWithoutPasswords(t *testing.T) {
	Enable()
	defer Disable()

	for _, msg := range []string{
		"clone ssh://git@github.com/org/repo.git failed",
		"clone git@github.com:org/repo.git failed",
		"push https://deploy@registry.example.com/v2/app failed",
		"https://@host.example/",
		"tell security@example.com about https://status.example.com",
		"see https://example.com, or write to security@example.com",
		"mailto:bob@example.com",
		"GET https://api.example.com/users?email=a@b.com failed",
		"GET https://api.example.com?email=a@b.com failed",
		"GET https://registry.npmjs.org/@types/node failed",
		"GET https://example.com/@user:abc failed",
		"GET https://example.com:8443/path?next=user:pw@host failed",
		"GET https://example.com#user:pw@frag failed",
		"pull nginx:1.25@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"password reset sent to user:bob@example.com",
	} {
		if got := Sensitive(msg); got != msg {
			t.Errorf("Sensitive(%q) =\n  %q\nwant it unchanged", msg, got)
		}
	}
}

// TestSensitiveHidesRandomURLPasswords checks that a password of any length,
// made of any character userinfo allows, is hidden in full and that the user
// name and host stay readable.
func TestSensitiveHidesRandomURLPasswords(t *testing.T) {
	const passwordChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@%"
	const userChars = "abcdefghijklmnopqrstuvwxyz0123456789-._"
	schemes := []string{"https", "http", "postgres", "postgresql", "redis", "rediss", "amqp", "amqps", "mongodb+srv", "mysql", "ftp"}
	rng := rand.New(rand.NewPCG(5, 6))
	random := func(chars string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = chars[rng.IntN(len(chars))]
		}
		return string(b)
	}
	for i := 0; i < 5000; i++ {
		scheme := schemes[rng.IntN(len(schemes))]
		user := random(userChars, rng.IntN(12))
		password := random(passwordChars, rng.IntN(40))
		in := "connect " + scheme + "://" + user + ":" + password + "@db.example.internal:5432/app failed"
		want := "connect " + scheme + "://" + user + ":" + Placeholder + "@db.example.internal:5432/app failed"
		if got := SensitiveAlways(in); got != want {
			t.Fatalf("SensitiveAlways(%q) =\n  %q\nwant:\n  %q", in, got, want)
		}
	}
}
