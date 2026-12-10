package redact

import (
	"math/rand/v2"
	"strings"
	"testing"
)

func TestSensitiveKeepsPaths(t *testing.T) {
	const macTemp = "/var/folders/13/71vvltrn62z8qg55xjj297f80000gn/T/"
	for _, msg := range []string{
		`tool "custom" is not configured in /private/tmp/claude-501/s/274303058165/scratchpad/fix/run/final3/epack.yaml`,
		"open " + macTemp + "epack-run/pack.epack: no such file or directory",
		"open /private" + macTemp + "TestToolCustom2837461923/001/epack.yaml: permission denied",
		"open " + macTemp + "TestRun2837461923/001/epack.yaml: permission denied",
		"open " + macTemp + "TestToolCommandReportsUnconfiguredToolPath2837461923/001/epack.yaml: permission denied",
		`open C:\Users\runneradmin\AppData\Local\Temp\TestToolCommandReportsUnconfiguredToolPath2837461923\001\epack.yaml: access denied`,
		"open C:/Users/runneradmin/AppData/Local/Temp/TestRun2837461923/001/epack.yaml: access denied",
		"write /home/ci/builds/274303058165/12345678901234567890/workspace/v1beta1/out/final3/pack.epack: disk full",
		"fetch https://registry.example.com/v1/index.json failed, using " + macTemp + "epack-cache/final3/index.json",
	} {
		if got := SensitiveAlways(msg); got != msg {
			t.Errorf("SensitiveAlways(%q) =\n  %q\nwant it unchanged", msg, got)
		}
		if hidden := LongRunsHidden(msg); len(hidden) != 0 {
			t.Errorf("LongRunsHidden(%q) = %q, want none", msg, hidden)
		}
	}
}

func TestSensitiveHidesSecretsInAndNearPaths(t *testing.T) {
	awsSecret := "Q/tH5SArCFgWugoP/+iLIY" + "ndiIHUaaZqv8nCgDhj"
	base64Key := "nIpCEpks5MUCw3RTMUD/" + "CIOVAwZebNp4ZfD9Gdxv/4=="
	shortPieces := "rwlqwri/PUC/qc1/zVgPP/" + "GL0xX/sQkY/Vv/TTXz"
	jwt := "eyJhbGciOiJSUzI1NiJ9" + ".eyJzdWIiOiJyZXBvOmFjbWUvYXBwIn0" + ".c2lnbmF0dXJlX2J5dGVz"
	ghp := "gh" + "p_" + "JwPpYSANCaIBmjDMQU1BoCpuYLwDSK50gCWM"
	token40 := "jzUZpaR5UmYknUGNfgRG" + "Qaioey1J4COmErtTEjr1"
	lower40 := "0edm8ykc7wl89zeumq79" + "ohywqn9cy5j3ikiebzl5"
	mixed30 := "2COmRdbuANPsCiB" + "VY64YFdcDxTtIun"
	hex32 := "0123456789abcdef" + "0123456789abcdef"
	base32 := "kjsw4uvu6az3j5" + "yms2ib6cp1f4"
	password := "hk9fpU6qBLsSozYsnica" + "tAFFy4JLfylTiwf1Uy9W"

	tests := []struct {
		name, input, want string
	}{
		{"AWS secret key with slashes", "parse /home/ci/.aws/credentials: unexpected value " + awsSecret, "parse /home/ci/.aws/credentials: unexpected value " + Placeholder},
		{"AWS secret key glued to a path", "open /home/ci/keys/" + awsSecret + ": no such file", "open " + Placeholder + ": no such file"},
		{"base64 key with slashes and padding", "decrypt with key " + base64Key + " failed", "decrypt with key " + Placeholder + " failed"},
		{"base64 key after a path", "load /etc/epack/" + base64Key, "load " + Placeholder},
		{"base64 key with many short pieces", "decrypt with key " + shortPieces, "decrypt with key " + Placeholder},
		{"JWT after a path", "/home/runner/work/app/app: invalid token " + jwt, "/home/runner/work/app/app: invalid token " + Placeholder},
		{"GitHub token after a path", "push /home/ci/repo failed: " + ghp, "push /home/ci/repo failed: " + Placeholder},
		{"GitHub token as a path segment", "open /home/ci/" + ghp + "/config", "open /home/ci/" + Placeholder + "/config"},
		{"token as a path segment", "open /tmp/" + token40 + "/x", "open " + Placeholder},
		{"lowercase token as a path segment", "open /tmp/" + lower40 + "/x", "open " + Placeholder},
		{"short mixed-case token in a long path", "open /home/runner/work/cache/" + mixed30 + "/settings", "open " + Placeholder},
		{"hex token in a long path", "open /home/runner/work/cache/" + hex32 + "/settings", "open " + Placeholder},
		{"URL with credentials", "clone https://oauth2:" + password + "@gitlab.example.com/group/repo.git failed", "clone https://oauth2:" + Placeholder + "@gitlab.example.com/group/repo.git failed"},
		{"URL with a token query", "GET https://api.example.com/v1/packs/final3/download?token=" + password + " failed", "GET https://api.example.com/v1/packs/final3/download?token=" + Placeholder + " failed"},
		{"URL with a lowercase secret in its path", "POST https://chat.example.com/plugins/hooks/" + base32 + " failed", "POST https://chat.example." + Placeholder + " failed"},
		{"URL with a lowercase secret after a path", "read /var/folders/13/71vvltrn62z8qg55xjj297f80000gn/T/final3/hook.yaml: POST https://chat.example.com/plugins/hooks/" + base32, "read /var/folders/13/71vvltrn62z8qg55xjj297f80000gn/T/final3/hook.yaml: POST https://chat.example." + Placeholder},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SensitiveAlways(tt.input); got != tt.want {
				t.Errorf("SensitiveAlways(%q) =\n  %q\nwant:\n  %q", tt.input, got, tt.want)
			}
		})
	}
}

// TestSensitiveHidesRandomBase64InPaths checks that runs of random base64
// holding a slash stay hidden when they sit inside a path whose own pieces
// would be left readable.
func TestSensitiveHidesRandomBase64InPaths(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	rng := rand.New(rand.NewPCG(3, 4))
	for i := 0; i < 20000; i++ {
		b := make([]byte, 40+rng.IntN(49))
		for j := range b {
			b[j] = alphabet[rng.IntN(len(alphabet))]
		}
		b[1+rng.IntN(len(b)-2)] = '/'
		secret := string(b)
		in := "open /var/folders/13/71vvltrn62z8qg55xjj297f80000gn/T/final3/" + secret + "/epack.yaml"
		if got := SensitiveAlways(in); strings.Contains(got, secret) {
			t.Fatalf("SensitiveAlways(%q) = %q, want the run hidden", in, got)
		}
		in = "decrypt with key " + secret
		if got := SensitiveAlways(in); strings.Contains(got, secret) {
			t.Fatalf("SensitiveAlways(%q) = %q, want the run hidden", in, got)
		}
	}
}
