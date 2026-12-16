package selfmanage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual stable-index readers with the same bytes. Explicitly
// selected prereleases follow a separate path and are intentionally allowed.
func TestStableManifestContract(t *testing.T) {
	installer, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	const start = "parse_mirror_manifest() {"
	_, tail, ok := strings.Cut(string(installer), start)
	parser, _, end := strings.Cut(tail, "\n}\n")
	if !ok || !end {
		t.Fatal("installer manifest parser not found")
	}
	const root = "https://dl.ll.cd/linux-temp-admin"
	const receiver = `
import os, pathlib, runpy, sys
module = runpy.run_path("../../scripts/mirror-receiver.py")
try:
    module["parse_latest"](pathlib.Path(sys.argv[1]), owner=os.getuid())
except module["ReceiverError"]:
    print("reject")
else:
    print("accept")
`
	shell := start + parser + "\n}\n" + `
if parse_mirror_manifest "$1" >/dev/null; then echo accept; else echo reject; fi
`
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, version, published, want string
	}{
		{"final", "2.10.12", "2024-02-29T04:05:06Z", "accept"},
		{"two-digit major", "10.0.0", "2024-02-29T04:05:06.123456789Z", "accept"},
		{"allowed skew", "2.0.0", now.Add(23 * time.Hour).Format(time.RFC3339), "accept"},
		{"future", "2.0.0", now.Add(25 * time.Hour).Format(time.RFC3339), "reject"},
		{"invalid calendar", "2.0.0", "2025-02-29T04:05:06Z", "reject"},
		{"old major", "1.99.0", "2024-02-29T04:05:06Z", "reject"},
		{"prerelease", "2.9.0-rc.1", "2024-02-29T04:05:06Z", "reject"},
		{"leading zero", "2.09.0", "2024-02-29T04:05:06Z", "reject"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"version":"%[1]s","tag":"v%[1]s","base_url":"%[2]s/v%[1]s","published_at":"%[3]s"}`+"\n", tc.version, root, tc.published)
			manager := Manager{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})}}
			_, err := manager.FetchReleaseManifest(root+"/latest.json", root)
			if (err == nil) != (tc.want == "accept") || IsTransportFailure(err) {
				t.Errorf("upgrader: %v, want %s", err, tc.want)
			}
			path := filepath.Join(t.TempDir(), "latest.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			for name, cmd := range map[string]*exec.Cmd{
				"receiver":  exec.Command("python3", "-B", "-c", receiver, path),
				"installer": exec.Command("/bin/sh", "-c", shell, "sh", path),
			} {
				cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "MIRROR_ROOT=" + root}
				if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != tc.want {
					t.Errorf("%s: %s %v, want %s", name, out, err, tc.want)
				}
			}
		})
	}
}

func TestOfficialLatestRequiresSignedStableVersion(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const asset = "linux-temp-admin-linux-amd64"
	for _, tc := range []struct {
		version, pin string
		ok           bool
	}{
		{"3.0.0-rc.1", "", false},
		{"1.99.1", "", false},
		{"", "", false},
		{"10.0.0", "", true},
		{"3.0.0-rc.1", "3.0.0-rc.1", true},
	} {
		bin := []byte("historical")
		if tc.version != "" {
			bin = []byte("LTA_RELEASE_VERSION_V1{" + tc.version + "}")
		}
		sig := ed25519.Sign(priv, bin)
		sums := fmt.Sprintf("%x  %s\n%x  %s.sig\n", sha256.Sum256(bin), asset, sha256.Sum256(sig), asset)
		data := map[string][]byte{asset: bin, asset + ".sig": sig, "SHA256SUMS": []byte(sums)}
		manager := Manager{
			PublicKeys: []ed25519.PublicKey{pub}, MaxBytes: 1024,
			RequireHostMachine: func([]byte) error { return nil },
			Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data[filepath.Base(req.URL.Path)])), Request: req}, nil
			})},
		}
		_, err := manager.PrepareReleaseUpgrade("https://example.invalid/releases", asset, tc.pin)
		if (err == nil) != tc.ok || IsTransportFailure(err) {
			t.Errorf("version %q, pin %q: %v, want success=%t", tc.version, tc.pin, err, tc.ok)
		}
	}
}
