package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/config"
	"github.com/xxvcc/linux-temp-admin/internal/selfmanage"
)

func TestForcedUpgradeWarnsBeforeFinalConfirmation(t *testing.T) {
	for _, tc := range []struct {
		input     string
		yes, want bool
	}{
		{"NO\n", false, false},
		{"", false, false},
		{"YES\n", false, true},
		{"", true, true},
	} {
		a, _, errb := newTestApp(t, tc.input)
		if got := a.confirmForcedUpgrade("2.8.1", "2.8.0", tc.yes); got != tc.want {
			t.Errorf("input=%q yes=%t got %t, want %t", tc.input, tc.yes, got, tc.want)
		}
		warning := strings.Index(errb.String(), "downgrade 2.8.1 -> 2.8.0")
		prompt := strings.Index(errb.String(), "type YES")
		if warning < 0 || (!tc.yes && prompt < warning) || (tc.yes && prompt >= 0) {
			t.Errorf("input=%q yes=%t bad warning or prompt order: %q", tc.input, tc.yes, errb.String())
		}
	}
}

func TestForcedUpgradeNeedsSeparateInstallConfirmation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bin := []byte("LTA_RELEASE_VERSION_V1{2.8.0}")
	sig := ed25519.Sign(priv, bin)
	for _, tc := range []struct {
		input                      string
		wantDownloads, wantPrompts int
	}{
		{"NO\n", 0, 1},
		{"YES\nNO\n", 2, 2},
		{"YES\n", 2, 2},
	} {
		a, _, errb := newTestApp(t, tc.input)
		requests := 0
		a.Selfmanage = &selfmanage.Manager{
			InstallPath: a.InstallPath, RequireHostMachine: cliAllowAnyMachine,
			PublicKeys: []ed25519.PublicKey{pub}, MaxBytes: config.MaxUpgradeBytes,
			Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				body := bin
				if strings.HasSuffix(req.URL.Path, ".sig") {
					body = sig
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
			})},
		}
		result := a.upgradeResult([]string{"--force", "--url", "https://example.com/command"})
		if result.status != 0 || result.applied || requests != tc.wantDownloads ||
			strings.Count(errb.String(), "type YES") != tc.wantPrompts || !strings.Contains(errb.String(), "cancelled") {
			t.Errorf("input=%q result=%+v requests=%d stderr=%q", tc.input, result, requests, errb)
		}
	}
}

func TestNoopUpgradeDistinguishesOlderAndEqualCandidates(t *testing.T) {
	for _, tc := range []struct{ candidate, want string }{
		{"2.8.0", "Skipped downgrade"},
		{"2.8.1", "already installed"},
	} {
		a, out, errb := newTestApp(t, "")
		result := a.reportNoopUpgrade(tc.candidate, func() (string, error) { return "2.8.1", nil })
		message := out.String() + errb.String()
		if result.status != 0 || result.applied || !strings.Contains(message, tc.want) ||
			strings.Contains(message, "up to date") || (tc.candidate == "2.8.0" && out.Len() != 0) {
			t.Fatalf("candidate=%s result=%+v message=%q", tc.candidate, result, message)
		}
	}
}

func TestOfficialUpgradeMirrorFallbackBoundary(t *testing.T) {
	asset := config.BinaryAssetPrefix + runtime.GOARCH
	goodBin := []byte("#!/bin/sh\n# LTA_RELEASE_VERSION_V1{2.8.0}\n[ \"$1\" = version ] && echo 2.8.0\n")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	goodSig := ed25519.Sign(priv, goodBin)
	otherBin := []byte("#!/bin/sh\n# LTA_RELEASE_VERSION_V1{2.8.1}\n[ \"$1\" = version ] && echo 2.8.1\n")
	otherSig := ed25519.Sign(priv, otherBin)
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	wrongSig := ed25519.Sign(wrongPriv, goodBin)
	manifest := `{"version":"2.8.0","tag":"v2.8.0","base_url":"https://dl.ll.cd/linux-temp-admin/v2.8.0","published_at":"2026-07-27T05:00:00Z"}` + "\n"

	for _, tc := range []struct {
		name             string
		manifestStatus   int
		manifestBody     string
		mirrorSigStatus  int
		mirrorBin        []byte
		mirrorSig        []byte
		badChecksum      bool
		wantErr          bool
		wantGitHub       bool
		wantGitHubLatest bool
	}{
		{name: "mirror success", manifestStatus: http.StatusOK, manifestBody: manifest, mirrorSigStatus: http.StatusOK, mirrorSig: goodSig},
		{name: "manifest redirect without location stops", manifestStatus: http.StatusFound, wantErr: true},
		{name: "asset redirect without location stops", manifestStatus: http.StatusOK, manifestBody: manifest, mirrorSigStatus: http.StatusFound, wantErr: true},
		{name: "mirror transport fallback", manifestStatus: http.StatusOK, manifestBody: manifest, mirrorSigStatus: http.StatusServiceUnavailable, mirrorSig: goodSig, wantGitHub: true},
		{name: "mirror checksum stops", manifestStatus: http.StatusOK, manifestBody: manifest, mirrorSigStatus: http.StatusOK, mirrorSig: goodSig, badChecksum: true, wantErr: true},
		{name: "mirror verification stops", manifestStatus: http.StatusOK, manifestBody: manifest, mirrorSigStatus: http.StatusOK, mirrorSig: wrongSig, wantErr: true},
		{name: "mirror version mismatch stops", manifestStatus: http.StatusOK, manifestBody: manifest, mirrorSigStatus: http.StatusOK, mirrorBin: otherBin, mirrorSig: otherSig, wantErr: true},
		{name: "manifest transport fallback", manifestStatus: http.StatusServiceUnavailable, manifestBody: manifest, mirrorSigStatus: http.StatusOK, mirrorSig: goodSig, wantGitHub: true, wantGitHubLatest: true},
		{name: "manifest semantics stop", manifestStatus: http.StatusOK, manifestBody: strings.Replace(manifest, `"tag":"v2.8.0"`, `"tag":"v2.8.1"`, 1), mirrorSigStatus: http.StatusOK, mirrorSig: goodSig, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			requests := make(map[string]int)
			m := &selfmanage.Manager{
				InstallPath:        filepath.Join(dir, "linux-temp-admin"),
				RequireHostMachine: cliAllowAnyMachine,
				PublicKeys:         []ed25519.PublicKey{pub},
				MaxBytes:           config.MaxUpgradeBytes,
				RetryDelay:         0,
			}
			m.Client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				mirrorBin := tc.mirrorBin
				if mirrorBin == nil {
					mirrorBin = goodBin
				}
				key := req.URL.Host + req.URL.Path
				requests[key]++
				status := http.StatusOK
				var body []byte
				switch {
				case req.URL.Host == "dl.ll.cd" && req.URL.Path == "/linux-temp-admin/latest.json":
					status, body = tc.manifestStatus, []byte(tc.manifestBody)
				case req.URL.Host == "dl.ll.cd" && strings.HasSuffix(req.URL.Path, "/SHA256SUMS"):
					if tc.badChecksum {
						body = releaseSetSums(asset, append(append([]byte(nil), mirrorBin...), 'x'), tc.mirrorSig)
					} else {
						body = releaseSetSums(asset, mirrorBin, tc.mirrorSig)
					}
				case req.URL.Host == "dl.ll.cd" && strings.HasSuffix(req.URL.Path, "/"+asset):
					body = mirrorBin
				case req.URL.Host == "dl.ll.cd" && strings.HasSuffix(req.URL.Path, "/"+asset+".sig"):
					status, body = tc.mirrorSigStatus, tc.mirrorSig
				case req.URL.Host == "github.com" && strings.HasSuffix(req.URL.Path, "/SHA256SUMS"):
					body = releaseSetSums(asset, goodBin, goodSig)
				case req.URL.Host == "github.com" && strings.HasSuffix(req.URL.Path, "/"+asset):
					body = goodBin
				case req.URL.Host == "github.com" && strings.HasSuffix(req.URL.Path, "/"+asset+".sig"):
					body = goodSig
				default:
					status = http.StatusNotFound
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
			})}
			a, _, _ := newTestApp(t, "")
			a.Selfmanage = m
			candidate, gotErr := a.prepareOfficialUpgrade()
			if (gotErr != nil) != tc.wantErr {
				t.Fatalf("candidate=%v err=%v, wantErr=%v", candidate, gotErr, tc.wantErr)
			}
			githubRequests := 0
			latestRequests := 0
			for key, count := range requests {
				if strings.HasPrefix(key, "github.com") {
					githubRequests += count
					if strings.Contains(key, "/releases/latest/download/") {
						latestRequests += count
					}
				}
			}
			if (githubRequests > 0) != tc.wantGitHub {
				t.Fatalf("GitHub requests=%d, wantGitHub=%v; all=%v", githubRequests, tc.wantGitHub, requests)
			}
			if tc.wantGitHub && githubRequests != 3 {
				t.Fatalf("fallback downloaded %d GitHub requests, want one complete three-file set; all=%v", githubRequests, requests)
			}
			if (latestRequests > 0) != tc.wantGitHubLatest {
				t.Fatalf("GitHub Latest requests=%d, wantLatest=%v; all=%v", latestRequests, tc.wantGitHubLatest, requests)
			}
		})
	}
}

func releaseSetSums(asset string, bin, sig []byte) []byte {
	return []byte(fmt.Sprintf("%x  %s\n%x  %s.sig\n", sha256.Sum256(bin), asset, sha256.Sum256(sig), asset))
}

// cliAllowAnyMachine lets the shell-script upgrade fixtures past the ELF
// architecture gate. The gate itself is covered in internal/selfmanage.
func cliAllowAnyMachine([]byte) error { return nil }
