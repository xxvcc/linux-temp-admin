package cli

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/sshkey"
)

// `--sudo --yes` without `--user` used to fail with a message naming the
// throwaway username this run had just generated. The next run generated a
// different one, so an operator automating "create a sudo temp admin" looped
// forever on an instruction that could never be satisfied.
func TestSudoYesWithoutAnExplicitUserNamesTheRealRequirement(t *testing.T) {
	a, _, errb := newTestApp(t, "")

	rc := a.invite([]string{"--host", "203.0.113.5", "--hours", "24", "--sudo", "--yes",
		"--allow-non-tty-private-key-output"})
	if rc == 0 {
		t.Fatal("invite --sudo --yes without --user succeeded; it cannot confirm a generated name")
	}
	got := errb.String()
	if !strings.Contains(got, "requires an explicit --user") {
		t.Fatalf("stderr = %q, want the message to name --user as the requirement", got)
	}
	if strings.Contains(got, "xxvcc-") {
		t.Fatalf("stderr = %q, want no generated username the operator can never reuse", got)
	}
}

// A rolled-back invite must not leave the credentials it generated live in the
// process. The interactive menu keeps one root process for the whole session, so
// anything left here survives into every later action, and into swap or a core
// dump.
func TestFailedInviteZeroesTheCredentialsItGenerated(t *testing.T) {
	a, _, _ := newTestApp(t, "")
	tx := newInviteTransaction(a, invitePlan{username: "xxvcc-a1", host: "203.0.113.5", port: 22, hours: 24, wantSudo: false, wantAuto: false, login: loginPlan{verified: true}, generatedUsername: false})

	key := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n")
	tx.kp = &sshkey.KeyPair{PrivatePEM: key}
	password := []byte("correct horse battery staple")
	tx.password = password

	tx.clearSecrets()

	for _, b := range key {
		if b != 0 {
			t.Fatalf("private key still in memory after clearSecrets: %q", key)
		}
	}
	for _, b := range password {
		if b != 0 {
			t.Fatalf("password still in memory after clearSecrets: %q", password)
		}
	}

	// Idempotent: printInvite clears the same arrays on the success path.
	tx.clearSecrets()
}

// Go's flag package accepts several spellings of the same boolean. Any of them
// means "unattended", so none of them may reach the first-run language prompt —
// a prompt nobody is there to answer aborts the run.
func TestEveryYesSpellingSuppressesTheFirstRunLanguagePrompt(t *testing.T) {
	for _, arg := range []string{
		"--yes", "-yes", "--y", "-y",
		"--yes=true", "-yes=true", "--y=1", "-y=1", "--yes=false", "-y=0",
	} {
		t.Run(arg, func(t *testing.T) {
			if shouldAskLang([]string{"revoke", "--user", "xxvcc-a1", arg}, true, true, true) {
				t.Fatalf("shouldAskLang with %q = true, want an unattended run left alone", arg)
			}
		})
	}

	// Only the boolean itself: a value that happens to look like one must not
	// silently suppress the prompt for an interactive operator.
	for _, arg := range []string{"yes", "--yesterday", "--user", "-yy", "--dry-yes"} {
		t.Run("not a yes flag: "+arg, func(t *testing.T) {
			if !shouldAskLang([]string{"revoke", arg}, true, true, true) {
				t.Fatalf("shouldAskLang with %q = false, want the prompt still offered", arg)
			}
		})
	}
}

// The fix for the credential-leak finding is one line — `defer tx.clearSecrets()`
// in runInvite. A test that calls clearSecrets directly guards
// the helper, not the wiring: move, reorder or drop the defer and the leak comes
// back with the suite green. This drives a real failing invite and inspects the
// bytes the generator handed out.
func TestRolledBackInviteLeavesNoCredentialBytesInMemory(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("Registry.Init writes root-owned state and requires root")
	}
	a, _, _ := newTestApp(t, "")

	issued := []byte("correct horse battery staple")
	a.RandPassword = func(int) ([]byte, error) { return issued, nil }
	// Fail immediately after the credential exists, so the run aborts on a path
	// that reaches the deferred clear and nothing else.
	a.RandHex = func(n int) (string, error) {
		if n == 16 {
			return "", errors.New("injected generation failure")
		}
		return "abcdef0123", nil
	}

	rc := a.runInvite(invitePlan{username: "xxvcc-a1", host: "203.0.113.5", port: 22, hours: 24, wantSudo: false, wantAuto: false, login: loginPlan{password: true, verified: true}, generatedUsername: false})
	if rc == 0 {
		t.Fatal("the invite was expected to fail at generation")
	}

	for i, b := range issued {
		if b != 0 {
			t.Fatalf("the issued password is still in memory after a failed invite (byte %d = %q): %q", i, b, issued)
		}
	}
}

func TestInviteAbortsIfPasswordGeneratorFails(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("Registry.Init requires root")
	}
	for _, partial := range [][]byte{nil, []byte("partial")} {
		a, out, _ := newTestApp(t, "")
		called := false
		a.RandPassword = func(int) ([]byte, error) {
			called = true
			if len(partial) != 0 {
				return partial, errors.New("injected random source failure")
			}
			return nil, nil
		}
		a.RandHex = func(int) (string, error) {
			t.Fatal("continued to identity generation after password failure")
			return "", nil
		}
		if a.runInvite(invitePlan{username: "lta-test", login: loginPlan{password: true}}) == 0 || !called || out.Len() != 0 {
			t.Fatal("password generation did not fail before delivery")
		}
		for _, b := range partial {
			if b != 0 {
				t.Fatal("partial password was not cleared")
			}
		}
	}
}

func TestInviteSudoPlanningRequiresIntent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tty   bool
		flags []string
		want  string
	}{
		{"interactive default", true, nil, "yes"},
		{"explicit false", true, []string{"--sudo=false"}, "no"},
		{"explicit zero", true, []string{"--sudo=0"}, "no"},
		{"alias false", true, []string{"--nopasswd-sudo=FALSE"}, "no"},
		{"negative flag", true, []string{"--no-sudo"}, "no"},
		{"piped default", false, nil, "no"},
		{"piped grant", false, []string{"--sudo", "--confirm-sudo", "lta-plan"}, "yes"},
		{"piped alias grant", false, []string{"--nopasswd-sudo", "--confirm-sudo=lta-plan"}, "yes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Stop at the confirmation before any mutation.
			a, out, errb := invitePlanningApp(t, "NO\n", tc.tty)
			args := append([]string{"--user", "lta-plan", "--host", "192.0.2.1", "--port", "22", "--auto-revoke", "--hours", "2"}, tc.flags...)
			if rc := a.invite(args); rc != 0 || !strings.Contains(out.String(), "managed-sudo="+tc.want) {
				t.Fatalf("invite planning rc=%d, output=%q, diagnostic=%q", rc, out.String(), errb.String())
			}
			if _, err := os.Stat(a.Registry.File); !os.IsNotExist(err) {
				t.Fatalf("cancelled invite changed registry: %v", err)
			}
		})
	}
}

func TestInviteRejectsDuplicateOrAmbiguousOptions(t *testing.T) {
	for _, args := range [][]string{
		{"--sudo", "--sudo"}, {"--sudo=false", "--sudo"}, {"--sudo", "--no-sudo"},
		{"--no-sudo", "--sudo=false"}, {"--nopasswd-sudo=false", "--sudo"},
		{"--no-sudo=false"}, {"--no-auto-revoke=0"}, {"--no-fix-sshd=f"}, {"--no-install-deps=false"},
		{"--yes", "-y"}, {"--user", "one", "--user", "two"}, {"--port=22", "-port=23"},
		{"--host", "example.com", "--host=other.example.com"}, {"--fix-sshd", "--fix-sshd=false"},
		{"--install-deps", "--no-install-deps"}, {"--auto-revoke", "--no-auto-revoke"},
		{"--no-sudo", "--confirm-sudo", "one"}, {"--sudo", "--user", "one", "--confirm-sudo", "two"},
	} {
		a, _, errb := newTestApp(t, "")
		if _, ok := a.parseInviteOptions(args); ok || errb.Len() == 0 {
			t.Errorf("unsafe invite flags accepted or no diagnostic for %q", args)
		}
	}
	a, _, errb := newTestApp(t, "")
	opts, ok := a.parseInviteOptions([]string{"--auto-revoke=false", "--fix-sshd=0", "--install-deps=false"})
	if !ok || opts.autoRevoke != "no" || opts.fixSSHD != "no" || !opts.noInstallDeps {
		t.Fatalf("explicit opt-outs lost: %+v (%s)", opts, errb.String())
	}
}

func TestInvitePipedSudoRequiresExplicitHostAndNamedConsent(t *testing.T) {
	for _, flags := range [][]string{
		{"--user", "lta-plan", "--sudo", "--confirm-sudo", "lta-plan"},
		{"--host", "192.0.2.1", "--user", "lta-plan", "--sudo"},
		{"--host", "192.0.2.1", "--user", "lta-plan", "--nopasswd-sudo"},
		{"--host", "192.0.2.1", "--user", "lta-plan", "--sudo", "--yes"},
		{"--host", "192.0.2.1", "--user", "lta-plan", "--sudo", "--yes=false"},
	} {
		a, out, errb := invitePlanningApp(t, "YES\n", false)
		if a.invite(flags) != 1 || out.Len() > 0 || !strings.Contains(errb.String(), "requires") {
			t.Errorf("unconfirmed flags %q reached planning: %q %q", flags, out.String(), errb.String())
		}
	}
}

func TestInviteUsesDecimalPortAndLifetime(t *testing.T) {
	a, _, _ := newTestApp(t, "")
	opt, ok := a.parseInviteOptions([]string{"--port", "022", "--hours=010"})
	if !ok || opt.port != 22 || opt.hours != 10 {
		t.Errorf("got port=%d hours=%d, wanted decimal 22 and 10", opt.port, opt.hours)
	}
	for _, arg := range []string{"--hours=0x10", "--hours=1_0", "--port=0b10110", "--host=", "--user="} {
		if _, ok := a.parseInviteOptions([]string{arg}); ok {
			t.Errorf("accepted %s", arg)
		}
	}
}

func TestNewInvitationDoesNotInheritReplacementWarning(t *testing.T) {
	a, _, errb := newTestApp(t, "")
	a.stableCommandReplaced = true
	tx := newInviteTransaction(a, invitePlan{username: "ops-new"})
	if err := tx.rollback(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(errb.String(), "already replaced") {
		t.Error("rollback attributed an earlier replacement to this account")
	}
}
