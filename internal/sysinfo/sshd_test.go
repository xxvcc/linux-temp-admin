package sysinfo

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/xxvcc/linux-temp-admin/internal/executil"
	"golang.org/x/sys/unix"
)

// The account an invite creates: a fresh name, in no group but its own.
const acct = "xxvcc-a1b2c3"

var acctGroups = []string{acct}

func TestSSHDEffectiveIsBoundedAndUsesCLocale(t *testing.T) {
	oldCommand, oldOptions := sshdCommand, sshdProbeOptions
	t.Cleanup(func() { sshdCommand, sshdProbeOptions = oldCommand, oldOptions })

	t.Run("locale and argv", func(t *testing.T) {
		sshdProbeOptions = oldOptions
		sshdCommand = writeSysinfoCommand(t, t.TempDir(), "sshd", `[ "$LC_ALL:$LANG:$*" = "C:C:-T -C user=alice" ] || exit 9
printf 'port 2222\npubkeyauthentication yes\n'`)
		cfg, err := SSHDEffective("alice")
		if err != nil || cfg.First("port") != "2222" {
			t.Fatalf("SSHDEffective config=%v err=%v; helper did not receive C locale/expected argv", cfg, err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		sshdCommand = writeSysinfoCommand(t, t.TempDir(), "sshd", `/bin/sleep 30 & wait`)
		opts := oldOptions
		opts.Timeout = 50 * time.Millisecond
		sshdProbeOptions = opts
		if _, err := SSHDEffective("alice"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("SSHDEffective error = %v, want timeout", err)
		}
	})

	t.Run("output limit", func(t *testing.T) {
		sshdCommand = writeSysinfoCommand(t, t.TempDir(), "sshd", `while :; do printf 0123456789abcdef; done`)
		opts := oldOptions
		opts.Timeout = time.Second
		opts.MaxOutput = 64
		sshdProbeOptions = opts
		if _, err := SSHDEffective("alice"); !errors.Is(err, executil.ErrOutputLimit) {
			t.Fatalf("SSHDEffective error = %v, want output limit", err)
		}
	})
}

func TestParseSSHDAccumulatesRepeatedDirectives(t *testing.T) {
	c := ParseSSHD("port 22\nallowusers alice\nallowusers bob\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n")
	if got := c.First("port"); got != "22" {
		t.Errorf("port = %q, want 22", got)
	}
	// sshd prints AllowUsers once per entry; a parser that kept only the first
	// would think a whitelist admitted everyone it happened to list second.
	if got := c.Values("allowusers"); len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Errorf("allowusers = %v, want [alice bob]", got)
	}
	if got := c.Values("authorizedkeysfile"); len(got) != 2 {
		t.Errorf("authorizedkeysfile = %v, want both entries", got)
	}
	if c.Has("pubkeyauthentication") {
		t.Error("Has must not invent a directive sshd never printed")
	}
}

func TestCheckKeyLogin(t *testing.T) {
	const okConfig = "pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\n"
	tests := []struct {
		name    string
		config  string
		want    []Blocker
		fixable bool
	}{
		{
			name:   "a stock server accepts the key",
			config: okConfig,
		},
		{
			// The failure the operator actually hit: the invite used to be printed
			// anyway, claiming "Login: SSH key only".
			name:    "public-key auth disabled",
			config:  "pubkeyauthentication no\nauthorizedkeysfile .ssh/authorized_keys\n",
			want:    []Blocker{BlockPubkeyDisabled},
			fixable: true,
		},
		{
			name:    "authorized_keys redirected to a central path sshd alone can read",
			config:  "pubkeyauthentication yes\nauthorizedkeysfile /etc/ssh/keys/%u\n",
			want:    []Blocker{BlockAuthorizedKeysFile},
			fixable: true,
		},
		{
			name:    "authorized_keys turned off entirely",
			config:  "pubkeyauthentication yes\nauthorizedkeysfile none\n",
			want:    []Blocker{BlockAuthorizedKeysFile},
			fixable: true,
		},
		{
			// The tool locks the password, so a second factor can never be offered:
			// this account could never complete the login, not even with a good key.
			name:    "a second factor is required",
			config:  okConfig + "authenticationmethods publickey,password\n",
			want:    []Blocker{BlockAuthMethods},
			fixable: true,
		},
		{
			name:   "publickey is one of several accepted alternatives",
			config: okConfig + "authenticationmethods publickey password\n",
		},
		{
			name:   "authenticationmethods any",
			config: okConfig + "authenticationmethods any\n",
		},
		{
			name:    "a crypto policy that excludes ed25519, the only type we issue",
			config:  okConfig + "pubkeyacceptedalgorithms rsa-sha2-512,ecdsa-sha2-nistp384\n",
			want:    []Blocker{BlockKeyAlgorithm},
			fixable: true,
		},
		{
			name:   "ed25519 among the accepted algorithms",
			config: okConfig + "pubkeyacceptedalgorithms rsa-sha2-512,ssh-ed25519\n",
		},
		{
			name:   "the pre-8.5 spelling of the same directive",
			config: okConfig + "pubkeyacceptedkeytypes ssh-ed25519\n",
		},
		{
			// A brand-new random account is on nobody's whitelist, by construction.
			name:    "an AllowUsers whitelist that cannot contain a fresh account",
			config:  okConfig + "allowusers alice\nallowusers bob\n",
			want:    []Blocker{BlockAllowUsers},
			fixable: true,
		},
		{
			name:   "an AllowUsers wildcard that does admit it",
			config: okConfig + "allowusers xxvcc-*\n",
		},
		{
			// NOT a pass. The address half decides this rule and we cannot know which
			// IP the invitee connects from, so there is no verdict -- see
			// TestAddressQualifiedAllowUsersIsNoVerdict. It must not become a blocker
			// either: the automatic fix would then write `AllowUsers <account>` and
			// quietly cancel the operator's network restriction for this account.
			name:   "AllowUsers with a user@host suffix yields no verdict, not a pass",
			config: okConfig + "allowusers " + acct + "@203.0.113.5\n",
		},
		{
			name:    "an AllowGroups whitelist",
			config:  okConfig + "allowgroups wheel\n",
			want:    []Blocker{BlockAllowGroups},
			fixable: true,
		},
		{
			// An explicit deny is the operator saying "never this account". The tool
			// refuses to bypass it, so it must not be reported as fixable.
			name:    "an explicit DenyUsers rule",
			config:  okConfig + "denyusers " + acct + "\n",
			want:    []Blocker{BlockDenyUsers},
			fixable: false,
		},
		{
			name:    "an explicit DenyGroups rule",
			config:  okConfig + "denygroups " + acct + "\n",
			want:    []Blocker{BlockDenyGroups},
			fixable: false,
		},
		{
			name:   "a deny list that does not name this account",
			config: okConfig + "denyusers mallory\n",
		},
		{
			name:   "no authorizedkeysfile line at all falls back to sshd's default",
			config: "pubkeyauthentication yes\n",
		},
		{
			// A fixable blocker beside an unfixable one must not read as fixable: the
			// drop-in would be written and the login would still be refused.
			name:    "an explicit deny alongside a fixable blocker",
			config:  "pubkeyauthentication no\ndenyusers " + acct + "\n",
			want:    []Blocker{BlockPubkeyDisabled, BlockDenyUsers},
			fixable: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep := CheckKeyLogin(ParseSSHD(tc.config), acct, acctGroups)
			if len(rep.Blockers) != len(tc.want) {
				t.Fatalf("blockers = %v, want %v", rep.Blockers, tc.want)
			}
			for _, w := range tc.want {
				if !rep.Has(w) {
					t.Errorf("blockers = %v, missing %v", rep.Blockers, w)
				}
			}
			if rep.OK() != (len(tc.want) == 0) {
				t.Errorf("OK() = %v with blockers %v", rep.OK(), rep.Blockers)
			}
			if rep.Fixable() != tc.fixable {
				t.Errorf("Fixable() = %v, want %v", rep.Fixable(), tc.fixable)
			}
		})
	}
}

func TestParseSSHDDoesNotTruncateAfterLongLine(t *testing.T) {
	const acct = "xxvcc-a1"
	longValue := strings.Repeat("x", 70<<10)
	cfg := ParseSSHD("pubkeyauthentication yes\n" +
		"authorizedkeysfile .ssh/authorized_keys\n" +
		"banner " + longValue + "\n" +
		"denyusers " + acct + "\n")
	rep := CheckKeyLogin(cfg, acct, []string{acct})
	if !rep.Has(BlockDenyUsers) {
		t.Fatalf("long directive hid a later DenyUsers rule: blockers=%v", rep.Blockers)
	}
}

func TestConnectionScopedMatchScannerHandlesLongLinesAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	main := dir + "/sshd_config"
	dropins := dir + "/sshd_config.d"
	if err := os.MkdirAll(dropins, 0o755); err != nil {
		t.Fatal(err)
	}
	oldConfig, oldDropins := sshdConfigPath, sshdConfigDropInDir
	sshdConfigPath, sshdConfigDropInDir = main, dropins
	t.Cleanup(func() { sshdConfigPath, sshdConfigDropInDir = oldConfig, oldDropins })

	content := "Banner " + strings.Repeat("x", 70<<10) + "\nMatch Address 203.0.113.0/24\n"
	if err := os.WriteFile(main, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if !HasConnectionScopedMatch() {
		t.Fatal("a >64 KiB line hid a later connection-scoped Match")
	}

	// Lines beyond the explicit cap are malformed for this bounded parser. The
	// scan must become unverifiable rather than silently returning a clean bill.
	if err := os.WriteFile(main, []byte(strings.Repeat("x", maxSSHDConfigLine+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if !HasConnectionScopedMatch() {
		t.Fatal("scanner overflow was treated as a complete configuration scan")
	}
}

func TestCheckKeyLoginWarnsOnAuthorizedKeysCommand(t *testing.T) {
	// Not a blocker: the command is an *additional* source of keys, so the file we
	// wrote is still read. The operator should still hear about it.
	rep := CheckKeyLogin(ParseSSHD("pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\nauthorizedkeyscommand /usr/bin/ldap-keys\n"), acct, acctGroups)
	if !rep.OK() {
		t.Errorf("an AuthorizedKeysCommand must not block a login: %v", rep.Blockers)
	}
	if len(rep.Warnings) != 1 {
		t.Errorf("warnings = %v, want one", rep.Warnings)
	}
	if rep := CheckKeyLogin(ParseSSHD("pubkeyauthentication yes\nauthorizedkeyscommand none\n"), acct, acctGroups); len(rep.Warnings) != 0 {
		t.Errorf("`none` is sshd's way of saying there is no command: %v", rep.Warnings)
	}
}

func TestCheckPasswordLogin(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   []Blocker
	}{
		{
			name:   "passwords accepted",
			config: "passwordauthentication yes\n",
		},
		{
			// The common shape of a host that has pubkey auth off: it is not that
			// keys were disabled in favour of passwords, it is that both are.
			name:   "passwords disabled too",
			config: "passwordauthentication no\n",
			want:   []Blocker{BlockPasswordDisabled},
		},
		{
			name:   "a second factor is required",
			config: "passwordauthentication yes\nauthenticationmethods password,publickey\n",
			want:   []Blocker{BlockAuthMethods},
		},
		{
			name:   "host-level access control blocks passwords just as it blocks keys",
			config: "passwordauthentication yes\nallowusers alice\n",
			want:   []Blocker{BlockAllowUsers},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep := CheckPasswordLogin(ParseSSHD(tc.config), acct, acctGroups)
			if len(rep.Blockers) != len(tc.want) {
				t.Fatalf("blockers = %v, want %v", rep.Blockers, tc.want)
			}
			for _, w := range tc.want {
				if !rep.Has(w) {
					t.Errorf("blockers = %v, missing %v", rep.Blockers, w)
				}
			}
		})
	}
}

func TestAddressQualifiedAllowUsersIsNoVerdict(t *testing.T) {
	// `AllowUsers *@10.0.0.0/8` admits the account only from one network. sshd
	// evaluates the user half and the address half separately, and the address half
	// is not something this tool can evaluate: it has no idea where the invitee
	// will connect from. Reading the user half alone and calling it a pass is how a
	// tool prints "verified" on a key that sshd then refuses.
	for _, pattern := range []string{"*@10.0.0.0/8", acct + "@203.0.113.5"} {
		rep := CheckKeyLogin(ParseSSHD("pubkeyauthentication yes\nallowusers "+pattern+"\n"), acct, acctGroups)
		if !rep.OK() {
			t.Errorf("%s: must not be a blocker (a fix would cancel the operator's address restriction): %v", pattern, rep.Blockers)
		}
		if rep.Certain() {
			t.Errorf("%s: must not count as proof that the login works", pattern)
		}
		if len(rep.Unverifiable) != 1 {
			t.Errorf("%s: expected the rule to be named as unverifiable, got %v", pattern, rep.Unverifiable)
		}
	}
	// An unconditional entry alongside it IS a proof: the account is admitted from
	// anywhere by that one.
	rep := CheckKeyLogin(ParseSSHD("pubkeyauthentication yes\nallowusers other@10.0.0.0/8\nallowusers "+acct+"\n"), acct, acctGroups)
	if !rep.Certain() {
		t.Errorf("an unconditional AllowUsers entry admits the account: %v %v", rep.Blockers, rep.Unverifiable)
	}
}

func TestDenyRulesFailClosed(t *testing.T) {
	// The two directions fail in opposite ways, so they must be evaluated in
	// opposite ways. An un-evaluatable DENY that could name this account has to
	// count as a denial: erring toward "allowed" prints an invite sshd refuses,
	// while erring toward "denied" costs only a needless refusal.
	rep := CheckKeyLogin(ParseSSHD("pubkeyauthentication yes\ndenyusers "+acct+"@10.0.0.0/8\n"), acct, acctGroups)
	if !rep.Has(BlockDenyUsers) {
		t.Errorf("an address-qualified DenyUsers naming this account must fail closed: %v", rep.Blockers)
	}
	// ...but a deny that names somebody else never applies, address or not.
	rep = CheckKeyLogin(ParseSSHD("pubkeyauthentication yes\ndenyusers mallory@10.0.0.0/8\n"), acct, acctGroups)
	if !rep.Certain() {
		t.Errorf("a deny rule for another account must not touch this one: %v", rep.Blockers)
	}
}

func TestAlgoDirectiveIsReportedForWriteBack(t *testing.T) {
	// sshd renamed this directive in 8.5. A fix has to write back the spelling the
	// host's own sshd understands, or sshd refuses to start on the file we wrote --
	// so the checker must carry the name it actually saw.
	for _, tc := range []struct{ line, want string }{
		{"pubkeyacceptedalgorithms rsa-sha2-512", "PubkeyAcceptedAlgorithms"},
		{"pubkeyacceptedkeytypes rsa-sha2-512", "PubkeyAcceptedKeyTypes"},
	} {
		rep := CheckKeyLogin(ParseSSHD("pubkeyauthentication yes\n"+tc.line+"\n"), acct, acctGroups)
		if rep.AlgoDirective != tc.want {
			t.Errorf("%q: AlgoDirective = %q, want %q", tc.line, rep.AlgoDirective, tc.want)
		}
		// Detail must be the operator's effective list verbatim: the fix re-states it.
		if rep.Detail[BlockKeyAlgorithm] != "rsa-sha2-512" {
			t.Errorf("%q: Detail = %q, want the effective list verbatim", tc.line, rep.Detail[BlockKeyAlgorithm])
		}
	}
}

func TestBareAllowUsersSuppressesTheUnverifiableSibling(t *testing.T) {
	// A bare `AllowUsers acct` admits the account from anywhere. A redundant
	// address-qualified sibling must NOT then drag the verdict down to unverifiable:
	// the login is provably allowed by the bare entry (sshd ORs the entries).
	rep := CheckKeyLogin(ParseSSHD("pubkeyauthentication yes\nallowusers "+acct+"\nallowusers "+acct+"@10.0.0.0/8\n"), acct, acctGroups)
	if !rep.Certain() {
		t.Errorf("a bare AllowUsers entry admits the account; the login is certain: blockers=%v unverifiable=%v", rep.Blockers, rep.Unverifiable)
	}
}

func TestHasConnectionScopedMatch(t *testing.T) {
	dir := t.TempDir()
	main := dir + "/sshd_config"
	dropins := dir + "/sshd_config.d"
	if err := os.MkdirAll(dropins, 0o755); err != nil {
		t.Fatal(err)
	}
	oldC, oldD := sshdConfigPath, sshdConfigDropInDir
	sshdConfigPath, sshdConfigDropInDir = main, dropins
	t.Cleanup(func() { sshdConfigPath, sshdConfigDropInDir = oldC, oldD })

	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// The exact shape the probe cannot otherwise see: pubkey on globally, denied
	// from a specific network -- `sshd -T -C user=X` with no address reads it as OK.
	write(main, "PubkeyAuthentication yes\nMatch Address 203.0.113.0/24\n    DenyUsers "+acct+"\n")
	if !HasConnectionScopedMatch() {
		t.Error("a `Match Address` block in the main config must be detected")
	}

	// OpenSSH accepts '=' between a keyword and its first argument. Treating the
	// whole left-hand side as a keyword used to hide both Match and Include.
	write(main, "PubkeyAuthentication yes\nMatch=Address 203.0.113.0/24\n    DenyUsers "+acct+"\n")
	if !HasConnectionScopedMatch() {
		t.Error("a `Match=Address` block in the main config must be detected")
	}
	write(dir+"/equals.conf", "Match Address 203.0.113.0/24\n")
	write(main, "Include=equals.conf\n")
	if !HasConnectionScopedMatch() {
		t.Error("a connection-scoped Match behind `Include=path` must be detected")
	}

	// '#' is literal when attached to an OpenSSH argument. Truncating at every
	// hash would scan hash.conf below and miss the real hash.conf#backup Include.
	write(dir+"/hash.conf", "PubkeyAuthentication yes\n")
	write(dir+"/hash.conf#backup", "Match Address 203.0.113.0/24\n")
	write(main, "Include hash.conf#backup\n")
	if !HasConnectionScopedMatch() {
		t.Error("a literal # in an Include path was mistaken for a comment")
	}

	// Include uses POSIX glob(3), whose bracket negation is [!x]. filepath.Match
	// uses [^x], so the scanner must bridge that syntax difference.
	if err := os.MkdirAll(dir+"/glob", 0o755); err != nil {
		t.Fatal(err)
	}
	write(dir+"/glob/abc.conf", "Match Address 203.0.113.0/24\n")
	write(main, "Include glob/[!x]*.conf\n")
	if !HasConnectionScopedMatch() {
		t.Error("a connection-scoped Match behind a POSIX [!x] Include glob must be detected")
	}

	// In a drop-in, on the Host criterion, and as a later criterion after User.
	write(main, "PubkeyAuthentication yes\n")
	write(dropins+"/10-x.conf", "Match User bob Host bastion.example\n    X11Forwarding no\n")
	if !HasConnectionScopedMatch() {
		t.Error("a `Match ... Host` criterion in a drop-in must be detected")
	}

	// No connection-scoped Match at all -> not flagged. A `Match User` alone is
	// fully evaluable via `sshd -T -C user=`.
	write(dropins+"/10-x.conf", "Match User bob\n    PermitTTY no\n")
	if HasConnectionScopedMatch() {
		t.Error("a plain `Match User` block is not connection-scoped and must not be flagged")
	}

	// Before useradd, OpenSSH cannot resolve the future account's NSS groups, so a
	// Group criterion is unknown. Once the account exists, a user-only -C probe can
	// evaluate it and only genuinely connection-scoped criteria remain unknown.
	write(dropins+"/10-x.conf", "Match Group admins\n    PermitTTY no\n")
	if !HasUnverifiableMatch(false) {
		t.Error("a pre-account `Match Group` rule must make the probe unverifiable")
	}
	if HasUnverifiableMatch(true) {
		t.Error("an existing account's `Match Group` rule is evaluable by sshd")
	}

	// Criterion values that happen to equal criterion names are not criteria.
	write(dropins+"/10-x.conf", "Match User host Group address\n    PermitTTY no\n")
	if HasConnectionScopedMatch() {
		t.Error("Match values named host/address were mistaken for criteria")
	}

	// These server-side connection attributes are supported Match criteria too,
	// and a user-only -C probe cannot evaluate either one.
	write(dropins+"/10-x.conf", "Match LocalAddress 192.0.2.10 LocalPort 2222\n    PubkeyAuthentication no\n")
	if !HasConnectionScopedMatch() {
		t.Error("LocalAddress/LocalPort Match criteria must make the probe unverifiable")
	}
	write(dropins+"/10-x.conf", "Match User bob\n    PermitTTY no\n")

	// Includes are relative to the main ssh configuration directory even when an
	// included file contains another Include. The connection-scoped Match must not be
	// hidden two levels away from the main file.
	nested := dir + "/nested"
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	write(main, "Include first.conf\n")
	write(dir+"/first.conf", "Include nested/second.conf\n")
	write(nested+"/second.conf", "Match User bob Address 198.51.100.0/24\n    PermitTTY no\n")
	if !HasConnectionScopedMatch() {
		t.Error("a nested Include containing `Match Address` must be detected")
	}

	// An explicit Include that cannot be read makes the scan incomplete. The
	// caller must downgrade to unverifiable instead of claiming key login works.
	write(main, "Include missing.conf\n")
	if !HasConnectionScopedMatch() {
		t.Error("an unreadable explicit Include must make the result unverifiable")
	}
}

func TestParseSSHDDirectiveCommentBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		line     string
		keyword  string
		args     []string
		complete bool
	}{
		{name: "whole comment", line: "  # Include ignored.conf", complete: true},
		{name: "inline comment", line: "Include live.conf # backup", keyword: "Include", args: []string{"live.conf"}, complete: true},
		{name: "attached hash", line: "Include live.conf#backup", keyword: "Include", args: []string{"live.conf#backup"}, complete: true},
		{name: "quoted hash", line: `Include "live.conf#backup"`, keyword: "Include", args: []string{"live.conf#backup"}, complete: true},
		{name: "escaped token is unknown", line: `Include live\\ file.conf`, complete: false},
		{name: "unterminated quote is unknown", line: `Include "live.conf`, complete: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyword, args, complete := parseSSHDDirective(tc.line)
			if keyword != tc.keyword || !reflect.DeepEqual(args, tc.args) || complete != tc.complete {
				t.Fatalf("parseSSHDDirective(%q) = %q, %v, %v; want %q, %v, %v",
					tc.line, keyword, args, complete, tc.keyword, tc.args, tc.complete)
			}
		})
	}
}

func TestHasConnectionScopedMatchFailsClosedOnGlobIOError(t *testing.T) {
	dir := t.TempDir()
	main := dir + "/sshd_config"
	dropins := dir + "/sshd_config.d"
	if err := os.MkdirAll(dropins, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, []byte("PubkeyAuthentication yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldConfig, oldDropins, oldReadDir := sshdConfigPath, sshdConfigDropInDir, strictGlobReadDir
	sshdConfigPath, sshdConfigDropInDir = main, dropins
	strictGlobReadDir = func(path string) ([]os.DirEntry, error) {
		if path == dropins {
			return nil, errors.New("injected directory I/O failure")
		}
		return os.ReadDir(path)
	}
	t.Cleanup(func() {
		sshdConfigPath, sshdConfigDropInDir, strictGlobReadDir = oldConfig, oldDropins, oldReadDir
	})

	if !HasConnectionScopedMatch() {
		t.Fatal("an unreadable drop-in directory was treated as a complete sshd policy scan")
	}
}

func TestSSHDIncludePOSIXBracketGlobAndMalformedPattern(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		name    string
		want    bool
	}{
		{pattern: "[!x]*.conf", name: "abc.conf", want: true},
		{pattern: "[!x]*.conf", name: "xbc.conf", want: false},
		{pattern: "[^x]*.conf", name: "abc.conf", want: true},
	} {
		got, err := matchSSHDIncludeGlob(tc.pattern, tc.name)
		if err != nil || got != tc.want {
			t.Errorf("matchSSHDIncludeGlob(%q, %q) = %v, %v; want %v", tc.pattern, tc.name, got, err, tc.want)
		}
	}
	if _, err := matchSSHDIncludeGlob("[!unterminated", "anything.conf"); err == nil {
		t.Fatal("an unterminated POSIX bracket expression was accepted")
	}
	for _, pattern := range []string{
		"[[:alpha:]]*.conf", "[[.ch.]]*.conf", "[[=a=]]*.conf",
		"[a[:digit:]]*.conf", "[a[.ch.]]*.conf", "[a[=x=]]*.conf",
	} {
		if _, err := matchSSHDIncludeGlob(pattern, "abc.conf"); err == nil {
			t.Errorf("unsupported POSIX bracket construct %q was not rejected", pattern)
		}
		if _, err := strictGlob(filepath.Join(t.TempDir(), pattern)); err == nil {
			t.Errorf("unsupported POSIX bracket construct %q was accepted when its directory was empty", pattern)
		}
	}

	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	dropins := filepath.Join(dir, "sshd_config.d")
	if err := os.MkdirAll(dropins, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, []byte("Include missing/[!unterminated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldConfig, oldDropins := sshdConfigPath, sshdConfigDropInDir
	sshdConfigPath, sshdConfigDropInDir = main, dropins
	t.Cleanup(func() { sshdConfigPath, sshdConfigDropInDir = oldConfig, oldDropins })
	if !HasConnectionScopedMatch() {
		t.Fatal("a malformed Include bracket expression was treated as a complete policy scan")
	}
}

func TestHasConnectionScopedMatchBoundsAndRejectsSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	main := dir + "/sshd_config"
	dropins := dir + "/sshd_config.d"
	if err := os.MkdirAll(dropins, 0o755); err != nil {
		t.Fatal(err)
	}
	oldConfig, oldDropins := sshdConfigPath, sshdConfigDropInDir
	sshdConfigPath, sshdConfigDropInDir = main, dropins
	t.Cleanup(func() { sshdConfigPath, sshdConfigDropInDir = oldConfig, oldDropins })

	if err := unix.Mkfifo(main, 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if !HasConnectionScopedMatch() {
		t.Fatal("FIFO sshd config was treated as a complete policy scan")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("FIFO sshd config blocked for %s", elapsed)
	}
	if err := os.Remove(main); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(main, maxSSHDConfigBytes+1); err != nil {
		t.Fatal(err)
	}
	if !HasConnectionScopedMatch() {
		t.Fatal("oversized sshd config was treated as a complete policy scan")
	}

	if err := os.Remove(main); err != nil {
		t.Fatal(err)
	}
	real := dir + "/real.conf"
	if err := os.WriteFile(real, []byte("Match Address 203.0.113.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, main); err != nil {
		t.Fatal(err)
	}
	if !HasConnectionScopedMatch() {
		t.Fatal("regular symlinked sshd config was not scanned as sshd would scan it")
	}
}

func TestHasConnectionScopedMatchBoundsIncludeTraversal(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	dropins := filepath.Join(dir, "sshd_config.d")
	if err := os.MkdirAll(dropins, 0o755); err != nil {
		t.Fatal(err)
	}
	oldConfig, oldDropins := sshdConfigPath, sshdConfigDropInDir
	sshdConfigPath, sshdConfigDropInDir = main, dropins
	t.Cleanup(func() { sshdConfigPath, sshdConfigDropInDir = oldConfig, oldDropins })

	for i := 0; i <= maxSSHDIncludeDepth; i++ {
		path := filepath.Join(dir, fmt.Sprintf("depth-%03d.conf", i))
		content := "PubkeyAuthentication yes\n"
		if i < maxSSHDIncludeDepth {
			content = fmt.Sprintf("Include depth-%03d.conf\n", i+1)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(main, []byte("Include depth-000.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !HasConnectionScopedMatch() {
		t.Fatal("over-deep Include traversal was treated as a complete policy scan")
	}

	includeDir := filepath.Join(dir, "many")
	if err := os.Mkdir(includeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= maxSSHDIncludeFiles; i++ {
		path := filepath.Join(includeDir, fmt.Sprintf("%03d.conf", i))
		if err := os.WriteFile(path, []byte("PubkeyAuthentication yes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(main, []byte("Include many/*.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !HasConnectionScopedMatch() {
		t.Fatal("over-wide Include traversal was treated as a complete policy scan")
	}

	var patterns strings.Builder
	for i := 0; i <= maxSSHDIncludeGlobs; i++ {
		fmt.Fprintf(&patterns, "Include missing-%04d-*.conf\n", i)
	}
	if err := os.WriteFile(main, []byte(patterns.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if !HasConnectionScopedMatch() {
		t.Fatal("too many Include patterns were treated as a complete policy scan")
	}

	for i := 0; i < 17; i++ {
		wideDir := filepath.Join(dir, fmt.Sprintf("wide-%02d", i))
		if err := os.Mkdir(wideDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 16; j++ {
			path := filepath.Join(wideDir, fmt.Sprintf("%02d.conf", j))
			if err := os.WriteFile(path, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := strictGlob(filepath.Join(dir, "wide-*", "*.conf")); !errors.Is(err, errSSHDGlobLimit) {
		t.Fatalf("wide glob error = %v, want traversal-limit refusal", err)
	}
}

// TestMatchSSHDPattern pins the matcher against OpenSSH's match.c semantics:
// only '*' and '?' are special, everything else is literal.
func TestMatchSSHDPattern(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"xxvcc-a1", "xxvcc-a1", true},
		{"xxvcc-a1", "xxvcc-a2", false},
		{"*", "anything", true},
		{"*", "", true},
		{"xxvcc-*", "xxvcc-a1b2c3", true},
		{"xxvcc-*", "other-a1", false},
		{"*-admin", "temp-admin", true},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"a?c", "abbc", false},
		{"*a*b*", "xxayybzz", true},
		{"*a*b*", "xxbyyazz", false},
		// THE regression: sshd treats brackets literally; path.Match would expand
		// them into a character class and call this a match, which is how the tool
		// printed "verified" for a login sshd refuses.
		{"admin-[0-9]", "admin-5", false},
		{"admin-[0-9]", "admin-[0-9]", true},
		// Other path.Match metacharacters that sshd does not honour, either.
		{`a\*b`, `a\*b`, true},
		{`a\*b`, "aXb", false},
		{"a[bc]d", "abd", false},
		{"a[bc]d", "a[bc]d", true},
		// Trailing stars collapse; a pattern of only stars matches everything.
		{"**", "abc", true},
		{"abc*", "abc", true},
	}
	for _, c := range cases {
		if got := matchSSHDPattern(c.pattern, c.s); got != c.want {
			t.Errorf("matchSSHDPattern(%q, %q) = %v, want %v", c.pattern, c.s, got, c.want)
		}
	}
}

// TestBracketAllowUsersIsNotAFalseVerify is the end-to-end shape of the same bug:
// an AllowUsers whose brackets sshd reads literally must NOT admit the account.
func TestBracketAllowUsersIsNotAFalseVerify(t *testing.T) {
	rep := CheckKeyLogin(ParseSSHD("pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\nallowusers xxvcc-[0-9]*\n"),
		"xxvcc-a1b2c3", []string{"xxvcc-a1b2c3"})
	if rep.OK() {
		t.Error("a literal-bracket AllowUsers must not read as admitting this account")
	}
	if !rep.Has(BlockAllowUsers) {
		t.Errorf("expected the whitelist to block; blockers=%v", rep.Blockers)
	}
}

// TestConnectionScopedMatchFailsClosedOnAnEmptyKeyword pins a line sshd honours
// but this parser cannot model. sshd treats a leading '=' as the keyword/value
// separator, so "=Match Address 203.0.113.0/24" applies — verified against
// OpenSSH 9.2, where that line plus "PubkeyAuthentication no" yields
// pubkeyauthentication no for a matching connection and yes without it.
// parseSSHDDirective reports an empty keyword for such a line; skipping it as
// whitespace hid the Match and let an invite claim a verified login sshd denies.
func TestConnectionScopedMatchFailsClosedOnAnEmptyKeyword(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	dropins := filepath.Join(dir, "sshd_config.d")
	if err := os.MkdirAll(dropins, 0o755); err != nil {
		t.Fatal(err)
	}
	oldConfig, oldDropins := sshdConfigPath, sshdConfigDropInDir
	sshdConfigPath, sshdConfigDropInDir = main, dropins
	t.Cleanup(func() { sshdConfigPath, sshdConfigDropInDir = oldConfig, oldDropins })

	for _, tc := range []struct {
		name    string
		content string
		want    bool
	}{
		{name: "leading equals hides a Match", content: "PubkeyAuthentication yes\n=Match Address 203.0.113.0/24\nPubkeyAuthentication no\n", want: true},
		{name: "quoted empty first token", content: "PubkeyAuthentication yes\n\"\" Match Address 203.0.113.0/24\n", want: true},
		{name: "genuinely blank lines still scan clean", content: "PubkeyAuthentication yes\n\n   \n# comment\n", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(main, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := HasConnectionScopedMatch(); got != tc.want {
				t.Fatalf("HasConnectionScopedMatch = %v, want %v", got, tc.want)
			}
		})
	}
}

// sshd expands %h and %u, and this tool always writes
// /home/<user>/.ssh/authorized_keys. An absolute entry that resolves to exactly
// that file needs no sshd drop-in; treating it as a central key store either
// refused a working invite or wrote an exception on a host that needed none.
func TestAuthorizedKeysFileTokensAreExpandedBeforeBlocking(t *testing.T) {
	const user = "xxvcc-a1"
	for _, tc := range []struct {
		name    string
		entries []string
		want    bool
	}{
		{"home-relative", []string{".ssh/authorized_keys"}, true},
		{"%h token", []string{"%h/.ssh/authorized_keys"}, true},
		{"absolute with %u", []string{"/home/%u/.ssh/authorized_keys"}, true},
		{"absolute literal", []string{"/home/xxvcc-a1/.ssh/authorized_keys"}, true},
		{"absolute with %h", []string{"%h/.ssh/authorized_keys", "none"}, true},
		{"second entry matches", []string{"/etc/ssh/authorized_keys/%u", "/home/%u/.ssh/authorized_keys"}, true},

		{"central store", []string{"/etc/ssh/authorized_keys/%u"}, false},
		{"disabled", []string{"none"}, false},
		{"another user's file", []string{"/home/someoneelse/.ssh/authorized_keys"}, false},
		{"different filename", []string{"/home/%u/.ssh/authorized_keys2"}, false},
		{"unknown token is not guessed", []string{"/home/%U/.ssh/authorized_keys"}, false},
		{"trailing percent", []string{"/home/%u/.ssh/authorized_keys%"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := readsDefaultAuthorizedKeys(tc.entries, user); got != tc.want {
				t.Fatalf("readsDefaultAuthorizedKeys(%q) = %v, want %v", tc.entries, got, tc.want)
			}
		})
	}

	// Before a username exists, only the home-relative spellings can be judged.
	if readsDefaultAuthorizedKeys([]string{"/home/%u/.ssh/authorized_keys"}, "") {
		t.Fatal("an absolute %u entry must not be accepted before a username is known")
	}
	if !readsDefaultAuthorizedKeys([]string{"%h/.ssh/authorized_keys"}, "") {
		t.Fatal("the home-relative spelling must still be accepted before a username is known")
	}
}

func TestGroupRulesMatchTheEntireGroupName(t *testing.T) {
	for _, check := range []func(*SSHDConfig, string, []string) LoginReport{CheckKeyLogin, CheckPasswordLogin} {
		for _, tc := range []struct {
			directive, group string
			blocker          Blocker
			blocked          bool
		}{
			{"allowgroups staff@example.org", "staff", BlockAllowGroups, true},
			{"allowgroups staff@*.org", "staff@example.org", BlockAllowGroups, false},
			{"denygroups staff@example.org", "staff", BlockDenyGroups, false},
			{"denygroups staff@*.org", "staff@example.org", BlockDenyGroups, true},
		} {
			cfg := ParseSSHD("pubkeyauthentication yes\npasswordauthentication yes\n" + tc.directive)
			if got := check(cfg, "alice", []string{tc.group}); got.Has(tc.blocker) != tc.blocked {
				t.Errorf("%s with group %q: blockers %v, want blocked=%v", tc.directive, tc.group, got.Blockers, tc.blocked)
			}
		}
	}
}

func TestRefuseConnectionAppliesBeforeBothCredentialTypes(t *testing.T) {
	const base = "pubkeyauthentication yes\npasswordauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\n"
	for _, tc := range []struct {
		setting          string
		certain, blocked bool
	}{
		{"", true, false},
		{"refuseconnection no\n", true, false},
		{"refuseconnection yes\n", false, true},
		{"RefuseConnection YES\n", false, true},
		{"refuseconnection unknown\n", false, false},
	} {
		cfg := ParseSSHD(base + tc.setting)
		for _, check := range []func(*SSHDConfig, string, []string) LoginReport{CheckKeyLogin, CheckPasswordLogin} {
			rep := check(cfg, "invitee", []string{"invitee"})
			if rep.Certain() != tc.certain || rep.Has(BlockRefuseConnection) != tc.blocked || rep.Fixable() {
				t.Errorf("verdict for %q: %+v", tc.setting, rep)
			}
		}
	}
}
