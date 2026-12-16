//go:build integration

package sshdconf

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/sysinfo"
)

func rootDir(t *testing.T) string {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("requires root")
	}
	dir := t.TempDir()
	if err := os.Chown(dir, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func verifySSHDPrivilegeSeparationDir(path string, info os.FileInfo) error {
	if !info.IsDir() {
		return fmt.Errorf("%s is %s, want a directory", path, info.Mode().Type())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot determine owner of %s", path)
	}
	if stat.Uid != 0 {
		return fmt.Errorf("%s is owned by uid %d, want root", path, stat.Uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has unsafe mode %04o: group/other write bits must be clear", path, info.Mode().Perm())
	}
	return nil
}

// ensureSSHDPrivilegeSeparationDir supplies the runtime prerequisite that
// distro packages normally create before starting sshd. Minimal CI images can
// contain the real sshd binary without that directory.
func ensureSSHDPrivilegeSeparationDir(t *testing.T, path string) {
	t.Helper()

	info, err := os.Lstat(path)
	if err == nil {
		if err := verifySSHDPrivilegeSeparationDir(path, info); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspect sshd privilege separation directory: %v", err)
	}

	if err := os.Mkdir(path, 0o755); err != nil {
		// Another process may have created the directory after Lstat. In that
		// case it owns the lifecycle, so validate it without registering cleanup.
		if errors.Is(err, os.ErrExist) {
			info, statErr := os.Lstat(path)
			if statErr != nil {
				t.Fatalf("inspect concurrently created sshd privilege separation directory: %v", statErr)
			}
			if err := verifySSHDPrivilegeSeparationDir(path, info); err != nil {
				t.Fatal(err)
			}
			return
		}
		t.Fatalf("create sshd privilege separation directory: %v", err)
	}

	created, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("inspect created sshd privilege separation directory: %v", err)
	}
	t.Cleanup(func() {
		current, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil {
			t.Errorf("inspect sshd privilege separation directory during cleanup: %v", err)
			return
		}
		if !os.SameFile(created, current) {
			return
		}
		if err := os.Remove(path); err != nil {
			t.Errorf("remove test-created sshd privilege separation directory: %v", err)
		}
	})

	dir, err := os.Open(path)
	if err != nil {
		t.Fatalf("open created sshd privilege separation directory: %v", err)
	}
	opened, err := dir.Stat()
	if err != nil {
		dir.Close()
		t.Fatalf("inspect opened sshd privilege separation directory: %v", err)
	}
	if !os.SameFile(created, opened) {
		dir.Close()
		t.Fatal("sshd privilege separation directory was replaced while being opened")
	}
	if err := dir.Chmod(0o755); err != nil {
		dir.Close()
		t.Fatalf("set sshd privilege separation directory mode: %v", err)
	}
	if err := dir.Close(); err != nil {
		t.Fatalf("close sshd privilege separation directory: %v", err)
	}
	info, err = os.Lstat(path)
	if err != nil {
		t.Fatalf("verify created sshd privilege separation directory: %v", err)
	}
	if !os.SameFile(created, info) {
		t.Fatal("sshd privilege separation directory was replaced while being configured")
	}
	if err := verifySSHDPrivilegeSeparationDir(path, info); err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("created sshd privilege separation directory mode = %04o, want 0755", got)
	}
}

// blocked is a host that refuses public-key logins; fixed is the same host once
// the drop-in is in place.
const (
	blocked = "pubkeyauthentication no\nauthorizedkeysfile .ssh/authorized_keys\n"
	fixed   = "pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\n"
)

// okManager is a Manager whose external steps all succeed, counting reloads.
func okManager(t *testing.T, reloads *int) *Manager {
	return &Manager{
		Dir:       rootDir(t),
		Validate:  func() error { return nil },
		Effective: func(string) (*sysinfo.SSHDConfig, error) { return sysinfo.ParseSSHD(fixed), nil },
		Reload:    func() error { *reloads++; return nil },
	}
}

func TestGrantWritesProvesAndReloads(t *testing.T) {
	reloads := 0
	m := okManager(t, &reloads)
	res, err := m.Grant(acct, []string{acct}, report(blocked))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if !res.Reloaded {
		t.Error("Reloaded = false although the reload succeeded")
	}
	fi, err := os.Lstat(res.Path)
	if err != nil {
		t.Fatalf("drop-in not written: %v", err)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		t.Errorf("drop-in is group/world writable (mode %o): anyone could rewrite sshd policy", fi.Mode().Perm())
	}
	if reloads != 1 {
		t.Errorf("reloads = %d, want exactly 1", reloads)
	}
	if err := m.Remove(acct); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Lstat(res.Path); !os.IsNotExist(err) {
		t.Error("Remove left the drop-in behind")
	}
	if reloads != 2 {
		t.Errorf("reloads = %d, want a reload after the removal too", reloads)
	}
}

func TestDropInRestoresScopeForLaterIncludedFiles(t *testing.T) {
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		t.Skip("sshd is unavailable")
	}
	dir := rootDir(t)
	body, err := dropIn(acct, []string{acct}, report(blocked))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "10-managed.conf"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	// This is a normal global hardening directive in the next file expanded by
	// the same Include glob. Without the managed file's final Match all, OpenSSH
	// treats it as part of Match User above and other accounts keep the default.
	if err := os.WriteFile(filepath.Join(dir, "20-hardening.conf"), []byte("PasswordAuthentication no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(main, []byte("Include "+dir+"/*.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ensureSSHDPrivilegeSeparationDir(t, "/run/sshd")
	out, err := exec.Command(sshd, "-T", "-f", main, "-C", "user=xxvcc-other,host=localhost,addr=127.0.0.1").CombinedOutput()
	if err != nil {
		t.Fatalf("sshd -T: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if got := sysinfo.ParseSSHD(string(out)).First("passwordauthentication"); got != "no" {
		t.Fatalf("later global drop-in was captured by the managed Match block: PasswordAuthentication=%q, want no", got)
	}
	// The assertion above does NOT discriminate on this host, and saying so is the
	// point. Measured against OpenSSH 9.2 here: deleting the managed file's final
	// `Match all` leaves this same query answering "no", because that sshd ends
	// Match scope at the file boundary rather than carrying it into the next file
	// expanded by the Include glob. The package doc gives the opposite behaviour as
	// the guard's reason, so on this version the guard is defence against a
	// behaviour that no longer reproduces.
	//
	// Keep the guard — older sshd is exactly what a compatibility guard is for —
	// but pin its presence directly, so removing it from the renderer fails
	// something instead of passing a test that cannot tell.
	if !strings.HasSuffix(strings.TrimRight(string(body), "\n"), "Match all") {
		t.Fatalf("the managed drop-in no longer ends with the Match all scope guard:\n%s", body)
	}
}

func TestEnsureSSHDPrivilegeSeparationDirLifecycle(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root")
	}

	t.Run("creates and cleans", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "sshd")
		t.Run("create", func(t *testing.T) {
			ensureSSHDPrivilegeSeparationDir(t, path)
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("created directory: %v", err)
			}
			if got := info.Mode().Perm(); got != 0o755 {
				t.Fatalf("created directory mode = %04o, want 0755", got)
			}
		})
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("test-created directory was not cleaned up: %v", err)
		}
	})

	t.Run("leaves existing directory unchanged", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "sshd")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
		ensureSSHDPrivilegeSeparationDir(t, path)
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("existing directory was removed: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("existing directory mode = %04o, want unchanged 0700", got)
		}
	})

	t.Run("preserves replacement inode", func(t *testing.T) {
		parent := t.TempDir()
		path := filepath.Join(parent, "sshd")
		displaced := filepath.Join(parent, "sshd-created-by-test")
		t.Run("replace", func(t *testing.T) {
			ensureSSHDPrivilegeSeparationDir(t, path)
			if err := os.Rename(path, displaced); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		})
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("replacement directory was removed: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("replacement directory mode = %04o, want 0700", got)
		}
	})
}

func TestRemoveNeverReloadsOntoABrokenConfig(t *testing.T) {
	// THE 3am SCENARIO. An operator edits /etc/ssh/sshd_config at 14:00, leaves a
	// typo, and never reloads: the running sshd is still serving its old, good
	// in-memory config, so nothing looks wrong. At 03:00 the auto-revoke timer runs
	// `revoke --user X --yes`, which lands here. A reload re-execs sshd against
	// what is on disk -- so an ungated reload would be the thing that finally takes
	// SSH off a remote production box, unattended.
	//
	// The removal itself must still happen (our file is gone), but sshd must NOT be
	// asked to re-read a configuration that somebody else already broke.
	reloads := 0
	m := okManager(t, &reloads)
	res, err := m.Grant(acct, []string{acct}, report(blocked))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	reloads = 0
	m.Validate = func() error { return fmt.Errorf("/etc/ssh/sshd_config: line 42: Bad configuration option: Prot0col") }

	err = m.Remove(acct)
	if err == nil {
		t.Fatal("Remove must report that it refused to reload onto an invalid config")
	}
	if reloads != 0 {
		t.Fatalf("Remove reloaded sshd %d time(s) onto a config sshd itself rejects — this is how a remote host loses SSH", reloads)
	}
	// The exception is still gone: a live loosening of policy must not survive just
	// because somebody else's typo is in the way.
	if _, err := os.Lstat(res.Path); !os.IsNotExist(err) {
		t.Error("Remove left the sshd exception on disk")
	}
	pending := res.Path + removePendingSuffix
	if _, err := os.Lstat(pending); err != nil {
		t.Fatalf("Remove did not retain pending reload state: %v", err)
	}

	// Once the host config is repaired, a fresh process must discover the pending
	// state even though the original drop-in is already gone, then finish the
	// validate/reload transaction.
	m.Validate = func() error { return nil }
	if err := m.Remove(acct); err != nil {
		t.Fatalf("Remove retry: %v", err)
	}
	if reloads != 1 {
		t.Fatalf("Remove retry reloads = %d, want 1", reloads)
	}
	if _, err := os.Lstat(pending); !os.IsNotExist(err) {
		t.Fatalf("successful Remove retry left pending state: %v", err)
	}
}

func TestRemoveRetriesAfterReloadFailure(t *testing.T) {
	reloads := 0
	m := okManager(t, &reloads)
	res, err := m.Grant(acct, []string{acct}, report(blocked))
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	reloads = 0
	m.Reload = func() error {
		reloads++
		if reloads == 1 {
			return fmt.Errorf("systemctl reload failed")
		}
		return nil
	}

	if err := m.Remove(acct); err == nil {
		t.Fatal("first Remove succeeded despite reload failure")
	}
	if _, err := os.Lstat(res.Path); !os.IsNotExist(err) {
		t.Fatalf("first Remove left the drop-in active: %v", err)
	}
	pending := res.Path + removePendingSuffix
	if _, err := os.Lstat(pending); err != nil {
		t.Fatalf("first Remove did not retain pending reload state: %v", err)
	}
	if err := m.Remove(acct); err != nil {
		t.Fatalf("Remove retry: %v", err)
	}
	if reloads != 2 {
		t.Fatalf("reload calls = %d, want retry to reload again", reloads)
	}
	if _, err := os.Lstat(pending); !os.IsNotExist(err) {
		t.Fatalf("successful Remove retry left pending state: %v", err)
	}
}

func TestGrantKeepsTheFileButDoesNotClaimVerifiedWhenNothingCouldBeReloaded(t *testing.T) {
	// No init system took the reload and no live sshd could be signalled. The file
	// is correct on disk (a socket-activated sshd will read it on the next
	// connection), so it stays -- but the running daemon, if there is one, never saw
	// it, so the caller must not go on to print a "verified" invite.
	reloads := 0
	m := okManager(t, &reloads)
	m.Reload = func() error { return ErrNoReloadMechanism }

	res, err := m.Grant(acct, []string{acct}, report(blocked))
	if err != nil {
		t.Fatalf("Grant must not fail when there is simply no sshd to reload: %v", err)
	}
	if res.Reloaded {
		t.Error("Reloaded = true although nothing was reloaded — this is what stamps a false 'verified' on an invite")
	}
	if _, err := os.Lstat(res.Path); err != nil {
		t.Errorf("the proved drop-in should be kept: %v", err)
	}
	// Removal cannot make the same assumption: failure to find a reload mechanism
	// does not prove that no manually-started daemon still holds the Match block.
	if err := m.Remove(acct); err == nil || !errors.Is(err, ErrNoReloadMechanism) {
		t.Fatalf("Remove error = %v, want an unconfirmed-removal failure", err)
	}
	pending := res.Path + removePendingSuffix
	if _, err := os.Lstat(pending); err != nil {
		t.Fatalf("unconfirmed Remove did not retain pending state: %v", err)
	}
	m.Reload = func() error { return nil }
	if err := m.Remove(acct); err != nil {
		t.Fatalf("confirmed retry Remove: %v", err)
	}
	if _, err := os.Lstat(pending); !os.IsNotExist(err) {
		t.Fatalf("confirmed retry left pending state: %v", err)
	}
}

func TestGrantRollsBackWhenTheFixDoesNotTakeEffect(t *testing.T) {
	reloads := 0
	m := okManager(t, &reloads)
	// The file landed on disk but sshd still refuses the key — the shape of a host
	// whose sshd_config has no `Include` line, so drop-ins are never read.
	m.Effective = func(string) (*sysinfo.SSHDConfig, error) { return sysinfo.ParseSSHD(blocked), nil }

	if _, err := m.Grant(acct, []string{acct}, report(blocked)); err == nil {
		t.Fatal("Grant must fail when the drop-in is absent from the effective config")
	}
	if ents, _ := os.ReadDir(m.Dir); len(ents) != 0 {
		t.Errorf("a failed grant left files behind: %v", ents)
	}
	if reloads != 0 {
		t.Errorf("a grant absent from the effective config reloaded sshd %d time(s)", reloads)
	}
}

func TestGrantRefusesToTouchAnAlreadyBrokenConfig(t *testing.T) {
	// If `sshd -t` already fails before we write anything, the fault is not ours and
	// the host is one reload away from losing sshd. Do not add to it, and do not
	// blame our own file for someone else's typo.
	reloads := 0
	m := okManager(t, &reloads)
	m.Validate = func() error { return fmt.Errorf("Bad configuration option: Prot0col") }

	if _, err := m.Grant(acct, []string{acct}, report(blocked)); err == nil {
		t.Fatal("Grant must refuse when the host's sshd config is already invalid")
	}
	if ents, _ := os.ReadDir(m.Dir); len(ents) != 0 {
		t.Errorf("Grant wrote into an already-broken config: %v", ents)
	}
	if reloads != 0 {
		t.Errorf("Grant reloaded sshd %d time(s) onto an already-broken config", reloads)
	}
}

func TestGrantRollsBackWhenSSHDRejectsTheConfigItProduced(t *testing.T) {
	reloads := 0
	m := okManager(t, &reloads)
	calls := 0
	// Valid before the write, rejected after it: our own file is the bad one.
	m.Validate = func() error {
		calls++
		if calls == 1 {
			return nil
		}
		return fmt.Errorf("Bad configuration option: PubkeyAcceptedAlgorithms")
	}

	if _, err := m.Grant(acct, []string{acct}, report(blocked)); err == nil {
		t.Fatal("Grant must fail when sshd rejects the configuration it produced")
	}
	if ents, _ := os.ReadDir(m.Dir); len(ents) != 0 {
		t.Errorf("a syntactically bad drop-in was left in place: %v", ents)
	}
	if reloads != 0 {
		t.Errorf("reloaded sshd %d time(s) onto a rejected configuration", reloads)
	}
}

func TestGrantKeepsPendingWhenBothReloadAttemptsFail(t *testing.T) {
	reloads := 0
	m := okManager(t, &reloads)
	m.Reload = func() error {
		reloads++
		return fmt.Errorf("systemctl: Job for ssh.service failed")
	}

	if _, err := m.Grant(acct, []string{acct}, report(blocked)); err == nil {
		t.Fatal("Grant must fail when sshd cannot be reloaded: the invite would not work yet")
	}
	if reloads != 2 {
		t.Fatalf("reload attempts = %d, want initial reload plus rollback reload", reloads)
	}
	if _, err := os.Lstat(m.FilePath(acct)); !os.IsNotExist(err) {
		t.Fatalf("failed Grant left its active drop-in: %v", err)
	}
	pending := m.FilePath(acct) + removePendingSuffix
	if _, err := os.Lstat(pending); err != nil {
		t.Fatalf("two failed reloads lost retry state: %v", err)
	}
	m.Reload = func() error { reloads++; return nil }
	if err := m.Remove(acct); err != nil {
		t.Fatalf("Remove retry: %v", err)
	}
	if reloads != 3 {
		t.Fatalf("reload attempts after retry = %d, want 3", reloads)
	}
	if _, err := os.Lstat(pending); !os.IsNotExist(err) {
		t.Fatalf("successful retry left pending state: %v", err)
	}
}

func TestGrantReportsRollbackRemovalFailure(t *testing.T) {
	reloads := 0
	m := okManager(t, &reloads)
	m.Effective = func(string) (*sysinfo.SSHDConfig, error) { return sysinfo.ParseSSHD(blocked), nil }
	m.RemoveFile = func(string) error { return fmt.Errorf("filesystem is read-only") }

	_, err := m.Grant(acct, []string{acct}, report(blocked))
	if err == nil || !strings.Contains(err.Error(), "remove failed sshd drop-in") {
		t.Fatalf("Grant error = %v, want the rollback removal failure", err)
	}
	if _, statErr := os.Lstat(m.FilePath(acct)); statErr != nil {
		t.Fatalf("fixture did not leave the unremovable drop-in behind: %v", statErr)
	}
	if _, statErr := os.Lstat(m.FilePath(acct) + removePendingSuffix); statErr != nil {
		t.Fatalf("rollback removal failure did not retain pending state: %v", statErr)
	}
}

func TestRemoveRejectsUnsafePendingMarker(t *testing.T) {
	tests := []struct {
		name  string
		plant func(string) error
	}{
		{"directory", func(path string) error { return os.Mkdir(path, 0o700) }},
		{"wrong mode", func(path string) error { return os.WriteFile(path, nil, 0o644) }},
		{"nonempty", func(path string) error { return os.WriteFile(path, []byte("Match all\n"), 0o600) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := rootDir(t)
			m := &Manager{
				Dir:      dir,
				Validate: func() error { t.Fatal("unsafe marker reached validation"); return nil },
				Reload:   func() error { t.Fatal("unsafe marker reached reload"); return nil },
			}
			pending := m.FilePath(acct) + removePendingSuffix
			if err := tc.plant(pending); err != nil {
				t.Fatal(err)
			}
			if tc.name == "wrong mode" {
				if err := os.Chmod(pending, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.Remove(acct); err == nil {
				t.Fatal("Remove accepted an unsafe pending marker")
			}
		})
	}
}

func TestRemoveOnlyEverTouchesItsOwnFile(t *testing.T) {
	reloads := 0
	m := okManager(t, &reloads)
	// A file that is not ours must survive a Remove aimed at a similar name.
	foreign := filepath.Join(m.Dir, "99-cloud-init.conf")
	if err := os.WriteFile(foreign, []byte("PasswordAuthentication no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove(acct); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Lstat(foreign); err != nil {
		t.Error("Remove deleted a drop-in this tool does not own")
	}
}

func TestGrantSucceedsDespiteAnUnverifiableAllowUsers(t *testing.T) {
	// The false diagnosis regression: a host with `PubkeyAuthentication no` plus a
	// routine `AllowUsers *@10.0.0.0/8` ("SSH only from the VPN"). The Match User
	// drop-in enables pubkey auth in the effective config, but the address-qualified
	// AllowUsers can never be evaluated, so the report is OK() yet not Certain().
	// Grant's check must accept it (the blockers it lifted are gone) rather than
	// roll back the intended file and blame a missing Include.
	reloads := 0
	m := okManager(t, &reloads)
	// Only the final read sees this source restriction. It must be propagated
	// even though no known blocker remains.
	m.Effective = func(string) (*sysinfo.SSHDConfig, error) {
		return sysinfo.ParseSSHD("pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\nallowusers *@10.0.0.0/8\n"), nil
	}
	rep := sysinfo.CheckKeyLogin(
		sysinfo.ParseSSHD("pubkeyauthentication no\nauthorizedkeysfile .ssh/authorized_keys\n"),
		acct, []string{acct})
	if rep.OK() {
		t.Fatal("precondition: the pre-grant report should still show the pubkey blocker")
	}
	res, err := m.Grant(acct, []string{acct}, rep)
	if err != nil {
		t.Fatalf("Grant must accept a drop-in that lifted its blockers even when an address-qualified AllowUsers remains unverifiable: %v", err)
	}
	if res.Report.Certain() || len(res.Report.Unverifiable) != 1 {
		t.Fatal("grant lost post-write uncertainty")
	}
	if _, err := os.Lstat(res.Path); err != nil {
		t.Errorf("the working drop-in was rolled back: %v", err)
	}
}

// TestGrantRollbackReloadsWhenItReplacedALiveDropIn pins the boundary of the
// rollback's "the running daemon has not seen this file" shortcut. That holds
// for a drop-in the failing call created, but WriteRootFile replaces one that is
// already on disk, and such a file may already be in daemon memory from an
// earlier granted-and-reloaded call. Unlinking it without a reload would leave
// sshd enforcing a grant this tool believes it removed.
func TestGrantRollbackReloadsWhenItReplacedALiveDropIn(t *testing.T) {
	// Grant requires a root-owned config directory, so this belongs with the other
	// root fixtures: in the non-root CI job t.TempDir() is owned by the runner and
	// the very first Grant fails on the directory rather than on anything tested.
	blocked := report("pubkeyauthentication no\n")
	reloads, validates := 0, 0
	// Grant validates once before it writes and once after. Only the post-write
	// check may fail here: failing the pre-check would refuse the whole call
	// before anything is written, and no rollback would run at all.
	failAfterValidate := -1
	m := &Manager{
		Dir: rootDir(t),
		Validate: func() error {
			validates++
			if failAfterValidate > 0 && validates == failAfterValidate {
				return errors.New("injected sshd -t failure")
			}
			return nil
		},
		Effective: func(string) (*sysinfo.SSHDConfig, error) {
			return sysinfo.ParseSSHD("pubkeyauthentication yes\n"), nil
		},
		Reload: func() error { reloads++; return nil },
	}
	if _, err := m.Grant(acct, []string{acct}, blocked); err != nil {
		t.Fatalf("first Grant: %v", err)
	}
	if reloads != 1 {
		t.Fatalf("first Grant reloads = %d, want 1", reloads)
	}
	if _, err := os.Lstat(m.FilePath(acct)); err != nil {
		t.Fatalf("first Grant left no drop-in: %v", err)
	}

	// The daemon is now holding this account's grant. The second Grant replaces
	// that file and then fails its post-write validation.
	failAfterValidate = validates + 2
	before := reloads
	if _, err := m.Grant(acct, []string{acct}, blocked); err == nil {
		t.Fatal("second Grant must fail on the injected post-write validation error")
	}
	if _, err := os.Lstat(m.FilePath(acct)); !os.IsNotExist(err) {
		t.Fatalf("rollback left the drop-in behind: err=%v", err)
	}
	if reloads == before {
		t.Fatal("rollback unlinked a drop-in the daemon may already enforce without asking sshd to re-read")
	}
}
