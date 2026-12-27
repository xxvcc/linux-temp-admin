package cli

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/config"
	"github.com/xxvcc/linux-temp-admin/internal/fsutil"
	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/schedule"
	"github.com/xxvcc/linux-temp-admin/internal/sshdconf"
	"github.com/xxvcc/linux-temp-admin/internal/sudoers"
	"github.com/xxvcc/linux-temp-admin/internal/user"
)

type compactTraceSystem struct {
	revokeTestScheduleSystem
	events []string
}

func (s *compactTraceSystem) AtJobs() ([]schedule.AtJob, error) {
	s.events = append(s.events, "inventory")
	return nil, nil
}

func (s *compactTraceSystem) RemoveAtJobsFor(command string) error {
	s.events = append(s.events, "cancel "+command)
	return nil
}

func traceCompactTasks(t *testing.T, a *App) *compactTraceSystem {
	t.Helper()
	sys := &compactTraceSystem{}
	a.Scheduler = &schedule.Scheduler{
		SystemdDir: t.TempDir(), InstallPath: a.InstallPath,
		UnitPrefix: config.AutoRevokeUnitPrefix, Sys: sys,
	}
	return sys
}

func TestCompactOrdersSweepsAndRechecksAccountBeforePruning(t *testing.T) {
	a, _, errb := newTestApp(t, "")
	rec := registry.Record{User: "xxvcc-order", UID: 1001, Port: 22, AutoRevoke: true, AutoUnit: "at:42"}
	setTestRegistryRecord(t, a, rec)
	sys := traceCompactTasks(t, a)
	a.SSHD = &sshdconf.Manager{
		Dir: t.TempDir(), Validate: func() error { return nil },
		Reload: func() error {
			sys.events = append(sys.events, "sshd reload")
			return nil
		},
	}
	a.Sudoers = &sudoers.Manager{Dir: t.TempDir(), RemoveFile: func(path string) error {
		sys.events = append(sys.events, "sudo removal")
		return fsutil.RemoveFile(path)
	}}
	for _, path := range []string{a.SSHD.FilePath(rec.User), a.Sudoers.FilePath(rec.User)} {
		if err := os.WriteFile(path, []byte("# fixture\n"), 0o440); err != nil {
			t.Fatal(err)
		}
	}

	// The account reappears after task cancellation. The registry callback
	// must observe this even though all three sweeps found the account absent.
	cancel := "cancel " + a.InstallPath + " revoke --user " + rec.User + " --yes"
	a.LookupUser = func(name string) (user.Passwd, bool, error) {
		sys.events = append(sys.events, "lookup")
		if slices.Contains(sys.events, cancel) {
			return user.Passwd{Name: name, UID: rec.UID, GID: rec.UID}, true, nil
		}
		return user.Passwd{}, false, nil
	}
	if rc := a.compactLocked(); rc != 0 {
		t.Fatalf("compact rc=%d events=%v err=%s", rc, sys.events, errb)
	}
	want := []string{"lookup", "sshd reload", "lookup", "sudo removal", "inventory", "lookup", cancel, "lookup"}
	if !slices.Equal(sys.events, want) {
		t.Fatalf("events=%v, want %v", sys.events, want)
	}
	if stored, found, err := a.Registry.Lookup(rec.User); err != nil || !found || stored != rec {
		t.Fatalf("account reappeared, want unchanged record: found=%v rec=%+v err=%v", found, stored, err)
	}
}

func TestCompactUnconfirmedGrantOnlyPinsItsOwnTask(t *testing.T) {
	a, _, errb := newTestApp(t, "")
	blocked := registry.Record{User: "xxvcc-blocked", UID: 1001, Port: 22, AutoRevoke: true, AutoUnit: "at:42"}
	clean := registry.Record{User: "xxvcc-clean", UID: 1002, Port: 22, AutoRevoke: true, AutoUnit: "at:43"}
	setTestRegistryRecord(t, a, blocked)
	reserveTestIdentity(t, a, clean.UID)
	if err := a.Registry.Record(clean); err != nil {
		t.Fatal(err)
	}
	sys := traceCompactTasks(t, a)
	a.LookupUser = func(string) (user.Passwd, bool, error) { return user.Passwd{}, false, nil }
	a.Sudoers = &sudoers.Manager{Dir: t.TempDir(), RemoveFile: func(string) error {
		return errors.New("injected removal failure")
	}}
	if err := os.WriteFile(a.Sudoers.FilePath(blocked.User), []byte("# fixture\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	if rc := a.compactLocked(); rc != 1 || !strings.Contains(errb.String(), "registry was not compacted") {
		t.Fatalf("compact rc=%d err=%s", rc, errb)
	}
	want := []string{"inventory", "cancel " + a.InstallPath + " revoke --user " + clean.User + " --yes"}
	if !slices.Equal(sys.events, want) {
		t.Fatalf("events=%v, want %v", sys.events, want)
	}
	for _, rec := range []registry.Record{blocked, clean} {
		if stored, found, err := a.Registry.Lookup(rec.User); err != nil || !found || stored != rec {
			t.Fatalf("failed sweep changed registry for %s: found=%v rec=%+v err=%v", rec.User, found, stored, err)
		}
	}
}

func TestCompactRequiresCancellationEvidenceForAbsentAccount(t *testing.T) {
	for _, tc := range []struct {
		name      string
		scheduler bool
	}{
		{"missing scheduler", false},
		{"account disappears after inventory", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, errb := newTestApp(t, "")
			rec := registry.Record{User: "xxvcc-race", UID: 1001, Port: 22, AutoRevoke: true, AutoUnit: "at:42"}
			setTestRegistryRecord(t, a, rec)
			if tc.scheduler {
				traceCompactTasks(t, a)
			}
			live := tc.scheduler
			a.LookupUser = func(name string) (user.Passwd, bool, error) {
				if live {
					// A live legacy account still needs its scheduled revoke.
					live = false
					return user.Passwd{Name: name, UID: rec.UID, GID: rec.UID, GECOS: config.ManagedGECOS}, true, nil
				}
				return user.Passwd{}, false, nil
			}
			if rc := a.compactLocked(); rc != 1 || !strings.Contains(errb.String(), "unverified recorded auto-revoke task for "+rec.User) {
				t.Fatalf("compact rc=%d err=%s", rc, errb)
			}
			if stored, found, err := a.Registry.Lookup(rec.User); err != nil || !found || stored != rec {
				t.Fatalf("unverified task lost: found=%v rec=%+v err=%v", found, stored, err)
			}
		})
	}
}
