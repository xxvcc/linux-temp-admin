package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xxvcc/linux-temp-admin/internal/audit"
	"github.com/xxvcc/linux-temp-admin/internal/config"
	"github.com/xxvcc/linux-temp-admin/internal/fsutil"
	"github.com/xxvcc/linux-temp-admin/internal/lifecycle"
	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/schedule"
	"github.com/xxvcc/linux-temp-admin/internal/sshdconf"
	"github.com/xxvcc/linux-temp-admin/internal/sudoers"
	"github.com/xxvcc/linux-temp-admin/internal/user"
)

type orderedTeardownRunner struct {
	events        *[]string
	present       *bool
	beforeUserdel func()
}

func TestRevokeRejectsIncompleteOrAmbiguousBinding(t *testing.T) {
	const gen = "0123456789abcdef0123456789abcdef"
	for _, args := range [][]string{
		{"--expected-uid=0"}, {"--generation="}, {"--expected-uid=0", "--generation="},
		{"--expected-uid", "1001"}, {"--generation", gen},
		{"--expected-uid=0x3e9", "--generation", gen},
		{"--expected-uid=1001", "--generation", gen, "--generation=", "--expected-uid=0"},
		{"--expected-uid=1001", "--expected-uid=1002", "--generation", gen},
		{"--user", "xxvcc-one", "--user", "xxvcc-two"},
		{"--yes", "-y=false"},
	} {
		a, _, _ := newTestApp(t, "")
		if _, ok := a.parseRevokeArgs(args); ok {
			t.Errorf("accepted ambiguous revoke options %q", args)
		}
	}
	a, _, _ := newTestApp(t, "")
	if opts, ok := a.parseRevokeArgs([]string{"--user", "xxvcc-one", "-y"}); !ok || !opts.yes {
		t.Fatal("valid legacy invocation rejected")
	}
	if opts, ok := a.parseRevokeArgs([]string{"--user", "xxvcc-one", "--expected-uid", "1001", "--generation", gen, "--yes"}); !ok || opts.expectedUID != 1001 || opts.generation != gen {
		t.Fatal("valid bound invocation rejected")
	}
}

type revokeTestScheduleSystem struct {
	removeAtCalls *int
	removeAtErr   error
	hasSystemctl  bool
}

func (s revokeTestScheduleSystem) HasSystemctl() bool                         { return s.hasSystemctl }
func (revokeTestScheduleSystem) Systemctl(...string) error                    { return nil }
func (revokeTestScheduleSystem) HasAt() bool                                  { return true }
func (revokeTestScheduleSystem) ScheduleAt(string, time.Time) (string, error) { return "1", nil }
func (s revokeTestScheduleSystem) RemoveAtJobsFor(string) error {
	if s.removeAtCalls != nil {
		*s.removeAtCalls++
	}
	return s.removeAtErr
}
func (revokeTestScheduleSystem) AtJobs() ([]schedule.AtJob, error) { return nil, nil }
func (revokeTestScheduleSystem) AtDaemonReady() (bool, error)      { return true, nil }

func (r *orderedTeardownRunner) Run(name string, _ ...string) error {
	*r.events = append(*r.events, name)
	if name == "userdel" {
		if r.beforeUserdel != nil {
			r.beforeUserdel()
		}
		*r.present = false
	}
	return nil
}

func (r *orderedTeardownRunner) RunInput(_ string, name string, args ...string) error {
	return r.Run(name, args...)
}

func (*orderedTeardownRunner) Look(name string) bool { return name == "userdel" || name == "groupdel" }

func newOrderedTeardownApp(t *testing.T, pw user.Passwd, failClearCall int, clearErr error) (*App, *[]string, *bool) {
	t.Helper()
	events := []string{}
	present := true
	lookup := func(name string) (user.Passwd, bool, error) {
		if name != pw.Name {
			t.Fatalf("LookupUser name = %q, want %q", name, pw.Name)
		}
		if !present {
			return user.Passwd{}, false, nil
		}
		return pw, true, nil
	}
	appendArtifact := func(event string) func(user.Passwd) error {
		return func(got user.Passwd) error {
			if got != pw {
				t.Fatalf("%s cleanup identity = %+v, want %+v", event, got, pw)
			}
			events = append(events, event)
			return nil
		}
	}
	clearCalls := 0
	a := &App{
		Users: &user.Manager{
			Runner:                    &orderedTeardownRunner{events: &events, present: &present},
			LookupUser:                lookup,
			NameInUse:                 func(string) (bool, error) { return false, nil },
			InspectPrivateGroupState:  func(string, int, bool) (bool, error) { return false, nil },
			InspectSameNameGroupState: func(string) (bool, error) { return false, nil },
			CheckSubordinateIDsAbsent: func(string, int) error { return nil },
			RemoveManagedMail:         appendArtifact("mail"),
			RemoveManagedHome:         appendArtifact("home"),
		},
		SystemProbes: SystemProbes{LookupUser: lookup},
		HostOperations: HostOperations{
			ClearScheduledJobs: func(name string, uid int) error {
				if name != pw.Name || uid != pw.UID {
					t.Fatalf("ClearScheduledJobs(%q, %d), want (%q, %d)", name, uid, pw.Name, pw.UID)
				}
				clearCalls++
				events = append(events, "clear")
				if clearCalls == failClearCall {
					return clearErr
				}
				return nil
			},
			DrainScheduledJobs: func() error {
				events = append(events, "drain")
				return nil
			},
			TerminateProcesses: func(uid int) error {
				if uid != pw.UID {
					t.Fatalf("TerminateProcesses UID = %d, want %d", uid, pw.UID)
				}
				events = append(events, "kill")
				return nil
			},
		},
	}
	return a, &events, &present
}

func requireTeardownEvents(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("teardown events = %v, want %v", got, want)
	}
}

func setLegacyV2RevokeRegistry(t *testing.T, a *App, username string, fields, uid int, generation string) registry.Record {
	t.Helper()
	requireRootRegistryFixture(t)
	if fields < 9 || fields > 11 {
		t.Fatalf("legacy field count = %d, want 9..11", fields)
	}
	if err := os.Chmod(a.Registry.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	row := []string{username, "2026-01-01", "permanent", "yes", "example.test", "22", "", "no", ""}
	if fields >= 10 {
		row = append(row, strconv.Itoa(uid))
	}
	if fields >= 11 {
		row = append(row, generation)
	}
	data := "# linux-temp-admin registry v2\n" + strings.Join(row, "\t") + "\n"
	if err := os.WriteFile(a.Registry.File, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.Registry.Lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rec, found, err := a.Registry.Lookup(username)
	if err != nil || !found {
		t.Fatalf("load %d-field legacy row: found=%v rec=%+v err=%v", fields, found, rec, err)
	}
	wantUID, wantGeneration := 0, ""
	if fields >= 10 {
		wantUID = uid
	}
	if fields >= 11 {
		wantGeneration = generation
	}
	if rec.IdentityBound || rec.UID != wantUID || rec.Generation != wantGeneration {
		t.Fatalf("%d-field legacy identity parsed incorrectly: %+v", fields, rec)
	}
	return rec
}

func TestLegacyRecoveryAuthorizationRequiresInteractiveConfirmation(t *testing.T) {
	base := revokeOptions{
		username:         "xxvcc-a1",
		force:            true,
		manualInvocation: true,
		liveConfirmed:    true,
	}
	tests := []struct {
		name           string
		registered     bool
		identityBound  bool
		stdinTTY       bool
		mutate         func(*revokeOptions)
		wantAuthorized bool
	}{
		{name: "interactive direct recovery", registered: true, stdinTTY: true, wantAuthorized: true},
		{name: "piped full-name confirmation", registered: true},
		{name: "historical eight argument timer", registered: true, mutate: func(o *revokeOptions) {
			o.yes = true
			o.confirmForce = o.username
		}},
		{name: "uninstall internal", registered: true, stdinTTY: true, mutate: func(o *revokeOptions) { o.manualInvocation = false }},
		{name: "no full-name confirmation", registered: true, stdinTTY: true, mutate: func(o *revokeOptions) { o.liveConfirmed = false }},
		{name: "generation-bound", registered: true, stdinTTY: true, mutate: func(o *revokeOptions) {
			o.expectedUID = 1001
			o.generation = "0123456789abcdef0123456789abcdef"
		}},
		{name: "current identity", registered: true, identityBound: true, stdinTTY: true},
		{name: "unregistered interactive recovery", stdinTTY: true, wantAuthorized: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := base
			if tc.mutate != nil {
				tc.mutate(&opts)
			}
			if got := legacyRecoveryAuthorized(tc.identityBound, opts, tc.stdinTTY); got != tc.wantAuthorized {
				t.Fatalf("legacyRecoveryAuthorized = %v, want %v", got, tc.wantAuthorized)
			}
		})
	}
}

func TestPendingRecoveryAuthorizationRequiresInteractiveConfirmation(t *testing.T) {
	base := revokeOptions{
		username:         "xxvcc-pending1",
		force:            true,
		manualInvocation: true,
		liveConfirmed:    true,
	}
	tests := []struct {
		name           string
		stdinTTY       bool
		mutate         func(*revokeOptions)
		wantAuthorized bool
	}{
		{name: "interactive direct recovery", stdinTTY: true, wantAuthorized: true},
		{name: "piped full-name confirmation"},
		{name: "noninteractive yes", stdinTTY: true, mutate: func(o *revokeOptions) { o.yes = true }},
		{name: "uninstall internal", stdinTTY: true, mutate: func(o *revokeOptions) { o.manualInvocation = false }},
		{name: "without force", stdinTTY: true, mutate: func(o *revokeOptions) { o.force = false }},
		{name: "without full-name confirmation", stdinTTY: true, mutate: func(o *revokeOptions) { o.liveConfirmed = false }},
		{name: "generation-bound task", stdinTTY: true, mutate: func(o *revokeOptions) {
			o.expectedUID = 1001
			o.generation = "0123456789abcdef0123456789abcdef"
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := base
			if tc.mutate != nil {
				tc.mutate(&opts)
			}
			if got := pendingRecoveryAuthorized(opts, tc.stdinTTY); got != tc.wantAuthorized {
				t.Fatalf("pendingRecoveryAuthorized = %v, want %v", got, tc.wantAuthorized)
			}
		})
	}
}

func TestPendingCreationRecordRequiresExactBoundShape(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-pending1", UID: 1001, GID: 1001,
		GECOS: config.PendingGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-pending1", Shell: "/bin/sh",
	}
	base := registry.Record{
		User: pw.Name, Generation: generation, IdentityBound: true, Pending: true, Port: 22,
	}
	if !pendingCreationRecordMatchesPasswd(base, pw) {
		t.Fatal("exact UID-zero pending identity was rejected")
	}
	withUID := base
	withUID.UID = pw.UID
	if !pendingCreationRecordMatchesPasswd(withUID, pw) {
		t.Fatal("exact UID-bound pending identity was rejected")
	}
	sequential := withUID
	sequential.SequentialID = true
	changedPrimaryGroup := pw
	changedPrimaryGroup.GID++
	if pendingCreationRecordMatchesPasswd(sequential, changedPrimaryGroup) {
		t.Fatal("sequential pending identity accepted a changed primary GID")
	}

	tests := []struct {
		name   string
		mutate func(*registry.Record, *user.Passwd)
	}{
		{name: "wrong recorded UID", mutate: func(r *registry.Record, _ *user.Passwd) { r.UID = 1002 }},
		{name: "not pending", mutate: func(r *registry.Record, _ *user.Passwd) { r.Pending = false }},
		{name: "unbound row", mutate: func(r *registry.Record, _ *user.Passwd) { r.IdentityBound = false }},
		{name: "deletion already started", mutate: func(r *registry.Record, _ *user.Passwd) { r.DeletionStarted = true }},
		{name: "wrong marker", mutate: func(_ *registry.Record, p *user.Passwd) { p.GECOS = config.ManagedGenerationGECOSPrefix + generation }},
		{name: "wrong home", mutate: func(_ *registry.Record, p *user.Passwd) { p.Home = "/srv/pending" }},
		{name: "root UID", mutate: func(_ *registry.Record, p *user.Passwd) { p.UID = 0 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec, gotPW := base, pw
			tc.mutate(&rec, &gotPW)
			if pendingCreationRecordMatchesPasswd(rec, gotPW) {
				t.Fatal("unsafe pending identity was accepted")
			}
		})
	}
}

func TestUIDOnlyDeletionCandidateRejectsSystemRangeIdentity(t *testing.T) {
	pw := user.Passwd{
		Name: "xxvcc-lowrecovery", UID: 994, GID: 994, GECOS: config.ManagedGECOS,
		Home: "/home/xxvcc-lowrecovery", Shell: "/bin/sh",
	}
	for _, recordedUID := range []int{0, pw.UID} {
		rec := registry.Record{User: pw.Name, UID: recordedUID}
		if uidOnlyDeletionCandidateMatches(rec, pw) {
			t.Fatalf("UID-only recovery accepted system UID %d with recorded UID %d", pw.UID, recordedUID)
		}
	}
}

func TestInteractiveRevokeBindsConfirmationToAccountGeneration(t *testing.T) {
	const (
		username      = "xxvcc-confirm1"
		oldGeneration = "0123456789abcdef0123456789abcdef"
		newGeneration = "fedcba9876543210fedcba9876543210"
	)
	oldRecord := registry.Record{
		User: username, UID: 1001, Generation: oldGeneration,
		IdentityBound: true, Port: 22,
	}
	newRecord := registry.Record{
		User: username, UID: 1002, Generation: newGeneration,
		IdentityBound: true, Port: 22,
	}
	oldPasswd := user.Passwd{
		Name: username, UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + oldGeneration,
		Home:  "/home/" + username, Shell: "/bin/sh",
	}
	newPasswd := user.Passwd{
		Name: username, UID: 1002, GID: 1002,
		GECOS: config.ManagedGenerationGECOSPrefix + newGeneration,
		Home:  "/home/" + username, Shell: "/bin/sh",
	}

	a, _, errb := newTestApp(t, username+"\n")
	setTestRegistryRecord(t, a, oldRecord)
	runner := &revokeRunner{}
	a.Users = &user.Manager{Runner: runner}
	lookupCalls := 0
	a.LookupUser = func(name string) (user.Passwd, bool, error) {
		if name != username {
			t.Fatalf("LookupUser name = %q, want %q", name, username)
		}
		lookupCalls++
		if lookupCalls == 1 {
			// Model a complete same-name replacement while the operator is at the
			// confirmation boundary and before revoke acquires its account lock.
			reserveTestIdentity(t, a, newRecord.UID)
			if err := a.Registry.Record(newRecord); err != nil {
				t.Fatal(err)
			}
			return oldPasswd, true, nil
		}
		return newPasswd, true, nil
	}

	if rc := a.revoke([]string{"--user", username}); rc != 1 {
		t.Fatalf("revoke rc = %d, want changed-generation refusal", rc)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("revoke mutated the replacement account after stale confirmation: %v", runner.calls)
	}
	if got := errb.String(); !strings.Contains(got, "identity changed after confirmation") {
		t.Fatalf("revoke did not explain the stale confirmation: %q", got)
	}
	stored, found, err := a.Registry.Lookup(username)
	if err != nil || !found || stored != newRecord {
		t.Fatalf("replacement registry identity changed: found=%v record=%+v err=%v", found, stored, err)
	}
}

func TestInteractiveRevokeConfirmationAllowsOnlyCurrentUserWritableFields(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	witness := config.ManagedGenerationGECOSWitnessPrefix + generation
	expected := user.Passwd{
		Name: "xxvcc-confirm2", UID: 1001, GID: 1001, GECOS: ",,,," + witness,
		Home: "/home/xxvcc-confirm2", Shell: "/bin/bash",
	}
	rec := registry.Record{
		User: expected.Name, UID: expected.UID, Generation: generation,
		IdentityBound: true, Port: 22,
	}

	for _, tc := range []struct {
		name        string
		current     user.Passwd
		wantMatches bool
	}{
		{
			name: "full-name and shell changed",
			current: user.Passwd{
				Name: expected.Name, UID: expected.UID, GID: expected.GID,
				GECOS: "Changed Name,room,work,home," + witness,
				Home:  expected.Home, Shell: "/bin/sh",
			},
			wantMatches: true,
		},
		{
			name: "protected witness changed",
			current: user.Passwd{
				Name: expected.Name, UID: expected.UID, GID: expected.GID,
				GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + "fedcba9876543210fedcba9876543210",
				Home:  expected.Home, Shell: expected.Shell,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := &revokeIdentitySnapshot{registered: true, record: rec, passwd: expected}
			if got := snapshot.matches(true, rec, tc.current, true); got != tc.wantMatches {
				t.Fatalf("confirmation identity match=%v, want %v", got, tc.wantMatches)
			}
		})
	}

	old := expected
	old.GECOS = config.ManagedGenerationGECOSPrefix + generation
	oldChanged := old
	oldChanged.Shell = "/bin/sh"
	snapshot := &revokeIdentitySnapshot{registered: true, record: rec, passwd: old}
	if snapshot.matches(true, rec, oldChanged, true) {
		t.Fatal("legacy first-field confirmation accepted a changed snapshot")
	}
}

func TestInteractiveLegacyAndUnregisteredDeletionPersistUIDWitnessBeforeUserdel(t *testing.T) {
	requireRootRegistryFixture(t)
	const generation = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name         string
		registered   bool
		legacyFields int
		marker       string
	}{
		{name: "registered nine-field legacy", registered: true, legacyFields: 9, marker: config.ManagedGECOS},
		{name: "registered ten-field legacy", registered: true, legacyFields: 10, marker: config.ManagedGECOS},
		{name: "registered eleven-field legacy", registered: true, legacyFields: 11, marker: config.ManagedGECOS},
		{name: "unregistered generation marker", marker: config.ManagedGenerationGECOSPrefix + generation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const username = "xxvcc-recovery1"
			pw := user.Passwd{
				Name: username, UID: 1001, GID: 1001, GECOS: tc.marker,
				Home: "/home/" + username, Shell: "/bin/sh",
			}
			a, _, _ := newTestApp(t, "")
			a.StdinIsTTY = func() bool { return true }
			if tc.registered {
				setLegacyV2RevokeRegistry(t, a, username, tc.legacyFields, pw.UID, generation)
			} else {
				if err := a.Registry.Init(); err != nil {
					t.Fatal(err)
				}
			}
			present := true
			events := []string{}
			lookup := func(string) (user.Passwd, bool, error) {
				if !present {
					return user.Passwd{}, false, nil
				}
				return pw, true, nil
			}
			runner := &orderedTeardownRunner{events: &events, present: &present}
			runner.beforeUserdel = func() {
				got, found, err := a.Registry.Lookup(username)
				if err != nil || !found || !got.DeletionStarted || got.UID != pw.UID ||
					got.IdentityBound || got.Generation != "" || got.Pending {
					t.Fatalf("pre-userdel UID witness: found=%v rec=%+v err=%v", found, got, err)
				}
			}
			a.Users = &user.Manager{
				Runner: runner, LookupUser: lookup,
				RemoveManagedMail: func(user.Passwd) error { return nil },
				RemoveManagedHome: func(user.Passwd) error { return nil },
			}
			a.LookupUser = lookup
			a.TerminateProcesses = func(int) error { return nil }
			a.ClearScheduledJobs = func(string, int) error { return nil }
			a.DrainScheduledJobs = func() error { return nil }
			a.Scheduler = &schedule.Scheduler{
				SystemdDir: t.TempDir(), InstallPath: t.TempDir() + "/linux-temp-admin",
				UnitPrefix: config.AutoRevokeUnitPrefix, Sys: revokeTestScheduleSystem{},
			}

			if rc := a.revokeOptionsLocked(revokeOptions{
				username: username, force: true, manualInvocation: true, liveConfirmed: true,
			}); rc != 0 {
				t.Fatalf("interactive recovery rc = %d", rc)
			}
			if present || !strings.Contains(strings.Join(events, ","), "userdel") {
				t.Fatalf("account deletion state: present=%v events=%v", present, events)
			}
			if found, err := a.Registry.Contains(username); err != nil || found {
				t.Fatalf("completed recovery witness: found=%v err=%v", found, err)
			}
		})
	}
}

func TestInteractiveLegacyRecoveryRefusesLowUIDWithAndWithoutRecordedUID(t *testing.T) {
	requireRootRegistryFixture(t)
	const username = "xxvcc-lowlegacy"
	for _, fields := range []int{9, 10} {
		t.Run(strconv.Itoa(fields)+" fields", func(t *testing.T) {
			pw := user.Passwd{
				Name: username, UID: 994, GID: 994, GECOS: config.ManagedGECOS,
				Home: "/home/" + username, Shell: "/bin/sh",
			}
			a, _, _ := newTestApp(t, "")
			a.StdinIsTTY = func() bool { return true }
			setLegacyV2RevokeRegistry(t, a, username, fields, pw.UID, "")
			a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
			a.TerminateProcesses = func(int) error {
				t.Fatal("low-UID legacy identity reached process termination")
				return nil
			}

			if rc := a.revokeOptionsLocked(revokeOptions{
				username: username, force: true, manualInvocation: true, liveConfirmed: true,
			}); rc != 1 {
				t.Fatalf("low-UID legacy recovery rc = %d, want refusal", rc)
			}
			if rec, found, err := a.Registry.Lookup(username); err != nil || !found || rec.IdentityBound {
				t.Fatalf("low-UID refusal changed registry identity: found=%v rec=%+v err=%v", found, rec, err)
			}
		})
	}
}

func TestUninstallRevokeRejectsInvalidNamesBeforeLookup(t *testing.T) {
	for _, name := range []string{"", "--yes", "bad/name"} {
		a, _, errb := newTestApp(t, "")
		a.Registry = nil // even a registry lookup is too early
		if rc := a.revokeForUninstallLocked(teardownAccount{name: name}); rc != 1 ||
			!strings.Contains(errb.String(), "invalid username") {
			t.Errorf("name=%q rc=%d error=%q", name, rc, errb.String())
		}
	}
}

func TestUninstallRevokeDrainsQuarantineUnderLifecycleLock(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	a, _, errb := uninstallHost(t)
	a.Lifecycle = lifecycle.New(filepath.Join(t.TempDir(), "lock"))
	pw := user.Passwd{
		Name: "xxvcc-quarantine", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-quarantine", Shell: "/bin/sh",
	}
	if err := a.Registry.Init(); err != nil {
		t.Fatal(err)
	}
	reserveTestIdentity(t, a, pw.UID)
	rec := registry.Record{User: pw.Name, UID: pw.UID, Generation: generation, IdentityBound: true, Port: 22}
	if err := a.Registry.Record(rec); err != nil {
		t.Fatal(err)
	}
	if err := a.Registry.BeginQuarantine(pw.Name, pw.UID, generation, quarantineDeadline(a.Now()), config.QuarantineUnitPrefix+pw.Name); err != nil {
		t.Fatal(err)
	}
	fake, events, present := newOrderedTeardownApp(t, pw, 0, nil)
	a.Users, a.LookupUser, a.HostOperations = fake.Users, fake.LookupUser, fake.HostOperations
	a.DrainScheduledJobs = func() error {
		if release, err := a.Lifecycle.TryAcquireShared(); !errors.Is(err, lifecycle.ErrBusy) {
			if release != nil {
				_ = release()
			}
			t.Fatalf("synchronous drain without exclusive lifecycle lock: %v", err)
		}
		return fake.DrainScheduledJobs()
	}
	installLegacyScheduledCancellation(t, a, revokeTestScheduleSystem{hasSystemctl: true})
	a.Audit = &audit.Logger{Dir: a.AuditLogDir, File: filepath.Join(a.AuditLogDir, "audit.log")}
	result := a.uninstallResult([]string{"--yes", "--remove-users"})
	if result.status != 0 || !result.applied || *present {
		t.Fatalf("uninstall=%+v present=%t stderr=%q", result, *present, errb.String())
	}
	requireTeardownEvents(t, *events, "chage", "usermod", "kill", "clear", "drain", "kill", "clear",
		"mail", "home", "kill", "clear", "home", "userdel", "mail")
	log, err := os.ReadFile(a.Audit.File)
	if err != nil || !strings.Contains(string(log), `"action":"account.delete","target":"`+pw.Name+`","result":"ok"`) {
		t.Fatalf("missing successful revoke audit: %q, %v", log, err)
	}
}

func TestLegacyRecoveryRejectsNonInteractiveAndInternalAuthorities(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-legacydeny"
		generation = "0123456789abcdef0123456789abcdef"
	)
	for _, tc := range []struct {
		name     string
		stdinTTY bool
		marker   string
		run      func(*App, teardownAccount) int
	}{
		{
			name: "yes", stdinTTY: true, marker: config.ManagedGenerationGECOSPrefix + generation,
			run: func(a *App, _ teardownAccount) int {
				return a.revokeOptionsLocked(revokeOptions{
					username: username, yes: true, force: true, confirmForce: username,
				})
			},
		},
		{
			name: "uninstall internal", stdinTTY: true, marker: config.ManagedGenerationGECOSPrefix + generation,
			run: (*App).revokeForUninstallLocked,
		},
		{
			// This fixed marker and matching UID would be eligible for interactive recovery.
			name: "uninstall fixed marker", stdinTTY: true, marker: config.ManagedGECOS,
			run: (*App).revokeForUninstallLocked,
		},
		{
			name: "non TTY direct", marker: config.ManagedGenerationGECOSPrefix + generation,
			run: func(a *App, _ teardownAccount) int {
				return a.revokeOptionsLocked(revokeOptions{
					username: username, force: true, manualInvocation: true, liveConfirmed: true,
				})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pw := user.Passwd{
				Name: username, UID: 1001, GID: 1001,
				GECOS: tc.marker,
				Home:  "/home/" + username, Shell: "/bin/sh",
			}
			a, _, _ := newTestApp(t, "")
			a.StdinIsTTY = func() bool { return tc.stdinTTY }
			rec := setLegacyV2RevokeRegistry(t, a, username, 11, pw.UID, generation)
			a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
			a.TerminateProcesses = func(int) error {
				t.Fatal("unattended legacy identity reached process termination")
				return nil
			}

			acc := teardownAccount{name: username, exists: true, passwd: pw, registryFound: true, registryRecord: rec}
			if rc := tc.run(a, acc); rc != 1 {
				t.Fatalf("legacy recovery rc = %d, want refusal", rc)
			}
			if rec, found, err := a.Registry.Lookup(username); err != nil || !found || rec.IdentityBound {
				t.Fatalf("legacy refusal changed registry identity: found=%v rec=%+v err=%v", found, rec, err)
			}
		})
	}
}

func installLegacyScheduledArtifacts(t *testing.T, a *App, username string, sudoRemove, sshdRemove func(string) error) (string, string) {
	t.Helper()
	sudoDir := t.TempDir()
	sshdDir := t.TempDir()
	a.Sudoers = &sudoers.Manager{Dir: sudoDir, RemoveFile: sudoRemove}
	a.SSHD = &sshdconf.Manager{
		Dir: sshdDir, Validate: func() error { return nil }, Reload: func() error { return nil },
		RemoveFile: sshdRemove,
	}
	sudoPath := a.Sudoers.FilePath(username)
	sshdPath := a.SSHD.FilePath(username)
	if err := os.WriteFile(sudoPath, []byte(username+" ALL=(ALL) NOPASSWD:ALL\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sshdPath, []byte("Match User "+username+"\n    PasswordAuthentication yes\nMatch all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return sudoPath, sshdPath
}

func installLegacyScheduledCancellation(t *testing.T, a *App, sys schedule.System) {
	t.Helper()
	a.Scheduler = &schedule.Scheduler{
		SystemdDir: t.TempDir(), SystemdTimerStateDir: t.TempDir(),
		InstallPath: a.InstallPath, UnitPrefix: config.AutoRevokeUnitPrefix, Sys: sys,
	}
}

func TestLegacyElevenFieldScheduledRevokeStripsGrantsWithoutDeletingAccount(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-legacyscheduled"
		generation = "0123456789abcdef0123456789abcdef"
	)
	a, _, _ := newTestApp(t, "")
	rec := setLegacyV2RevokeRegistry(t, a, username, 11, 1001, generation)
	if err := a.Registry.Init(); err != nil {
		t.Fatalf("migrate legacy registry: %v", err)
	}
	sudoPath, sshdPath := installLegacyScheduledArtifacts(t, a, username, nil, nil)
	cancelCalls := 0
	installLegacyScheduledCancellation(t, a, revokeTestScheduleSystem{removeAtCalls: &cancelCalls})
	a.LookupUser = func(string) (user.Passwd, bool, error) {
		t.Fatal("unbound scheduled identity reached passwd deletion policy")
		return user.Passwd{}, false, nil
	}
	if rc := a.revokeOptionsLocked(revokeOptions{
		username: username, yes: true, force: true, confirmForce: username,
		expectedUID: rec.UID, generation: rec.Generation,
	}); rc != 0 {
		t.Fatalf("unbound scheduled access revoke rc = %d, want success", rc)
	}
	if current, found, err := a.Registry.Lookup(username); err != nil || !found || current != rec {
		t.Fatalf("scheduled access revoke changed legacy row: found=%v rec=%+v err=%v", found, current, err)
	}
	if _, err := os.Lstat(sudoPath); !os.IsNotExist(err) {
		t.Fatalf("legacy scheduled revoke retained sudo grant: %v", err)
	}
	if _, err := os.Lstat(sshdPath); !os.IsNotExist(err) {
		t.Fatalf("legacy scheduled revoke retained sshd exception: %v", err)
	}
	if cancelCalls != 1 {
		t.Fatalf("legacy scheduled cancellation calls = %d, want 1", cancelCalls)
	}
	registryBytes, err := os.ReadFile(a.Registry.File)
	if err != nil || !strings.HasPrefix(string(registryBytes), registry.Header+"\n") {
		t.Fatalf("legacy registry was not migrated before scheduled recovery: bytes=%q err=%v", registryBytes, err)
	}
}

func TestLegacyElevenFieldScheduledRevokeRetainsTaskWhenGrantCleanupFails(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-legacygrantfail"
		generation = "0123456789abcdef0123456789abcdef"
	)
	for _, failedGrant := range []string{"sudo", "sshd"} {
		t.Run(failedGrant, func(t *testing.T) {
			a, _, _ := newTestApp(t, "")
			rec := setLegacyV2RevokeRegistry(t, a, username, 11, 1001, generation)
			if err := a.Registry.Init(); err != nil {
				t.Fatal(err)
			}
			wantErr := errors.New("injected " + failedGrant + " removal failure")
			var sudoRemove, sshdRemove func(string) error
			if failedGrant == "sudo" {
				sudoRemove = func(string) error { return wantErr }
			} else {
				sshdRemove = func(string) error { return wantErr }
			}
			sudoPath, sshdPath := installLegacyScheduledArtifacts(t, a, username, sudoRemove, sshdRemove)
			cancelCalls := 0
			installLegacyScheduledCancellation(t, a, revokeTestScheduleSystem{removeAtCalls: &cancelCalls})
			a.LookupUser = func(string) (user.Passwd, bool, error) {
				t.Fatal("unbound scheduled identity reached passwd deletion policy")
				return user.Passwd{}, false, nil
			}

			if rc := a.revokeOptionsLocked(revokeOptions{
				username: username, yes: true, force: true, confirmForce: username,
				expectedUID: rec.UID, generation: rec.Generation,
			}); rc != 1 {
				t.Fatalf("grant-cleanup failure rc = %d, want retryable failure", rc)
			}
			if cancelCalls != 0 {
				t.Fatalf("automatic task was cancelled after incomplete grant cleanup: calls=%d", cancelCalls)
			}
			if current, found, err := a.Registry.Lookup(username); err != nil || !found || current != rec {
				t.Fatalf("grant-cleanup failure changed legacy row: found=%v rec=%+v err=%v", found, current, err)
			}
			if _, err := os.Lstat(sudoPath); (failedGrant == "sudo") != (err == nil) {
				t.Fatalf("sudo artifact state after %s failure: %v", failedGrant, err)
			}
			if _, err := os.Lstat(sshdPath); (failedGrant == "sshd") != (err == nil) {
				t.Fatalf("sshd artifact state after %s failure: %v", failedGrant, err)
			}
		})
	}
}

func TestLegacyElevenFieldScheduledRevokeReportsCancellationFailure(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-legacycancelfail"
		generation = "0123456789abcdef0123456789abcdef"
	)
	a, _, _ := newTestApp(t, "")
	rec := setLegacyV2RevokeRegistry(t, a, username, 11, 1001, generation)
	if err := a.Registry.Init(); err != nil {
		t.Fatal(err)
	}
	sudoPath, sshdPath := installLegacyScheduledArtifacts(t, a, username, nil, nil)
	cancelCalls := 0
	installLegacyScheduledCancellation(t, a, revokeTestScheduleSystem{
		removeAtCalls: &cancelCalls, removeAtErr: errors.New("injected cancellation failure"),
	})
	a.LookupUser = func(string) (user.Passwd, bool, error) {
		t.Fatal("unbound scheduled identity reached passwd deletion policy")
		return user.Passwd{}, false, nil
	}

	if rc := a.revokeOptionsLocked(revokeOptions{
		username: username, yes: true, force: true, confirmForce: username,
		expectedUID: rec.UID, generation: rec.Generation,
	}); rc != 1 {
		t.Fatalf("cancellation failure rc = %d, want retryable failure", rc)
	}
	if cancelCalls != 1 {
		t.Fatalf("cancellation attempts = %d, want 1", cancelCalls)
	}
	for _, path := range []string{sudoPath, sshdPath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("grant remained after successful cleanup before cancellation failure: %s: %v", path, err)
		}
	}
	if current, found, err := a.Registry.Lookup(username); err != nil || !found || current != rec {
		t.Fatalf("cancellation failure changed legacy row: found=%v rec=%+v err=%v", found, current, err)
	}
}

func TestInteractivePendingCreationRecoveryPersistsUIDWitnessBeforeUserdel(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-pending2"
		generation = "0123456789abcdef0123456789abcdef"
	)
	pw := user.Passwd{
		Name: username, UID: 1001, GID: 1001,
		GECOS: config.PendingGenerationGECOSPrefix + generation,
		Home:  "/home/" + username, Shell: "/bin/sh",
	}
	rec := registry.Record{
		User: username, Generation: generation, IdentityBound: true, Pending: true, Port: 22,
	}
	a, _, _ := newTestApp(t, "")
	a.StdinIsTTY = func() bool { return true }
	setTestRegistryRecord(t, a, rec)
	// The pending row predates useradd, while this fixture models the account
	// already having been created with its reserved identity.
	reserveTestIdentity(t, a, pw.UID)

	present := true
	events := []string{}
	lookup := func(string) (user.Passwd, bool, error) {
		if !present {
			return user.Passwd{}, false, nil
		}
		return pw, true, nil
	}
	runner := &orderedTeardownRunner{events: &events, present: &present}
	runner.beforeUserdel = func() {
		got, found, err := a.Registry.Lookup(username)
		if err != nil || !found || !got.DeletionStarted || got.UID != pw.UID ||
			got.IdentityBound || got.Generation != "" || got.Pending {
			t.Fatalf("pending recovery pre-userdel witness: found=%v rec=%+v err=%v", found, got, err)
		}
	}
	a.Users = &user.Manager{
		Runner: runner, LookupUser: lookup,
		NameInUse:         func(string) (bool, error) { return false, nil },
		RemoveManagedMail: func(user.Passwd) error { events = append(events, "mail"); return nil },
		RemoveManagedHome: func(user.Passwd) error { events = append(events, "home"); return nil },
	}
	a.LookupUser = lookup
	a.TerminateProcesses = func(int) error { events = append(events, "kill"); return nil }
	a.ClearScheduledJobs = func(string, int) error { events = append(events, "clear"); return nil }
	a.DrainScheduledJobs = func() error { events = append(events, "drain"); return nil }
	a.Scheduler = &schedule.Scheduler{
		SystemdDir: t.TempDir(), InstallPath: t.TempDir() + "/linux-temp-admin",
		UnitPrefix: config.AutoRevokeUnitPrefix, Sys: revokeTestScheduleSystem{},
	}

	if rc := a.revokeOptionsLocked(revokeOptions{
		username: username, force: true, manualInvocation: true, liveConfirmed: true,
	}); rc != 0 {
		t.Fatalf("interactive pending recovery rc = %d", rc)
	}
	if present || !strings.Contains(strings.Join(events, ","), "userdel") {
		t.Fatalf("pending recovery account state: present=%v events=%v", present, events)
	}
	if found, err := a.Registry.Contains(username); err != nil || found {
		t.Fatalf("completed pending recovery witness: found=%v err=%v", found, err)
	}
}

func TestInteractivePendingRecoveryReturnsAfterDurableIdentityQuarantine(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-pendingq"
		generation = "0123456789abcdef0123456789abcdef"
	)
	pw := user.Passwd{
		Name: username, UID: 1001, GID: 1001,
		GECOS: config.PendingGenerationGECOSPrefix + generation,
		Home:  "/home/" + username, Shell: "/bin/sh",
	}
	rec := registry.Record{
		User: username, Generation: generation, IdentityBound: true, Pending: true, Port: 22,
	}
	a, _, _ := newTestApp(t, "")
	a.StdinIsTTY = func() bool { return true }
	setTestRegistryRecord(t, a, rec)
	// This path starts after useradd consumed the pending intent's UID/GID.
	reserveTestIdentity(t, a, pw.UID)

	present := true
	events := []string{}
	lookup := func(string) (user.Passwd, bool, error) {
		if !present {
			return user.Passwd{}, false, nil
		}
		return pw, true, nil
	}
	runner := &orderedTeardownRunner{events: &events, present: &present}
	a.Users = &user.Manager{
		Runner: runner, LookupUser: lookup,
		NameInUse:         func(string) (bool, error) { return false, nil },
		RemoveManagedMail: func(user.Passwd) error { events = append(events, "mail"); return nil },
		RemoveManagedHome: func(user.Passwd) error { events = append(events, "home"); return nil },
	}
	a.LookupUser = lookup
	a.TerminateProcesses = func(int) error { events = append(events, "kill"); return nil }
	a.ClearScheduledJobs = func(string, int) error { events = append(events, "clear"); return nil }
	a.DrainScheduledJobs = func() error { events = append(events, "drain"); return nil }
	now := time.Date(2026, 8, 1, 12, 0, 1, 0, time.UTC)
	a.Now = func() time.Time { return now }
	a.Scheduler = &schedule.Scheduler{
		SystemdDir: t.TempDir(), InstallPath: t.TempDir() + "/linux-temp-admin",
		UnitPrefix: config.AutoRevokeUnitPrefix, Now: a.Now,
		Sys: revokeTestScheduleSystem{hasSystemctl: true},
	}
	ensureCalls := 0
	a.EnsureScheduledCommand = func() error {
		ensureCalls++
		return nil
	}

	if rc := a.revokeOptionsLocked(revokeOptions{
		username: username, force: true, manualInvocation: true, liveConfirmed: true,
	}); rc != 0 {
		t.Fatalf("pending quarantine revoke rc = %d", rc)
	}
	stored, found, err := a.Registry.Lookup(username)
	if err != nil || !found || !stored.Pending || !stored.DeletionStarted || stored.UID != pw.UID ||
		stored.QuarantineUnit != config.QuarantineUnitPrefix+username {
		t.Fatalf("pending quarantine state: found=%v rec=%+v err=%v", found, stored, err)
	}
	if !present || strings.Contains(strings.Join(events, ","), "drain") || strings.Contains(strings.Join(events, ","), "userdel") {
		t.Fatalf("foreground pending revoke did not return in quarantine: present=%v events=%v", present, events)
	}
	if ensureCalls != 1 {
		t.Fatalf("stable finalizer command preflight calls = %d, want 1", ensureCalls)
	}
	if got := strings.Join(events, ","); !strings.Contains(got, "kill,clear,kill,clear") {
		t.Fatalf("immediate quarantine cleanup missed its final queue pass: %v", events)
	}

	deadline, err := time.Parse(time.RFC3339, stored.QuarantineUntil)
	if err != nil {
		t.Fatal(err)
	}
	scheduled := revokeOptions{
		username: username, yes: true, force: true, confirmForce: username,
		expectedUID: pw.UID, generation: generation,
	}
	now = deadline.Add(-time.Second)
	if rc := a.revokeOptionsLocked(scheduled); rc != 0 || !present {
		t.Fatalf("pre-deadline finalizer rc=%d present=%v", rc, present)
	}
	now = deadline.Add(time.Second)
	if rc := a.revokeOptionsLocked(scheduled); rc != 0 || present {
		t.Fatalf("mature finalizer rc=%d present=%v events=%v", rc, present, events)
	}
	if found, err := a.Registry.Contains(username); err != nil || found {
		t.Fatalf("mature quarantine retained registry: found=%v err=%v", found, err)
	}
	for _, suffix := range []string{".service", ".timer"} {
		path := filepath.Join(a.Scheduler.SystemdDir, config.QuarantineUnitPrefix+username+suffix)
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("mature quarantine retained %s: %v", path, err)
		}
	}
}

func TestSequentialGIDMismatchRefusesQuarantineAfterGrantCleanup(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-gid-drift"
		generation = "0123456789abcdef0123456789abcdef"
	)
	rec := registry.Record{
		User: username, UID: 1001, Port: 22, Generation: generation,
		IdentityBound: true, SequentialID: true,
	}
	pw := user.Passwd{
		Name: username, UID: rec.UID, GID: rec.UID + 1,
		GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + generation,
		Home:  "/home/" + username, Shell: "/bin/sh",
	}
	a, _, errb := newTestApp(t, "")
	setTestRegistryRecord(t, a, rec)
	a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
	a.Users = &user.Manager{Runner: &revokeRunner{}}
	a.TerminateProcesses = func(int) error { return nil }
	a.ClearScheduledJobs = func(string, int) error { return nil }
	a.EnsureScheduledCommand = func() error { return nil }
	a.Scheduler = &schedule.Scheduler{
		SystemdDir: t.TempDir(), InstallPath: t.TempDir() + "/linux-temp-admin",
		UnitPrefix: config.AutoRevokeUnitPrefix, Now: a.Now,
		Sys: revokeTestScheduleSystem{hasSystemctl: true},
	}
	grantRemovals := 0
	a.Sudoers = &sudoers.Manager{
		Dir: t.TempDir(),
		RemoveFile: func(string) error {
			grantRemovals++
			return nil
		},
	}
	quarantineCalls := 0
	a.BeginQuarantine = func(string, int, string, time.Time, string) error {
		quarantineCalls++
		return nil
	}

	if rc := a.revokeOptionsLocked(revokeOptions{
		username: username, yes: true, manualInvocation: true, liveConfirmed: true,
	}); rc != 1 {
		t.Fatalf("revoke rc = %d, want GID-mismatch refusal", rc)
	}
	if grantRemovals != 1 {
		t.Fatalf("sudo grant removals = %d, want 1 before refusal", grantRemovals)
	}
	if quarantineCalls != 0 {
		t.Fatalf("GID-mismatched identity reached quarantine %d times", quarantineCalls)
	}
	stored, found, err := a.Registry.Lookup(username)
	if err != nil || !found || stored.DeletionStarted {
		t.Fatalf("GID-mismatch refusal changed registry: found=%v rec=%+v err=%v", found, stored, err)
	}
	if got := errb.String(); !strings.Contains(got, "primary GID was changed") || !strings.Contains(got, "quarantine") {
		t.Fatalf("GID-mismatch refusal hid its reason: %q", got)
	}
}

func TestSequentialUIDOnlyRecoveryKeepsGIDMismatchProtected(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-gid-recovery"
		generation = "0123456789abcdef0123456789abcdef"
	)
	a, _, errb := newTestApp(t, "")
	a.StdinIsTTY = func() bool { return true }
	setTestRegistryRecord(t, a, registry.Record{
		User: username, UID: 1001, Port: 22, Generation: generation,
		IdentityBound: true, SequentialID: true, Pending: true,
	})
	if err := a.Registry.BeginDeletion(username, 1001, ""); err != nil {
		t.Fatal(err)
	}
	storedBefore, found, err := a.Registry.Lookup(username)
	if err != nil || !found || !storedBefore.DeletionStarted || storedBefore.IdentityBound || !storedBefore.SequentialID {
		t.Fatalf("UID-only sequential fixture = found=%v rec=%+v err=%v", found, storedBefore, err)
	}
	pw := user.Passwd{
		Name: username, UID: storedBefore.UID, GID: storedBefore.UID + 1,
		GECOS: config.PendingGenerationGECOSPrefix + generation,
		Home:  "/home/" + username, Shell: "/bin/sh",
	}
	a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
	runner := &revokeRunner{}
	a.Users = &user.Manager{Runner: runner}
	terminated := 0
	a.TerminateProcesses = func(int) error {
		terminated++
		return nil
	}
	grantRemovals := 0
	a.Sudoers = &sudoers.Manager{
		Dir: t.TempDir(),
		RemoveFile: func(string) error {
			grantRemovals++
			return nil
		},
	}

	if rc := a.revokeOptionsLocked(revokeOptions{
		username: username, force: true, manualInvocation: true, liveConfirmed: true,
	}); rc != 1 {
		t.Fatalf("recovery revoke rc = %d, want GID-mismatch refusal", rc)
	}
	if grantRemovals != 1 {
		t.Fatalf("sudo grant removals = %d, want 1 before refusal", grantRemovals)
	}
	if len(runner.calls) != 0 || terminated != 0 {
		t.Fatalf("GID-mismatched recovery mutated the account: calls=%v terminated=%d", runner.calls, terminated)
	}
	storedAfter, found, err := a.Registry.Lookup(username)
	if err != nil || !found || storedAfter != storedBefore {
		t.Fatalf("GID-mismatch refusal changed recovery witness: found=%v before=%+v after=%+v err=%v", found, storedBefore, storedAfter, err)
	}
	if got := errb.String(); !strings.Contains(got, "primary GID was changed") {
		t.Fatalf("GID-mismatch recovery refusal hid its reason: %q", got)
	}
}

func TestIdentityQuarantineReconcilesCommittedRegistryDurabilityError(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-qcommit"
		generation = "0123456789abcdef0123456789abcdef"
	)
	rec := registry.Record{
		User: username, UID: 1001, Port: 22, Generation: generation, IdentityBound: true,
	}
	pw := user.Passwd{
		Name: username, UID: rec.UID, GID: rec.UID,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/" + username, Shell: "/bin/sh",
	}

	newCase := func(t *testing.T) (*App, string) {
		t.Helper()
		a, _, _ := newTestApp(t, "")
		setTestRegistryRecord(t, a, rec)
		lookup := func(string) (user.Passwd, bool, error) { return pw, true, nil }
		a.Users = &user.Manager{Runner: &revokeRunner{}, LookupUser: lookup}
		a.LookupUser = lookup
		a.TerminateProcesses = func(int) error { return nil }
		a.ClearScheduledJobs = func(string, int) error { return nil }
		a.EnsureScheduledCommand = func() error { return nil }
		a.Now = func() time.Time { return time.Date(2026, 8, 1, 12, 0, 1, 0, time.UTC) }
		systemdDir := t.TempDir()
		a.Scheduler = &schedule.Scheduler{
			SystemdDir: systemdDir, InstallPath: t.TempDir() + "/linux-temp-admin",
			UnitPrefix: config.AutoRevokeUnitPrefix, Now: a.Now,
			Sys: revokeTestScheduleSystem{hasSystemctl: true},
		}
		dir := t.TempDir()
		a.Audit = &audit.Logger{Dir: dir, File: filepath.Join(dir, "audit.log")}
		return a, systemdDir
	}

	t.Run("visible commit keeps finalizer", func(t *testing.T) {
		a, systemdDir := newCase(t)
		a.BeginQuarantine = func(user string, uid int, generation string, deadline time.Time, unit string) error {
			if err := a.Registry.BeginQuarantine(user, uid, generation, deadline, unit); err != nil {
				return err
			}
			return &fsutil.DurabilityError{Operation: "rename", Err: syscall.EIO}
		}

		started, err := a.beginIdentityQuarantine(rec, pw)
		log, logErr := os.ReadFile(a.Audit.File)
		if logErr != nil || !strings.Contains(string(log), `"result":"partial"`) || !strings.Contains(string(log), `"registry_durable":"no"`) {
			t.Fatalf("quarantine handoff audit: %q, %v", log, logErr)
		}
		var durability *fsutil.DurabilityError
		if !started || !errors.As(err, &durability) {
			t.Fatalf("beginIdentityQuarantine = started=%v err=%v, want active quarantine plus durability warning", started, err)
		}
		stored, found, lookupErr := a.Registry.Lookup(username)
		if lookupErr != nil || !found || !stored.DeletionStarted || stored.UID != pw.UID ||
			stored.Generation != generation || stored.QuarantineUnit != config.QuarantineUnitPrefix+username {
			t.Fatalf("committed quarantine row: found=%v rec=%+v err=%v", found, stored, lookupErr)
		}
		for _, suffix := range []string{".service", ".timer"} {
			path := filepath.Join(systemdDir, config.QuarantineUnitPrefix+username+suffix)
			if _, statErr := os.Lstat(path); statErr != nil {
				t.Fatalf("committed quarantine lost finalizer %s: %v", path, statErr)
			}
		}
	})

	t.Run("pre-commit error cancels finalizer", func(t *testing.T) {
		a, systemdDir := newCase(t)
		writeErr := errors.New("registry write failed before commit")
		a.BeginQuarantine = func(string, int, string, time.Time, string) error { return writeErr }

		started, err := a.beginIdentityQuarantine(rec, pw)
		log, logErr := os.ReadFile(a.Audit.File)
		if logErr != nil || !strings.Contains(string(log), `"result":"fail"`) || strings.Contains(string(log), writeErr.Error()) {
			t.Fatalf("failed quarantine audit exposed helper output: %q, %v", log, logErr)
		}
		if started || !errors.Is(err, writeErr) {
			t.Fatalf("beginIdentityQuarantine = started=%v err=%v, want cancelled pre-commit failure", started, err)
		}
		stored, found, lookupErr := a.Registry.Lookup(username)
		if lookupErr != nil || !found || stored.DeletionStarted {
			t.Fatalf("pre-commit failure changed registry: found=%v rec=%+v err=%v", found, stored, lookupErr)
		}
		for _, suffix := range []string{".service", ".timer"} {
			path := filepath.Join(systemdDir, config.QuarantineUnitPrefix+username+suffix)
			if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
				t.Fatalf("pre-commit failure retained finalizer %s: %v", path, statErr)
			}
		}
	})

	t.Run("unverified durability error preserves evidence", func(t *testing.T) {
		a, systemdDir := newCase(t)
		a.BeginQuarantine = func(string, int, string, time.Time, string) error {
			return &fsutil.DurabilityError{Operation: "rename", Err: syscall.EIO}
		}

		started, err := a.beginIdentityQuarantine(rec, pw)
		if started || err == nil || !strings.Contains(err.Error(), "does not match the committed handoff") {
			t.Fatalf("beginIdentityQuarantine = started=%v err=%v, want failed visible-state proof", started, err)
		}
		stored, found, lookupErr := a.Registry.Lookup(username)
		if lookupErr != nil || !found || stored.DeletionStarted {
			t.Fatalf("unverified durability error changed registry: found=%v rec=%+v err=%v", found, stored, lookupErr)
		}
		for _, suffix := range []string{".service", ".timer"} {
			path := filepath.Join(systemdDir, config.QuarantineUnitPrefix+username+suffix)
			if _, statErr := os.Lstat(path); statErr != nil {
				t.Fatalf("unverified durability error discarded finalizer evidence %s: %v", path, statErr)
			}
		}
	})
}

func TestRevokeFallsBackToSynchronousDeletionWhenFinalizerCommandIsUnavailable(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		username   = "xxvcc-commandq"
		generation = "0123456789abcdef0123456789abcdef"
	)
	pw := user.Passwd{
		Name: username, UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/" + username, Shell: "/bin/sh",
	}
	a, _, _ := newTestApp(t, "")
	ordered, events, present := newOrderedTeardownApp(t, pw, 0, nil)
	a.Users = ordered.Users
	a.LookupUser = ordered.LookupUser
	a.ClearScheduledJobs = ordered.ClearScheduledJobs
	a.DrainScheduledJobs = ordered.DrainScheduledJobs
	a.TerminateProcesses = ordered.TerminateProcesses
	a.StdinIsTTY = func() bool { return true }
	setTestRegistryRecord(t, a, registry.Record{
		User: username, UID: pw.UID, Port: 22, Generation: generation, IdentityBound: true,
	})
	a.Scheduler = &schedule.Scheduler{
		SystemdDir: t.TempDir(), InstallPath: t.TempDir() + "/linux-temp-admin",
		UnitPrefix: config.AutoRevokeUnitPrefix, Now: time.Now,
		Sys: revokeTestScheduleSystem{hasSystemctl: true},
	}
	preflightErr := errors.New("installed command is missing")
	a.EnsureScheduledCommand = func() error { return preflightErr }

	if rc := a.revokeOptionsLocked(revokeOptions{
		username: username, manualInvocation: true, liveConfirmed: true,
	}); rc != 0 {
		t.Fatalf("synchronous fallback revoke rc = %d", rc)
	}
	if *present {
		t.Fatal("synchronous fallback retained the account")
	}
	if got := strings.Join(*events, ","); !strings.Contains(got, "drain") || !strings.Contains(got, "userdel") {
		t.Fatalf("synchronous fallback events = %v, want drain and userdel", *events)
	}
	if found, err := a.Registry.Contains(username); err != nil || found {
		t.Fatalf("synchronous fallback retained registry row: found=%v err=%v", found, err)
	}
}

func TestImmediateQuiescenceEndsWithASecondQueueSweep(t *testing.T) {
	pw := user.Passwd{Name: "xxvcc-immediate", UID: 1001, GID: 1001, Home: "/home/xxvcc-immediate", Shell: "/bin/sh"}
	a, events, _ := newOrderedTeardownApp(t, pw, 0, nil)
	if err := a.quiesceScheduledAccountImmediate(pw.Name, pw); err != nil {
		t.Fatal(err)
	}
	requireTeardownEvents(t, *events, "kill", "clear", "kill", "clear")
}

func TestUnregisteredDeletionWitnessWriteFailureBlocksUserdel(t *testing.T) {
	requireRootRegistryFixture(t)
	const username = "xxvcc-recovery2"
	pw := user.Passwd{
		Name: username, UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + "0123456789abcdef0123456789abcdef",
		Home:  "/home/" + username, Shell: "/bin/sh",
	}
	a, _, _ := newTestApp(t, "")
	a.StdinIsTTY = func() bool { return true }
	if err := a.Registry.Init(); err != nil {
		t.Fatal(err)
	}
	present := true
	events := []string{}
	lookup := func(string) (user.Passwd, bool, error) { return pw, present, nil }
	a.Users = &user.Manager{
		Runner: &orderedTeardownRunner{events: &events, present: &present}, LookupUser: lookup,
		RemoveManagedMail: func(user.Passwd) error { return nil },
		RemoveManagedHome: func(user.Passwd) error { return nil },
	}
	a.LookupUser = lookup
	a.TerminateProcesses = func(int) error { return nil }
	a.ClearScheduledJobs = func(string, int) error { return nil }
	a.DrainScheduledJobs = func() error { return nil }
	a.Registry.Lock = filepath.Join(t.TempDir(), "missing", "registry.lock")

	if rc := a.revokeOptionsLocked(revokeOptions{
		username: username, force: true, manualInvocation: true, liveConfirmed: true,
	}); rc != 1 {
		t.Fatalf("revoke rc = %d, want persistence refusal", rc)
	}
	if !present || strings.Contains(strings.Join(events, ","), "userdel") {
		t.Fatalf("witness failure reached userdel: present=%v events=%v", present, events)
	}
}

func TestRevokeDoesNotHandOffAnIncompleteDeletionIdentity(t *testing.T) {
	rec := registry.Record{User: "lta-incomplete", UID: 1501, Port: 22, Generation: strings.Repeat("a", 32), IdentityBound: true}
	for _, tc := range []struct {
		name, shell string
		gid         int
	}{
		{"empty shell", "", rec.UID},
		{"invalid primary group", "/bin/sh", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pw := user.Passwd{Name: rec.User, UID: rec.UID, GID: tc.gid, Home: "/home/" + rec.User, Shell: tc.shell,
				GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + rec.Generation}
			a, _, diag := newTestApp(t, "")
			setTestRegistryRecord(t, a, rec)
			fake, events, present := newOrderedTeardownApp(t, pw, 0, nil)
			a.Users, a.LookupUser, a.HostOperations = fake.Users, fake.LookupUser, fake.HostOperations
			installLegacyScheduledCancellation(t, a, revokeTestScheduleSystem{hasSystemctl: true})
			a.Scheduler.Now = a.Now
			a.EnsureScheduledCommand = func() error { return nil }

			rc := a.revokeOptionsLocked(revokeOptions{username: rec.User, manualInvocation: true, yes: true})
			stored, found, err := a.Registry.Lookup(rec.User)
			if rc != 1 || !*present || err != nil || !found || stored != rec {
				t.Fatalf("revoke rc=%d present=%v found=%v record=%+v err=%v diagnostics=%s", rc, *present, found, stored, err, diag)
			}
			requireTeardownEvents(t, *events, "chage", "usermod", "kill", "clear", "drain", "kill", "clear")
		})
	}
}

func TestRevokeUnsafeHomeAndGrantFailureStillDisableAndRetainAccount(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		name       = "xxvcc-a1"
		generation = "0123456789abcdef0123456789abcdef"
	)
	pw := user.Passwd{
		Name: name, UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/srv/changed-home", Shell: "/bin/sh",
	}
	a, _, errb := newTestApp(t, "")
	if err := a.Registry.Init(); err != nil {
		t.Fatal(err)
	}
	reserveTestIdentity(t, a, pw.UID)
	rec := registry.Record{
		User: name, UID: pw.UID, Generation: generation, IdentityBound: true,
		Port: 22,
	}
	if err := a.Registry.Record(rec); err != nil {
		t.Fatal(err)
	}

	grantErr := errors.New("sudo drop-in unlink failed")
	a.Sudoers = &sudoers.Manager{
		Dir:        t.TempDir(),
		RemoveFile: func(string) error { return grantErr },
	}
	runner := &revokeRunner{}
	a.Users = &user.Manager{Runner: runner}
	a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
	terminated := 0
	a.TerminateProcesses = func(uid int) error {
		if uid != pw.UID {
			t.Fatalf("TerminateProcesses UID = %d, want %d", uid, pw.UID)
		}
		terminated++
		return nil
	}

	if rc := a.revokeOptionsLocked(revokeOptions{username: name, yes: true}); rc != 1 {
		t.Fatalf("revoke rc = %d, want retained-account failure", rc)
	}
	if got := strings.Join(runner.calls, ","); got != "chage,usermod" {
		t.Fatalf("account commands = %q, want login disable without userdel", got)
	}
	if terminated != 2 {
		t.Fatalf("TerminateProcesses called %d times, want two-pass quiescence", terminated)
	}
	if _, found, err := a.Registry.Lookup(name); err != nil || !found {
		t.Fatalf("registry witness was not retained: found=%v err=%v", found, err)
	}
	gotErr := errb.String()
	for _, want := range []string{grantErr.Error(), "differs from managed path", "disabled but not deleted"} {
		if !strings.Contains(gotErr, want) {
			t.Fatalf("stderr missing %q: %q", want, gotErr)
		}
	}
}

func TestTeardownLocalAccountOrdersFinalCleanupBeforeUserdel(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-a1", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-a1", Shell: "/bin/sh",
	}
	a, events, present := newOrderedTeardownApp(t, pw, 0, nil)

	stage, err := a.teardownLocalAccount(pw.Name, pw, func() error {
		*events = append(*events, "persist")
		return nil
	}, false)
	if err != nil || stage != revokeAccountRemoved {
		t.Fatalf("teardownLocalAccount = stage %v, err %v; want account removed", stage, err)
	}
	if *present {
		t.Fatal("account still present after successful userdel")
	}
	// DeleteExpected repeats owner-checked Home cleanup after the final kill/clear
	// pass, closing a recreation race while the passwd identity is still bound.
	requireTeardownEvents(t, *events,
		"chage", "usermod",
		"kill", "clear", "drain", "kill", "clear",
		"persist",
		"mail", "home",
		"kill", "clear", "home",
		"userdel", "mail",
	)
}

func TestTeardownContinuesAcrossConcurrentUserWritablePasswdChanges(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	marker := config.ManagedGenerationGECOSWitnessPrefix + generation
	expected := user.Passwd{
		Name: "xxvcc-mutable1", UID: 1001, GID: 1001,
		GECOS: ",,,," + marker,
		Home:  "/home/xxvcc-mutable1", Shell: "/bin/bash",
	}
	events := []string{}
	present := true
	lookups := 0
	lookup := func(string) (user.Passwd, bool, error) {
		if !present {
			return user.Passwd{}, false, nil
		}
		lookups++
		current := expected
		if lookups%2 == 0 {
			current.GECOS = "Changed Name,office,work,home," + marker
			current.Shell = "/bin/sh"
		} else {
			current.GECOS = "Another Name,room,,," + marker
		}
		return current, true, nil
	}
	a := &App{
		Users: &user.Manager{
			Runner:                    &orderedTeardownRunner{events: &events, present: &present},
			LookupUser:                lookup,
			NameInUse:                 func(string) (bool, error) { return false, nil },
			InspectSameNameGroupState: func(string) (bool, error) { return false, nil },
			CheckSubordinateIDsAbsent: func(string, int) error { return nil },
			RemoveManagedMail:         func(user.Passwd) error { events = append(events, "mail"); return nil },
			RemoveManagedHome:         func(user.Passwd) error { events = append(events, "home"); return nil },
		},
		SystemProbes: SystemProbes{LookupUser: lookup},
		HostOperations: HostOperations{
			TerminateProcesses: func(int) error { events = append(events, "kill"); return nil },
			ClearScheduledJobs: func(string, int) error { events = append(events, "clear"); return nil },
			DrainScheduledJobs: func() error { events = append(events, "drain"); return nil },
		},
	}

	stage, err := a.teardownLocalAccount(expected.Name, expected, func() error {
		events = append(events, "persist")
		return nil
	}, false)
	if err != nil || stage != revokeAccountRemoved {
		t.Fatalf("teardownLocalAccount = stage %v, err %v; want removal across chfn/chsh changes", stage, err)
	}
	if present || lookups < 10 || !strings.Contains(strings.Join(events, ","), "userdel") {
		t.Fatalf("mutable-field teardown did not complete: present=%v lookups=%d events=%v", present, lookups, events)
	}
}

func TestInviteAndRevokeIdentityComparisonsUseDifferentPolicies(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	witness := config.ManagedGenerationGECOSWitnessPrefix + generation
	expected := user.Passwd{
		Name: "xxvcc-policy1", UID: 1001, GID: 1001, GECOS: ",,,," + witness,
		Home: "/home/xxvcc-policy1", Shell: "/bin/bash",
	}
	current := expected
	current.GECOS = "Changed Name,room,work,home," + witness
	current.Shell = "/bin/sh"
	a := &App{SystemProbes: SystemProbes{
		LookupUser: func(string) (user.Passwd, bool, error) { return current, true, nil },
	}}

	if err := a.accountStillMatches(expected.Name, expected); err == nil {
		t.Fatal("invite identity comparison accepted a changed passwd snapshot")
	}
	if err := a.revokeAccountStillMatches(expected.Name, expected); err != nil {
		t.Fatalf("revoke identity comparison rejected user-writable field changes: %v", err)
	}
}

func TestRollbackInviteAccountUsesOrderedTeardown(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-a1", UID: 1001, GID: 1001,
		GECOS: config.PendingGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-a1", Shell: "/bin/sh",
	}
	rec := registry.Record{
		User: pw.Name, UID: pw.UID, Generation: generation,
		IdentityBound: true, Pending: true,
	}
	a, events, present := newOrderedTeardownApp(t, pw, 0, nil)
	setTestRegistryRecord(t, a, rec)

	if err := a.rollbackInviteAccount(pw.Name, rec, pw, true, false); err != nil {
		t.Fatal(err)
	}
	if *present {
		t.Fatal("pending account still present after successful rollback")
	}
	requireTeardownEvents(t, *events,
		"chage", "usermod",
		"kill", "clear", "drain", "kill", "clear",
		"mail", "home",
		"kill", "clear", "home",
		"userdel", "mail",
	)
}

func TestTeardownLocalAccountFinalScheduledCleanupFailureBlocksUserdel(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-a1", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-a1", Shell: "/bin/sh",
	}
	wantErr := errors.New("final scheduled cleanup failed")
	a, events, present := newOrderedTeardownApp(t, pw, 3, wantErr)

	stage, err := a.teardownLocalAccount(pw.Name, pw, func() error { return nil }, false)
	if stage != revokeDeleteAccount || !errors.Is(err, wantErr) {
		t.Fatalf("teardownLocalAccount = stage %v, err %v; want delete-stage %v", stage, err, wantErr)
	}
	if !*present {
		t.Fatal("userdel ran after the final scheduled-job cleanup failed")
	}
	requireTeardownEvents(t, *events,
		"chage", "usermod",
		"kill", "clear", "drain", "kill", "clear",
		"mail", "home", "kill", "clear",
	)
}

func TestTeardownLocalAccountPersistsDeletionPhaseBeforeUserdel(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-a1", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-a1", Shell: "/bin/sh",
	}
	rec := registry.Record{
		User: pw.Name, UID: pw.UID, Generation: generation, IdentityBound: true, Port: 22,
	}
	a, events, present := newOrderedTeardownApp(t, pw, 0, nil)
	setTestRegistryRecord(t, a, rec)

	stage, err := a.teardownLocalAccount(pw.Name, pw, func() error {
		if err := a.persistDeletionStarted(rec, true, pw); err != nil {
			return err
		}
		*events = append(*events, "persist")
		return nil
	}, false)
	if err != nil || stage != revokeAccountRemoved {
		t.Fatalf("teardownLocalAccount = stage %v, err %v; want account removed", stage, err)
	}
	if *present {
		t.Fatal("account still present after successful userdel")
	}
	stored, found, err := a.Registry.Lookup(pw.Name)
	if err != nil || !found || !stored.DeletionStarted {
		t.Fatalf("durable deletion phase = found %v record %+v err %v", found, stored, err)
	}
	requireTeardownEvents(t, *events,
		"chage", "usermod",
		"kill", "clear", "drain", "kill", "clear",
		"persist", "mail", "home", "kill", "clear", "home", "userdel", "mail",
	)
}

func TestAccountDisappearanceDuringTeardownRetainsMailRecoveryWitness(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-a1", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-a1", Shell: "/bin/sh",
	}
	rec := registry.Record{
		User: pw.Name, UID: pw.UID, Generation: generation, IdentityBound: true, Port: 22,
	}
	a, events, present := newOrderedTeardownApp(t, pw, 0, nil)
	setTestRegistryRecord(t, a, rec)
	wantErr := errors.New("mail absence fsync failed")
	mailCalls := 0
	a.Users.RemoveManagedMail = func(got user.Passwd) error {
		if got.Name != pw.Name || got.UID != pw.UID {
			t.Fatalf("mail recovery identity = %+v, want %+v", got, pw)
		}
		mailCalls++
		*events = append(*events, "mail")
		if mailCalls == 2 {
			return wantErr
		}
		return nil
	}

	stage, err := a.teardownLocalAccount(pw.Name, pw, func() error {
		if err := a.persistDeletionStarted(rec, true, pw); err != nil {
			return err
		}
		*events = append(*events, "persist")
		*present = false
		return nil
	}, false)
	if stage != revokeDeleteAccount || !errors.Is(err, wantErr) {
		t.Fatalf("teardownLocalAccount = stage %v, err %v; want retained mail failure", stage, err)
	}
	stored, found, lookupErr := a.Registry.Lookup(pw.Name)
	if lookupErr != nil || !found || !stored.DeletionStarted || stored.UID != pw.UID || stored.Generation != generation {
		t.Fatalf("mail recovery witness = found %v record %+v err %v", found, stored, lookupErr)
	}
	requireTeardownEvents(t, *events,
		"chage", "usermod",
		"kill", "clear", "drain", "kill", "clear",
		"persist", "mail", "mail",
	)

	a.Users.RemoveManagedMail = func(user.Passwd) error { return nil }
	if err := a.reconcileDeletionStarted(stored); err != nil {
		t.Fatalf("retry post-deletion mail recovery: %v", err)
	}
	if err := a.releaseRegistryAfterCleanup(pw.Name); err != nil {
		t.Fatalf("release recovered registry witness: %v", err)
	}
	if found, err := a.Registry.Contains(pw.Name); err != nil || found {
		t.Fatalf("recovered registry witness remains: found=%v err=%v", found, err)
	}
}

func TestDeletionPhaseRegistryWriteFailureBlocksUserdel(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-a1", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-a1", Shell: "/bin/sh",
	}
	rec := registry.Record{
		User: pw.Name, UID: pw.UID, Generation: generation, IdentityBound: true, Port: 22,
	}
	a, events, present := newOrderedTeardownApp(t, pw, 0, nil)
	setTestRegistryRecord(t, a, rec)
	workingLock := a.Registry.Lock
	a.Registry.Lock = t.TempDir() + "/missing/registry.lock"

	stage, err := a.teardownLocalAccount(pw.Name, pw, func() error {
		return a.persistDeletionStarted(rec, true, pw)
	}, false)
	if err == nil || stage != revokeDeleteAccount || !strings.Contains(err.Error(), "deletion-started") {
		t.Fatalf("teardownLocalAccount = stage %v, err %v; want durable-state failure", stage, err)
	}
	if !*present {
		t.Fatal("userdel ran after deletion-phase persistence failed")
	}
	for _, event := range *events {
		if event == "userdel" {
			t.Fatalf("userdel event survived persistence failure: %v", *events)
		}
	}
	a.Registry.Lock = workingLock
	stored, found, lookupErr := a.Registry.Lookup(pw.Name)
	if lookupErr != nil || !found || stored.DeletionStarted {
		t.Fatalf("failed write changed recovery record: found=%v record=%+v err=%v", found, stored, lookupErr)
	}
}

func TestRevokeRetriesPostDeletionMailAndKeepsOrdinaryAbsentRowsNarrow(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	newAbsentApp := func(t *testing.T, rec registry.Record, removeMail func(user.Passwd) error) *App {
		t.Helper()
		a, _, _ := newTestApp(t, "")
		setTestRegistryRecord(t, a, rec)
		lookup := func(string) (user.Passwd, bool, error) { return user.Passwd{}, false, nil }
		a.LookupUser = lookup
		a.Users = &user.Manager{
			LookupUser:                lookup,
			NameInUse:                 func(string) (bool, error) { return false, nil },
			InspectPrivateGroupState:  func(string, int, bool) (bool, error) { return false, nil },
			InspectSameNameGroupState: func(string) (bool, error) { return false, nil },
			CheckSubordinateIDsAbsent: func(string, int) error { return nil },
			RemoveManagedMail:         removeMail,
		}
		a.Scheduler = &schedule.Scheduler{
			SystemdDir: t.TempDir(), InstallPath: t.TempDir() + "/linux-temp-admin",
			UnitPrefix: config.AutoRevokeUnitPrefix, Sys: revokeTestScheduleSystem{},
		}
		return a
	}

	t.Run("deletion-started row retries then releases witness", func(t *testing.T) {
		rec := registry.Record{
			User: "xxvcc-mail1", UID: 1001, Generation: generation, IdentityBound: true,
			DeletionStarted: true, Port: 22,
		}
		wantErr := errors.New("mail spool still busy")
		mailCalls := 0
		a := newAbsentApp(t, rec, func(got user.Passwd) error {
			mailCalls++
			if got.Name != rec.User || got.UID != rec.UID {
				t.Fatalf("mail recovery identity = %+v, want %s/%d", got, rec.User, rec.UID)
			}
			if mailCalls == 1 {
				return wantErr
			}
			return nil
		})
		scheduleCalls := 0
		a.Scheduler.Sys = revokeTestScheduleSystem{removeAtCalls: &scheduleCalls}
		if rc := a.revokeOptionsLocked(revokeOptions{username: rec.User, yes: true}); rc != 1 {
			t.Fatalf("first recovery revoke rc = %d, want retained failure", rc)
		}
		if scheduleCalls != 0 {
			t.Fatalf("failed mail cleanup canceled retry task %d time(s)", scheduleCalls)
		}
		if present, err := a.Registry.Contains(rec.User); err != nil || !present {
			t.Fatalf("failed mail retry lost registry witness: present=%v err=%v", present, err)
		}
		if rc := a.revokeOptionsLocked(revokeOptions{username: rec.User, yes: true}); rc != 0 {
			t.Fatalf("second recovery revoke rc = %d, want success", rc)
		}
		if present, err := a.Registry.Contains(rec.User); err != nil || present {
			t.Fatalf("successful mail retry retained registry witness: present=%v err=%v", present, err)
		}
		if scheduleCalls != 1 {
			t.Fatalf("completed mail cleanup canceled task %d time(s), want 1", scheduleCalls)
		}
		if mailCalls != 2 {
			t.Fatalf("mail recovery calls = %d, want 2", mailCalls)
		}
	})

	t.Run("UID-only row authorizes only absent mail recovery", func(t *testing.T) {
		rec := registry.Record{
			User: "xxvcc-mail2", UID: 1002, DeletionStarted: true, Port: 22,
		}
		mailCalls := 0
		a := newAbsentApp(t, rec, func(got user.Passwd) error {
			mailCalls++
			if got.Name != rec.User || got.UID != rec.UID || got.Home != "" {
				t.Fatalf("UID-only mail recovery identity = %+v", got)
			}
			return nil
		})
		if rc := a.revokeOptionsLocked(revokeOptions{username: rec.User, yes: true}); rc != 0 {
			t.Fatalf("UID-only absent recovery rc = %d, want success", rc)
		}
		if mailCalls != 1 {
			t.Fatalf("UID-only mail recovery calls = %d, want 1", mailCalls)
		}
		if found, err := a.Registry.Contains(rec.User); err != nil || found {
			t.Fatalf("UID-only witness retained after recovery: found=%v err=%v", found, err)
		}
	})

	t.Run("ordinary absent row never authorizes mail deletion", func(t *testing.T) {
		rec := registry.Record{
			User: "xxvcc-stale1", UID: 1001, Generation: generation, IdentityBound: true, Port: 22,
		}
		mailCalls := 0
		a := newAbsentApp(t, rec, func(user.Passwd) error { mailCalls++; return nil })
		if rc := a.revokeOptionsLocked(revokeOptions{username: rec.User, yes: true}); rc != 0 {
			t.Fatalf("ordinary stale-row cleanup rc = %d, want success", rc)
		}
		if mailCalls != 0 {
			t.Fatalf("ordinary absent row authorized %d mail cleanup call(s)", mailCalls)
		}
	})
}

func TestUIDOnlyPendingRollbackRequiresInteractiveRecovery(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-pending1", UID: 1001, GID: 1001,
		GECOS: config.PendingGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-pending1", Shell: "/bin/sh",
	}
	rec := registry.Record{
		User: pw.Name, UID: pw.UID, Generation: generation, IdentityBound: true,
		Pending: true, DeletionStarted: true, Port: 22,
	}
	events := []string{}
	present := true
	lookup := func(string) (user.Passwd, bool, error) {
		if !present {
			return user.Passwd{}, false, nil
		}
		return pw, true, nil
	}
	a, _, _ := newTestApp(t, "")
	a.Users = &user.Manager{
		Runner:              &orderedTeardownRunner{events: &events, present: &present},
		LookupUser:          lookup,
		RemoveManagedMail:   func(user.Passwd) error { events = append(events, "mail"); return nil },
		RemoveManagedHome:   func(user.Passwd) error { events = append(events, "home"); return nil },
		ValidateManagedHome: func(user.Passwd) error { return nil },
	}
	a.LookupUser = lookup
	a.TerminateProcesses = func(int) error { events = append(events, "kill"); return nil }
	a.ClearScheduledJobs = func(string, int) error { events = append(events, "clear"); return nil }
	a.DrainScheduledJobs = func() error { events = append(events, "drain"); return nil }
	cancelCalls := 0
	a.Scheduler = &schedule.Scheduler{
		SystemdDir: t.TempDir(), InstallPath: t.TempDir() + "/linux-temp-admin",
		UnitPrefix: config.AutoRevokeUnitPrefix, Sys: revokeTestScheduleSystem{removeAtCalls: &cancelCalls},
	}
	setTestRegistryRecord(t, a, rec)

	if rc := a.revokeOptionsLocked(revokeOptions{username: rec.User, yes: true, force: true}); rc != 1 {
		t.Fatalf("unattended pending rollback recovery rc = %d, want refusal", rc)
	}
	if !present {
		t.Fatal("unattended recovery deleted a live UID-only account")
	}
	if strings.Contains(strings.Join(events, ","), "userdel") {
		t.Fatalf("unattended recovery reached userdel: %v", events)
	}
	if cancelCalls != 1 {
		t.Fatalf("unattended UID-only recovery cancelled %d auto-delete tasks, want 1", cancelCalls)
	}
	if rc := a.revokeOptionsLocked(revokeOptions{
		username: rec.User, force: true, manualInvocation: true, liveConfirmed: true,
	}); rc != 1 {
		t.Fatalf("non-TTY full-name recovery rc = %d, want refusal", rc)
	}
	if !present || strings.Contains(strings.Join(events, ","), "userdel") {
		t.Fatalf("non-TTY recovery reached userdel: present=%v events=%v", present, events)
	}

	a.StdinIsTTY = func() bool { return true }
	if rc := a.revokeOptionsLocked(revokeOptions{
		username: rec.User, force: true, manualInvocation: true, liveConfirmed: true,
	}); rc != 0 {
		t.Fatalf("interactive pending rollback recovery rc = %d, want success", rc)
	}
	if present {
		t.Fatal("pending account survived deletion-started rollback recovery")
	}
	if found, err := a.Registry.Contains(rec.User); err != nil || found {
		t.Fatalf("pending recovery registry state: found=%v err=%v", found, err)
	}
	if !strings.Contains(strings.Join(events, ","), "userdel") {
		t.Fatalf("pending recovery never reached userdel: %v", events)
	}
}

func TestInteractiveUIDOnlyRecoveryRejectsSameUIDPasswdReplacement(t *testing.T) {
	const (
		name       = "xxvcc-replaced1"
		generation = "0123456789abcdef0123456789abcdef"
	)
	original := user.Passwd{
		Name: name, UID: 1001, GID: 1001,
		GECOS: config.PendingGenerationGECOSPrefix + generation,
		Home:  "/home/" + name, Shell: "/bin/sh",
	}
	replacement := original
	replacement.GECOS = config.ManagedGenerationGECOSPrefix + generation
	replacement.Shell = "/bin/bash"

	a, _, _ := newTestApp(t, "")
	a.StdinIsTTY = func() bool { return true }
	setTestRegistryRecord(t, a, registry.Record{
		User: name, UID: original.UID, DeletionStarted: true, Port: 22,
	})
	lookups := 0
	a.LookupUser = func(string) (user.Passwd, bool, error) {
		lookups++
		if lookups == 1 {
			return original, true, nil
		}
		return replacement, true, nil
	}
	runner := &revokeRunner{}
	a.Users = &user.Manager{Runner: runner}
	a.TerminateProcesses = func(int) error {
		t.Fatal("same-UID replacement reached process termination")
		return nil
	}

	if rc := a.revokeOptionsLocked(revokeOptions{
		username: name, force: true, manualInvocation: true, liveConfirmed: true,
	}); rc != 1 {
		t.Fatalf("same-UID replacement revoke rc = %d, want refusal", rc)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("same-UID replacement reached account helpers: %v", runner.calls)
	}
	if found, err := a.Registry.Contains(name); err != nil || !found {
		t.Fatalf("same-UID replacement lost recovery witness: found=%v err=%v", found, err)
	}
}

func TestCompactPreservesDeletionStartedRecoveryRow(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	rec := registry.Record{
		User: "xxvcc-compact1", UID: 1001, Generation: generation, IdentityBound: true,
		DeletionStarted: true, Port: 22,
	}
	a, _, _ := newTestApp(t, "")
	setTestRegistryRecord(t, a, rec)
	if rc := a.compactLocked(); rc != 0 {
		t.Fatalf("compact rc = %d, want success with retained recovery row", rc)
	}
	stored, found, err := a.Registry.Lookup(rec.User)
	if err != nil || !found || !stored.DeletionStarted {
		t.Fatalf("compact lost deletion recovery row: found=%v record=%+v err=%v", found, stored, err)
	}
}

// TestCompactUsesTheInjectedAccountSnapshotSource pins compact's liveness probe
// to the same passwd source every other identity read in this package uses.
// Reading the host's real /etc/passwd instead made the sweep's verdict depend on
// the machine running it rather than on the snapshot the test supplied.
func TestCompactUsesTheInjectedAccountSnapshotSource(t *testing.T) {
	rec := registry.Record{User: "xxvcc-compact2", UID: 1001, Port: 22}
	a, _, _ := newTestApp(t, "")
	setTestRegistryRecord(t, a, rec)
	// The name is absent from the host's real account database, so a sweep that
	// consults it directly prunes the row. The injected source says it is live.
	queried := false
	a.LookupUser = func(name string) (user.Passwd, bool, error) {
		queried = true
		return user.Passwd{
			Name: name, UID: rec.UID, GID: rec.UID,
			Home: "/home/" + name, Shell: "/bin/sh",
		}, true, nil
	}
	if rc := a.compactLocked(); rc != 0 {
		t.Fatalf("compact rc = %d, want success", rc)
	}
	if !queried {
		t.Fatal("compact never consulted the injected account snapshot source")
	}
	if _, found, err := a.Registry.Lookup(rec.User); err != nil || !found {
		t.Fatalf("compact pruned a row the injected source reported live: found=%v err=%v", found, err)
	}
}

func TestCompactRetainsWholeRegistryWhenAbsentAccountDatabaseIsUnclean(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name      string
		wantError string
		configure func(*user.Manager, string)
	}{
		{
			name:      "pending sequential private group remains",
			wantError: "managed private group",
			configure: func(m *user.Manager, blocked string) {
				m.InspectPrivateGroupState = func(name string, _ int, _ bool) (bool, error) {
					return name == blocked, nil
				}
			},
		},
		{
			name:      "subordinate ID remains",
			wantError: "injected subordinate ID residue",
			configure: func(m *user.Manager, blocked string) {
				m.CheckSubordinateIDsAbsent = func(name string, _ int) error {
					if name == blocked {
						return errors.New("injected subordinate ID residue")
					}
					return nil
				}
			},
		},
		{
			name:      "group database unreadable",
			wantError: "injected group database failure",
			configure: func(m *user.Manager, blocked string) {
				m.InspectPrivateGroupState = func(name string, _ int, _ bool) (bool, error) {
					if name == blocked {
						return false, errors.New("injected group database failure")
					}
					return false, nil
				}
			},
		},
		{
			name:      "account reappears during inspection",
			wantError: "reappeared during account-database inspection",
			configure: func(m *user.Manager, blocked string) {
				lookups := 0
				m.LookupUser = func(name string) (user.Passwd, bool, error) {
					if name != blocked {
						return user.Passwd{}, false, nil
					}
					lookups++
					if lookups == 1 {
						return user.Passwd{}, false, nil
					}
					return user.Passwd{Name: name, UID: 1002, GID: 1002}, true, nil
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clean := registry.Record{User: "xxvcc-compact-clean", UID: 1001, Port: 22}
			blocked := registry.Record{
				User: "xxvcc-compact-blocked", UID: 1002, Generation: generation,
				IdentityBound: true, SequentialID: true, Pending: true, Port: 22,
			}
			a, _, errb := newTestApp(t, "")
			setTestRegistryRecord(t, a, clean)
			reserveTestIdentity(t, a, blocked.UID)
			if err := a.Registry.Record(blocked); err != nil {
				t.Fatal(err)
			}
			a.LookupUser = func(string) (user.Passwd, bool, error) {
				return user.Passwd{}, false, nil
			}
			a.Users = &user.Manager{
				LookupUser: func(string) (user.Passwd, bool, error) {
					return user.Passwd{}, false, nil
				},
				NameInUse: func(string) (bool, error) { return false, nil },
				InspectPrivateGroupState: func(string, int, bool) (bool, error) {
					return false, nil
				},
				InspectSameNameGroupState: func(string) (bool, error) { return false, nil },
				CheckSubordinateIDsAbsent: func(string, int) error { return nil },
			}
			tc.configure(a.Users, blocked.User)

			if rc := a.compactLocked(); rc != 1 {
				t.Fatalf("compact rc = %d, want failure", rc)
			}
			for _, rec := range []registry.Record{clean, blocked} {
				if _, found, err := a.Registry.Lookup(rec.User); err != nil || !found {
					t.Fatalf("compact partially pruned registry after verification failure: user=%s found=%v err=%v", rec.User, found, err)
				}
			}
			if !strings.Contains(errb.String(), tc.wantError) {
				t.Fatalf("compact error = %q, want %q", errb.String(), tc.wantError)
			}
		})
	}
}

type compactWithoutAt struct{ revokeTestScheduleSystem }

func (compactWithoutAt) HasAt() bool { return false }

func TestCompactPreservesUnverifiedRecordedSchedule(t *testing.T) {
	const name = "xxvcc-compact1"
	for _, tc := range []struct {
		unit string
		want string
	}{
		{config.AutoRevokeUnitPrefix + name, "systemctl is unavailable"},
		{"at:42", "at backend is unavailable"},
		{"unknown-schedule", "unsupported recorded"},
	} {
		t.Run(tc.unit, func(t *testing.T) {
			a, _, errb := newTestApp(t, "")
			rec := registry.Record{User: name, UID: 1001, Port: 22, AutoRevoke: true, AutoUnit: tc.unit}
			setTestRegistryRecord(t, a, rec)
			a.LookupUser = func(string) (user.Passwd, bool, error) { return user.Passwd{}, false, nil }
			a.Users = &user.Manager{
				LookupUser:                a.LookupUser,
				NameInUse:                 func(string) (bool, error) { return false, nil },
				InspectSameNameGroupState: func(string) (bool, error) { return false, nil },
				CheckSubordinateIDsAbsent: func(string, int) error { return nil },
			}
			a.Scheduler = &schedule.Scheduler{
				SystemdDir: t.TempDir(), InstallPath: a.InstallPath, UnitPrefix: config.AutoRevokeUnitPrefix,
				Sys: compactWithoutAt{},
			}
			if rc := a.compactLocked(); rc == 0 || !strings.Contains(errb.String(), tc.want) {
				t.Errorf("unverified schedule: rc=%d, diagnostics=%q", rc, errb)
			}
			if row, found, err := a.Registry.Lookup(name); err != nil || !found || row.AutoUnit != tc.unit {
				t.Fatalf("lost schedule evidence: found=%v unit=%q err=%v", found, row.AutoUnit, err)
			}
			if tc.unit == "unknown-schedule" {
				return
			}
			a.Scheduler.Sys = revokeTestScheduleSystem{hasSystemctl: true}
			if rc := a.compactLocked(); rc != 0 {
				t.Fatalf("retry failed after restoring scheduler: %q", errb)
			}
			if _, found, err := a.Registry.Lookup(name); err != nil || found {
				t.Fatalf("retry retained verified row: found=%v err=%v", found, err)
			}
		})
	}
}

func TestCompactRemovesCleanAbsentAccountDatabaseRow(t *testing.T) {
	rec := registry.Record{User: "xxvcc-compact-clean2", UID: 1001, Port: 22}
	a, _, _ := newTestApp(t, "")
	setTestRegistryRecord(t, a, rec)
	a.LookupUser = func(string) (user.Passwd, bool, error) {
		return user.Passwd{}, false, nil
	}
	groupChecks := 0
	subIDChecks := 0
	a.Users = &user.Manager{
		LookupUser: func(string) (user.Passwd, bool, error) {
			return user.Passwd{}, false, nil
		},
		NameInUse: func(string) (bool, error) { return false, nil },
		InspectSameNameGroupState: func(name string) (bool, error) {
			groupChecks++
			if name != rec.User {
				t.Fatalf("same-name group inspection = %q, want %q", name, rec.User)
			}
			return false, nil
		},
		CheckSubordinateIDsAbsent: func(name string, _ int) error {
			subIDChecks++
			if name != rec.User {
				t.Fatalf("subordinate-ID inspection = %q, want %q", name, rec.User)
			}
			return nil
		},
	}

	if rc := a.compactLocked(); rc != 0 {
		t.Fatalf("compact rc = %d, want success", rc)
	}
	if _, found, err := a.Registry.Lookup(rec.User); err != nil || found {
		t.Fatalf("compact retained a clean absent row: found=%v err=%v", found, err)
	}
	if groupChecks != 1 || subIDChecks != 1 {
		t.Fatalf("account database checks = group:%d subid:%d, want 1 each", groupChecks, subIDChecks)
	}
}

func TestAutoRevokeRetentionSeparatesRetryableAndManualRecovery(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	boundPW := user.Passwd{
		Name: "xxvcc-timer1", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-timer1", Shell: "/bin/sh",
	}
	legacyPW := boundPW
	legacyPW.GECOS = config.ManagedGECOS
	for _, tc := range []struct {
		name   string
		rec    registry.Record
		pw     user.Passwd
		exists bool
		want   bool
	}{
		{
			// A live legacy row is not a deletion recovery: its task is what strips
			// this tool's sudo and sshd grants at expiry, and accountIsOursAndLive
			// deliberately preserves those grants. Cancelling the task while keeping
			// the grant would make a time-limited sudo grant permanent.
			name: "live legacy identity keeps the grant-stripping timer",
			rec: registry.Record{
				User: boundPW.Name, UID: boundPW.UID, AutoRevoke: true,
				AutoUnit: "linux-temp-admin-revoke-xxvcc-timer1", Port: 22,
			},
			pw: legacyPW, exists: true, want: true,
		},
		{
			// A UID-mismatched legacy row cannot prove the account is still ours, so
			// accountIsOursAndLive sweeps its grants; the task must go with them.
			name: "uid-mismatched legacy identity cancels unattended timer",
			rec: registry.Record{
				User: boundPW.Name, UID: boundPW.UID + 1, AutoRevoke: true,
				AutoUnit: "linux-temp-admin-revoke-xxvcc-timer1", Port: 22,
			},
			pw: legacyPW, exists: true, want: false,
		},
		{
			name: "absent UID-only witness keeps retry timer",
			rec:  registry.Record{User: boundPW.Name, UID: boundPW.UID, DeletionStarted: true, Port: 22},
			want: true,
		},
		{
			name: "live UID-only witness cancels unattended timer",
			rec:  registry.Record{User: boundPW.Name, UID: boundPW.UID, DeletionStarted: true, Port: 22},
			pw:   boundPW, exists: true, want: false,
		},
		{
			name: "live exact bound witness keeps retry timer",
			rec: registry.Record{
				User: boundPW.Name, UID: boundPW.UID, Generation: generation,
				IdentityBound: true, DeletionStarted: true, Port: 22,
			},
			pw: boundPW, exists: true, want: true,
		},
		{
			name: "live sequential GID mismatch cancels unattended timer",
			rec: registry.Record{
				User: boundPW.Name, UID: boundPW.UID, Generation: generation,
				IdentityBound: true, SequentialID: true, DeletionStarted: true, Port: 22,
			},
			pw: func() user.Passwd {
				pw := boundPW
				pw.GID++
				return pw
			}(),
			exists: true, want: false,
		},
		{
			name: "live mismatched bound witness cancels unattended timer",
			rec: registry.Record{
				User: boundPW.Name, UID: boundPW.UID, Generation: generation,
				IdentityBound: true, DeletionStarted: true, Port: 22,
			},
			pw: func() user.Passwd {
				pw := boundPW
				pw.GECOS = config.ManagedGenerationGECOSPrefix + "fedcba9876543210fedcba9876543210"
				return pw
			}(),
			exists: true, want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _ := newTestApp(t, "")
			setTestRegistryRecord(t, a, tc.rec)
			a.LookupUser = func(string) (user.Passwd, bool, error) { return tc.pw, tc.exists, nil }
			got, err := a.accountNeedsAutoRevoke(tc.rec.User)
			if err != nil || got != tc.want {
				t.Fatalf("accountNeedsAutoRevoke = %v, err=%v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestFinalScheduledAccountCheckClearsWorkQueuedBeforeTerminationCompletes(t *testing.T) {
	pw := user.Passwd{Name: "xxvcc-a1", UID: 1001, GID: 1001, Home: "/home/xxvcc-a1", Shell: "/bin/sh"}
	queued := false
	a := &App{
		SystemProbes: SystemProbes{LookupUser: func(string) (user.Passwd, bool, error) { return pw, true, nil }},
		HostOperations: HostOperations{
			TerminateProcesses: func(int) error {
				queued = true
				return nil
			},
			ClearScheduledJobs: func(string, int) error {
				if !queued {
					t.Fatal("scheduled-job inventory ran before process termination completed")
				}
				queued = false
				return nil
			},
		},
	}

	if err := a.finalScheduledAccountCheckWith(pw.Name, pw, a.revokeAccountStillMatches); err != nil {
		t.Fatal(err)
	}
	if queued {
		t.Fatal("work queued by a dying process survived the final inventory")
	}
}

// TestQuarantineRegateBindsToTheCapturedIdentity covers honorExistingQuarantine,
// which had no coverage at all. Removing the two grants by name is safe against
// any target because those files are this tool's own, but DisableLogin mutates
// the account, so the phase must confirm it is still acting on the identity the
// transaction captured — the same check beginIdentityQuarantine makes after its
// own DisableLogin.
func TestQuarantineRegateBindsToTheCapturedIdentity(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	captured := user.Passwd{
		Name: "xxvcc-quar1", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-quar1", Shell: "/bin/sh",
	}
	replaced := captured
	replaced.UID = captured.UID + 1
	replaced.GID = captured.GID + 1

	for _, tc := range []struct {
		name    string
		current user.Passwd
		exists  bool
		wantRC  int
	}{
		{name: "same identity holds the quarantine", current: captured, exists: true, wantRC: 0},
		{name: "replaced identity refuses", current: replaced, exists: true, wantRC: 1},
		{name: "vanished account refuses", exists: false, wantRC: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, errb := newTestApp(t, "")
			runner := &revokeRunner{}
			a.Users = &user.Manager{Runner: runner}
			a.LookupUser = func(string) (user.Passwd, bool, error) { return tc.current, tc.exists, nil }
			deadline := a.Now().Add(24 * time.Hour).UTC()
			tx := &revokeTransaction{
				app: a, username: captured.Name, registered: true, pw: captured,
				rec: registry.Record{
					User: captured.Name, UID: captured.UID, Generation: generation,
					IdentityBound: true, DeletionStarted: true, Port: 22,
					QuarantineUntil: deadline.Format(time.RFC3339),
					QuarantineUnit:  config.QuarantineUnitPrefix + captured.Name,
				},
			}
			res := tx.honorExistingQuarantine()
			if !res.done || res.status != tc.wantRC {
				t.Fatalf("honorExistingQuarantine = done:%v status:%d, want done:true status:%d\nstderr:\n%s",
					res.done, res.status, tc.wantRC, errb.String())
			}
			if (len(runner.calls) > 0) != (tc.wantRC == 0) {
				t.Fatalf("login mutation calls = %v, expected only for the captured identity", runner.calls)
			}
			if tc.wantRC == 1 && !strings.Contains(errb.String(), "identity changed") {
				t.Fatalf("refusal did not name the identity change:\n%s", errb.String())
			}
		})
	}
}

// systemctlSched reports a systemd host so beginIdentityQuarantine gets past its
// availability gate; everything else comes from the existing fake.
type systemctlSched struct{ failingScheduleSystem }

func (systemctlSched) HasSystemctl() bool { return true }

// TestQuarantineHandoffDoesNotClaimADisabledAccount pins the distinction the
// operator message depends on. beginIdentityQuarantine disables the login as its
// very first step, so that failure reaches the same branch that otherwise
// reports "the account is disabled and retained" — the one claim this path must
// never make while the door may still be open.
func TestQuarantineHandoffDoesNotClaimADisabledAccount(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-quar2", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-quar2", Shell: "/bin/sh",
	}
	a, _, _ := newTestApp(t, "")
	a.Users = &user.Manager{Runner: &revokeRunner{failOn: "chage"}}
	a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
	a.EnsureScheduledCommand = func() error { return nil }
	a.Scheduler = &schedule.Scheduler{Sys: systemctlSched{}}

	started, err := a.beginIdentityQuarantine(registry.Record{
		User: pw.Name, UID: pw.UID, Generation: generation, IdentityBound: true, Port: 22,
	}, pw)
	if started {
		t.Fatal("quarantine reported started while the login disable failed")
	}
	if !errors.Is(err, errQuarantineLoginStillOpen) {
		t.Fatalf("beginIdentityQuarantine error = %v, want it to mark the login as still open", err)
	}
}

// TestDeleteAndFinalizeRefusesACorruptQuarantineDeadline pins the parse error
// that used to be discarded. The zero time it left behind is before every real
// clock reading, so an unparseable deadline silently selected the quarantined
// teardown — the one that skips the synchronous drain.
func TestDeleteAndFinalizeRefusesACorruptQuarantineDeadline(t *testing.T) {
	a, _, errb := newTestApp(t, "")
	a.Users = &user.Manager{Runner: &revokeRunner{}}
	pw := user.Passwd{Name: "xxvcc-quar3", UID: 1001, GID: 1001, Home: "/home/xxvcc-quar3", Shell: "/bin/sh"}
	a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
	tx := &revokeTransaction{
		app: a, username: pw.Name, registered: true, pw: pw,
		// The parse is on the synchronous-finalization branch; the asynchronous one
		// selects the quarantined teardown without reading the deadline at all.
		opts: revokeOptions{synchronousFinalization: true},
		rec: registry.Record{
			User: pw.Name, UID: pw.UID, Port: 22, DeletionStarted: true, IdentityBound: true,
			Generation: "0123456789abcdef0123456789abcdef", QuarantineUntil: "not-a-timestamp",
		},
	}
	res := tx.deleteAndFinalize()
	if !res.done || res.status != 1 {
		t.Fatalf("deleteAndFinalize = done:%v status:%d, want a refusal\nstderr:\n%s", res.done, res.status, errb.String())
	}
	if !strings.Contains(errb.String(), "corrupt") {
		t.Fatalf("refusal did not name the corrupt deadline:\n%s", errb.String())
	}
}

func TestInterruptedPromotionRequiresExactFifthFieldAndReservedPair(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	base := registry.Record{User: "lta-promote", UID: 1001, Port: 22, SequentialID: true, Pending: true, IdentityBound: true, Generation: generation}
	managed, err := user.ManagedGECOSForGeneration(generation)
	if err != nil {
		t.Fatal(err)
	}
	pw := user.Passwd{Name: base.User, UID: base.UID, GID: base.UID, Home: "/home/" + base.User, Shell: "/bin/sh", GECOS: managed}
	if !interruptedPromotionMatches(base, pw) || deletionRecordMatchesPasswd(base, pw) || pendingCreationRecordMatchesPasswd(base, pw) {
		t.Fatal("interrupted promotion escaped the dedicated recovery gate")
	}
	a, _, _ := newTestApp(t, "")
	a.LookupUser = func(string) (user.Passwd, bool, error) {
		changed := pw
		changed.GECOS = "changed" + managed
		return changed, true, nil
	}
	tx := revokeTransaction{app: a, username: base.User, rec: base, pw: pw, registered: true, pendingRecovery: true}
	if res := tx.revalidateAndPrepareDeletion(); !res.done || res.status == 0 || tx.pw != pw {
		t.Fatal("accepted a changed passwd snapshot during interrupted promotion recovery")
	}
	for _, change := range []func(*registry.Record, *user.Passwd){
		func(r *registry.Record, _ *user.Passwd) { r.Pending = false },
		func(r *registry.Record, _ *user.Passwd) { r.SequentialID = false },
		func(r *registry.Record, _ *user.Passwd) { r.IdentityBound = false },
		func(r *registry.Record, _ *user.Passwd) { r.UID = 0 },
		func(r *registry.Record, _ *user.Passwd) { r.DeletionStarted = true },
		func(r *registry.Record, _ *user.Passwd) { r.AutoUnit = "at:4" },
		func(_ *registry.Record, p *user.Passwd) { p.GID++ },
		func(_ *registry.Record, p *user.Passwd) { p.UID++ },
		func(_ *registry.Record, p *user.Passwd) { p.Home = "/srv/unverified" },
		func(_ *registry.Record, p *user.Passwd) { p.Shell = "" },
		func(_ *registry.Record, p *user.Passwd) { p.GECOS = "name" + managed },
		func(_ *registry.Record, p *user.Passwd) { p.GECOS = config.ManagedGenerationGECOSPrefix + generation },
		func(_ *registry.Record, p *user.Passwd) { p.GECOS = ",,,,lta-m=" + strings.Repeat("f", 32) },
	} {
		r, p := base, pw
		change(&r, &p)
		if interruptedPromotionMatches(r, p) {
			t.Fatalf("unsafe promotion: %+v %+v", r, p)
		}
	}
}

func TestInterruptedPromotionRollbackAndRestart(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	r := registry.Record{User: "lta-promote", UID: 1001, Port: 22, SequentialID: true, Pending: true, IdentityBound: true, Generation: generation}
	managed, err := user.ManagedGECOSForGeneration(generation)
	if err != nil {
		t.Fatal(err)
	}
	pw := user.Passwd{Name: r.User, UID: r.UID, GID: r.UID, Home: "/home/" + r.User, Shell: "/bin/sh", GECOS: managed}
	for _, tc := range []string{"usermod reported failure", "registry commit failed", "restart interactive", "no private group", "unattended job", "marker still pending"} {
		t.Run(tc, func(t *testing.T) {
			current := pw
			pending := pw
			pending.GECOS = ",,,," + config.PendingGenerationGECOSWitnessPrefix + r.Generation
			if tc == "marker still pending" {
				current = pending
			}
			a, _, errb := newTestApp(t, "")
			setTestRegistryRecord(t, a, r)
			fresh := &registry.Store{Dir: a.Registry.Dir, File: a.Registry.File, Lock: a.Registry.Lock}
			if err := fresh.Init(); err != nil {
				t.Fatal(err)
			}
			a.Registry = fresh
			ordered, events, present := newOrderedTeardownApp(t, current, 0, nil)
			a.Users = ordered.Users
			a.LookupUser = ordered.LookupUser
			a.HostOperations = ordered.HostOperations
			a.Scheduler = &schedule.Scheduler{SystemdDir: t.TempDir(), InstallPath: a.InstallPath, UnitPrefix: config.AutoRevokeUnitPrefix, Sys: revokeTestScheduleSystem{}}
			a.Users.InspectPrivateGroupState = func(name string, gid int, live bool) (bool, error) {
				if name != r.User || gid != r.UID {
					t.Fatalf("wrong private group %q:%d", name, gid)
				}
				return live && tc != "no private group", nil
			}
			a.Users.Runner.(*orderedTeardownRunner).beforeUserdel = func() {
				got, ok, err := a.Registry.Lookup(r.User)
				if err != nil || !ok || !got.DeletionStarted || got.Pending || got.UID != r.UID || !got.SequentialID {
					t.Fatalf("missing recovery witness: %+v, %v", got, err)
				}
				if tc != "marker still pending" && (!got.IdentityBound || got.Generation != generation) {
					t.Fatal("managed generation was lost during rollback")
				}
			}
			switch tc {
			case "usermod reported failure", "marker still pending":
				if err := a.rollbackInviteAccount(r.User, r, pending, true, false); err != nil {
					t.Fatal(err)
				}
			case "registry commit failed":
				if err := a.rollbackInviteAccount(r.User, r, current, true, false); err != nil {
					t.Fatal(err)
				}
			default:
				opts := revokeOptions{username: r.User, manualInvocation: true, force: true, liveConfirmed: true, confirmedIdentity: &revokeIdentitySnapshot{registered: true, record: r, passwd: current}}
				a.StdinIsTTY = func() bool { return true }
				if tc == "unattended job" {
					opts = revokeOptions{username: r.User, yes: true, generation: r.Generation, expectedUID: r.UID}
				}
				rc := a.revokeOptionsLocked(opts)
				if tc != "restart interactive" {
					if rc == 0 || !*present || len(*events) > 0 {
						t.Fatalf("unsafe recovery: rc=%d events=%v", rc, *events)
					}
					return
				}
				if rc != 0 {
					t.Fatalf("interactive restart rc=%d: %s", rc, errb.String())
				}
			}
			if *present {
				t.Fatalf("rollback left the original account: %v", *events)
			}
		})
	}
}

func TestQuarantineChecksIdentityAfterCommandVerificationAndDisable(t *testing.T) {
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			pw := user.Passwd{Name: "lta-quarantine", UID: 1001, GID: 1001, Home: "/home/lta-quarantine", Shell: "/bin/sh"}
			r := registry.Record{User: pw.Name, UID: pw.UID, Port: 22, IdentityBound: true, Generation: strings.Repeat("a", 32)}
			a, _, _ := newTestApp(t, "")
			runner := &revokeRunner{}
			a.Users = &user.Manager{Runner: runner}
			a.Scheduler = &schedule.Scheduler{Sys: systemctlSched{}}
			verified := false
			a.EnsureScheduledCommand = func() error { verified = true; return nil }
			a.LookupUser = func(string) (user.Passwd, bool, error) {
				if !verified {
					t.Fatal("precheck happened before command verification")
				}
				cur := pw
				if phase == "before" || len(runner.calls) > 0 {
					cur.UID++
				}
				return cur, true, nil
			}
			started, err := a.beginIdentityQuarantine(r, pw)
			if started || !errors.Is(err, errQuarantineLoginStillOpen) || (len(runner.calls) == 0) != (phase == "before") {
				t.Fatalf("started=%v err=%v calls=%v", started, err, runner.calls)
			}
		})
	}
}

func TestQuarantineStatusSeparatesRequestFromCurrentArtifacts(t *testing.T) {
	a, out, _ := newTestApp(t, "")
	const name = "lta-quarantine"
	r := registry.Record{User: name, UID: 1001, Port: 22, Generation: strings.Repeat("a", 32), IdentityBound: true, Sudo: true, AutoRevoke: true, AutoUnit: config.AutoRevokeUnitPrefix + name, Expires: "2099-07-08 12:00:00 UTC", DeletionStarted: true, QuarantineUnit: config.QuarantineUnitPrefix + name, QuarantineUntil: "2099-07-08T12:03:00Z"}
	setTestRegistryRecord(t, a, r)
	a.Sudoers = &sudoers.Manager{Dir: t.TempDir()}
	a.SSHD = &sshdconf.Manager{Dir: t.TempDir()}
	if err := os.WriteFile(a.SSHD.FilePath(name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a.Scheduler = &schedule.Scheduler{SystemdDir: t.TempDir(), UnitPrefix: config.AutoRevokeUnitPrefix, Sys: revokeTestScheduleSystem{}}
	a.LookupUser = func(string) (user.Passwd, bool, error) {
		return user.Passwd{Name: name, UID: 1001, GID: 1001, GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + r.Generation, Home: "/home/" + name, Shell: "/bin/sh"}, true, nil
	}
	if a.status([]string{"--user", name}) != 0 {
		t.Fatal(out.String())
	}
	for _, want := range []string{"identity=quarantined", "recorded-sudo=yes recorded-auto-delete=yes", "sudo-drop-in=absent sshd-drop-in=present", "expiry-task=missing-or-invalid finalizer-task=missing-or-invalid"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %q", want, out.String())
		}
	}
	for _, width := range []int{0, 40} {
		a.TerminalWidth = func() int { return width }
		view := strings.ToLower(a.usersView([]registry.Record{r}, false))
		if !strings.Contains(view, "recorded") || strings.Contains(view, "access revoked") {
			t.Fatalf("ambiguous registration: %q", view)
		}
	}
}
