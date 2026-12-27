package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/audit"
	"github.com/xxvcc/linux-temp-admin/internal/config"
	"github.com/xxvcc/linux-temp-admin/internal/fsutil"
	"github.com/xxvcc/linux-temp-admin/internal/lifecycle"
	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/selfmanage"
	"github.com/xxvcc/linux-temp-admin/internal/sudoers"
	"github.com/xxvcc/linux-temp-admin/internal/user"
)

func TestUninstallMarkerOnlyPermanentAccountBlocksWithoutDeleteAuthority(t *testing.T) {
	const (
		name       = "lta-marker-only"
		generation = "0123456789abcdef0123456789abcdef"
	)
	a, out, errb := newTestApp(t, "")
	root := t.TempDir()
	a.StateDir = filepath.Join(root, "state")
	a.AuditLogDir = filepath.Join(root, "audit")
	registryDir := filepath.Join(a.StateDir, "v2")
	if err := os.MkdirAll(registryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	a.Registry = &registry.Store{
		Dir:  registryDir,
		File: filepath.Join(registryDir, "registry.tsv"),
		Lock: filepath.Join(registryDir, "registry.lock"),
	}
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	a.InstallPath = filepath.Join(binDir, "linux-temp-admin")
	if err := os.WriteFile(a.InstallPath, []byte("unchanged"), 0o755); err != nil {
		t.Fatal(err)
	}

	pw := user.Passwd{
		Name: name, UID: 2001, GID: 2001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/" + name, Shell: "/bin/sh",
	}
	a.ListMarkerAccounts = func() ([]string, error) { return []string{name}, nil }
	a.LookupUser = func(got string) (user.Passwd, bool, error) {
		if got != name {
			t.Fatalf("passwd lookup = %q, want %q", got, name)
		}
		return pw, true, nil
	}

	result := a.uninstallResult([]string{"--yes", "--remove-users", "--force"})
	if result.status != 1 || result.applied {
		t.Fatalf("uninstall result = %+v, want an unapplied marker-only refusal", result)
	}
	if _, err := os.Stat(a.InstallPath); err != nil {
		t.Fatalf("installed command changed despite the block-only witness: %v", err)
	}
	if _, err := os.Stat(a.StateDir); err != nil {
		t.Fatalf("state changed despite the block-only witness: %v", err)
	}
	if found, err := a.Registry.Contains(name); err != nil || found {
		t.Fatalf("fixture unexpectedly gained deletion authority: found=%v err=%v", found, err)
	}
	if got := out.String(); !strings.Contains(got, string(witnessMarker)) {
		t.Fatalf("teardown plan did not identify the block-only marker: %q", got)
	}
	if got := errb.String(); !strings.Contains(got, "without a current generation-bound identity record") {
		t.Fatalf("refusal did not explain the missing strong identity: %q", got)
	}
}

func TestUninstallRefusesLiveUIDOnlyRecoveryBeforeAnyMutation(t *testing.T) {
	requireRootRegistryFixture(t)
	const name = "xxvcc-live-recovery"
	a, _, errb := newTestApp(t, "")
	root := t.TempDir()
	a.StateDir = filepath.Join(root, "state")
	a.AuditLogDir = filepath.Join(root, "audit")
	if err := os.MkdirAll(a.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	a.Registry = &registry.Store{
		Dir:  filepath.Join(a.StateDir, "v2"),
		File: filepath.Join(a.StateDir, "v2", "registry.tsv"),
		Lock: filepath.Join(a.StateDir, "v2", "registry.lock"),
	}
	if err := a.Registry.Init(); err != nil {
		t.Fatal(err)
	}
	if err := a.Registry.BeginDeletion(name, 2001, ""); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	a.InstallPath = filepath.Join(binDir, "linux-temp-admin")
	if err := os.WriteFile(a.InstallPath, []byte("unchanged"), 0o755); err != nil {
		t.Fatal(err)
	}
	pw := user.Passwd{
		Name: name, UID: 2001, GID: 2001,
		GECOS: config.ManagedGenerationGECOSPrefix + "0123456789abcdef0123456789abcdef",
		Home:  "/home/" + name, Shell: "/bin/sh",
	}
	a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }

	result := a.uninstallResult([]string{"--yes", "--remove-users", "--force"})
	if result.status != 1 || result.applied {
		t.Fatalf("uninstall result = %+v, want pre-mutation recovery refusal", result)
	}
	if _, err := os.Stat(a.InstallPath); err != nil {
		t.Fatalf("installed command changed despite UID-only recovery: %v", err)
	}
	if _, err := os.Stat(a.StateDir); err != nil {
		t.Fatalf("state changed despite UID-only recovery: %v", err)
	}
	if rec, found, err := a.Registry.Lookup(name); err != nil || !found || !rec.DeletionStarted {
		t.Fatalf("UID-only witness changed: found=%v rec=%+v err=%v", found, rec, err)
	}
	if got := errb.String(); !strings.Contains(got, "not bound to its current generation") {
		t.Fatalf("recovery refusal was not explained: %q", got)
	}
}

func TestAuthorizeUninstallRejectsLaterUnverifiedAccountBeforeTeardown(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	validName := "lta-a-valid"
	blockedName := "lta-z-marker-only"
	validRecord := registry.Record{
		User: validName, UID: 2001, Generation: generation, IdentityBound: true, Port: 22,
	}
	validPasswd := user.Passwd{
		Name: validName, UID: 2001, GID: 2001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/" + validName, Shell: "/bin/sh",
	}
	blockedPasswd := user.Passwd{
		Name: blockedName, UID: 2002, GID: 2002,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/" + blockedName, Shell: "/bin/sh",
	}
	plan := teardownPlan{accounts: []teardownAccount{
		{
			name: validName, exists: true, witnesses: []witness{witnessRegistry},
			registryFound: true, registryRecord: validRecord, passwd: validPasswd,
		},
		{
			name: blockedName, exists: true, witnesses: []witness{witnessMarker},
			passwd: blockedPasswd,
		},
	}}

	a, _, errb := newTestApp(t, "")
	if a.authorizeUninstall(plan, uninstallOptions{yes: true, removeUsers: true}) {
		t.Fatal("mixed uninstall was authorized even though a later live account lacks deletion authority")
	}
	if got := errb.String(); !strings.Contains(got, blockedName) ||
		!strings.Contains(got, "before deleting any account") {
		t.Fatalf("whole-plan refusal did not identify the later blocker: %q", got)
	}

	// A matching marker and UID with an empty shell cannot pass the
	// deletion transition. Reject the plan before removing the first user.
	last := &plan.accounts[1]
	last.witnesses = []witness{witnessRegistry}
	last.registryFound = true
	last.registryRecord = registry.Record{User: blockedName, UID: blockedPasswd.UID, Generation: generation, IdentityBound: true, Port: 22}
	last.passwd.Shell = ""
	if a.authorizeUninstall(plan, uninstallOptions{yes: true, removeUsers: true}) {
		t.Fatal("mixed uninstall was authorized with an incomplete deletion identity")
	}
}

// foreignMarkerPlan builds the one shape --ignore-foreign-markers excuses: a
// live account named ONLY by a passwd GECOS marker. Any local user can produce it
// with `chfn -f 'linux-temp-admin temporary admin'` on their own account.
func foreignMarkerPlan(name string, extra ...witness) teardownPlan {
	return teardownPlan{accounts: []teardownAccount{{
		name:      name,
		exists:    true,
		witnesses: append([]witness{witnessMarker}, extra...),
		passwd: user.Passwd{
			Name: name, UID: 4242, GID: 4242, GECOS: config.ManagedGECOS,
			Home: "/home/" + name, Shell: "/bin/sh",
		},
	}}}
}

func TestAuthorizeUninstallRefusesForeignMarkerAndNamesTheRemedy(t *testing.T) {
	const name = "someone-else"
	a, _, errb := newTestApp(t, "")
	if a.authorizeUninstall(foreignMarkerPlan(name), uninstallOptions{yes: true, removeUsers: true}) {
		t.Fatal("a marker-only account was silently ignored without the explicit opt-in")
	}
	got := errb.String()
	for _, want := range []string{name, "usermod -c ''", "--ignore-foreign-markers", "chfn"} {
		if !strings.Contains(got, want) {
			t.Fatalf("refusal did not mention %q: %q", want, got)
		}
	}
}

func TestAuthorizeUninstallIgnoresForeignMarkerOnExplicitOptIn(t *testing.T) {
	const name = "someone-else"
	a, _, errb := newTestApp(t, "")
	// removeUsers is deliberately absent: nothing is going to be deleted, so
	// demanding the flag that authorizes deletion would name a lie.
	if !a.authorizeUninstall(foreignMarkerPlan(name), uninstallOptions{yes: true, ignoreForeignMarkers: true}) {
		t.Fatalf("explicit opt-in did not clear a marker-only block: %q", errb.String())
	}
	if got := errb.String(); !strings.Contains(got, name) || !strings.Contains(got, "--ignore-foreign-markers") {
		t.Fatalf("ignored accounts were not named back to the operator: %q", got)
	}
}

func TestAuthorizeUninstallStillBlocksMarkerAccountCarryingAnArtifact(t *testing.T) {
	const name = "someone-else"
	for _, extra := range []witness{witnessSudoers, witnessSSHD, witnessUnit} {
		t.Run(string(extra), func(t *testing.T) {
			a, _, errb := newTestApp(t, "")
			plan := foreignMarkerPlan(name, extra)
			if a.authorizeUninstall(plan, uninstallOptions{yes: true, removeUsers: true, ignoreForeignMarkers: true}) {
				t.Fatalf("the opt-in excused an account that still carries %s", extra)
			}
			if got := errb.String(); !strings.Contains(got, name) {
				t.Fatalf("refusal did not identify the account: %q", got)
			}
		})
	}
}

func TestAuthorizeUninstallStillBlocksRegisteredMarkerAccount(t *testing.T) {
	const name = "lta-registered"
	a, _, _ := newTestApp(t, "")
	plan := foreignMarkerPlan(name)
	// A registry row is exactly the evidence that says this account may be ours.
	plan.accounts[0].registryFound = true
	plan.accounts[0].registryRecord = registry.Record{User: name, UID: 4242, Port: 22}
	if a.authorizeUninstall(plan, uninstallOptions{yes: true, removeUsers: true, ignoreForeignMarkers: true}) {
		t.Fatal("the opt-in excused an account that has a registry row")
	}
}

func TestUninstallIgnoreForeignMarkersCompletesTeardown(t *testing.T) {
	const name = "someone-else"
	a, _, errb := newTestApp(t, "")
	root := t.TempDir()
	a.StateDir = filepath.Join(root, "state")
	a.AuditLogDir = filepath.Join(root, "audit")
	registryDir := filepath.Join(a.StateDir, "v2")
	if err := os.MkdirAll(registryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	a.Registry = &registry.Store{
		Dir:  registryDir,
		File: filepath.Join(registryDir, "registry.tsv"),
		Lock: filepath.Join(registryDir, "registry.lock"),
	}
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	a.InstallPath = filepath.Join(binDir, "linux-temp-admin")
	if err := os.WriteFile(a.InstallPath, []byte("installed"), 0o755); err != nil {
		t.Fatal(err)
	}
	a.Selfmanage = selfmanage.New(a.InstallPath, 0)

	pw := user.Passwd{
		Name: name, UID: 4242, GID: 4242, GECOS: config.ManagedGECOS,
		Home: "/home/" + name, Shell: "/bin/sh",
	}
	a.ListMarkerAccounts = func() ([]string, error) { return []string{name}, nil }
	a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
	// Users is nil on purpose: reaching any account mutation would panic, which is
	// the assertion that the ignored account is never revoked or deleted.

	result := a.uninstallResult([]string{"--yes", "--force", "--ignore-foreign-markers"})
	if result.status != 0 || !result.applied {
		t.Fatalf("uninstall result = %+v, want a completed teardown; stderr=%q", result, errb.String())
	}
	if _, err := os.Lstat(a.InstallPath); !os.IsNotExist(err) {
		t.Fatalf("installed command survived the teardown: %v", err)
	}
	if _, err := os.Lstat(a.StateDir); !os.IsNotExist(err) {
		t.Fatalf("state directory survived the teardown: %v", err)
	}
}

func TestUninstallRefusesWhenMarkerInventoryCannotBeRead(t *testing.T) {
	a, _, errb := newTestApp(t, "")
	a.StateDir = t.TempDir()
	a.ListMarkerAccounts = func() ([]string, error) {
		return nil, os.ErrPermission
	}
	plan := a.teardownPlan(false, false)
	if plan.inventoryErr == nil {
		t.Fatal("marker scan failure was not included in the fail-closed inventory error")
	}
	if a.authorizeUninstall(plan, uninstallOptions{yes: true, removeUsers: true}) {
		t.Fatal("uninstall was authorized with an unreadable marker inventory")
	}
	if got := errb.String(); !strings.Contains(got, "scanning account lifecycle markers failed") {
		t.Fatalf("marker inventory refusal was not explained: %q", got)
	}
}

func TestSameTeardownPlanBindsRegistryAndPasswdIdentity(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	base := teardownPlan{accounts: []teardownAccount{{
		name: "xxvcc-plan1", exists: true, witnesses: []witness{witnessRegistry},
		registryFound: true,
		registryRecord: registry.Record{
			User: "xxvcc-plan1", UID: 1001, Generation: generation,
			IdentityBound: true, Port: 22,
		},
		passwd: user.Passwd{
			Name: "xxvcc-plan1", UID: 1001, GID: 1001,
			GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + generation,
			Home:  "/home/xxvcc-plan1", Shell: "/bin/sh",
		},
	}}}
	if !sameTeardownPlan(base, base) {
		t.Fatal("an unchanged teardown identity did not compare equal")
	}

	for _, tc := range []struct {
		name   string
		mutate func(*teardownAccount)
	}{
		{
			name: "registry generation changed",
			mutate: func(acc *teardownAccount) {
				acc.registryRecord.Generation = "fedcba9876543210fedcba9876543210"
			},
		},
		{
			name: "passwd UID changed",
			mutate: func(acc *teardownAccount) {
				acc.passwd.UID = 2002
			},
		},
		{
			name: "registry disappeared",
			mutate: func(acc *teardownAccount) {
				acc.registryFound = false
				acc.registryRecord = registry.Record{}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := base
			changed.accounts = append([]teardownAccount(nil), base.accounts...)
			tc.mutate(&changed.accounts[0])
			if sameTeardownPlan(base, changed) {
				t.Fatal("teardown plan ignored an account identity change")
			}
		})
	}

	mutable := base
	mutable.accounts = append([]teardownAccount(nil), base.accounts...)
	mutable.accounts[0].passwd.GECOS = "Changed Name,room,work,home," + config.ManagedGenerationGECOSWitnessPrefix + generation
	mutable.accounts[0].passwd.Shell = "/bin/bash"
	if !sameTeardownPlan(base, mutable) {
		t.Fatal("teardown plan treated current-format user-writable passwd changes as a new identity")
	}

	old := base
	old.accounts = append([]teardownAccount(nil), base.accounts...)
	old.accounts[0].passwd.GECOS = config.ManagedGenerationGECOSPrefix + generation
	oldChanged := old
	oldChanged.accounts = append([]teardownAccount(nil), old.accounts...)
	oldChanged.accounts[0].passwd.Shell = "/bin/bash"
	if sameTeardownPlan(old, oldChanged) {
		t.Fatal("teardown plan accepted a changed legacy first-field passwd snapshot")
	}
}

func TestV1RegistryUsersRejectsNonCanonicalRows(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name:    "leading whitespace before username",
			content: " xxvcc-a1\t2026-07-31\n",
			wantErr: "invalid username",
		},
		{
			name:    "valid username without tab-separated fields",
			content: "xxvcc-a1\n",
			wantErr: "not tab-separated",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _ := newTestApp(t, "")
			a.StateDir = t.TempDir()
			path := filepath.Join(a.StateDir, filepath.Base(config.V1RegistryFile))
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if users, err := a.v1RegistryUsers(); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("v1RegistryUsers = %v, %v; want error containing %q", users, err, tc.wantErr)
			}
		})
	}
}

func TestV1RegistryUsersAcceptsHistoricalTabSeparatedRows(t *testing.T) {
	a, _, _ := newTestApp(t, "")
	a.StateDir = t.TempDir()
	path := filepath.Join(a.StateDir, filepath.Base(config.V1RegistryFile))
	content := strings.Join([]string{
		"",
		"# retained operator note",
		"xxvcc-v1early\tcreated\texpires\tyes\tno\thost\t22\tfingerprint",
		"xxvcc-v1late\tcreated\texpires\tyes\tno\thost\t22\tfingerprint\tyes\tunit",
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	users, err := a.v1RegistryUsers()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"xxvcc-v1early", "xxvcc-v1late"}
	if len(users) != len(want) || users[0] != want[0] || users[1] != want[1] {
		t.Fatalf("v1RegistryUsers = %v, want %v", users, want)
	}
}

func TestQuarantinedAccountRemainsAuthorizedForSynchronousUninstallCleanup(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	pw := user.Passwd{
		Name: "xxvcc-quarantine", UID: 1001, GID: 1001,
		GECOS: config.ManagedGenerationGECOSPrefix + generation,
		Home:  "/home/xxvcc-quarantine", Shell: "/bin/sh",
	}
	rec := registry.Record{
		User: pw.Name, UID: pw.UID, Port: 22, Generation: generation, IdentityBound: true,
		DeletionStarted: true, QuarantineUntil: "2026-08-01T12:02:00Z",
		QuarantineUnit: config.QuarantineUnitPrefix + pw.Name,
	}
	acc := teardownAccount{
		name: pw.Name, exists: true, registryFound: true, registryRecord: rec, passwd: pw,
		witnesses: []witness{witnessRegistry},
	}
	if !liveTeardownAccountAuthorized(acc) {
		t.Fatal("a valid quarantined account could not be synchronously finalized by uninstall")
	}
}

// uninstallHost builds the same shape as TestUninstallIgnoreForeignMarkersCompletesTeardown:
// a self-contained root, state dir, registry and install path, with no managed
// accounts unless the caller adds one.
func uninstallHost(t *testing.T) (*App, *strings.Builder, *strings.Builder) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the teardown reads and writes root-owned state")
	}
	a, _, _ := newTestApp(t, "")
	var outb, errb strings.Builder
	a.Out = &outb
	a.Err = &errb
	root := t.TempDir()
	a.StateDir = filepath.Join(root, "state")
	a.AuditLogDir = filepath.Join(root, "audit")
	registryDir := filepath.Join(a.StateDir, "v2")
	if err := os.MkdirAll(registryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	a.Registry = &registry.Store{
		Dir:  registryDir,
		File: filepath.Join(registryDir, "registry.tsv"),
		Lock: filepath.Join(registryDir, "registry.lock"),
	}
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	a.InstallPath = filepath.Join(binDir, "linux-temp-admin")
	if err := os.WriteFile(a.InstallPath, []byte("installed"), 0o755); err != nil {
		t.Fatal(err)
	}
	a.Selfmanage = selfmanage.New(a.InstallPath, 0)
	return a, &outb, &errb
}

func uninstallRecoveryHost(t *testing.T) *App {
	t.Helper()
	a, _, _ := uninstallHost(t)
	a.Lifecycle = lifecycle.New(filepath.Join(t.TempDir(), "lifecycle.lock"))
	a.Audit = &audit.Logger{Dir: a.AuditLogDir, File: filepath.Join(a.AuditLogDir, "audit.log")}
	a.LookupUser = func(string) (user.Passwd, bool, error) { return user.Passwd{}, false, nil }
	return a
}

func uninstallAuditEvents(t *testing.T, a *App) []audit.Event {
	t.Helper()
	data, err := os.ReadFile(a.Audit.File)
	if err != nil {
		t.Fatal(err)
	}
	var events []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var event audit.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	return events
}

// Even a previously confirmed inventory cannot authorize a revoke if the
// account can no longer be identified immediately before execution.
func TestUninstallRechecksEachIdentityBeforeRevoke(t *testing.T) {
	const name = "lta-recheck"
	row := registry.Record{User: name, Port: 22, UID: 1500, Generation: strings.Repeat("a", 32), IdentityBound: true}
	for _, tc := range []struct {
		name    string
		witness witness
		err     error
		want    string
	}{
		{"marker only", witnessMarker, nil, "without a current generation-bound identity record"},
		{"lookup failed", witnessRegistry, os.ErrPermission, "cannot re-verify the live account identity"},
		{"generation changed", witnessRegistry, nil, "without a current generation-bound identity record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, diag := uninstallHost(t)
			if err := a.Registry.Init(); err != nil {
				t.Fatal(err)
			}
			reserveTestIdentity(t, a, row.UID)
			if err := a.Registry.Record(row); err != nil {
				t.Fatal(err)
			}
			pw := user.Passwd{Name: name, UID: row.UID, GID: row.UID, Home: "/home/" + name, Shell: "/bin/sh",
				GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + row.Generation}
			a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
			plan := a.teardownPlan(false, false)
			if plan.inventoryErr != nil || len(plan.accounts) != 1 || !liveTeardownAccountAuthorized(plan.accounts[0]) {
				t.Fatalf("expected one authorized account before recheck: %+v", plan)
			}
			plan.accounts[0].witnesses = []witness{tc.witness}
			if tc.witness == witnessRegistry && tc.err == nil {
				pw.GECOS = ",,,," + config.ManagedGenerationGECOSWitnessPrefix + strings.Repeat("b", 32)
			}
			a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, tc.err }
			result := a.teardown(plan, uninstallOptions{yes: true, removeUsers: true})
			if result.status != 1 || result.applied || !strings.Contains(diag.String(), tc.want) {
				t.Fatalf("result=%+v diagnostics=%s", result, diag)
			}
			if got, found, err := a.Registry.Lookup(name); err != nil || !found || got != row {
				t.Fatalf("registry changed: row=%+v found=%v err=%v", got, found, err)
			}
			if _, err := os.Stat(a.InstallPath); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUninstallKeepsConfirmedIdentityThroughEachRevoke(t *testing.T) {
	const name = "lta-checked"
	row := registry.Record{User: name, UID: 1501, Port: 22, Generation: strings.Repeat("a", 32), IdentityBound: true}
	trailing := ",,,," + config.ManagedGenerationGECOSWitnessPrefix + row.Generation
	for _, tc := range []struct {
		name, marker  string
		absent, allow bool
	}{
		{"first-field shell changed", config.ManagedGenerationGECOSPrefix + row.Generation, false, false},
		{"trailing-witness shell changed", trailing, false, true},
		{"account appeared", trailing, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, diag := uninstallHost(t)
			setTestRegistryRecord(t, a, row)
			installLegacyScheduledCancellation(t, a, revokeTestScheduleSystem{})
			pw := user.Passwd{Name: name, UID: row.UID, GID: row.UID, Home: "/home/" + name, Shell: "/bin/sh", GECOS: tc.marker}
			a.LookupUser = func(string) (user.Passwd, bool, error) {
				if tc.absent {
					return user.Passwd{}, false, nil
				}
				return pw, true, nil
			}
			plan := a.teardownPlan(false, false)
			opts := uninstallOptions{yes: true, removeUsers: true}
			if len(plan.accounts) != 1 || !a.authorizeUninstall(plan, opts) {
				t.Fatalf("unexpected plan: %+v, %s", plan, diag)
			}

			// The lifecycle lock cannot prevent passwd edits while earlier
			// accounts in a batch are being drained.
			pw.Shell = "/bin/bash"
			fake, events, present := newOrderedTeardownApp(t, pw, 0, nil)
			a.Users, a.LookupUser, a.HostOperations = fake.Users, fake.LookupUser, fake.HostOperations
			failed, _ := a.revokePlannedAccounts(plan, opts)
			if tc.allow {
				if len(failed) != 0 || *present {
					t.Fatalf("ordinary shell update blocked: %v, %s", *events, diag)
				}
			} else if len(failed) != 1 || !*present || len(*events) != 0 {
				t.Fatalf("changed identity reached revoke: failed=%v events=%v", failed, *events)
			}
		})
	}
}

func TestUninstallStopsBeforeMarkerOnInventoryOrRevokeFailure(t *testing.T) {
	for _, tc := range []struct {
		name, detail string
		scans        int
	}{
		{"changed plan", "inventory changed after confirmation", 2},
		{"unreadable residual inventory", "re-inventory error", 3},
		{"partial revoke", "failed revokes: lta-a", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := uninstallRecoveryHost(t)
			installLegacyScheduledCancellation(t, a, revokeTestScheduleSystem{})
			// Stale v1 rows name absent accounts. A failed revoke must still
			// block removal even if no privilege-carrying artifact survives.
			v1 := filepath.Join(a.StateDir, filepath.Base(config.V1RegistryFile))
			if err := os.WriteFile(v1, []byte("lta-b\told\nlta-a\told\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			scans := 0
			a.ListMarkerAccounts = func() ([]string, error) {
				scans++
				if scans == 2 && tc.name == "changed plan" {
					return []string{"lta-late"}, nil
				}
				if scans == 3 && tc.name == "unreadable residual inventory" {
					return nil, os.ErrPermission
				}
				return nil, nil
			}
			a.Sudoers = &sudoers.Manager{Dir: t.TempDir(), RemoveFile: func(path string) error {
				if tc.name == "partial revoke" && path == a.Sudoers.FilePath("lta-a") {
					return os.ErrPermission
				}
				return nil
			}}
			args := []string{"--yes", "--remove-users"}
			if result := a.uninstallResult(args); result != statusResult(1) || scans != tc.scans {
				t.Fatalf("uninstall=%+v scans=%d, want unapplied failure after %d scans", result, scans, tc.scans)
			}
			if marked, err := a.Lifecycle.IsUninstalled(); marked || err != nil {
				t.Fatalf("marked=%t err=%v before confirmed cleanup", marked, err)
			}
			for _, path := range []string{v1, a.InstallPath} {
				if _, err := os.Stat(path); err != nil {
					t.Fatalf("missing retry state: %v", err)
				}
			}
			events := uninstallAuditEvents(t, a)
			last := events[len(events)-1]
			if last.Action != "uninstall" || last.Result != "fail" || !strings.Contains(last.Detail, tc.detail) {
				t.Fatalf("uninstall failure audit: %+v", events)
			}
			if tc.scans == 2 && len(events) != 1 {
				t.Fatalf("revokes started despite inventory change: %+v", events)
			}
			if tc.name == "partial revoke" && (len(events) != 3 ||
				events[0].Target != "lta-a" || events[0].Result != "partial" ||
				events[1].Target != "lta-b" || events[1].Result != "ok") {
				t.Fatalf("did not finish the remaining revoke in order: %+v", events)
			}
			a.Sudoers.RemoveFile = nil
			if result := a.uninstallResult(args); result != (commandResult{applied: true}) {
				t.Fatalf("uninstall retry=%+v", result)
			}
		})
	}
}

func TestUninstallRetryAfterVisibleCommandRemoval(t *testing.T) {
	for _, failure := range []string{"command directory sync", "audit purge"} {
		t.Run(failure, func(t *testing.T) {
			a := uninstallRecoveryHost(t)
			var steps []string
			a.RemoveAll = func(path string) error {
				switch path {
				case a.StateDir:
					if marked, err := a.Lifecycle.IsUninstalled(); err != nil || !marked {
						t.Fatalf("state removal before marker: marked=%t err=%v", marked, err)
					}
					steps = append(steps, "state")
					return os.RemoveAll(path)
				case a.AuditLogDir:
					steps = append(steps, "audit")
					return os.ErrPermission
				default:
					t.Fatalf("unexpected removal path %q", path)
					return nil
				}
			}
			a.Selfmanage.RemoveFile = func(path string) error {
				steps = append(steps, "command")
				if err := fsutil.RemoveFile(path); err != nil {
					return err
				}
				if failure == "command directory sync" {
					return &fsutil.DurabilityError{Operation: "unlink", Err: os.ErrInvalid}
				}
				return nil
			}
			args := []string{"--yes", "--purge-audit"}
			if result := a.uninstallResult(args); result != (commandResult{status: 1, applied: true}) {
				t.Fatalf("uninstall=%+v, want failure after visible command removal", result)
			}
			for _, path := range []string{a.StateDir, a.InstallPath} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("%s should be gone: %v", path, err)
				}
			}
			events := uninstallAuditEvents(t, a)
			if failure == "command directory sync" {
				requireTeardownEvents(t, steps, "state", "command")
				if len(events) != 1 || events[0].Result != "fail" || events[0].Fields["removed"] != "true" {
					t.Fatalf("command removal audit: %+v", events)
				}
			} else {
				requireTeardownEvents(t, steps, "state", "command", "audit")
				if len(events) != 2 || events[0].Result != "pending" || events[0].Fields["purged"] != "requested" ||
					events[1].Result != "fail" || !strings.Contains(events[1].Detail, "audit purge failed") {
					t.Fatalf("purge audit: %+v", events)
				}
			}
			a.RemoveAll, a.Selfmanage.RemoveFile = nil, nil
			if result := a.uninstallResult(args); result != (commandResult{applied: true}) {
				t.Fatalf("uninstall retry=%+v", result)
			}
			if _, err := os.Lstat(a.AuditLogDir); !os.IsNotExist(err) || a.Audit != nil {
				t.Fatalf("audit survived successful purge: logger=%v err=%v", a.Audit, err)
			}
		})
	}
}

// The install path is probed during the inventory precisely so a path that cannot
// be removed is discovered BEFORE anything is destroyed. The post-revoke
// re-inventory recomputed that blocker and threw it away, which is the one window
// where the discovery still matters: state changed after the plan was approved.
func TestUninstallRefusesWhenTheInstallPathBecomesUnremovableAfterThePlan(t *testing.T) {
	a, _, errb := uninstallHost(t)

	// Approve a plan against a removable file, then make the path unremovable in
	// the window the re-inventory exists to cover.
	plan := a.teardownPlan(false, false)
	if plan.binaryBlocker != "" {
		t.Fatalf("premise: the plan already blocks (%q)", plan.binaryBlocker)
	}
	if err := os.Remove(a.InstallPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(a.InstallPath, 0o755); err != nil {
		t.Fatal(err)
	}

	opts := uninstallOptions{yes: true, removeUsers: true}
	if rc := a.teardown(a.teardownPlan(false, false), opts).status; rc == 0 {
		t.Fatalf("teardown returned 0 though the command cannot be removed; stderr=%q", errb.String())
	}
	if got := errb.String(); !strings.Contains(got, "refusing to uninstall") {
		t.Fatalf("stderr = %q, want the refusal naming the install path", got)
	}
	if _, err := os.Lstat(a.StateDir); err != nil {
		t.Fatalf("the state directory was removed despite the refusal: %v", err)
	}
}

// The marker is written by rename and synced afterwards, so a durability failure
// means it is already on disk and already blocking every later mutation.
// Reporting that as "not recorded" told the operator the gate was not armed.
func TestUninstallContinuesWhenTheMarkerIsCommittedButUnsynced(t *testing.T) {
	a, _, errb := uninstallHost(t)
	a.Lifecycle = markerLock(t, &fsutil.DurabilityError{Operation: "uninstall marker directory", Err: os.ErrInvalid})

	opts := uninstallOptions{yes: true, removeUsers: true}
	rc := a.teardown(a.teardownPlan(false, false), opts).status

	if rc != 0 {
		t.Fatalf("teardown = %d, want the uninstall to continue past a committed-but-unsynced marker; stderr=%q", rc, errb.String())
	}
	if got := errb.String(); !strings.Contains(got, "durability is unconfirmed") {
		t.Fatalf("stderr = %q, want the operator told the marker IS recorded", got)
	}
	if _, err := os.Lstat(a.StateDir); !os.IsNotExist(err) {
		t.Fatalf("the state directory survived a continuing uninstall: %v", err)
	}
}

// A marker that genuinely could not be written still stops the uninstall.
func TestUninstallStopsWhenTheMarkerCannotBeRecordedAtAll(t *testing.T) {
	a, _, errb := uninstallHost(t)
	a.Lifecycle = markerLock(t, os.ErrPermission)

	opts := uninstallOptions{yes: true, removeUsers: true}
	if rc := a.teardown(a.teardownPlan(false, false), opts).status; rc == 0 {
		t.Fatalf("teardown = 0 though the marker was never recorded; stderr=%q", errb.String())
	}
	if _, err := os.Lstat(a.StateDir); err != nil {
		t.Fatalf("state was removed although the gate was never armed: %v", err)
	}
}

// The non-interactive refusal used to call every witness an account. A stale
// registry row with no passwd entry behind it is leftover state, not an account.
func TestNonInteractiveRefusalSeparatesLiveAccountsFromLeftoverState(t *testing.T) {
	const generation = "0123456789abcdef0123456789abcdef"
	a, _, errb := uninstallHost(t)
	if err := a.Registry.Init(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Registry.ReserveIdentity(1600, 1600); err != nil {
		t.Fatal(err)
	}
	// One row whose account really exists, and one whose account is long gone.
	// The gate counts both witnesses; the message must not call both accounts.
	for _, rec := range []registry.Record{
		{User: "xxvcc-live1", Port: 22, UID: 1500, Generation: generation, IdentityBound: true},
		{User: "xxvcc-stale1", Port: 22, UID: 1501, Generation: generation, IdentityBound: true},
	} {
		if err := a.Registry.Record(rec); err != nil {
			t.Fatal(err)
		}
	}
	a.LookupUser = func(name string) (user.Passwd, bool, error) {
		if name != "xxvcc-live1" {
			return user.Passwd{}, false, nil
		}
		return user.Passwd{
			Name: name, UID: 1500, GID: 1500,
			GECOS: config.ManagedGenerationGECOSPrefix + generation + ",,,," + config.ManagedGenerationGECOSWitnessPrefix + generation,
			Home:  "/home/" + name, Shell: "/bin/sh",
		}, true, nil
	}

	plan := a.teardownPlan(false, false)
	if a.authorizeUninstall(plan, uninstallOptions{yes: true}) {
		t.Fatal("a non-interactive run authorized itself without --remove-users")
	}

	got := errb.String()
	if !strings.Contains(got, "2 item(s) of account state") {
		t.Fatalf("stderr = %q, want both witnesses counted as account state", got)
	}
	if !strings.Contains(got, "1 are live accounts") {
		t.Fatalf("stderr = %q, want exactly one of them reported as a live account", got)
	}
	if !strings.Contains(got, "leftover registry rows") {
		t.Fatalf("stderr = %q, want the remainder named as leftover state", got)
	}
}

// markerLock returns a real lifecycle lock whose marker write fails with err, so
// the two marker branches can be driven without a filesystem that misbehaves on
// demand.
func markerLock(t *testing.T, err error) *lifecycle.Lock {
	t.Helper()
	l := lifecycle.New(filepath.Join(t.TempDir(), "lifecycle.lock"))
	l.WriteRootFile = func(string, []byte, os.FileMode, int, int) error { return err }
	return l
}

// --ignore-foreign-markers deliberately leaves live accounts in place, and the
// warning that named them printed before the YES prompt and has scrolled away by
// the end. The closing line is the operator's last word on the host, so it must
// not say the accounts are gone.
func TestUninstallClosingLineNamesTheAccountsItDeliberatelyLeft(t *testing.T) {
	const name = "someone-else"
	a, outb, errb := uninstallHost(t)
	pw := user.Passwd{
		Name: name, UID: 4242, GID: 4242, GECOS: config.ManagedGECOS,
		Home: "/home/" + name, Shell: "/bin/sh",
	}
	a.ListMarkerAccounts = func() ([]string, error) { return []string{name}, nil }
	a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }

	opts := uninstallOptions{yes: true, force: true, ignoreForeignMarkers: true}
	if rc := a.teardown(a.teardownPlan(false, true), opts).status; rc != 0 {
		t.Fatalf("teardown = %d, want a completed teardown; stderr=%q", rc, errb.String())
	}

	out := outb.String()
	if !strings.Contains(out, name) {
		t.Fatalf("closing output = %q, want the deliberately-kept account named", out)
	}
	if !strings.Contains(out, "left in place by --ignore-foreign-markers") {
		t.Fatalf("closing output = %q, want it to say the account was left in place", out)
	}
	if strings.Contains(out, "the temporary accounts, their grants") {
		t.Fatalf("closing output = %q, want no claim that every account is gone", out)
	}
}
