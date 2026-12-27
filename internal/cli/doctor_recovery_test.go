package cli

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/config"
	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/sshdconf"
	"github.com/xxvcc/linux-temp-admin/internal/sudoers"
	"github.com/xxvcc/linux-temp-admin/internal/user"
)

func TestMismatchedDeletionRecoveryNeverSuggestsForce(t *testing.T) {
	const name = "ops-demo"
	rec := registry.Record{User: name, UID: 1101, Port: 22, IdentityBound: true, SequentialID: true,
		DeletionStarted: true, Generation: strings.Repeat("a", 32)}
	pw := user.Passwd{Name: name, UID: rec.UID, GID: rec.UID, GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + strings.Repeat("b", 32),
		Home: "/home/" + name, Shell: "/bin/sh"}
	a, _, errb := newTestApp(t, name+"\n")
	setTestRegistryRecord(t, a, rec)
	a.StdinIsTTY = func() bool { return true }
	fake, events, _ := newOrderedTeardownApp(t, pw, 0, nil)
	a.Users, a.LookupUser, a.HostOperations = fake.Users, fake.LookupUser, fake.HostOperations
	if r := a.doctorRegisteredAccountIdentity(a.observeAccount(rec)); r.status() == 0 {
		t.Fatal("doctor missed mismatch")
	}
	doctor := errb.String()
	errb.Reset()
	acc := teardownAccount{name: name, exists: true, registryRecord: rec, registryFound: true, passwd: pw}
	if a.authorizeUninstall(teardownPlan{accounts: []teardownAccount{acc}}, uninstallOptions{}) {
		t.Fatal("uninstall accepted mismatch")
	}
	uninstall := errb.String()
	errb.Reset()
	if rc := a.revoke([]string{"--user", name, "--force"}); rc == 0 || len(*events) != 0 || !strings.Contains(errb.String(), "protected") {
		t.Fatalf("unexpected revoke outcome %d %v %s", rc, *events, errb.String())
	}
	for cmd, msg := range map[string]string{"doctor": doctor, "uninstall": uninstall, "revoke": errb.String()} {
		if strings.Contains(msg, "--force") || !strings.Contains(msg, "Forced revocation cannot delete") {
			t.Errorf("%s incorrect recovery advice: %s", cmd, msg)
		}
	}
}

func TestDoctorReportsPendingSSHDRemovalForLiveAccount(t *testing.T) {
	const name = "ops-demo"
	rec := registry.Record{User: name, UID: 1102, Port: 22, IdentityBound: true, SequentialID: true, Generation: strings.Repeat("a", 32)}
	pw := user.Passwd{Name: name, UID: rec.UID, GID: rec.UID, GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + rec.Generation, Home: "/home/" + name, Shell: "/bin/sh"}
	a, _, errb := newTestApp(t, "")
	setTestRegistryRecord(t, a, rec)
	a.LookupUser = func(string) (user.Passwd, bool, error) { return pw, true, nil }
	reloadErr := errors.New("test reload error")
	a.Sudoers = &sudoers.Manager{Dir: t.TempDir()}
	a.SSHD = &sshdconf.Manager{Dir: t.TempDir(), Validate: func() error { return nil }, Reload: func() error { return reloadErr }}
	path := a.SSHD.FilePath(name)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.SSHD.Remove(name); !errors.Is(err, reloadErr) {
		t.Fatalf("unexpected failure: %v", err)
	}
	if _, err := os.Stat(path + ".remove-pending"); err != nil {
		t.Fatal(err)
	}
	state, identity := a.doctorRegistryIdentity()
	orphans := a.doctorOrphanedArtifacts(state, nil)
	if identity.status() != 0 || orphans.status() == 0 || !strings.Contains(errb.String(), "reload are unconfirmed for "+name) || strings.Contains(errb.String(), "--compact") {
		t.Errorf("pending reload not diagnosed for %s, identity=%d orphans=%d warnings=%q", name, identity.status(), orphans.status(), errb.String())
	}
	if _, err := os.Stat(path + ".remove-pending"); err != nil {
		t.Fatal(err)
	}
	a.SSHD.Reload = func() error { return nil }
	if err := a.SSHD.Remove(name); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if r := a.doctorOrphanedArtifacts(state, nil); r.status() != 0 {
		t.Fatalf("pending warning survived successful reload: %s", errb)
	}
}

func TestDeletionRecoveryAdviceRequiresMatchingUIDOnlyCandidate(t *testing.T) {
	a, _, _ := newTestApp(t, "")
	rec := registry.Record{User: "ops-demo", UID: 1103, SequentialID: true, DeletionStarted: true}
	pw := user.Passwd{Name: rec.User, UID: rec.UID, GID: rec.UID, GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + strings.Repeat("b", 32),
		Home: "/home/" + rec.User, Shell: "/bin/sh"}
	if advice := a.deletionRecoveryAdvice(rec, pw); !strings.Contains(advice, "revoke --user "+rec.User+" --force") {
		t.Fatalf("missing interactive recovery instructions: %s", advice)
	}
	pw.GID++
	if advice := a.deletionRecoveryAdvice(rec, pw); strings.Contains(advice, "--force") {
		t.Fatalf("GID mismatch should block recovery: %s", advice)
	}
}

func TestDoctorReportsOrphanDeliveryMarker(t *testing.T) {
	a, _, errb := newTestApp(t, "")
	rec := registry.Record{User: "ops-demo", UID: 1104, Generation: strings.Repeat("a", 32),
		IdentityBound: true, SequentialID: true, Port: 22}
	setTestRegistryRecord(t, a, rec)
	if err := a.Registry.BeginDelivery(rec); err != nil {
		t.Fatal(err)
	}
	// Model an older release removing the row without recognizing the marker.
	if err := a.Registry.Remove(rec.User); err != nil {
		t.Fatal(err)
	}
	state, result := a.doctorRegistryIdentity()
	if state.readErr != nil || len(state.accounts) != 0 || result.status() == 0 || !strings.Contains(errb.String(), "delivery marker for "+rec.User) {
		t.Fatalf("orphan marker was not diagnosed: %+v %s", state, errb)
	}
	if pending, err := a.Registry.DeliveryPending(rec); err != nil || !pending || a.Registry.CheckDeliveryAbsent(rec.User) == nil {
		t.Fatalf("doctor must preserve evidence and block reuse: pending=%v err=%v", pending, err)
	}
}
