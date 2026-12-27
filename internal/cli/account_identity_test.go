package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/config"
	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/user"
)

// Grant retention, retry retention, and eligibility for bulk teardown depend
// on the same identity facts, but deliberately have different answers.
func TestAccountIdentityPolicies(t *testing.T) {
	const name = "ops-identity"
	generation := strings.Repeat("a", 32)
	active := registry.Record{User: name, UID: 1201, Generation: generation, IdentityBound: true, SequentialID: true, Port: 22}
	pw := user.Passwd{Name: name, UID: 1201, GID: 1201, Home: "/home/" + name, Shell: "/bin/sh", GECOS: ",,,," + config.ManagedGenerationGECOSWitnessPrefix + generation}
	legacy := registry.Record{User: name, UID: pw.UID, Port: 22}
	fixed := pw
	fixed.GECOS = config.ManagedGECOS
	old := pw
	old.GECOS = config.ManagedGenerationGECOSPrefix + generation
	replaced := pw
	replaced.GECOS = ",,,," + config.ManagedGenerationGECOSWitnessPrefix + strings.Repeat("b", 32)
	wrongUID, wrongGID := pw, pw
	wrongUID.UID++
	wrongGID.GID++
	unsafeID, wrongHome := pw, pw
	unsafeID.GID = 0
	wrongHome.Home = "/home/other"
	pending := active
	pending.Pending = true
	deleting := active
	deleting.DeletionStarted = true
	quarantine := deleting
	quarantine.QuarantineUntil = "2026-07-07T12:02:00Z"
	quarantine.QuarantineUnit = config.QuarantineUnitPrefix + name
	uidOnly := registry.Record{User: name, UID: pw.UID, DeletionStarted: true}
	unknown := errors.New("lookup failed")

	for _, tc := range []struct {
		name              string
		row               registry.Record
		pw                user.Passwd
		err               error
		state             registeredAccountState
		grant, task, bulk bool
	}{
		{"active", active, pw, nil, registeredActive, true, true, true},
		{"first field", active, old, nil, registeredFirstFieldWitness, true, true, true},
		{"legacy matching UID", legacy, fixed, nil, registeredLegacyIdentity, true, true, false},
		{"legacy no UID", registry.Record{User: name, Port: 22}, fixed, nil, registeredLegacyIdentity, false, false, false},
		{"unbound row with generation marker", legacy, pw, nil, registeredMarkerMismatch, false, false, false},
		{"unsafe primary group", active, unsafeID, nil, registeredIdentityUnverified, false, false, false},
		{"changed home", active, wrongHome, nil, registeredHomeMismatch, false, false, false},
		{"changed generation", active, replaced, nil, registeredMarkerMismatch, false, false, false},
		{"pending", pending, pw, nil, registeredPending, false, false, false},
		{"quarantine", quarantine, pw, nil, registeredQuarantine, false, true, true},
		{"recovery", deleting, pw, nil, registeredRecoveryBound, false, true, true},
		{"absent recovery", deleting, user.Passwd{}, nil, registeredRecoveryAbsent, false, true, false},
		{"UID only", uidOnly, pw, nil, registeredRecoveryManual, false, false, false},
		{"reused name", deleting, replaced, nil, registeredRecoveryManual, false, false, false},
		{"changed UID", active, wrongUID, nil, registeredUIDMismatch, false, false, false},
		{"changed GID", active, wrongGID, nil, registeredGIDMismatch, false, false, false},
		{"absent", active, user.Passwd{}, nil, registeredMissing, false, false, false},
		{"unknown recovery", deleting, user.Passwd{}, unknown, registeredUnknown, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exists := tc.pw.Name != ""
			a := &App{SystemProbes: SystemProbes{LookupUser: func(string) (user.Passwd, bool, error) { return tc.pw, exists, tc.err }}}
			obs := a.observeAccount(tc.row)
			grant, grantErr := obs.keepGrants()
			task, taskErr := obs.keepTask()
			if !errors.Is(grantErr, tc.err) || !errors.Is(taskErr, tc.err) {
				t.Fatalf("lookup error=%v grant error=%v task error=%v", tc.err, grantErr, taskErr)
			}
			bulk := liveTeardownAccountAuthorized(teardownAccount{name: name, exists: exists, passwd: tc.pw, registryFound: true, registryRecord: tc.row, witnesses: []witness{witnessRegistry}})
			if obs.state != tc.state || grant != tc.grant || task != tc.task || bulk != tc.bulk {
				t.Fatalf("state/grant/task/bulk = %d/%v/%v/%v, want %d/%v/%v/%v", obs.state, grant, task, bulk, tc.state, tc.grant, tc.task, tc.bulk)
			}
		})
	}
}
