package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/config"
	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/user"
)

func TestInviteRecordsPendingIntentBeforeCreationAndRetainsItOnUncertainRollback(t *testing.T) {
	requireRootRegistryFixture(t)
	const (
		name       = "xxvcc-pending"
		generation = "0123456789abcdef0123456789abcdef"
		uid        = 4_000_000
	)
	a, _, errb := newTestApp(t, "")
	if err := a.Registry.Init(); err != nil {
		t.Fatal(err)
	}
	a.IdentityAllocationRange = func() (int, int, error) { return uid, uid, nil }
	tx := newInviteTransaction(a, invitePlan{username: name})
	tx.generation = generation
	tx.rec = registry.Record{User: name, Port: 22, Generation: generation, IdentityBound: true, Pending: true}
	want := tx.rec
	want.UID, want.SequentialID = uid, true
	checkIntent := func(phase string) {
		t.Helper()
		got, found, err := a.Registry.Lookup(name)
		if err != nil || !found || got != want {
			t.Fatalf("%s: pending row = %+v, found=%v err=%v, want %+v", phase, got, found, err, want)
		}
	}

	// The manager checks subordinate IDs on both sides of useradd. Fail the
	// second check after it has read the complete pending passwd entry.
	calls, checkedBeforeCreate := 0, false
	a.Users = &user.Manager{
		Runner:                   recordingRunner{calls: &calls},
		InspectPrivateGroupState: func(string, int, bool) (bool, error) { return false, nil },
		ValidateManagedMailRoots: func() error { return nil },
		PrepareManagedHome:       func(string) error { return nil },
		LookupUser: func(string) (user.Passwd, bool, error) {
			return user.Passwd{
				Name: name, UID: uid, GID: uid, Home: "/home/" + name, Shell: resolveShell(),
				GECOS: ",,,," + config.PendingGenerationGECOSWitnessPrefix + generation,
			}, true, nil
		},
		CheckSubordinateIDsAbsent: func(string, int) error {
			if calls == 0 {
				checkIntent("before useradd")
				checkedBeforeCreate = true
				return nil
			}
			return errors.New("post-create verification failed")
		},
	}
	a.LookupUser = func(string) (user.Passwd, bool, error) {
		return user.Passwd{}, false, errors.New("rollback lookup failed")
	}
	if tx.reserveAndCreatePendingIdentity() || !checkedBeforeCreate || calls != 1 {
		t.Fatalf("expected failure after useradd only, preflight=%v calls=%d: %s", checkedBeforeCreate, calls, errb)
	}
	checkIntent("after rollback")
	// Rollback reports failures in execution order. Account cleanup must
	// precede the decision to release the registry row.
	remaining := errb.String()
	for _, msg := range []string{
		"post-create verification failed",
		"verify rollback account identity: rollback lookup failed",
		"account artifact cleanup is unconfirmed",
	} {
		var found bool
		if _, remaining, found = strings.Cut(remaining, msg); !found {
			t.Fatalf("missing or out of order: %q in %q", msg, errb)
		}
	}
}
