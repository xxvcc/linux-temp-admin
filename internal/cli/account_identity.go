package cli

import (
	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/user"
	"github.com/xxvcc/linux-temp-admin/internal/validate"
)

type registeredAccountState uint8

const (
	registeredMissing registeredAccountState = iota
	registeredUnknown
	registeredRecoveryAbsent
	registeredRecoveryBound
	registeredQuarantine
	registeredRecoveryManual
	registeredPending
	registeredIdentityUnverified
	registeredLegacyIdentity
	registeredUIDMismatch
	registeredGIDMismatch
	registeredMarkerMismatch
	registeredHomeMismatch
	registeredFirstFieldWitness
	registeredActive
)

func classifyRegisteredAccount(rec registry.Record, pw user.Passwd, exists bool, lookupErr error) registeredAccountState {
	switch {
	case lookupErr != nil:
		return registeredUnknown
	case rec.DeletionStarted:
		switch {
		case !exists:
			return registeredRecoveryAbsent
		case !deletionRecordMatchesPasswd(rec, pw):
			return registeredRecoveryManual
		case rec.QuarantineUntil != "":
			return registeredQuarantine
		default:
			return registeredRecoveryBound
		}
	case !exists:
		return registeredMissing
	case !validate.AccountID(pw.UID) || !validate.AccountID(pw.GID):
		return registeredIdentityUnverified
	case rec.Pending:
		return registeredPending
	case !rec.IdentityBound && user.IsLegacyManagedEntry(pw):
		return registeredLegacyIdentity
	case !validate.AccountID(rec.UID):
		return registeredIdentityUnverified
	case pw.UID != rec.UID:
		return registeredUIDMismatch
	case rec.SequentialID && pw.GID != rec.UID:
		return registeredGIDMismatch
	case !rec.IdentityBound:
		return registeredMarkerMismatch
	case !user.MatchesManagedGeneration(pw, rec.Generation):
		return registeredMarkerMismatch
	case !validate.ManagedHome(rec.User, pw.Home):
		return registeredHomeMismatch
	case !user.HasTrailingGenerationWitness(pw, rec.Generation):
		return registeredFirstFieldWitness
	default:
		return registeredActive
	}
}

// A completed identity can pass the identity part of uninstall's preflight.
// Uninstall separately requires a current registry witness, rechecks the
// confirmed inventory under lock, and checks again before each revocation.
func (s registeredAccountState) completedIdentity() bool {
	switch s {
	case registeredActive, registeredFirstFieldWitness, registeredRecoveryBound, registeredQuarantine:
		return true
	default:
		return false
	}
}

// deletionRecordMatchesPasswd is the exact identity predicate used before a
// deletion phase is persisted or resumed. Pending and completed markers are
// deliberately distinct; neither a bare managed-looking GECOS nor UID equality
// on its own is sufficient.
func deletionRecordMatchesPasswd(rec registry.Record, pw user.Passwd) bool {
	if rec.User != pw.Name || user.IsReservedName(rec.User) || !rec.IdentityBound || !validate.AccountID(rec.UID) ||
		rec.UID != pw.UID || !validate.AccountID(pw.GID) || !validate.Generation(rec.Generation) ||
		!validate.ManagedHome(rec.User, pw.Home) || pw.Shell == "" {
		return false
	}
	if rec.SequentialID && pw.GID != rec.UID {
		return false
	}
	if rec.Pending {
		return user.MatchesPendingGeneration(pw, rec.Generation)
	}
	return user.MatchesManagedGeneration(pw, rec.Generation)
}

// An accountObservation pairs a registry row with one passwd lookup. Its zero
// value represents an unregistered name and cannot retain a grant or a task.
type accountObservation struct {
	record registry.Record
	passwd user.Passwd
	exists bool
	err    error
	state  registeredAccountState
}

func (a *App) observeAccount(rec registry.Record) accountObservation {
	pw, exists, err := a.lookupUser(rec.User)
	return accountObservation{record: rec, passwd: pw, exists: exists, err: err,
		state: classifyRegisteredAccount(rec, pw, exists, err)}
}

// A matching legacy UID may retain the existing grants, but never proves
// ownership for deletion. An unverified name must not inherit a grant.
func (o accountObservation) keepGrants() (bool, error) {
	if o.err != nil {
		return false, o.err
	}
	if o.state == registeredLegacyIdentity {
		return validate.AccountID(o.record.UID) && o.record.UID == o.passwd.UID, nil
	}
	return o.state == registeredActive || o.state == registeredFirstFieldWitness, nil
}

// Preserve expiry for any surviving grant, including legacy accounts.
// Quarantine and retryable deletion need a task even after grants are gone.
func (o accountObservation) keepTask() (bool, error) {
	switch o.state {
	case registeredQuarantine, registeredRecoveryAbsent, registeredRecoveryBound:
		return true, nil
	default:
		return o.keepGrants()
	}
}
