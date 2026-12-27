package cli

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/config"
	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/sshdconf"
	"github.com/xxvcc/linux-temp-admin/internal/sudoers"
	"github.com/xxvcc/linux-temp-admin/internal/user"
)

func TestCompactRetainsEvidenceWhenAccountChangesAfterGrantCheck(t *testing.T) {
	for _, tc := range []struct {
		name            string
		sudo, scheduled bool
		lookupErr       error
	}{
		{"sshd with task", false, true, nil},
		{"sshd without task", false, false, nil},
		{"sudo without task", true, false, nil},
		{"task lookup failed", false, true, errors.New("task lookup failed")},
		{"final lookup failed", true, false, errors.New("final lookup failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, diag := newTestApp(t, "")
			row := registry.Record{User: "ops-retained", UID: 1101, Port: 22, Sudo: tc.sudo, AutoRevoke: tc.scheduled}
			if tc.scheduled {
				row.AutoUnit = "at:42"
			}
			setTestRegistryRecord(t, a, row)
			sys := traceCompactTasks(t, a)
			a.SSHD = &sshdconf.Manager{Dir: t.TempDir(), Validate: func() error { return nil }, Reload: func() error { return nil }}
			a.Sudoers = &sudoers.Manager{Dir: t.TempDir()}
			path := a.SSHD.FilePath(row.User)
			if tc.sudo {
				path = a.Sudoers.FilePath(row.User)
			}
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			// Only the grant scan sees the live account. Subsequent task
			// and registry checks see an external deletion or a read error.
			live := true
			lookupErr := tc.lookupErr
			a.LookupUser = func(name string) (user.Passwd, bool, error) {
				if live {
					live = false
					return user.Passwd{Name: name, UID: row.UID, GID: row.UID, GECOS: config.ManagedGECOS}, true, nil
				}
				return user.Passwd{}, false, lookupErr
			}
			a.Users = &user.Manager{
				LookupUser:                a.LookupUser,
				NameInUse:                 func(string) (bool, error) { return false, nil },
				InspectSameNameGroupState: func(string) (bool, error) { return false, nil },
				CheckSubordinateIDsAbsent: func(string, int) error { return nil },
			}
			if rc := a.compactLocked(); rc != 1 || !slices.Equal(sys.events, []string{"inventory"}) {
				t.Fatalf("rc=%d events=%v diagnostics=%s", rc, sys.events, diag)
			}
			if lookupErr != nil && !strings.Contains(diag.String(), lookupErr.Error()) {
				t.Fatalf("lost lookup error: %s", diag)
			}
			if rec, found, err := a.Registry.Lookup(row.User); err != nil || !found || rec != row {
				t.Fatalf("lost record: found=%v rec=%+v err=%v", found, rec, err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
			lookupErr = nil
			sys.events = nil
			if rc := a.compactLocked(); rc != 0 {
				t.Fatalf("retry failed: %s", diag)
			}
			want := []string{"inventory"}
			if tc.scheduled {
				want = append(want, "cancel "+a.InstallPath+" revoke --user "+row.User+" --yes")
			}
			if !slices.Equal(sys.events, want) {
				t.Fatalf("retry events=%v, want %v", sys.events, want)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("grant after retry: %v", err)
			}
			if _, found, err := a.Registry.Lookup(row.User); err != nil || found {
				t.Fatalf("record after retry: found=%v err=%v", found, err)
			}
		})
	}
}
