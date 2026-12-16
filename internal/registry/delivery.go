package registry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/xxvcc/linux-temp-admin/internal/fsutil"
	"github.com/xxvcc/linux-temp-admin/internal/validate"
)

// Keep delivery uncertainty outside the deployed v5 rows so a previous
// release can still revoke any account. This marker contains no credential
// and never establishes authority to mutate or delete an account.
func (s *Store) deliveryPath(name string) (string, error) {
	if err := s.validateLayout(); err != nil {
		return "", err
	}
	if !validate.Username(name) {
		return "", fmt.Errorf("invalid delivery name")
	}
	path := filepath.Join(s.Dir, "delivery-"+name+".pending")
	if path == s.File || path == s.Lock || path == s.sequencePath() {
		return "", fmt.Errorf("delivery marker conflicts with registry layout")
	}
	return path, nil
}

// CheckDeliveryAbsent protects even orphaned evidence before name reuse.
func (s *Store) CheckDeliveryAbsent(name string) error {
	path, err := s.deliveryPath(name)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("unresolved delivery marker for %s", name)
}

func (s *Store) deliveryMarker(r Record) (string, []byte, error) {
	path, err := s.deliveryPath(r.User)
	if err != nil {
		return "", nil, err
	}
	if !r.IdentityBound || !validate.AccountID(r.UID) || !validate.Generation(r.Generation) {
		return "", nil, fmt.Errorf("invalid delivery identity")
	}
	return path, []byte(fmt.Sprintf("%s\t%d\t%s\n", r.User, r.UID, r.Generation)), nil
}

// BeginDelivery is called under the lifecycle and name locks, before the
// first chage that can make the credentials usable. Never overwrite an
// unresolved marker, even when a later invite happens to reuse the name.
func (s *Store) BeginDelivery(r Record) error {
	path, content, err := s.deliveryMarker(r)
	if err != nil {
		return err
	}
	if r.Pending || r.DeletionStarted {
		return fmt.Errorf("cannot start delivery outside a completed creation")
	}
	return fsutil.CreateRootFile(path, content, 0600)
}

// DeliveryPending is a read-only check. It can also be called under the
// registry lock by compaction. Refuse to attribute another generation's file.
func (s *Store) DeliveryPending(r Record) (bool, error) {
	if !r.IdentityBound || r.Pending || r.UID == 0 {
		return false, nil
	}
	path, want, err := s.deliveryMarker(r)
	if err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	if err := requireRootFileFD(path, f, 0600); err != nil {
		return false, err
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	if err != nil {
		return false, err
	}
	if !bytes.Equal(want, b) {
		return false, fmt.Errorf("delivery marker does not match the registered generation of %s", r.User)
	}
	return true, nil
}

// FinishDelivery follows a complete write and requires a matching marker.
func (s *Store) FinishDelivery(r Record) error { return s.clearDelivery(r, true) }

// ClearDeliveryAfterRevoke also tolerates an already completed delivery.
func (s *Store) ClearDeliveryAfterRevoke(r Record) error { return s.clearDelivery(r, false) }

func (s *Store) clearDelivery(r Record, required bool) error {
	pending, err := s.DeliveryPending(r)
	if err != nil {
		return err
	}
	path, _, err := s.deliveryMarker(r)
	if err != nil {
		return err
	}
	if !pending {
		if required {
			return fmt.Errorf("delivery marker missing for %s", r.User)
		}
		return fsutil.SyncParentIfAbsent(path)
	}
	return fsutil.RemoveFile(path)
}
