//go:build integration

package registry_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xxvcc/linux-temp-admin/internal/registry"
)

func TestDeliveryMarkerSurvivesRestartAndIsBoundToOneGeneration(t *testing.T) {
	s := newStore(t)
	r := registry.Record{User: "lta-marker", UID: 2300, Generation: strings.Repeat("b", 32), IdentityBound: true, SequentialID: true, Port: 22}
	reserveThrough(t, s, r.UID)
	if err := s.Record(r); err != nil {
		t.Fatal(err)
	}
	if err := s.BeginDelivery(r); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir, "delivery-"+r.User+".pending")
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("mode %v: %v", fi, err)
	}
	fresh := &registry.Store{Dir: s.Dir, File: s.File, Lock: s.Lock}
	if err := fresh.Init(); err != nil {
		t.Fatal(err)
	}
	if got, err := fresh.DeliveryPending(r); err != nil || !got {
		t.Fatalf("pending=%v err=%v", got, err)
	}
	if n, err := fresh.Compact(func(registry.Record) (bool, error) { return false, nil }); err != nil || n != 0 {
		t.Fatalf("compact lost delivery marker: %d, %v", n, err)
	}
	other := r
	other.Generation = strings.Repeat("c", 32)
	if err := fresh.BeginDelivery(other); err == nil {
		t.Fatal("overwrote interrupted delivery")
	}
	if err := fresh.CheckDeliveryAbsent(r.User); err == nil {
		t.Fatal("allowed name reuse during interrupted delivery")
	}
	if err := fresh.FinishDelivery(other); err == nil {
		t.Fatal("released another generation's delivery")
	}
	if err := fresh.FinishDelivery(r); err != nil {
		t.Fatal(err)
	}
	if pending, err := fresh.DeliveryPending(r); pending || err != nil {
		t.Fatalf("pending=%v err=%v", pending, err)
	}
	if err := fresh.FinishDelivery(r); err == nil {
		t.Fatal("confirmed delivery with a missing marker")
	}
	if err := fresh.ClearDeliveryAfterRevoke(r); err != nil {
		t.Fatalf("idempotent revoke: %v", err)
	}
	if err := os.Symlink(s.File, path); err != nil {
		t.Fatal(err)
	}
	if err := fresh.FinishDelivery(r); err == nil {
		t.Fatal("accepted a symlink")
	}
}

func TestUnmatchedDeliveryMarkersChecksNamesWithoutFollowingFiles(t *testing.T) {
	s := newStore(t)
	for _, name := range []string{"ops-z", "ops-a", "ops-b"} {
		path := filepath.Join(s.Dir, "delivery-"+name+".pending")
		if err := os.Symlink("missing", path); err != nil {
			t.Fatal(err)
		}
	}
	records := []registry.Record{
		{User: "ops-b", UID: 2100, IdentityBound: true},
		{User: "ops-z", UID: 2101, Pending: true},
	}
	got, err := s.UnmatchedDeliveryMarkers(records)
	if err != nil || strings.Join(got, ",") != "ops-a,ops-z" {
		t.Fatalf("unmatched markers=%q err=%v", got, err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, "delivery-bad name.pending"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UnmatchedDeliveryMarkers(records); err == nil {
		t.Fatal("invalid marker name accepted")
	}
	if err := os.Chmod(s.Dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UnmatchedDeliveryMarkers(records); err == nil || strings.Contains(err.Error(), "invalid delivery marker") {
		t.Fatalf("directory permissions must be checked before inventory: %v", err)
	}
}
