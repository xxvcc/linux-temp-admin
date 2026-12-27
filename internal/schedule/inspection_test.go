package schedule

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

type countingAtSystem struct {
	*fakeSystem
	queues, probes int
}

func (s *countingAtSystem) AtJobs() ([]AtJob, error) {
	s.queues++
	return s.fakeSystem.AtJobs()
}

func (s *countingAtSystem) AtDaemonReady() (bool, error) {
	s.probes++
	return s.fakeSystem.AtDaemonReady()
}

func TestInspectionScopesAtInventoryToOneReport(t *testing.T) {
	sys := &countingAtSystem{fakeSystem: &fakeSystem{hasSystemctl: true, hasAt: true}}
	s := newScheduler(t.TempDir(), sys)
	sys.loadedUnits = []string{s.UnitName("ops-loaded") + ".timer"}
	generation := strings.Repeat("a", 32)
	deadline := deadlineAfter(s, 1)
	sys.atJobs = []AtJob{
		{ID: "1", ScheduledAt: deadline, Body: s.RevokeCommand("ops-first", 1001, generation)},
		{ID: "2", ScheduledAt: deadline, Body: s.RevokeCommand("ops-second", 1002, generation)},
	}
	view := s.Inspect()
	orphans, err := view.Orphans(func(name string) (bool, error) { return name != "ops-loaded", nil })
	if err != nil || !slices.Equal(orphans, []string{"ops-loaded"}) {
		t.Fatalf("loaded-only units missing: orphans=%v err=%v", orphans, err)
	}
	for i, name := range []string{"ops-first", "ops-second"} {
		if ok, err := view.ValidSchedule(name, 1001+i, generation, "at:"+sys.atJobs[i].ID, deadline); !ok || err != nil {
			t.Fatalf("%s: valid=%v err=%v", name, ok, err)
		}
	}
	if sys.queues != 1 || sys.probes != 1 {
		t.Fatalf("queue scans=%d probes=%d, want 1 each", sys.queues, sys.probes)
	}
	failure := errors.New("queue unavailable")
	sys.atJobsErr = failure
	next := s.Inspect()
	for _, v := range []Inspection{next, next, s} {
		if ok, err := v.ValidSchedule("ops-first", 1001, generation, "at:1", deadline); ok || !errors.Is(err, failure) {
			t.Fatalf("inventory failure hidden: valid=%v err=%v", ok, err)
		}
	}
	if sys.queues != 3 || sys.probes != 1 {
		t.Fatalf("queue scans=%d probes=%d, want 3 and 1", sys.queues, sys.probes)
	}
}
