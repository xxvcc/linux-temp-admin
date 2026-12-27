package schedule

import (
	"sync"
	"time"
)

// Inspection is the read-only part of a scheduler used by a single doctor
// report. A cached queue must never be used for creation or cancellation.
type Inspection interface {
	Orphans(exists func(string) (bool, error), recorded ...string) ([]string, error)
	ValidSchedule(user string, uid int, generation, unit string, deadline time.Time) (bool, error)
	ValidQuarantine(user string, uid int, generation, unit string, deadline time.Time) (bool, error)
}

// Inspect shares one lazy queue inventory and one atd health check, including
// errors, across the orphan scan and per-account checks. Each report starts fresh.
func (s *Scheduler) Inspect() Inspection {
	if s == nil {
		return nil
	}
	view := *s
	if s.Sys != nil {
		view.Sys = inspectionSystem{
			System: s.Sys,
			jobs:   sync.OnceValues(s.Sys.AtJobs),
			ready:  sync.OnceValues(s.Sys.AtDaemonReady),
		}
	}
	return &view
}

type inspectionSystem struct {
	System
	jobs  func() ([]AtJob, error)
	ready func() (bool, error)
}

func (s inspectionSystem) AtJobs() ([]AtJob, error)     { return s.jobs() }
func (s inspectionSystem) AtDaemonReady() (bool, error) { return s.ready() }

// System alone does not include the optional inventory of units known only to PID 1.
func (s inspectionSystem) loadedSystemdUnits() ([]string, error) {
	if lister, ok := s.System.(loadedSystemdUnitLister); ok {
		return lister.loadedSystemdUnits()
	}
	return nil, nil
}
