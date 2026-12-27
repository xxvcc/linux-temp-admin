package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xxvcc/linux-temp-admin/internal/expiry"
	"github.com/xxvcc/linux-temp-admin/internal/i18n"
	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/schedule"
	"github.com/xxvcc/linux-temp-admin/internal/sshdconf"
	"github.com/xxvcc/linux-temp-admin/internal/sudoers"
	"github.com/xxvcc/linux-temp-admin/internal/user"
)

// Only read operations are wired. An unexpected queue mutation fails the test.
type doctorQueue struct {
	schedule.System
	jobs          []schedule.AtJob
	scans, probes int
}

func (s *doctorQueue) HasSystemctl() bool                { return false }
func (s *doctorQueue) HasAt() bool                       { return true }
func (s *doctorQueue) AtJobs() ([]schedule.AtJob, error) { s.scans++; return s.jobs, nil }
func (s *doctorQueue) AtDaemonReady() (bool, error)      { s.probes++; return true, nil }

type doctorFixture struct {
	app         *App
	diagnostics *bytes.Buffer
	queue       *doctorQueue
	users       map[string]user.Passwd
	lookups     int
}

// Include all three sources of name-scoped artifacts for each registry row.
// The real registry and directories are private to the fixture.
func newDoctorFixture(t testing.TB, n int) *doctorFixture {
	t.Helper()
	requireRootRegistryFixture(t)
	a, _, diag := newTestApp(t, "")
	a.Out = io.Discard
	f := &doctorFixture{app: a, diagnostics: diag, queue: &doctorQueue{}, users: make(map[string]user.Passwd, n)}
	a.Sudoers = &sudoers.Manager{Dir: t.TempDir()}
	a.SSHD = &sshdconf.Manager{Dir: t.TempDir()}
	a.Scheduler = &schedule.Scheduler{Sys: f.queue, SystemdDir: t.TempDir(), InstallPath: "/fixture/linux-temp-admin", Now: a.Now, UnitPrefix: "fixture-"}
	a.LookupUser = func(name string) (user.Passwd, bool, error) {
		f.lookups++
		pw, ok := f.users[name]
		return pw, ok, nil
	}
	if err := a.Registry.Init(); err != nil {
		t.Fatal(err)
	}
	reserveTestIdentity(t, a, 2300+n)
	deadline := a.Now().Add(time.Hour)
	for i := 1; i <= n; i++ {
		id := strconv.Itoa(i)
		r := registry.Record{User: "ops-" + id, UID: 2300 + i, Generation: fmt.Sprintf("%032x", i),
			IdentityBound: true, SequentialID: true, Port: 22, Sudo: true, AutoRevoke: true,
			AutoUnit: "at:" + id, Expires: expiry.Display(deadline)}
		if err := a.Registry.Record(r); err != nil {
			t.Fatal(err)
		}
		gecos, err := user.ManagedGECOSForGeneration(r.Generation)
		if err != nil {
			t.Fatal(err)
		}
		f.users[r.User] = user.Passwd{Name: r.User, UID: r.UID, GID: r.UID, Home: "/home/" + r.User, Shell: "/bin/sh", GECOS: gecos}
		for _, file := range []string{a.SSHD.FilePath(r.User), a.Sudoers.FilePath(r.User)} {
			if err := os.WriteFile(file, nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		f.queue.jobs = append(f.queue.jobs, schedule.AtJob{ID: id, ScheduledAt: deadline, Body: a.Scheduler.RevokeCommand(r.User, r.UID, r.Generation)})
	}
	return f
}

func TestDoctorAccountInventory(t *testing.T) {
	for _, n := range []int{1, 10, 100} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			f := newDoctorFixture(t, n)
			if result := f.app.doctorAccounts(); result.status() != 0 {
				t.Fatal(f.diagnostics.String())
			}
			if f.lookups != n {
				t.Fatalf("got %d lookups for %d accounts", f.lookups, n)
			}
			if f.queue.scans != 1 || f.queue.probes != 1 {
				t.Fatalf("queue scans=%d probes=%d", f.queue.scans, f.queue.probes)
			}
			t.Logf("accounts=%d lookups=%d queue scans=%d", n, f.lookups, f.queue.scans)
		})
	}
}

func TestDoctorAccountDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name             string
		setup            func(*testing.T, *doctorFixture)
		en, zh           string
		avoidEN, avoidZH string
		wantAccountAfter bool
	}{
		{"absent", func(_ *testing.T, f *doctorFixture) { delete(f.users, "ops-1") },
			"registry row points to an absent account", "登记指向已不存在的账号", "cannot verify registered account", "无法验证登记账号身份", true},
		{"lookup failure", func(_ *testing.T, f *doctorFixture) {
			f.app.LookupUser = func(string) (user.Passwd, bool, error) { return user.Passwd{}, false, errors.New("passwd unavailable") }
		}, "cannot verify registered account identity", "无法验证登记账号身份", "--compact", "--compact", true},
		{"unreadable registry", func(t *testing.T, f *doctorFixture) {
			if err := os.WriteFile(f.app.Registry.File, []byte("corrupt\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}, "cannot read registry", "无法读取注册表", "--compact", "--compact", false},
		{"invalid registry layout", func(_ *testing.T, f *doctorFixture) {
			f.app.Registry.Lock = f.app.Registry.File
		}, "cannot read registry", "无法读取注册表", "--compact", "--compact", false},
		{"missing sequence with missing account", func(t *testing.T, f *doctorFixture) {
			if err := os.Remove(filepath.Join(f.app.Registry.Dir, "identity-sequence")); err != nil {
				t.Fatal(err)
			}
			delete(f.users, "ops-1")
		}, "v5 registry is missing identity-sequence", "v5 登记表缺少 identity-sequence", "cannot read registry", "无法读取注册表", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDoctorFixture(t, 1)
			tc.setup(t, f)
			for _, lang := range []i18n.Lang{i18n.EN, i18n.ZH} {
				f.app.P.Lang = lang
				f.diagnostics.Reset()
				result := f.app.doctorAccounts()
				msg := f.diagnostics.String()
				want := f.app.P.M(tc.zh, tc.en)
				avoid := f.app.P.M(tc.avoidZH, tc.avoidEN)
				if result.status() != 1 || !strings.Contains(msg, want) || strings.Contains(msg, avoid) {
					t.Fatalf("lang=%v status=%d diagnostics=%q", lang, result.status(), msg)
				}
				if tc.wantAccountAfter && strings.Index(msg, "ops-1") <= strings.Index(msg, want) {
					t.Fatalf("missing or out-of-order account name: %s", msg)
				}
				if !tc.wantAccountAfter && f.lookups != 0 {
					t.Fatalf("queried %d accounts with an unusable registry", f.lookups)
				}
			}
		})
	}
}

func BenchmarkDoctorAccounts(b *testing.B) {
	for _, n := range []int{1, 10, 100} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			f := newDoctorFixture(b, n)
			f.app.Err = io.Discard
			b.ReportAllocs()
			for b.Loop() {
				if result := f.app.doctorAccounts(); result.status() != 0 {
					b.Fatal("unhealthy account fixture")
				}
			}
			b.ReportMetric(float64(f.lookups)/float64(b.N), "lookups/op")
			b.ReportMetric(float64(f.queue.scans)/float64(b.N), "scans/op")
		})
	}
}

// Replace the registry after its first read, while the report is still in
// progress. Only the current diagnostic should use the old identity.
func TestDoctorDoesNotShareItsInventoryWithCleanupOrAnotherReport(t *testing.T) {
	f := newDoctorFixture(t, 1)
	a := f.app
	first := a.LookupUser
	a.LookupUser = func(name string) (user.Passwd, bool, error) {
		a.LookupUser = first
		if err := os.Rename(a.Registry.File, a.Registry.File+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(a.Registry.File, []byte(registry.Header+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return first(name)
	}
	if r := a.doctorAccounts(); r.status() != 0 || f.lookups != 1 {
		t.Fatalf("mixed reports: queries=%d, %s", f.lookups, f.diagnostics)
	}
	for _, keep := range []func(string) (bool, error){a.accountIsOursAndLive, a.accountNeedsAutoRevoke} {
		if ok, err := keep("ops-1"); err != nil || ok {
			t.Fatalf("cleanup used a stale row: keep=%v err=%v", ok, err)
		}
	}
	if r := a.doctorAccounts(); r.status() != 1 || !strings.Contains(f.diagnostics.String(), "orphaned sudo grant") || f.lookups != 1 {
		t.Fatalf("next report used a stale row: queries=%d, %s", f.lookups, f.diagnostics)
	}
}

func TestDoctorRefreshesAccountsErrorsAndQueueBetweenReports(t *testing.T) {
	f := newDoctorFixture(t, 1)
	a := f.app
	lookup := a.LookupUser
	var lookupErr error
	a.LookupUser = func(name string) (user.Passwd, bool, error) {
		pw, ok, _ := lookup(name)
		return pw, ok, lookupErr
	}
	run := func(want string) {
		t.Helper()
		f.lookups = 0
		f.diagnostics.Reset()
		r := a.doctorAccounts()
		if f.lookups != 1 || (r.status() == 0) != (want == "") || !strings.Contains(f.diagnostics.String(), want) {
			t.Fatalf("want %q, got status=%d lookups=%d diagnostics=%s", want, r.status(), f.lookups, f.diagnostics)
		}
	}
	lookupErr = errors.New("lookup unavailable")
	run(lookupErr.Error())
	lookupErr = nil
	run("")
	pw := f.users["ops-1"]
	delete(f.users, pw.Name)
	run("absent account")
	f.users[pw.Name] = pw
	f.queue.jobs = nil
	run("no valid task")
}

func TestDoctorNoAtBackendSkipsQueueChecks(t *testing.T) {
	f := newDoctorFixture(t, 0)
	f.app.Scheduler.Sys = doctorNoAt{f.queue}
	if r := f.app.doctorAccounts(); r.status() != 0 || f.queue.scans != 0 || f.queue.probes != 0 {
		t.Fatalf("unexpected at probe: scans=%d probes=%d diagnostics=%s", f.queue.scans, f.queue.probes, f.diagnostics)
	}
}

type doctorNoAt struct{ *doctorQueue }

func (doctorNoAt) HasAt() bool { return false }
