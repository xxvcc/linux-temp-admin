package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xxvcc/linux-temp-admin/internal/registry"
	"github.com/xxvcc/linux-temp-admin/internal/user"
	"golang.org/x/sys/unix"
)

type shortInviteWriter struct{}

func (shortInviteWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestInviteOutputRejectsShortWrite(t *testing.T) {
	a := &App{Out: shortInviteWriter{}}
	if err := a.writeInviteOutput([]byte("dummy")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("error: %v", err)
	}
}

// Use a subprocess: testing an ordinary io.Writer cannot detect default
// termination by SIGPIPE on file descriptors 1 and 2.
func TestClosedStandardStreamsAllowInviteRollback(t *testing.T) {
	if os.Getenv("LTA_TEST_CLOSED_STDIO") == "1" {
		// Use the real signal setup. Neither the version nor the diagnostic
		// below must prevent the transaction from observing an output error.
		Run([]string{"--lang", "en", "version"})
		a := &App{Out: os.Stdout, Err: os.Stderr}
		tx := newInviteTransaction(a, invitePlan{username: "lta-pipe"})
		cleaned := false
		tx.cleanups = append(tx.cleanups, func() error { cleaned = true; return nil })
		err := a.printInvite(inviteBundle{password: []byte("synthetic")})
		if !errors.Is(err, syscall.EPIPE) {
			os.Exit(2)
		}
		tx.failf("output failed: %v", err)
		if !cleaned {
			os.Exit(3)
		}
		os.Exit(0)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	c := exec.Command(os.Args[0], "-test.run=^TestClosedStandardStreamsAllowInviteRollback$")
	c.Env = append(os.Environ(), "LTA_TEST_CLOSED_STDIO=1")
	c.Stdout, c.Stderr = w, w
	if err := c.Run(); err != nil {
		t.Fatalf("child did not reach cleanup: %v", err)
	}
}

func TestPipeOutputTimesOutAndLeavesCallerFlagsAlone(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	flags, err := unix.FcntlInt(w.Fd(), unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	output, closeOutput := commandOutput(w, 50*time.Millisecond)
	defer closeOutput()
	limit, err := unix.FcntlInt(w.Fd(), unix.F_GETPIPE_SZ, 0)
	if err != nil {
		t.Fatal(err)
	}
	a := App{Out: output}
	if !a.inviteStreamsReady() {
		t.Fatal("rejected a live credential pipe")
	}
	got := make(chan error, 1)
	go func() { got <- a.writeInviteOutput(bytes.Repeat([]byte{'X'}, limit+1)) }()
	select {
	case err := <-got:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("stalled output: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked output held the transaction")
	}
	after, err := unix.FcntlInt(w.Fd(), unix.F_GETFL, 0)
	if err != nil || flags != after {
		t.Fatalf("inherited flags %x -> %x: %v", flags, after, err)
	}
}

func TestDoctorWarnsAboutInterruptedInviteDelivery(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned temporary store required")
	}
	a, _, diag := newTestApp(t, "")
	r := registry.Record{User: "lta-pipe", UID: 2300, Generation: strings.Repeat("a", 32), IdentityBound: true, SequentialID: true, Port: 22}
	marker, err := user.ManagedGECOSForGeneration(r.Generation)
	if err != nil {
		t.Fatal(err)
	}
	a.LookupUser = func(name string) (user.Passwd, bool, error) {
		return user.Passwd{Name: name, UID: r.UID, GID: r.UID, GECOS: marker, Shell: "/bin/bash", Home: "/home/" + name}, true, nil
	}
	if err := a.Registry.Init(); err != nil {
		t.Fatal(err)
	}
	if err := a.Registry.BeginDelivery(r); err != nil {
		t.Fatal(err)
	}
	if a.doctorRegisteredAccountIdentity(a.observeAccount(r)).status() == 0 || !strings.Contains(diag.String(), "delivery is uncertain") {
		t.Fatalf("doctor missed interrupted delivery: %v", diag)
	}
	if err := a.Registry.FinishDelivery(r); err != nil {
		t.Fatal(err)
	}
	if a.doctorRegisteredAccountIdentity(a.observeAccount(r)).status() != 0 {
		t.Fatalf("unexpected warning after delivery: %v", diag)
	}
}

func TestInviteRejectsUnusablePipeBeforeMutationAndRestoresStreams(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	a, _, diag := newTestApp(t, "")
	a.Out = w
	if rc := a.invite([]string{"--allow-non-tty-private-key-output", "--yes", "--host", "192.0.2.1"}); rc == 0 ||
		!strings.Contains(diag.String(), "invite output channel unavailable") || a.Out != w || a.Err != diag {
		t.Fatalf("closed pipe preflight: rc=%d, diagnostic=%q", rc, diag.String())
	}
	if _, err := os.Lstat(a.Registry.File); !os.IsNotExist(err) {
		t.Fatalf("unexpected registry mutation: %v", err)
	}
}
