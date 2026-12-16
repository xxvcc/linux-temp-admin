package cli

import (
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// A broken pipe or short write must reach the transaction's rollback path.
// Never retry a partial invite on a different output channel.
func (a *App) writeInviteOutput(data []byte) error {
	n, err := a.Out.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// Standard streams inherited from the shell are normally blocking. A stalled
// pipe must not hold the lifecycle lock forever, including during diagnostics
// and rollback. Reopen only an already-writable pipe, with its own file status
// flags, so O_NONBLOCK never leaks back to the caller's open file description.
type pipeOutput struct {
	file    *os.File
	timeout time.Duration
	failed  error
}

func commandOutput(output io.Writer, timeout time.Duration) (io.Writer, func()) {
	nop := func() {}
	f, ok := output.(*os.File)
	if !ok {
		return output, nop
	}
	fi, err := f.Stat()
	if err != nil {
		return &pipeOutput{failed: err}, nop
	}
	if fi.Mode()&os.ModeNamedPipe == 0 {
		return f, nop
	}
	w := &pipeOutput{timeout: timeout}
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE == unix.O_RDONLY || flags&unix.O_PATH != 0 {
		w.failed = unix.EBADF
		return w, nop
	}
	p, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), os.O_WRONLY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		w.failed = err
		return w, nop
	}
	opened, err := p.Stat()
	if err != nil || !os.SameFile(fi, opened) {
		p.Close()
		w.failed = fmt.Errorf("output pipe identity changed")
		return w, nop
	}
	w.file = p
	return w, func() { _ = p.Close() }
}

// Limit the independent descriptors to the invitation. Read-only commands
// may run with an inherited writable pipe that their own UID cannot reopen.
func (a *App) boundInviteStreams() func() {
	out, diagnostics := a.Out, a.Err
	var closeOut, closeDiagnostics func()
	a.Out, closeOut = commandOutput(out, 10*time.Second)
	a.Err, closeDiagnostics = commandOutput(diagnostics, 2*time.Second)
	return func() {
		a.Out, a.Err = out, diagnostics
		closeOut()
		closeDiagnostics()
	}
}

func (a *App) inviteStreamsReady() bool {
	for _, stream := range []io.Writer{a.Out, a.Err} {
		w, ok := stream.(*pipeOutput)
		if !ok {
			continue
		}
		// Reopening a pipe can succeed even if its last reader is gone.
		// Poll for errors without writing any bytes to the credential stream.
		if w.failed == nil {
			fds := []unix.PollFd{{Fd: int32(w.file.Fd()), Events: unix.POLLOUT}}
			if _, err := unix.Poll(fds, 0); err != nil {
				w.failed = err
			} else if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
				w.failed = unix.EPIPE
			}
		}
		if w.failed != nil {
			a.errorf("%s: %v", a.P.M("邀请输出通道不可用", "invite output channel unavailable"), w.failed)
			return false
		}
	}
	return true
}

func (w *pipeOutput) Write(data []byte) (int, error) {
	if w.failed != nil {
		return 0, w.failed
	}
	if err := w.file.SetWriteDeadline(time.Now().Add(w.timeout)); err != nil {
		w.failed = err
		return 0, err
	}
	n, err := w.file.Write(data)
	// Do not wait for another timeout for every line of rollback output.
	if err != nil {
		w.failed = err
	}
	return n, err
}
