"""Exercise a rendered invitation inside a private, interactive Bash PTY."""
import os
from pathlib import Path
import pty
import pwd
import signal
import sys
import termios

# All inputs are generated solely for this test. Never run the ssh login line.
home = Path.cwd()
history = home / "history"
prompt = b"LTA-TEST> "
command, target, paste, saved = (s.encode() for s in sys.argv[1:])
key = sys.stdin.buffer.read()
dest = home / target.decode()
# Readline manages ECHO itself while waiting at PS1. Test with and without
# it, and check the tty immediately before each prompt in both modes.
signal.alarm(9)
pid, fd = pty.fork()
if pid == 0:
    options = ["--noediting"] if paste == b"Paste only if correct" else []
    os.execve("/bin/bash", ["bash", "--noprofile", "--norc", *options, "-i"], {
        "HOME": str(home), "HISTFILE": str(history), "PATH": "/usr/bin:/bin",
        "PROMPT_COMMAND": '[[ $(stty -g) = "$initial" ]] || echo TTY_CHANGED',
        "initial": os.popen("stty -g").read().strip(),
        "PS1": prompt.decode(), "TERM": "dumb", "LC_ALL": "C",
    })


def wait_for(marker):
    data = bytearray()
    while marker not in data:
        data.extend(os.read(fd, 4096))
    assert key.splitlines()[1] not in data, "private key echoed to terminal"
    return data


def echo_enabled():
    return termios.tcgetattr(fd)[3] & termios.ECHO


def start():
    os.write(fd, command + b"\n")
    # Match the output line, never the text inside the echoed command.
    data = wait_for(b"\n" + paste)
    # Only inspect the three output lines just before the paste prompt.
    identity, path, warning = data.split(b"\n" + paste, 1)[0].splitlines()[-3:]
    user = pwd.getpwuid(os.geteuid()).pw_name
    assert identity.endswith(os.fsencode(f"{user}@{os.uname().nodename}")), "missing user or device name"
    assert path.endswith(os.fsencode(dest)), "wrong key destination shown"
    assert b"VPS" in warning and b"Ctrl+C" in warning, "missing cancellation warning"
    assert not echo_enabled(), "echo still enabled at paste prompt"


def finish(data):
    while data:
        data = data[os.write(fd, data):]
    result = wait_for(prompt)
    assert b"TTY_CHANGED" not in result, "terminal settings not restored"
    return result


try:
    wait_for(prompt)
    # Cancel immediately, including before the importer starts reading.
    for prefix in (*([b""] * 6), key[:20]):
        start()
        finish(prefix + b"\x03")
    assert not dest.parent.exists(), "cancelled import created a directory"
    for bad in (key.splitlines()[0], key + b"echo extra > unexpected",
                key + b"\n" * 8192 + b"echo extra > unexpected"):
        start()
        finish(bad + b"\n\x04")
        assert not dest.parent.exists(), "bad paste saved"
        assert not (home / "unexpected").exists(), "trailing input executed"
    dest.parent.symlink_to(home / "missing")
    finish(command + b"\n")
    assert dest.parent.is_symlink() and not (home / "missing").exists()
    dest.parent.unlink()
    start()
    assert saved in finish(key + b"\n\x04"), "missing success notice"
    assert dest.read_bytes() == key, "imported key changed"
    assert dest.stat().st_mode & 0o777 == 0o600
    assert dest.parent.stat().st_mode & 0o777 == 0o700
    dest.unlink()

    # An existing .ssh may contain unrelated keys. Never chmod it or
    # replace a pre-existing target, even if it appeared during paste.
    neighbor = dest.parent / "config"
    neighbor.write_bytes(b"keep config")
    dest.parent.chmod(0o770)
    finish(command + b"\n")
    assert not dest.exists() and dest.parent.stat().st_mode & 0o777 == 0o770
    dest.parent.chmod(0o755)
    for link in (neighbor, home / "missing"):
        dest.symlink_to(link)
        finish(command + b"\n")
        assert dest.is_symlink() and not (home / "missing").exists()
        dest.unlink()
    os.mkfifo(dest)
    finish(command + b"\n")
    assert dest.is_fifo()
    dest.unlink()
    dest.mkdir()
    finish(command + b"\n")
    assert dest.is_dir() and not list(dest.iterdir())
    dest.rmdir()
    start()
    dest.write_bytes(b"concurrent")
    finish(key + b"\n\x04")
    assert dest.read_bytes() == b"concurrent"
    dest.unlink()
    start()
    assert saved in finish(key + b"\x04")
    assert dest.read_bytes() == key and dest.stat().st_mode & 0o777 == 0o600
    assert dest.parent.stat().st_mode & 0o777 == 0o755
    assert neighbor.read_bytes() == b"keep config"
    dest.write_bytes(b"keep")
    finish(command + b"\n")
    assert dest.read_bytes() == b"keep", "existing file overwritten"
    os.write(fd, b"exit 0\n")
    assert os.waitpid(pid, 0)[1] == 0
    log = history.read_bytes()
    assert b"/bin/bash -p -c" in log, "interactive history was disabled"
    assert all(line not in log for line in key.splitlines()), "key in history"
finally:
    os.close(fd)
