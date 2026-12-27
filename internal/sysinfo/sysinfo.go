// Package sysinfo detects the host's package manager, init system, SSH port, and
// account-management dependencies. It invokes bounded external helpers for
// package installation and effective sshd configuration probes.
package sysinfo

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/xxvcc/linux-temp-admin/internal/executil"
	"golang.org/x/sys/unix"
	"net"
)

// sshdConfigPath is overridable in tests.
var sshdConfigPath = "/etc/ssh/sshd_config"

const (
	maxSSHDConfigLine  = 1 << 20
	maxSSHDConfigBytes = int64(16 << 20)
)

var packageCommandOptions = executil.Options{
	Timeout:   30 * time.Minute,
	MaxOutput: 8 << 20,
	ExtraEnv: []string{
		"DEBIAN_FRONTEND=noninteractive",
		"LC_ALL=C",
		"LANG=C",
	},
}

func has(name string) bool { _, err := exec.LookPath(name); return err == nil }

// PackageManager returns the detected package manager, or "" if none is found.
func PackageManager() string {
	switch {
	case has("apt-get"):
		return "apt"
	case has("dnf"):
		return "dnf"
	case has("yum"):
		return "yum"
	case has("apk"):
		return "apk"
	case has("pacman"):
		return "pacman"
	default:
		return ""
	}
}

// InitSystem returns "systemd", "openrc", "sysvinit", or "unknown".
func InitSystem() string {
	booted, err := SystemdBooted()
	return initSystem(booted, err)
}

func initSystem(booted bool, err error) string {
	switch {
	case booted:
		return "systemd"
	case err != nil:
		return "unknown"
	case has("rc-service"):
		return "openrc"
	case has("service"):
		return "sysvinit"
	default:
		return "unknown"
	}
}

// Dep describes a required external capability and its executable alternatives.
type Dep struct {
	Label   string
	Names   []string
	Present bool
}

// RequiredDeps returns the external account-management tools the tool needs.
// needPassword adds chpasswd; needSudo adds both sudo and its mandatory policy
// validator, visudo.
func RequiredDeps(needSudo, needPassword bool) []Dep {
	deps := []Dep{
		{Label: "id", Names: []string{"id"}, Present: has("id")},
		{Label: "useradd", Names: []string{"useradd"}, Present: has("useradd")},
		{Label: "usermod", Names: []string{"usermod"}, Present: has("usermod")},
		{Label: "chage", Names: []string{"chage"}, Present: has("chage")},
		{Label: "userdel", Names: []string{"userdel"}, Present: has("userdel")},
		{Label: "groupdel", Names: []string{"groupdel"}, Present: has("groupdel")},
	}
	if needPassword {
		deps = append(deps, Dep{Label: "chpasswd", Names: []string{"chpasswd"}, Present: has("chpasswd")})
	}
	if needSudo {
		deps = append(deps,
			Dep{Label: "sudo", Names: []string{"sudo"}, Present: has("sudo")},
			Dep{Label: "visudo", Names: []string{"visudo"}, Present: has("visudo")},
		)
	}
	return deps
}

// MissingDeps returns the labels of required tools that are absent.
func MissingDeps(needSudo, needPassword bool) []string {
	var missing []string
	for _, d := range RequiredDeps(needSudo, needPassword) {
		if !d.Present {
			missing = append(missing, d.Label)
		}
	}
	return missing
}

// PackageCandidate maps a tool label to the install package for a package
// manager, or "" if unknown.
func PackageCandidate(label, pm string) string {
	switch label {
	case "useradd", "usermod", "userdel", "groupdel", "chage", "chpasswd":
		switch pm {
		case "apt":
			return "passwd"
		case "dnf", "yum":
			return "shadow-utils"
		case "apk", "pacman":
			return "shadow"
		}
	case "id":
		return "coreutils"
	case "sudo", "visudo":
		return "sudo"
	}
	return ""
}

// InstallPackages installs pkgs using the given package manager. APT refresh
// and installation are both attempted so the operator gets every actionable
// diagnostic, but success requires both phases to succeed: packages may have
// been installed from an old cache even when a non-nil update error is returned.
func InstallPackages(pm string, pkgs []string) error {
	var name string
	var args []string
	var updateErr error
	switch pm {
	case "apt":
		out, err := executil.CombinedOutput("apt-get", []string{"update"}, packageCommandOptions)
		if err != nil {
			updateErr = packageCommandError("apt-get update", out, err)
		}
		name, args = "apt-get", append([]string{"install", "-y"}, pkgs...)
	case "dnf":
		name, args = "dnf", append([]string{"install", "-y"}, pkgs...)
	case "yum":
		name, args = "yum", append([]string{"install", "-y"}, pkgs...)
	case "apk":
		name, args = "apk", append([]string{"add", "--no-cache"}, pkgs...)
	case "pacman":
		// Arch supports only full system upgrades. `pacman -S` can create a partial
		// upgrade when the sync database is newer than installed packages, while
		// `pacman -Syu` would let an account-invite command upgrade the whole host
		// unattended. Neither is an acceptable implicit dependency action.
		return fmt.Errorf("automatic pacman installation is disabled because Arch does not support partial upgrades; run a deliberate full system upgrade and install the required packages first")
	default:
		return fmt.Errorf("unsupported package manager: %q", pm)
	}
	out, installErr := executil.CombinedOutput(name, args, packageCommandOptions)
	if installErr != nil {
		return errors.Join(updateErr, packageCommandError(name+" "+args[0], out, installErr))
	}
	return updateErr
}

func packageCommandError(action string, out []byte, err error) error {
	diagnostic := strings.TrimSpace(string(out))
	if diagnostic == "" {
		return fmt.Errorf("%s: %w", action, err)
	}
	return fmt.Errorf("%s: %w: %s", action, err, diagnostic)
}

// DetectSSHPort returns the configured SSH port, preferring `sshd -T`, then
// sshd_config, and finally 22 when neither source is available. The returned
// port remains a bounded best-effort hint when err is non-nil; callers must
// surface that diagnostic instead of presenting the fallback as authoritative.
func DetectSSHPort() (int, error) {
	var effectiveErr error
	if has(sshdCommand) {
		if p, err := sshPortFromSshdT(); err == nil {
			return p, nil
		} else {
			effectiveErr = err
		}
	}

	p, found, configErr := sshPortFromConfig(sshdConfigPath)
	if configErr == nil {
		if found {
			if effectiveErr != nil {
				return p, fmt.Errorf("effective SSH port probe failed; static sshd_config suggests port %d: %w", p, effectiveErr)
			}
			return p, nil
		}
		if effectiveErr != nil {
			return 22, fmt.Errorf("effective SSH port probe failed; defaulting to port 22: %w", effectiveErr)
		}
		return 22, nil
	}

	// An absent config is the documented default case when sshd is not installed.
	// Any other read or parse failure must remain visible to the caller.
	if errors.Is(configErr, os.ErrNotExist) && effectiveErr == nil {
		return 22, nil
	}
	if !found {
		p = 22
	}
	configErr = fmt.Errorf("read SSH port from %s: %w", sshdConfigPath, configErr)
	if effectiveErr != nil {
		return p, errors.Join(effectiveErr, configErr)
	}
	return p, configErr
}

func sshPortFromSshdT() (int, error) {
	cfg, err := SSHDEffective("")
	if err != nil {
		return 0, err
	}
	// listenaddress is authoritative, not port. OpenSSH's ListenAddress with an
	// explicit port creates a listener on it without adding to options->ports, and
	// fill_default_server_options still leaves ports[0] = 22, so `sshd -T` prints
	// "port 22" for a host that listens only on 2222. Reading port alone therefore
	// hands the invitee a port nothing is listening on, confidently and without a
	// warning. sshd -T always renders every listener as a listenaddress with an
	// explicit port, including the default one, so the listener set is complete.
	if ports, ok := sshdListenPorts(cfg); ok {
		switch len(ports) {
		case 1:
			for port := range ports {
				return port, nil
			}
		default:
			// Several distinct listener ports: which one an invitee should use is the
			// operator's decision, not a guess this tool may make. Fail closed so the
			// caller demands an explicit --port.
			return 0, fmt.Errorf("sshd listens on %d different ports; pass an explicit port", len(ports))
		}
	}
	// Only use a bare Port when no listener data was supplied. A partial
	// listener set or competing Port values require an explicit choice.
	if cfg.Has("listenaddress") {
		return 0, fmt.Errorf("sshd -T returned an unreadable listener address")
	}
	raw := cfg.First("port")
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("sshd -T returned invalid port %q", raw)
	}
	for _, extra := range cfg.Values("port")[1:] {
		if n, err := strconv.Atoi(extra); err != nil || n != p {
			return 0, fmt.Errorf("sshd -T returned ambiguous port values; pass an explicit port")
		}
	}
	return p, nil
}

// sshdListenPorts returns the distinct ports of every listenaddress sshd -T
// reported. ok is false when there are none to read, or when any entry cannot be
// parsed — an unreadable listener must not silently narrow the set.
func sshdListenPorts(cfg *SSHDConfig) (map[int]struct{}, bool) {
	values := cfg.Values("listenaddress")
	if len(values) == 0 {
		return nil, false
	}
	ports := make(map[int]struct{}, len(values))
	for _, value := range values {
		_, rawPort, splitErr := net.SplitHostPort(strings.TrimSpace(value))
		if splitErr != nil {
			return nil, false
		}
		port, convErr := strconv.Atoi(rawPort)
		if convErr != nil || port < 1 || port > 65535 {
			return nil, false
		}
		ports[port] = struct{}{}
	}
	return ports, true
}

// sshPortFromConfig reports a directly configured Port and whether one was
// found. A non-nil error means any such value is only a hint for diagnostics.
func sshPortFromConfig(path string) (int, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, false, err
	}
	if !fi.Mode().IsRegular() {
		return 0, false, fmt.Errorf("sshd config %s is not a regular non-symlink file", path)
	}
	if fi.Size() > maxSSHDConfigBytes {
		return 0, false, fmt.Errorf("sshd config %s exceeds %d-byte limit", path, maxSSHDConfigBytes)
	}
	limited := &io.LimitedReader{R: f, N: maxSSHDConfigBytes + 1}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 64<<10), maxSSHDConfigLine)
	var port int
	found, hasInclude := false, false
	for sc.Scan() {
		keyword, args, complete := parseSSHDDirective(sc.Text())
		if !complete {
			return 0, false, fmt.Errorf("sshd config %s contains a directive the static port fallback cannot parse", path)
		}
		if keyword == "" && len(args) != 0 {
			// sshd treats a leading '=' as the keyword/value separator and honours the
			// directive after it, so "=Port 2244" IS a Port line. The Match/Include
			// scanner in sshd.go fails closed on exactly this shape; skipping it here
			// dropped the directive silently and defeated the hasInclude completeness
			// guard with an "=Include" line.
			return 0, false, fmt.Errorf("sshd config %s contains a directive the static port fallback cannot parse", path)
		}
		if keyword == "" {
			continue
		}
		if strings.EqualFold(keyword, "include") {
			if len(args) == 0 {
				return 0, false, fmt.Errorf("sshd config %s contains Include without a value", path)
			}
			hasInclude = true
			continue
		}
		if strings.EqualFold(keyword, "listenaddress") {
			// sshd also takes its port from a ListenAddress that carries one, so a
			// config that sets the port only that way has a port this scan cannot
			// see. Silently returning "no port configured" for such a host is the
			// same silent-drop shape the leading-'=' guard above rejects, so refuse
			// rather than answer from an incomplete read.
			if len(args) != 1 {
				return 0, false, fmt.Errorf("sshd config %s contains ListenAddress without exactly one value", path)
			}
			if _, portText, splitErr := net.SplitHostPort(args[0]); splitErr == nil && portText != "" {
				return 0, false, fmt.Errorf("sshd config %s sets the port through ListenAddress, which the static port fallback cannot resolve", path)
			}
			continue
		}
		if !strings.EqualFold(keyword, "port") {
			continue
		}
		if len(args) != 1 {
			return 0, false, fmt.Errorf("sshd config %s contains Port without exactly one value", path)
		}
		p, err := strconv.Atoi(args[0])
		if err != nil || p < 1 || p > 65535 {
			return 0, false, fmt.Errorf("sshd config %s contains invalid Port value %q", path, args[0])
		}
		if found && p != port {
			return 0, false, fmt.Errorf("sshd config %s specifies multiple different ports; pass an explicit port", path)
		}
		port, found = p, true
	}
	if err := sc.Err(); err != nil {
		return 0, false, fmt.Errorf("scan sshd config %s: %w", path, err)
	}
	if limited.N == 0 {
		return 0, false, fmt.Errorf("sshd config %s exceeds %d-byte limit", path, maxSSHDConfigBytes)
	}
	if hasInclude {
		// An included ListenAddress can select a different port even when
		// the main file specifies Port. Another Port can add more listeners.
		return port, found, fmt.Errorf("sshd config %s has unexpanded Include directives; static port detection is incomplete", path)
	}
	return port, found, nil
}
