//go:build integration

// Package integrationtest contains destructive test helpers that are compiled
// only for the explicitly requested root integration suite.
package integrationtest

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xxvcc/linux-temp-admin/internal/validate"
	"golang.org/x/sys/unix"
)

var (
	runUserdel = func(args ...string) ([]byte, error) {
		return exec.Command("userdel", args...).CombinedOutput()
	}
	passwdDatabasePath        = "/etc/passwd"
	homeRoot                  = "/home"
	statFixturePath           = os.Lstat
	lookupSystemUser          = user.Lookup
	lookupSystemGroup         = user.LookupGroup // retained as a narrow test adapter
	inspectLocalGroupDatabase = inspectLocalGroupDatabaseFiles
	groupDatabasePath         = "/etc/group"
	gshadowDatabasePath       = "/etc/gshadow"
)

const maxLocalGroupDatabaseBytes = 64 << 20

type localGroupArtifacts struct {
	group          bool
	gshadow        bool
	gshadowPresent bool
}

// Name preserves a short test hint while giving each fixture an independent
// 64-bit suffix. A collision is a hard error at preflight, never a cleanup.
func Name(hint string) string {
	var suffix [8]byte
	_, _ = rand.Read(suffix[:])
	return hint[:min(15, len(hint))] + "-" + hex.EncodeToString(suffix[:])
}

type fixtureTest interface {
	Helper()
	Fatalf(string, ...any)
	Errorf(string, ...any)
	Cleanup(func())
}

// Account owns one successful useradd observation. A name and a clean
// preflight alone can never authorize removing a user or group.
type Account struct {
	name    string
	created *localAccount
}

type localAccount struct {
	uid, gid, gecos, home, shell string
}

func RequireUserAbsent(t fixtureTest, name string) *Account {
	t.Helper()
	if err := verifyAbsent(name); err != nil {
		t.Fatalf("refusing integration fixture %q: %v", name, err)
		return nil
	}
	account := &Account{name: name}
	t.Cleanup(func() {
		if err := account.Remove(); err != nil {
			t.Errorf("cleanup integration fixture %q: %v", name, err)
		}
	})
	return account
}

func testAccountName(name string) bool {
	return validate.Username(name) && (strings.HasPrefix(name, "xxvcc-") || strings.HasPrefix(name, "lta"))
}

func verifyAbsent(name string) error {
	if !testAccountName(name) {
		return fmt.Errorf("outside integration namespace")
	}
	if err := confirmUserAbsent(name); err != nil {
		return err
	}
	if _, exists, err := readAccount(name); err != nil || exists {
		return errors.Join(fmt.Errorf("cannot prove local account absence"), err)
	}
	if _, err := lookupSystemGroup(name); err == nil {
		return fmt.Errorf("same-name group already exists")
	} else {
		var unknown user.UnknownGroupError
		if !errors.As(err, &unknown) {
			return fmt.Errorf("cannot verify group absence: %w", err)
		}
	}
	state, err := inspectLocalGroupDatabase(name)
	if err != nil || state.group || state.gshadow {
		return errors.Join(fmt.Errorf("cannot prove local group and gshadow absence"), err)
	}
	for _, root := range []string{homeRoot, "/var/mail", "/var/spool/mail"} {
		path := filepath.Join(root, name)
		if _, err := statFixturePath(path); !os.IsNotExist(err) {
			return errors.Join(fmt.Errorf("cannot prove absence of %s", path), err)
		}
	}
	return nil
}

func readAccount(name string) (localAccount, bool, error) {
	data, err := readBoundedDatabase(passwdDatabasePath, false)
	if err != nil {
		return localAccount{}, false, err
	}
	var account localAccount
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, name+":") {
			continue
		}
		f := strings.Split(line, ":")
		if found || len(f) != 7 {
			return localAccount{}, false, fmt.Errorf("ambiguous local passwd entry")
		}
		account = localAccount{uid: f[2], gid: f[3], gecos: f[4], home: f[5], shell: f[6]}
		found = true
	}
	return account, found, nil
}

// Runner mirrors the account manager's command interface without importing
// internal/user, whose integration suite also uses this package.
type Runner interface {
	Run(string, ...string) error
	RunInput(string, string, ...string) error
	Look(string) bool
}

type observingRunner struct {
	Runner
	account *Account
}

// Observe records successful tool-created fixtures, including the exact
// marker change performed by usermod during invitation.
func (a *Account) Observe(r Runner) Runner {
	return observingRunner{Runner: r, account: a}
}

func (r observingRunner) Run(command string, args ...string) error {
	if command == "useradd" {
		return r.account.create(args, func() error { return r.Runner.Run(command, args...) })
	}
	if command == "usermod" && len(args) == 3 && args[0] == "-c" && args[2] == r.account.name {
		if err := r.account.verifyOwner(); err != nil {
			return err
		}
		if err := r.Runner.Run(command, args...); err != nil {
			return err
		}
		r.account.created.gecos = args[1]
		return r.account.verifyOwner()
	}
	return r.Runner.Run(command, args...)
}

func (a *Account) Add(args ...string) error {
	return a.create(args, func() error {
		out, err := exec.Command("useradd", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("useradd: %w%s", err, commandDiagnostic(out))
		}
		return nil
	})
}

func (a *Account) create(args []string, run func() error) error {
	if len(args) == 0 || args[len(args)-1] != a.name || a.created != nil {
		return fmt.Errorf("unexpected fixture identity")
	}
	if err := verifyAbsent(a.name); err != nil {
		return err
	}
	if err := run(); err != nil {
		return err
	}
	entry, exists, err := readAccount(a.name)
	if err != nil || !exists {
		return errors.Join(fmt.Errorf("cannot verify successful useradd"), err)
	}
	uid, uidErr := strconv.Atoi(entry.uid)
	gid, gidErr := strconv.Atoi(entry.gid)
	if uidErr != nil || gidErr != nil || uid < 1000 || !validate.AccountID(uid) || !validate.AccountID(gid) ||
		entry.home != filepath.Join(homeRoot, a.name) || entry.shell == "" {
		return fmt.Errorf("unsafe fixture identity")
	}
	for idx, arg := range args[:len(args)-1] {
		if (arg == "-u" && args[idx+1] != entry.uid) || (arg == "-c" && args[idx+1] != entry.gecos) ||
			(arg == "-s" && args[idx+1] != entry.shell) {
			return fmt.Errorf("created identity differs from useradd request")
		}
	}
	a.created = &entry
	return a.verifyOwner()
}

func (a *Account) verifyOwner() error {
	if !testAccountName(a.name) || a.created == nil {
		return fmt.Errorf("no successful useradd witness")
	}
	pw, ok, err := readAccount(a.name)
	if err != nil || !ok || pw != *a.created {
		return errors.Join(fmt.Errorf("fixture passwd identity changed"), err)
	}
	account, err := lookupSystemUser(a.name)
	if err != nil || account.Username != a.name || account.Uid != pw.uid || account.Gid != pw.gid || account.HomeDir != pw.home {
		return errors.Join(fmt.Errorf("fixture NSS identity changed"), err)
	}
	return nil
}

// Remove deliberately omits userdel --force. Unexpected user, group or Home
// state fails the test and is left for disposal with the isolated test host.
func (a *Account) Remove() error {
	if a.created == nil {
		return verifyAbsent(a.name)
	}
	_, live, err := readAccount(a.name)
	if err != nil {
		return err
	}
	var cleanupErr error
	if live {
		if err := a.verifyOwner(); err != nil {
			return err
		}
		var st unix.Stat_t
		if err := unix.Lstat(a.created.home, &st); err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR || strconv.FormatUint(uint64(st.Uid), 10) != a.created.uid {
				return fmt.Errorf("unverified fixture Home")
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return err
		}
		out, removeErr := runUserdel("-r", "--", a.name)
		if err := confirmUserAbsent(a.name); err != nil {
			return errors.Join(fmt.Errorf("userdel did not remove fixture%s: %w", commandDiagnostic(out), err), removeErr)
		}
		if removeErr != nil {
			cleanupErr = fmt.Errorf("userdel removed fixture but reported incomplete cleanup%s: %w", commandDiagnostic(out), removeErr)
		}
	}
	if err := verifyAbsent(a.name); err != nil {
		return errors.Join(cleanupErr, err)
	}
	a.created = nil
	return cleanupErr
}

func confirmUserAbsent(name string) error {
	if _, err := lookupSystemUser(name); err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return nil
		}
		return fmt.Errorf("cannot verify account absence: %w", err)
	}
	return fmt.Errorf("account still exists")
}

func inspectLocalGroupDatabaseFiles(name string) (localGroupArtifacts, error) {
	groupData, err := readBoundedDatabase(groupDatabasePath, false)
	if err != nil {
		return localGroupArtifacts{}, fmt.Errorf("read group database: %w", err)
	}
	groupFound, err := databaseHasName(groupData, name, true)
	if err != nil {
		return localGroupArtifacts{}, fmt.Errorf("parse group database: %w", err)
	}
	gshadowData, err := readBoundedDatabase(gshadowDatabasePath, true)
	if errors.Is(err, os.ErrNotExist) {
		return localGroupArtifacts{group: groupFound}, nil
	}
	if err != nil {
		return localGroupArtifacts{}, fmt.Errorf("read gshadow database: %w", err)
	}
	gshadowFound, err := databaseHasName(gshadowData, name, false)
	if err != nil {
		return localGroupArtifacts{}, fmt.Errorf("parse gshadow database: %w", err)
	}
	return localGroupArtifacts{group: groupFound, gshadow: gshadowFound, gshadowPresent: true}, nil
}

func readBoundedDatabase(path string, optional bool) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if optional && errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > maxLocalGroupDatabaseBytes {
		return nil, fmt.Errorf("%s exceeds %d-byte limit", path, maxLocalGroupDatabaseBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxLocalGroupDatabaseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxLocalGroupDatabaseBytes {
		return nil, fmt.Errorf("%s exceeds %d-byte limit", path, maxLocalGroupDatabaseBytes)
	}
	return data, nil
}

func databaseHasName(data []byte, name string, parseGID bool) (bool, error) {
	seen := make(map[string]bool)
	found := false
	for lineNumber, line := range strings.Split(string(data), "\n") {
		// Like libc, ignore leading ASCII whitespace when classifying blank,
		// comment and NIS compatibility lines. Parse real records unchanged.
		trimmed := strings.TrimLeft(line, " \t\r\v\f")
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == '+' || trimmed[0] == '-' {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 4 || parts[0] == "" {
			return false, fmt.Errorf("malformed entry at line %d", lineNumber+1)
		}
		if seen[parts[0]] {
			return false, fmt.Errorf("duplicate entry for %s", parts[0])
		}
		seen[parts[0]] = true
		if parseGID {
			gid, err := strconv.ParseUint(parts[2], 10, 32)
			if err != nil || gid == 1<<32-1 {
				return false, fmt.Errorf("malformed GID at line %d", lineNumber+1)
			}
		}
		if parts[0] == name {
			found = true
		}
	}
	return found, nil
}

func commandDiagnostic(out []byte) string {
	diagnostic := strings.TrimSpace(string(out))
	if diagnostic == "" {
		return ""
	}
	return fmt.Sprintf(": %s", diagnostic)
}
