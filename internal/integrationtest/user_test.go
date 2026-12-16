//go:build integration

package integrationtest

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type cleanupReporter struct {
	helpers int
	errors  []string
	fatals  []string
}

func (r *cleanupReporter) Helper() { r.helpers++ }

func (r *cleanupReporter) Errorf(format string, args ...any) {
	r.errors = append(r.errors, strings.TrimSpace(formatError(format, args...)))
}

func (r *cleanupReporter) Fatalf(format string, args ...any) {
	r.fatals = append(r.fatals, strings.TrimSpace(formatError(format, args...)))
}

func formatError(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}

func (r *cleanupReporter) Cleanup(func()) {}

func isolateUserCleanup(t *testing.T) {
	t.Helper()
	oldRun, oldLookup, oldGroups := runUserdel, lookupSystemUser, lookupSystemGroup
	oldPasswd, oldGroup, oldGshadow := passwdDatabasePath, groupDatabasePath, gshadowDatabasePath
	oldHome, oldStat := homeRoot, statFixturePath
	t.Cleanup(func() {
		runUserdel, lookupSystemUser, lookupSystemGroup = oldRun, oldLookup, oldGroups
		passwdDatabasePath, groupDatabasePath, gshadowDatabasePath = oldPasswd, oldGroup, oldGshadow
		homeRoot, statFixturePath = oldHome, oldStat
	})
	root := t.TempDir()
	homeRoot = root
	passwdDatabasePath = filepath.Join(root, "passwd")
	groupDatabasePath = filepath.Join(root, "group")
	gshadowDatabasePath = filepath.Join(root, "gshadow")
	for _, p := range []string{passwdDatabasePath, groupDatabasePath, gshadowDatabasePath} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	statFixturePath = func(path string) (os.FileInfo, error) {
		if filepath.Dir(path) != root {
			return nil, os.ErrNotExist
		}
		return os.Lstat(path)
	}
	runUserdel = func(...string) ([]byte, error) {
		t.Fatal("unverified account reached userdel")
		return nil, errors.New("forbidden")
	}
	lookupSystemGroup = func(name string) (*user.Group, error) { return nil, user.UnknownGroupError(name) }
	lookupSystemUser = func(name string) (*user.User, error) {
		current, live, err := readAccount(name)
		if err != nil {
			return nil, err
		}
		if !live {
			return nil, user.UnknownUserError(name)
		}
		return &user.User{Username: name, Uid: current.uid, Gid: current.gid, HomeDir: current.home}, nil
	}
}

func TestRequireUserAbsentOnlyInspects(t *testing.T) {
	for _, tc := range []string{"outside", "passwd", "group", "gshadow", "home", "symlink", "NSS", "group NSS", "NSS error", "malformed group"} {
		t.Run(tc, func(t *testing.T) {
			isolateUserCleanup(t)
			name := Name("lta-stale")
			var err error
			switch tc {
			case "outside":
				name = "postgres"
			case "passwd":
				err = os.WriteFile(passwdDatabasePath, []byte(name+":x:1001:1001:a:/home/"+name+":/bin/sh\n"), 0o600)
			case "group":
				err = os.WriteFile(groupDatabasePath, []byte(name+":x:1001:\n"), 0o600)
			case "gshadow":
				err = os.WriteFile(gshadowDatabasePath, []byte(name+":!::\n"), 0o600)
			case "home":
				err = os.Mkdir(filepath.Join(homeRoot, name), 0o700)
			case "symlink":
				err = os.Symlink("broken", filepath.Join(homeRoot, name))
			case "NSS":
				lookupSystemUser = func(string) (*user.User, error) { return &user.User{Username: name}, nil }
			case "NSS error":
				lookupSystemUser = func(string) (*user.User, error) { return nil, errors.New("unavailable") }
			case "group NSS":
				lookupSystemGroup = func(string) (*user.Group, error) { return &user.Group{Name: name}, nil }
			case "malformed group":
				err = os.WriteFile(groupDatabasePath, []byte("bad\n"), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			r := &cleanupReporter{}
			if a := RequireUserAbsent(r, name); a != nil || len(r.fatals) != 1 {
				t.Fatalf("accepted preexisting or unverified fixture: %+v, %v", a, r.fatals)
			}
		})
	}
}

func TestFixtureCleanupRequiresSuccessfulCreationAndMatchingIdentity(t *testing.T) {
	for _, tc := range []string{"clean", "failed creation", "uid", "gid", "marker", "home", "shell", "NSS", "symlink", "busy", "group left behind", "partial cleanup"} {
		t.Run(tc, func(t *testing.T) {
			isolateUserCleanup(t)
			name := Name("xxvcc-integration")
			if len(name) > 32 || !testAccountName(name) || name == Name("xxvcc-integration") {
				t.Fatalf("unsafe generated name %q", name)
			}
			r := &cleanupReporter{}
			a := RequireUserAbsent(r, name)
			if a == nil || len(r.fatals) != 0 {
				t.Fatal(r.fatals)
			}
			fields := []string{name, "x", "1001", "1001", "marker", filepath.Join(homeRoot, name), "/bin/sh"}
			writeEntry := func() error {
				return os.WriteFile(passwdDatabasePath, []byte(strings.Join(fields, ":")+"\n"), 0o600)
			}
			err := a.create([]string{"-c", "marker", name}, func() error {
				if err := writeEntry(); err != nil {
					return err
				}
				if tc == "failed creation" {
					return errors.New("useradd failed")
				}
				return nil
			})
			if (err != nil) != (tc == "failed creation") {
				t.Fatal(err)
			}
			switch tc {
			case "uid":
				fields[2] = "1002"
			case "gid":
				fields[3] = "1002"
			case "marker":
				fields[4] = "replacement"
			case "home":
				fields[5] = "/another"
			case "shell":
				fields[6] = "/bin/bash"
			case "NSS":
				lookupSystemUser = func(string) (*user.User, error) { return nil, errors.New("lookup failed") }
			case "symlink":
				if err := os.Symlink("other", fields[5]); err != nil {
					t.Fatal(err)
				}
			}
			if err := writeEntry(); err != nil {
				t.Fatal(err)
			}
			calls := 0
			if tc == "clean" || tc == "busy" || tc == "group left behind" || tc == "partial cleanup" {
				runUserdel = func(args ...string) ([]byte, error) {
					calls++
					if !reflect.DeepEqual(args, []string{"-r", "--", name}) {
						t.Fatalf("unsafe cleanup: %v", args)
					}
					if tc == "busy" {
						return []byte("account busy"), errors.New("userdel failed")
					}
					if tc == "partial cleanup" {
						if err := os.WriteFile(passwdDatabasePath, nil, 0o600); err != nil {
							t.Fatal(err)
						}
						return []byte("cleanup hook failed"), errors.New("userdel failed")
					}
					if tc == "group left behind" {
						if err := os.WriteFile(groupDatabasePath, []byte(name+":x:1001:\n"), 0o600); err != nil {
							t.Fatal(err)
						}
					}
					return nil, os.WriteFile(passwdDatabasePath, nil, 0o600)
				}
			}
			err = a.Remove()
			if (err == nil) != (tc == "clean") {
				t.Fatalf("unexpected cleanup result: %v", err)
			}
			if tc == "partial cleanup" && !strings.Contains(err.Error(), "cleanup hook failed") {
				t.Fatal(err)
			}
			if tc == "clean" || tc == "partial cleanup" {
				if err := a.Remove(); err != nil || calls != 1 {
					t.Fatalf("non-idempotent cleanup: calls=%d err=%v", calls, err)
				}
			}
			if tc == "busy" && !strings.Contains(err.Error(), "account busy") {
				t.Fatal(err)
			}
		})
	}
}

func TestInspectLocalGroupDatabaseFilesIncludesGShadow(t *testing.T) {
	dir := t.TempDir()
	oldGroup, oldGShadow := groupDatabasePath, gshadowDatabasePath
	groupDatabasePath = filepath.Join(dir, "group")
	gshadowDatabasePath = filepath.Join(dir, "gshadow")
	t.Cleanup(func() { groupDatabasePath, gshadowDatabasePath = oldGroup, oldGShadow })
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write(groupDatabasePath, "root:x:0:\nlta-group:x:2001:\n")
	write(gshadowDatabasePath, "root:!::\nlta-group:!::\n")
	state, err := inspectLocalGroupDatabaseFiles("lta-group")
	if err != nil || !state.group || !state.gshadow || !state.gshadowPresent {
		t.Fatalf("local group state = %+v err=%v", state, err)
	}

	write(groupDatabasePath, "root:x:0:\n")
	state, err = inspectLocalGroupDatabaseFiles("lta-group")
	if err != nil || state.group || !state.gshadow {
		t.Fatalf("orphaned gshadow state = %+v err=%v", state, err)
	}

	write(gshadowDatabasePath, "malformed\n")
	if _, err := inspectLocalGroupDatabaseFiles("lta-group"); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed gshadow error = %v", err)
	}
}

func TestRealGroupInspectorReadsBothDatabases(t *testing.T) {
	dir := t.TempDir()
	oldGroup, oldGShadow := groupDatabasePath, gshadowDatabasePath
	t.Cleanup(func() { groupDatabasePath, gshadowDatabasePath = oldGroup, oldGShadow })
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name        string
		group       string
		gshadow     string
		wantGroup   bool
		wantGShadow bool
	}{
		{name: "present in both", group: "xxvcc-g1:x:2001:\n", gshadow: "xxvcc-g1:!::\n", wantGroup: true, wantGShadow: true},
		{name: "group only", group: "xxvcc-g1:x:2001:\n", gshadow: "other:!::\n", wantGroup: true},
		{name: "absent from both", group: "other:x:2002:\n", gshadow: "other:!::\n"},
		{name: "comment and NIS lines are not entries", group: "# c\n+::::\nother:x:2002:\n", gshadow: "# c\nother:!::\n"},
		{
			name:      "ASCII whitespace and indented comments",
			group:     " \t# comment\n \t\r\n\v\f# comment\nxxvcc-g1:x:2001:\n",
			gshadow:   " \t# comment\n \t\r\n\v\f# comment\nxxvcc-g1:!::\n",
			wantGroup: true, wantGShadow: true,
		},
		{
			name:    "only ignored lines",
			group:   " \t# comment\n \t\r\n\v\f# comment\n +::::\n -excluded\n",
			gshadow: " \t# comment\n \t\r\n\v\f# comment\n +::::\n -excluded\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			groupDatabasePath = write("group", tc.group)
			gshadowDatabasePath = write("gshadow", tc.gshadow)
			got, err := inspectLocalGroupDatabaseFiles("xxvcc-g1")
			if err != nil {
				t.Fatalf("inspectLocalGroupDatabaseFiles: %v", err)
			}
			if got.group != tc.wantGroup || got.gshadow != tc.wantGShadow {
				t.Fatalf("artifacts = %+v, want group=%v gshadow=%v", got, tc.wantGroup, tc.wantGShadow)
			}
		})
	}
}

func TestDatabaseHasNameKeepsNonCommentLinesUnchanged(t *testing.T) {
	for _, parseGID := range []bool{true, false} {
		for _, line := range []string{" \tbroken", "\u00a0# not an ASCII comment", "\u2003"} {
			if found, err := databaseHasName([]byte(line+"\n"), "lta-group", parseGID); err == nil || found {
				t.Errorf("databaseHasName(%q, parseGID=%v) = (%v, %v), want malformed entry", line, parseGID, found, err)
			}
		}
		// Classification must not trim the name of a real record into a match.
		line := " \tlta-group:x:2001:\n"
		if found, err := databaseHasName([]byte(line), "lta-group", parseGID); err != nil || found {
			t.Errorf("databaseHasName(%q, parseGID=%v) = (%v, %v), want no match", line, parseGID, found, err)
		}
	}
}
