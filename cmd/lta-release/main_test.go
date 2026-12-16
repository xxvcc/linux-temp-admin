package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDisableCoreDumps(t *testing.T) {
	if os.Getenv("LTA_RELEASE_CORE_LIMIT_HELPER") == "1" {
		if err := disableCoreDumps(); err != nil {
			t.Fatal(err)
		}
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &limit); err != nil {
			t.Fatal(err)
		}
		if limit.Cur != 0 || limit.Max != 0 {
			t.Fatalf("RLIMIT_CORE=%+v, want both limits zero", limit)
		}
		dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err != nil || dumpable != 0 {
			t.Fatalf("dumpable=%d error=%v, want zero", dumpable, err)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDisableCoreDumps$")
	cmd.Env = append(os.Environ(), "LTA_RELEASE_CORE_LIMIT_HELPER=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("core-limit helper: %v\n%s", err, out)
	}
}

func TestGenerateAndReadPrivateKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "release.key")
	pub, err := generateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := readPrivateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := priv.Public().(ed25519.PublicKey); string(got) != string(pub) {
		t.Fatal("generated public and private key do not match")
	}
	if _, err := generateKey(path); err == nil {
		t.Fatal("key generation must be create-only")
	}
}

func TestReadPrivateKeyRejectsUnsafeMetadata(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "release.key")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateKey(path); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("mode 0644 error=%v, want strict-mode rejection", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateKey(path); err == nil || !strings.Contains(err.Error(), "non-symlink") {
		t.Fatalf("symlink error=%v, want rejection", err)
	}
}

func TestReadPrivateKeyRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "release.key")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateKey(path); err == nil || !strings.Contains(err.Error(), "regular") {
		t.Fatalf("FIFO error=%v, want non-regular-file rejection", err)
	}
}

func TestPrivateKeyPathRejectsUnsafeAncestor(t *testing.T) {
	root := t.TempDir()
	unsafe := filepath.Join(root, "unsafe")
	dir := filepath.Join(unsafe, "keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafe, 0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "release.key")
	if _, err := generateKey(path); err == nil || !strings.Contains(err.Error(), "writable without the sticky bit") {
		t.Fatalf("unsafe-ancestor keygen error=%v, want rejection", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("unsafe-ancestor keygen left a key behind: %v", err)
	}
}

func TestPrivateKeyPathRejectsSymlinkAncestor(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(linkDir, "release.key")
	if _, err := generateKey(path); err == nil || !strings.Contains(err.Error(), "not a real directory") {
		t.Fatalf("symlink-ancestor keygen error=%v, want rejection", err)
	}
}

func TestPrivateKeyPathRejectsSymlinkBeforeCreatingMissingSuffix(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(linkDir, "missing", "keys", "release.key")
	if _, err := generateKey(path); err == nil || !strings.Contains(err.Error(), "not a real directory") {
		t.Fatalf("symlink-with-missing-suffix keygen error=%v, want refusal", err)
	}
	if _, err := os.Lstat(filepath.Join(realDir, "missing")); !os.IsNotExist(err) {
		t.Fatalf("keygen followed the symlink and created a directory in its target: %v", err)
	}
}

func TestGenerateKeySyncsDirectoryAndCleansUpOnSyncFailure(t *testing.T) {
	dir := t.TempDir()
	oldSync := syncReleaseDirectory
	t.Cleanup(func() { syncReleaseDirectory = oldSync })

	syncs := 0
	syncReleaseDirectory = func(*os.File) error {
		syncs++
		return nil
	}
	first := filepath.Join(dir, "first.key")
	if _, err := generateKey(first); err != nil {
		t.Fatal(err)
	}
	if syncs != 1 {
		t.Fatalf("private-key parent syncs = %d, want 1", syncs)
	}

	wantErr := errors.New("forced directory sync failure")
	syncReleaseDirectory = func(*os.File) error { return wantErr }
	second := filepath.Join(dir, "second.key")
	if _, err := generateKey(second); !errors.Is(err, wantErr) {
		t.Fatalf("directory sync error = %v, want injected failure", err)
	}
	if _, err := os.Lstat(second); !os.IsNotExist(err) {
		t.Fatalf("key survived a failed directory durability check: %v", err)
	}
}

func TestReadPublicKeysStrictKeyring(t *testing.T) {
	dir := t.TempDir()
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	path := filepath.Join(dir, "keys.hex")
	content := "# rotation overlap\n" + hex.EncodeToString(pub1) + "\n" + hex.EncodeToString(pub2) + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := readPublicKeys(path)
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys=%d err=%v, want two keys", len(keys), err)
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(pub1)+"\n"+hex.EncodeToString(pub1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicKeys(path); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate key error=%v, want rejection", err)
	}
}

func TestReadBoundedRegularFileRejectsOversizeAndSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedRegularFile(regular, 4); err == nil || !strings.Contains(err.Error(), "4-byte limit") {
		t.Fatalf("oversize error=%v, want bounded-read refusal", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedRegularFile(link, 8); err == nil || !strings.Contains(err.Error(), "non-symlink") {
		t.Fatalf("symlink error=%v, want refusal", err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedRegularFile(fifo, 8); err == nil || !strings.Contains(err.Error(), "regular") {
		t.Fatalf("FIFO error=%v, want refusal without blocking", err)
	}
}

func TestAtomicWriteSignatureRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "asset.sig")
	if err := os.Symlink(filepath.Join(dir, "victim"), dest); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteSignature(dest, make([]byte, ed25519.SignatureSize)); err == nil {
		t.Fatal("signature writer must refuse a symlink destination")
	}
}

func TestAtomicWriteSignatureSyncsDirectoryAndReportsCommittedFailure(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "asset.sig")
	signature := make([]byte, ed25519.SignatureSize)
	oldSync := syncReleaseDirectory
	wantErr := errors.New("forced directory sync failure")
	syncReleaseDirectory = func(*os.File) error { return wantErr }
	t.Cleanup(func() { syncReleaseDirectory = oldSync })

	err := atomicWriteSignature(dest, signature)
	if !errors.Is(err, wantErr) || !strings.Contains(err.Error(), "committed") {
		t.Fatalf("signature sync error = %v, want committed durability error", err)
	}
	if got, readErr := os.ReadFile(dest); readErr != nil || string(got) != string(signature) {
		t.Fatalf("committed signature content=%x err=%v", got, readErr)
	}
	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(dest) {
		t.Fatalf("signature write left temporary files: %v", entries)
	}
}

// `lta-release verify` is the only tool a signer has to check a release artifact
// before it is published, and its reject path ends in os.Exit — so it can only be
// covered by running the built command. Nothing did: mutating the loop to accept
// every signature left the whole suite green.
func TestVerifyCommandAcceptsOnlyAGenuineSignature(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "lta-release")
	// -buildvcs=false: stamping reads the git metadata, which fails whenever the
	// checkout is not readable by the user running the tests. The binary under
	// test does not depend on the stamp.
	build := exec.Command("go", "build", "-buildvcs=false", "-o", tool, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build lta-release: %v\n%s", err, out)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	write := func(name string, content []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	keyring := write("keyring", []byte(hex.EncodeToString(pub)+"\n"))
	artifact := []byte("release bytes\n")
	binPath := write("artifact.bin", artifact)

	run := func(t *testing.T, keyring, file, sig string) (int, string) {
		t.Helper()
		cmd := exec.Command(tool, "verify", keyring, file, sig)
		out, err := cmd.CombinedOutput()
		code := 0
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("run verify: %v", err)
		}
		return code, string(out)
	}

	t.Run("a genuine signature verifies", func(t *testing.T) {
		sig := write("good.sig", ed25519.Sign(priv, artifact))
		code, out := run(t, keyring, binPath, sig)
		if code != 0 || !strings.Contains(out, "ok:") {
			t.Fatalf("verify of a genuine signature: exit=%d out=%q", code, out)
		}
	})

	t.Run("a signature from another key is rejected", func(t *testing.T) {
		sig := write("wrong-key.sig", ed25519.Sign(otherPriv, artifact))
		code, out := run(t, keyring, binPath, sig)
		if code == 0 {
			t.Fatalf("verify accepted a signature made by a key outside the keyring: %q", out)
		}
		if !strings.Contains(out, "SIGNATURE INVALID") {
			t.Fatalf("output = %q, want the rejection named", out)
		}
	})

	t.Run("a tampered artifact is rejected", func(t *testing.T) {
		sig := write("good2.sig", ed25519.Sign(priv, artifact))
		tampered := write("tampered.bin", []byte("release bytez\n"))
		code, out := run(t, keyring, tampered, sig)
		if code == 0 || !strings.Contains(out, "SIGNATURE INVALID") {
			t.Fatalf("verify accepted a tampered artifact: exit=%d out=%q", code, out)
		}
	})

	t.Run("a truncated signature is rejected before verification", func(t *testing.T) {
		full := ed25519.Sign(priv, artifact)
		sig := write("short.sig", full[:len(full)-1])
		code, out := run(t, keyring, binPath, sig)
		if code == 0 || !strings.Contains(out, "invalid signature length") {
			t.Fatalf("verify accepted a truncated signature: exit=%d out=%q", code, out)
		}
	})

	t.Run("an empty signature is rejected", func(t *testing.T) {
		sig := write("empty.sig", nil)
		code, out := run(t, keyring, binPath, sig)
		if code == 0 {
			t.Fatalf("verify accepted an empty signature: %q", out)
		}
	})
}

func TestReadPrivateKeyRejectsInconsistentParts(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "private.hex")
	for _, offset := range []int{0, ed25519.SeedSize} {
		broken := append(ed25519.PrivateKey(nil), key...)
		broken[offset] ^= 1
		if err := os.WriteFile(path, []byte(hex.EncodeToString(broken)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPrivateKey(path); err == nil || !strings.Contains(err.Error(), "inconsistent") {
			t.Errorf("corrupt byte %d: expected inconsistent key error, got %v", offset, err)
		}
	}
}
