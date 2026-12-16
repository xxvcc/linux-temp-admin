package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xxvcc/linux-temp-admin/internal/i18n"
	"github.com/xxvcc/linux-temp-admin/internal/sshkey"
)

func TestInvitePrivateKeyIsPlainTextOutsideAnyShellCommand(t *testing.T) {
	const block = "-----BEGIN OPENSSH PRIVATE KEY-----\ndummy-audit-marker\n-----END OPENSSH PRIVATE KEY-----\n"
	for _, lang := range []i18n.Lang{i18n.EN, i18n.ZH} {
		a, out, errb := newTestApp(t, "")
		a.P = i18n.Printer{Lang: lang}
		key := []byte(block)
		if err := a.printInvite(inviteBundle{user: "xxvcc-save", host: "203.0.113.9", port: 2222, kp: &sshkey.KeyPair{PrivatePEM: key}}); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		before, after, ok := strings.Cut(text, block)
		if !ok || !strings.HasSuffix(before, "\n\n") || !strings.HasPrefix(after, "\n") {
			t.Fatal("missing or malformed standalone OpenSSH block")
		}
		if strings.Count(text, "dummy-audit-marker") != 1 || strings.Contains(errb.String(), "dummy-audit-marker") {
			t.Fatal("credential leaked into instructions or stderr")
		}
		guidance, _, hasImport := strings.Cut(before, "\n/bin/bash ")
		if !hasImport {
			t.Fatal("missing import command before private key")
		}
		for _, want := range []string{
			a.P.M("请勿在创建账号的 VPS 上运行下方命令或粘贴私钥", "Do not run the commands below or paste the private key on the VPS"),
			a.P.M("接收并保存私钥", "receive and store the key"),
			a.P.M("在接收设备上另开终端", "open a new terminal on the receiving device"),
			a.P.M("核对无误后再粘贴", "Paste only if correct"),
		} {
			if !strings.Contains(guidance, want) {
				t.Errorf("missing recipient guidance before import command: %q", want)
			}
		}
		login, _, hasLogin := strings.Cut(after, "\nssh ")
		if !hasLogin || !strings.Contains(login, a.P.M("在接收设备的同一个终端", "in the same terminal on the receiving device")) {
			t.Error("missing recipient reminder before SSH login")
		}
		for _, want := range []string{"~/.ssh/xxvcc-save.key", "0600", "Managed sudo: no", a.P.M("请勿粘贴到 shell", "Do not paste it into a shell"), a.P.M("勿覆盖", "Do not overwrite")} {
			if !strings.Contains(before, want) {
				t.Errorf("missing guidance before private key: %q", want)
			}
		}
		for _, command := range []string{"cat >", "<<", "EOF_KEY", "eval "} {
			if strings.Contains(text, command) {
				t.Errorf("invite contains shell syntax %q", command)
			}
		}
		if !bytes.Equal(key, make([]byte, len(key))) {
			t.Error("source key was not cleared")
		}
	}
}

func TestInviteRequiresExactlyOneCredential(t *testing.T) {
	for _, b := range []inviteBundle{
		{kp: &sshkey.KeyPair{PrivatePEM: []byte("synthetic")}, password: []byte("synthetic")},
		{kp: &sshkey.KeyPair{}},
		{},
	} {
		a, out, _ := newTestApp(t, "")
		b.user, b.host, b.port = "lta-test", "203.0.113.7", 22
		if err := a.printInvite(b); err == nil || out.Len() != 0 {
			t.Error("invalid credential selection reached the output")
		}
		if len(bytes.Trim(b.password, "\x00")) != 0 || b.kp != nil && len(bytes.Trim(b.kp.PrivatePEM, "\x00")) != 0 {
			t.Error("invalid credential source was not cleared")
		}
	}
}

func TestInvitePasswordWrittenOnceAndCleared(t *testing.T) {
	a, out, errb := newTestApp(t, "")
	const marker = "dummy-password-marker"
	pw := []byte(marker)
	if err := a.printInvite(inviteBundle{user: "xxvcc-test", password: pw}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "/bin/bash") || strings.Contains(out.String(), ".ssh/") || strings.Count(out.String(), marker) != 1 || strings.Contains(errb.String(), marker) ||
		strings.Contains(out.String(), "OpenSSH private key") || !bytes.Equal(pw, make([]byte, len(pw))) {
		t.Fatal("password printed incorrectly or source not cleared")
	}
}

func TestInviteLocalImportInInteractiveShell(t *testing.T) {
	script, err := filepath.Abs("testdata/invite_import.py")
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []i18n.Lang{i18n.EN, i18n.ZH} {
		t.Run(string(lang), func(t *testing.T) {
			a, out, _ := newTestApp(t, "")
			a.P = i18n.Printer{Lang: lang}
			kp, err := sshkey.GenerateEd25519("test-only")
			if err != nil {
				t.Fatal(err)
			}
			key := bytes.Clone(kp.PrivatePEM)
			defer clear(key)
			b := inviteBundle{user: "lta-demo", host: "2001:db8::1", port: 2222, kp: kp}
			if err := a.printInvite(b); err != nil {
				t.Fatal(err)
			}
			before, after, ok := strings.Cut(out.String(), string(key))
			if !ok {
				t.Fatal("missing key")
			}
			var command string
			for _, line := range strings.Split(before, "\n") {
				if strings.HasPrefix(line, "/bin/bash ") {
					command = line
				}
			}
			target := ".ssh/lta-demo.key"
			ssh := "ssh -o IdentitiesOnly=yes -i \"$HOME/" + target + "\" -p 2222 lta-demo@2001:db8::1"
			if command == "" || !strings.Contains(after, ssh) {
				t.Fatal("missing import command or mismatched login path")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "python3", "-I", script, command, target, a.P.M("核对无误后再粘贴", "Paste only if correct"), a.P.M("已保存", "Saved"))
			cmd.Dir = filepath.Join(t.TempDir(), "private home")
			if err := os.Mkdir(cmd.Dir, 0700); err != nil {
				t.Fatal(err)
			}
			cmd.Stdin = bytes.NewReader(key)
			if diag, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("terminal import: %v (%v) %s", err, ctx.Err(), diag)
			}
		})
	}
}

func TestInviteImportRejectsUnsafeConnectionDetails(t *testing.T) {
	for _, bad := range []inviteBundle{
		{user: "bad;name", host: "203.0.113.7", port: 22},
		{user: "lta-test", host: "$(bad)", port: 22},
		{user: "lta-test", host: "203.0.113.7", port: -1},
	} {
		a, out, _ := newTestApp(t, "")
		bad.kp = &sshkey.KeyPair{PrivatePEM: []byte("dummy")}
		if err := a.printInvite(bad); err == nil || out.Len() != 0 {
			t.Fatal("unsafe connection details rendered")
		}
	}
}

func TestInviteKeyFilenameCannotBecomeSSHConfig(t *testing.T) {
	for _, name := range []string{"config", "authorized_keys", "known_hosts", "id_ed25519"} {
		a, out, _ := newTestApp(t, "")
		b := inviteBundle{user: name, host: "203.0.113.9", port: 22, kp: &sshkey.KeyPair{PrivatePEM: []byte("dummy\n")}}
		if err := a.printInvite(b); err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{"f=" + name + ".key;", "~/.ssh/" + name + ".key", `-i "$HOME/.ssh/` + name + `.key"`} {
			if !strings.Contains(out.String(), token) {
				t.Errorf("missing safe filename in %q", token)
			}
		}
	}
}
