package cli

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/xxvcc/linux-temp-admin/internal/validate"
)

// Only public instructions go into the shell command. The importer reads the
// paste up to terminal EOF, including any lines after END. Returning to the
// parent shell on the first unexpected line could execute the rest of a paste.
// Verify the exact generated PEM before writing, including its final newline.
// The digest is of a newly generated high-entropy key, never a password.
func (a *App) printKeyImport(out *bytes.Buffer, b inviteBundle) error {
	if !validate.Username(b.user) || !validate.Host(b.host) || !validate.Port(b.port) {
		return fmt.Errorf("invalid SSH connection details for key import")
	}
	sum := sha256.Sum256(b.kp.PrivatePEM)
	// A suffix keeps a valid username like "config" or "authorized_keys"
	// from creating an SSH control file.
	file := b.user + ".key"
	fmt.Fprintln(out, a.P.M(
		`【重要】请勿在创建账号的 VPS 上运行下方命令或粘贴私钥。
请在接收并保存私钥、用来发起 SSH 连接的设备上任选一种方式。
私钥只显示一次，请勿粘贴到 shell 命令提示符。

方式一 · 图形 SSH 客户端（无需命令）
在「密钥」中选择「导入私钥」或「粘贴私钥」，保存下方完整私钥。
新建连接，填写上面的主机 Host、端口 Port、用户名 User，选择刚保存的密钥。

方式二 · 终端（Linux / macOS / WSL，需要 Bash 和 OpenSSL）
如果当前窗口还连着创建账号的 VPS，请保留该窗口，在接收设备上另开终端。
1. 在接收设备上，确认当前用户就是要使用私钥的用户。
   只复制下方以 /bin/bash 开头的一整行，按回车运行。
   核对终端显示的用户、设备名和保存路径。若有误，按 Ctrl+C 取消。
   等新的一行提示「核对无误后再粘贴」。若报错或返回命令行，请勿粘贴。
`,
		`[IMPORTANT] Do not run the commands below or paste the private key on the VPS where the account was created.
Choose one method on the device that will receive and store the key and initiate the SSH connection.
The private key is shown once. Do not paste it into a shell prompt.

Option A · SSH app (no commands needed)
Open Keys, choose Import or Paste private key, paste the full key below and save.
Create a connection using Host, Port and User above and select the saved key.

Option B · Terminal (Linux / macOS / WSL with Bash and OpenSSL)
If this window is connected to the VPS, leave it open and open a new terminal on the receiving device.
1. On the receiving device, sign in as the user who will store the key and run the full line starting with /bin/bash.
   Check the displayed user, device name and destination path. Press Ctrl+C to cancel if any of them is wrong.
   Wait for a new line starting with “Paste only if correct”. If you see an error or a shell prompt, do not paste.
`))
	// The child is non-interactive. The private key only enters through stdin
	// with echo off. Keep it in an unexported variable and use builtin printf.
	// Recheck the local destination after the user has finished pasting.
	fmt.Fprintf(out, importCommand,
		file,
		a.P.M(".ssh 目录不安全，已停止。请改用图形 SSH 客户端。", "Unsafe .ssh directory. Use an SSH app."),
		a.P.M("同名密钥路径已存在，未覆盖。请核对旧密钥或改用图形 SSH 客户端。", "Key path already exists. Check the old key or use an SSH app."),
		a.P.M("缺少 OpenSSL，请改用 SSH 客户端。", "OpenSSL missing. Use an SSH app."),
		a.P.M("当前用户和设备", "Current user and device"),
		a.P.M("私钥将保存到", "Key destination"),
		a.P.M("如果这是创建账号的 VPS，或用户、路径不对，请按 Ctrl+C 取消，勿粘贴私钥。", "If this is the VPS where the account was created or the user or path is wrong, press Ctrl+C to cancel."),
		a.P.M("核对无误后再粘贴完整私钥，按回车，再按 Ctrl+D（输入不显示）", "Paste only if correct. Paste the full key, press Enter, then Ctrl+D (input hidden)."),
		sum, a.P.M("密钥不匹配，未保存。请重新执行第 1 步。", "Wrong or incomplete key. Nothing saved. Retry step 1."),
		a.P.M("已保存", "Saved"))
	fmt.Fprintf(out, a.P.M(
		"\n2. 仅复制下方私钥，含 BEGIN 和 END 两行。粘贴时不显示内容，按回车，再按 Ctrl+D。\n   在哪台设备上运行导入命令，私钥就保存在哪台设备上。\n   保存位置为当前用户的 ~/.ssh/%s，权限为 0600。勿覆盖已有密钥。\n",
		"\n2. Copy just the key below, including the BEGIN and END lines. Paste it, press Enter, then Ctrl+D. Input stays hidden.\n   The key stays on the device where you run the import command.\n   It is saved to ~/.ssh/%s under your current account with mode 0600. Do not overwrite an existing key.\n"), file)
	out.WriteByte('\n')
	out.Write(b.kp.PrivatePEM)
	fmt.Fprintln(out, a.P.M(
		"\n3. 看到「已保存」后，在接收设备的同一个终端运行下一行登录。首次连接请向管理员核对服务器指纹。",
		"\n3. After “Saved”, run the next line in the same terminal on the receiving device. Verify the server fingerprint with the administrator on first use."))
	fmt.Fprintf(out, "ssh -o IdentitiesOnly=yes -i \"$HOME/.ssh/%s\" -p %d %s@%s\n", file, b.port, b.user, b.host)
	return nil
}

// Print one copyable line. Its only substitutions are a restricted file
// name, fixed UI messages and a hex digest. The Bash process never runs ssh.
// Set permissions before writing even when HOME has a default ACL.
// Queue Ctrl+C and Ctrl+D as bytes before printing the prompt. That makes
// an immediate cancel reliable even before read starts. Stop retaining excess
// input, but consume it through EOF so a bad paste never spills into the shell.
const importCommand = `/bin/bash -p -c 'set -e; PATH=/usr/bin:/bin; umask 077; ` +
	`[[ -t 0 && $HOME = /* ]]; cd -P -- "$HOME"; f=%s; ` +
	`check() { if [[ -e .ssh || -L .ssh ]]; then ` +
	`[[ -d .ssh && ! -L .ssh && -O .ssh && $(find .ssh -prune ! -perm -020 ! -perm -002 -print) = .ssh ]] || { echo "%s"; exit 1; }; fi; ` +
	`[[ ! -e .ssh/$f && ! -L .ssh/$f ]] || { echo ".ssh/$f  %s"; exit 1; }; }; check; ` +
	`command -v openssl >/dev/null || { echo "%s"; exit 1; }; ` +
	`unset k l; k=; LC_ALL=C; printf -v nl "\n"; printf -v cancel "\003"; printf -v end "\004"; ` +
	`t=$(stty -g); trap "stty $t" EXIT; stty -echo -icanon -isig min 1 time 0; ` +
	`printf "%%s\n" "%s $(id -un)@$(uname -n)" "%s $HOME/.ssh/$f" "%s" "%s"; ` +
	`while :; do IFS= read -r -n 1 l; [[ $l != "$cancel" ]] || exit 130; [[ $l != "$end" ]] || break; ` +
	`if (( ${#k} < 8192 )); then k+="${l:-$nl}"; fi; done; stty "$t"; trap - EXIT; ` +
	`if (( ${#k} >= 8192 )); then k=; fi; k=$(printf "%%s" "$k"); ` +
	`h=$(printf "%%s\n" "$k" | openssl dgst -sha256); ` +
	`[[ $h == *" "%x ]] || { echo "%s"; exit 1; }; ` +
	`[[ -e .ssh ]] || mkdir -m 700 .ssh; check; cd -P -- ./.ssh; ` +
	`set -C; exec 3>"$f"; chmod 600 "$f"; ` +
	`printf "%%s\n" "$k" >&3; exec 3>&-; echo "%s $HOME/.ssh/$f"'` + "\n"
