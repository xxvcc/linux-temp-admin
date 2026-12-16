package cli

import (
	"flag"
	"fmt"

	"github.com/xxvcc/linux-temp-admin/internal/config"
	"github.com/xxvcc/linux-temp-admin/internal/user"
	"github.com/xxvcc/linux-temp-admin/internal/validate"
)

// inviteOptions holds parsed command-line choices, before host discovery and
// interactive defaults. Tri-state values are resolved at the planning stage.
type inviteOptions struct {
	prefix, username, host    string
	port, hours               int
	portSet, hoursSet         bool
	sudo, autoRevoke, fixSSHD string
	confirmSudo               string

	yes, allowNonTTY           bool
	installDeps, noInstallDeps bool
	passwordLogin              bool
}

func (a *App) parseInviteOptions(args []string) (inviteOptions, bool) {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	prefix := fs.String("prefix", config.DefaultPrefix, "")
	userFlag := fs.String("user", "", "")
	hostFlag := fs.String("host", "", "")
	port, hours := 0, config.DefaultExpireHours
	decimalIntFlag(fs, &port, "port")
	decimalIntFlag(fs, &hours, "hours")
	confirmSudo := fs.String("confirm-sudo", "", "")
	var fSudo, fAuto, fYes, fAllowNonTTY, fInstallDeps, fFixSSHD, fPasswordLogin bool
	fs.BoolVar(&fSudo, "sudo", false, "")
	fs.Bool("no-sudo", false, "")
	fs.BoolVar(&fSudo, "nopasswd-sudo", false, "") // deprecated alias of --sudo
	fs.BoolVar(&fAuto, "auto-revoke", false, "")
	fs.Bool("no-auto-revoke", false, "")
	fs.BoolVar(&fYes, "yes", false, "")
	fs.BoolVar(&fYes, "y", false, "")
	fs.BoolVar(&fAllowNonTTY, "allow-non-tty-private-key-output", false, "")
	fs.BoolVar(&fInstallDeps, "install-deps", false, "")
	fs.Bool("no-install-deps", false, "")
	fs.BoolVar(&fFixSSHD, "fix-sshd", false, "")
	fs.Bool("no-fix-sshd", false, "")
	fs.BoolVar(&fPasswordLogin, "password-login", false, "")
	seen := uniqueFlags(fs)
	if !a.parseFlags(fs, args) {
		return inviteOptions{}, false
	}
	if seen["confirm-sudo"] && (!fSudo || *userFlag == "" || *confirmSudo != *userFlag) {
		a.errorf("%s", a.P.M("--confirm-sudo 需要显式指定 --sudo 和同名的 --user",
			"--confirm-sudo requires --sudo and a matching explicit --user"))
		return inviteOptions{}, false
	}
	if fPasswordLogin && fFixSSHD {
		a.errorf("%s", a.P.M("--password-login 与 --fix-sshd 互斥：密码登录的前提正是不改动 sshd",
			"--password-login and --fix-sshd are mutually exclusive: password login exists precisely to leave sshd alone"))
		return inviteOptions{}, false
	}

	if (seen["host"] && *hostFlag == "") || (seen["user"] && *userFlag == "") {
		a.errorf("%s", a.P.M("显式指定的 --host 或 --user 不能为空", "an explicit --host or --user cannot be empty"))
		return inviteOptions{}, false
	}
	if !validate.Hours(hours) {
		a.errorf("%s", a.P.M(fmt.Sprintf("--hours 必须在 1..%d 之间", config.MaxExpireHours),
			fmt.Sprintf("--hours must be between 1 and %d", config.MaxExpireHours)))
		return inviteOptions{}, false
	}
	if !validate.Prefix(*prefix) {
		a.errorf("%s", a.P.M("用户名前缀不合法："+*prefix, "invalid username prefix: "+*prefix))
		return inviteOptions{}, false
	}
	return inviteOptions{
		prefix: *prefix, username: *userFlag, host: *hostFlag,
		port: port, hours: hours, portSet: seen["port"], hoursSet: seen["hours"],
		sudo: triState(seen["sudo"], fSudo), autoRevoke: triState(seen["auto-revoke"], fAuto), fixSSHD: triState(seen["fix-sshd"], fFixSSHD),
		confirmSudo: *confirmSudo, yes: fYes, allowNonTTY: fAllowNonTTY,
		installDeps: fInstallDeps, noInstallDeps: seen["install-deps"] && !fInstallDeps, passwordLogin: fPasswordLogin,
	}, true
}

func (a *App) resolveInviteUsername(username, prefix string) (string, bool, bool) {
	generatedUsername := username == ""
	if username == "" {
		// Only the generation path uses the prefix. A prefix in the reserved
		// "systemd-" namespace would generate usernames the revoke path refuses to
		// delete (user.IsReservedName), so reject it here before generating. An
		// explicit --user does not use the prefix and is validated on its own below.
		if user.IsReservedName(prefix + "-") {
			a.errorf("%s", a.P.M("用户名前缀落入受保护命名空间（如 systemd-），会创建无法撤销的账号："+prefix,
				"username prefix is in a reserved namespace (e.g. systemd-) and would create an unrevocable account: "+prefix))
			return "", false, false
		}
		// Fill the username's remaining Linux-compatible length with entropy. Even
		// the longest accepted prefix retains the historical 40-bit minimum, while
		// the default prefix receives 104 bits.
		suffixBytes := (31 - len(prefix)) / 2
		for attempt := 0; attempt < 20; attempt++ {
			h, err := a.RandHex(suffixBytes)
			if err != nil {
				a.errorf("rand: %v", err)
				return "", false, false
			}
			cand := prefix + "-" + h
			// Dependency planning happens later and may need to install `id`. Use the
			// local database while choosing a candidate, then perform the authoritative
			// local+NSS check inside the lifecycle lock immediately before creation.
			exists, lookupErr := user.Exists(cand)
			if lookupErr != nil {
				a.errorf("%s: %v", a.P.M("读取账号数据库失败", "reading account database failed"), lookupErr)
				return "", false, false
			}
			if !exists {
				username = cand
				break
			}
		}
		if username == "" {
			a.errorf("%s", a.P.M("随机用户名多次冲突，请指定 --user", "random username collided repeatedly; specify --user"))
			return "", false, false
		}
	}
	if !validate.Username(username) {
		a.errorf("%s", a.P.M("用户名不合法："+username, "invalid username: "+username))
		return "", false, false
	}
	// Refuse a reserved/system name (root, daemon, systemd-*, ...): the revoke path
	// protects these, so creating one would leave an account the tool can never
	// delete — manually or via the auto-revoke timer. This is the authoritative
	// gate; it also covers an explicit --user that bypasses the prefix path above.
	if user.IsReservedName(username) {
		a.errorf("%s", a.P.M("用户名落入受保护/系统命名空间，拒绝创建（撤销将无法删除）："+username,
			"username is a reserved/system name and cannot be created (revoke would refuse to delete it): "+username))
		return "", false, false
	}

	return username, generatedUsername, true
}

// checkInvitePreconditions runs before prompts, host discovery or mutations.
func (a *App) checkInvitePreconditions(opts inviteOptions, username string, generatedUsername bool) bool {
	// Refuse a non-TTY stdout up front — before any prompt or host probe — so a
	// piped run fails immediately rather than after the operator answers.
	if !a.StdoutIsTTY() && !opts.allowNonTTY {
		a.errorf("%s", a.P.M("stdout 非 TTY，拒绝输出一次性私钥/密码（可加 --allow-non-tty-private-key-output）",
			"stdout is not a TTY; refusing to print the one-time private key or password (add --allow-non-tty-private-key-output)"))
		return false
	}

	// Everything the operator typed is validated here, before anything is probed,
	// asked, or disclosed: a bad value on the command line is a usage error, and a
	// malformed command must never get as far as a question. Only the values that
	// have to be *discovered* (a Host that must be prompted for or detected, a port
	// read from sshd) are settled later, after the login check has had its say.
	if opts.host != "" && !validate.Host(opts.host) {
		a.errorf("%s", a.P.M("Host 不合法："+opts.host, "invalid host: "+opts.host))
		return false
	}
	if opts.portSet && !validate.Port(opts.port) {
		a.errorf("%s", a.P.M(fmt.Sprintf("SSH 端口不合法：%d", opts.port), fmt.Sprintf("invalid SSH port: %d", opts.port)))
		return false
	}
	unattended := opts.yes || !a.StdinIsTTY()
	if unattended && opts.host == "" {
		a.errorf("%s", a.P.M("--yes 或非终端输入请显式传入 --host", "--yes or non-terminal input requires an explicit --host"))
		return false
	}
	if opts.sudo == "yes" && unattended && generatedUsername {
		// The confirmation names the account being granted root. With a generated
		// name there is nothing to name yet: the old message interpolated this
		// run's throwaway name, and the next run generated a different one, so an
		// automated caller could never satisfy it.
		a.errorf("%s", a.P.M(
			"--yes 或非终端输入授予 sudo 时必须显式指定 --user <名称> 和同名的 --confirm-sudo <名称>",
			"granting sudo with --yes or non-terminal input requires an explicit --user NAME together with a matching --confirm-sudo NAME"))
		return false
	}
	if opts.sudo == "yes" && unattended && opts.confirmSudo != username {
		a.errorf("%s", a.P.M("--yes 或非终端输入授予 sudo 时还需传入 --confirm-sudo "+username,
			"granting sudo with --yes or non-terminal input also requires --confirm-sudo "+username))
		return false
	}
	if err := user.CheckPidfd(); err != nil {
		a.errorf("%s: %v", a.P.M("当前内核或进程沙箱不支持安全的进程撤销，拒绝创建无法可靠清理的账号",
			"the kernel or process sandbox does not support safe process revocation; refusing to create an account that cannot be reliably removed"), err)
		return false
	}

	return true
}
