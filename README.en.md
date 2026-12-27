# linux-temp-admin

<p align="center">
  <img alt="Linux amd64 and arm64" src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-1793D1?style=flat-square&logo=linux&logoColor=white">
  <img alt="Debian Ubuntu and RHEL compatible" src="https://img.shields.io/badge/Debian%20%7C%20Ubuntu%20%7C%20RHEL-compatible-A81D33?style=flat-square">
  <img alt="License" src="https://img.shields.io/badge/License-MIT-green?style=flat-square">
</p>

> One command creates a time-limited SSH administrator account for a trusted collaborator and schedules automatic revocation at expiry.

**linux-temp-admin** creates a separate account for each collaborator so you can keep the root password private. It generates an SSH key pair for the new account and schedules revocation of the managed account, public key and sudo grant by default.

The program is one static binary for amd64 and arm64 Linux, on both glibc and musl. Account, SSH, and scheduler operations still use the host's standard administration tools.

[中文](README.md) | English

## First installation

**For fleets of VPS hosts, follow the [high-assurance first install](docs/installing.en.md#high-assurance-first-install).** Independently verify the installer digest at a pinned commit and specify a verified release version. Run `doctor` after installation and create an invite separately as described below.

If you accept running the mirror's response directly as root, the following shortcut works in an interactive shell that supports `pipefail`.

```bash
set -o pipefail
curl -fsSL https://dl.ll.cd/linux-temp-admin/install.sh | /usr/bin/sudo /bin/sh &&
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo
```

The tool then:

1. creates a temporary account with a random name;
2. generates an SSH key pair and displays the invite credential once.
3. grants passwordless sudo by default and schedules automatic revocation after 24 hours;
4. checks the effective sshd configuration before creation, refusing a definite blocker and reporting incomplete knowledge as `UNVERIFIED`.

The quick start obtains the installer from the official mirror and sends it to a root shell. `set -o pipefail` propagates curl failures, so a failed install does not continue to `invite`; it **does not authenticate the script or stop an already received partial script from beginning execution**. Once the installer is running, the downloaded binary is still verified with SHA-256 and an ed25519 signature. Use the [high-assurance first-install procedure](docs/installing.en.md#high-assurance-first-install) when the script must be authenticated before execution.

## Requirements

- Linux 5.3 or newer on amd64 or arm64;
- primary support for Debian, Ubuntu, RHEL, Rocky, AlmaLinux, Fedora, and common aaPanel environments;
- best-effort support for Alpine and Arch Linux;
- permission to obtain root through `/usr/bin/sudo`;
- curl, OpenSSL 3, sha256sum, timeout, sync, flock and date with `date -u -d @SECONDS` support for the installer.

After installation, run:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin doctor
```

`doctor` checks dependencies, kernel capabilities, the package manager, sudoers, the init system, the SSH port, and public-key login conditions. After an interruption, use it to check for unresolved credential delivery or a pending sshd reload. If the deletion record and live account generations differ, keep the record and verify the identity. Even `--force` cannot delete that account.

## Create and deliver an invite

The shortcut includes one invite. To create an invite separately, run the following command.

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo
```

Before confirming, check the account, host, port, expiry, `managed-sudo` and login verdict. Terminal invites default to passwordless sudo. With `--yes` or non-terminal input, you must specify `--host` and sudo is off by default. Granting it requires `--sudo`, an explicit `--user` and a matching `--confirm-sudo`.

The terminal asks for the lifetime once: press Enter for the default 24 hours or enter another number of hours. A permanent account requires an explicit `never`. The complete summary is shown for confirmation before creation.

**The private key appears once and works repeatedly while access is active.** Issue a separate invite per person and host. Send the key separately from the connection details over a protected encrypted channel. Avoid screen recordings, clipboard sync, group chats and tickets.

**The person who will use the key should follow these steps.** Use your own local account on the device where you receive and save the key and start the SSH connection. Choose one method. Include both the BEGIN and END lines when copying the key.

**Never run the import or `ssh` command in the terminal of the VPS where the temporary account was created. Never paste the key there.** If your current window is connected to that VPS over SSH, leave it open and start a new terminal on the receiving device.

- **Graphical SSH app** — no commands needed. Under Keys, select Import private key, paste the key and save it. Create a connection with the Host, Port and User from the invite and select the saved key.
- **Local terminal** (Linux, macOS or WSL with Bash and OpenSSL) — run the import command under Option B in a trusted invite. Check the current user, device name and save path shown on screen. If any of them looks wrong, press `Ctrl+C` to cancel. Wait for “Paste only if correct” on a new line before pasting the full key. Input stays hidden. Press Enter, then `Ctrl+D`. After “Saved”, run the `ssh` command in step 3 in the same terminal.

Option B checks SHA-256 and saves the key on the receiving device as `~/.ssh/<username>.key` with mode `0600`. For example, an invite with User `ops-demo` uses `~/.ssh/ops-demo.key`.

Invites for the same username share a path, even across servers or after reissue. An existing file stops the import. Check which connections use the old key before renaming it and keeping it safe, or import the new key in an SSH app. Avoid deleting the old key.

If the command fails or the shell prompt returns, **do not paste the key**. On first connection, verify the server's SSH host fingerprint with the administrator over an independent channel.

## Inspect and revoke

```bash
# Show all registered temporary accounts
/usr/bin/sudo /usr/local/sbin/linux-temp-admin status

# Choose an account from a list and revoke it
/usr/bin/sudo /usr/local/sbin/linux-temp-admin revoke

# Revoke one account directly
/usr/bin/sudo /usr/local/sbin/linux-temp-admin revoke --user xxvcc-a1b2c3d4e5
```

By default, automatic revocation is scheduled after 24 hours. On a normal systemd host, revoke removes sudo/sshd grants, disables login, and clears processes and personal jobs before establishing identity quarantine and returning. The name and UID/GID remain reserved for at least 65 seconds while a persistent timer repeats the checks and finishes deletion in the background. Without systemd, the wait and deletion remain synchronous. Revoke access as soon as work is finished, even when automatic revocation is enabled.

Once access is revoked and quarantine is established, the command returns `0`. It may still warn and return `0` if the durable handoff or cleanup of the old auto-delete task was not fully confirmed; this does not mean background deletion has finished. A safety check or required cleanup error that prevents safe quarantine or completion of synchronous revoke returns nonzero, retains the registry witness needed for recovery, and attempts to disable any surviving account. Read warnings and check subsequent state with `status` and `doctor`. For absent accounts, old records, and recovery details, see [Revoke an account in the operator guide](docs/operator-guide.en.md#revoke-an-account).

## Everyday commands

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin              # Interactive menu
/usr/bin/sudo /usr/local/sbin/linux-temp-admin status       # Account status
/usr/bin/sudo /usr/local/sbin/linux-temp-admin doctor       # Inspect this host
/usr/bin/sudo /usr/local/sbin/linux-temp-admin upgrade      # Verified upgrade
/usr/bin/sudo /usr/local/sbin/linux-temp-admin cleanup-expired --compact
/usr/bin/sudo /usr/local/sbin/linux-temp-admin uninstall    # Remove managed accounts and the tool
```

If an account identity changes after confirmation, uninstall refuses to revoke that account. Review the updated inventory before retrying.

The interface defaults to Chinese. The first interactive run offers Chinese or English, and the menu can switch languages later. Use `--lang zh` or `--lang en` for one invocation.

## Common scenarios

Use a 12-hour lifetime:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo --hours 12
```

Use `--no-sudo` or `--sudo=false` to skip the managed sudo grant. The invite field `Managed sudo: no` only covers this tool. Check existing policies and supplementary groups separately.

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --no-sudo
```

Set the host, port, or username prefix:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --host admin.example.com --port 2222 --prefix ops --sudo
```

If host policy permits a per-account SSH exception, review the proposed changes before accepting. The exception may allow a public key alone to replace multi-factor authentication for this account.

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo --fix-sshd
```

The exception applies only to the invited account. A successful revoke removes it. See the [operator guide](docs/operator-guide.en.md) for automation, password login, permanent accounts and troubleshooting.

## Security essentials

- `--sudo` grants NOPASSWD sudo, which is effectively full root access. Use it only for trusted people;
- a temporary administrator with root can create separate persistence that this tool cannot discover or remove during revoke;
- Protect each private key separately and revoke access as soon as work ends.
- the official mirror at `https://dl.ll.cd/linux-temp-admin` is the default source. Only transport failures redownload a complete set from GitHub; after a valid mirror index, fallback remains on the same release, while checksum, signature, or version failures stop immediately;
- private-key output is refused when stdout is not a terminal unless automation explicitly acknowledges the output channel;
- do not edit the registry under `/var/lib/linux-temp-admin` by hand.

See the [security model](docs/security-model.en.md) for detailed guarantees, trust boundaries, and failure handling. Report vulnerabilities privately through [SECURITY.md](SECURITY.md).

## Documentation

- [Installation, upgrades, and download verification](docs/installing.en.md)
- [Operator guide](docs/operator-guide.en.md)
- [Security model](docs/security-model.en.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Maintainer release process](docs/releasing.md)

License: MIT. See [LICENSE](LICENSE).
