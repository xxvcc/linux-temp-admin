# Installation, Upgrades, and Download Verification

[中文](installing.md) | English

This guide is for administrators who install and maintain `linux-temp-admin`. See the [operator guide](operator-guide.en.md) for creating and revoking accounts, and the [security model](security-model.en.md) for guarantees and trust boundaries.

## Supported environment

- Linux 5.3 or newer;
- amd64 or arm64;
- primary support for Debian, Ubuntu, RHEL, Rocky, AlmaLinux, Fedora, and common aaPanel environments;
- best-effort support for Alpine and Arch Linux;
- root access plus curl, OpenSSL 3, sha256sum, timeout, sync, flock, and GNU or BusyBox date with `date -u -d @SECONDS` support for installation.
- `getent` or `nslookup` for GitHub CDN fallback, so every redirect target can be validated and pinned to a public address.

The binary has no dynamic-library or language-runtime dependency. Account lifecycle operations still use the system's `id`, `useradd`, `userdel`, `groupdel`, `usermod`, and `chage`; password login additionally requires `chpasswd`, while granting sudo requires `sudo` and `visudo` for pre-commit policy validation. `groupdel` removes a managed same-name private group only when `userdel` leaves it behind and the registry's `SequentialID` proves its GID; it is therefore a base dependency even on distributions where `userdel` normally removes that group itself. The tool does not fall back to a distro `adduser`/`deluser` or an arbitrary BusyBox account applet: command names alone cannot prove equivalent arguments, configuration, or compile-time shadow/group semantics. Missing tools can be installed through apt, dnf, yum, or apk after interactive confirmation; the account helpers come from Debian's `passwd`, the RPM families' `shadow-utils`, or Alpine/Arch's `shadow` package. With apt, the tool attempts both the index refresh and package installation; a failed refresh remains an error with its diagnostic even if the old cache lets installation complete.

### Conventional mail-spool compatibility boundary

Account creation and revocation inspect the actual metadata of `/var/mail` and `/var/spool/mail` instead of allowing a layout by distribution name alone. The FHS does not specify an owner or mode for these directories. The following layouts were checked for this change; they do not make every custom layout automatically supported:

| Distribution/family | Actual mail spool | Other path | Verified owner and mode |
| --- | --- | --- | --- |
| Debian 12/13, Ubuntu 22.04/24.04 | `/var/mail` | `/var/spool/mail -> ../mail` | `root:mail 2775` |
| RHEL, Rocky, Alma, Oracle Linux, Fedora, CentOS, and Amazon Linux families | `/var/spool/mail` | `/var/mail -> spool/mail` | `root:mail 0775` |
| Alpine | `/var/mail` | depends on the installation | `root:root 0755` |
| current Arch Linux `filesystem` package | `/var/spool/mail` | `/var/mail -> spool/mail` | `root:root 1777` |

The product policy accepts only a real root-owned mail-spool directory. It may belong to group `mail` and carry setgid; if it is world-writable it must have sticky protection, and any setuid bit is refused. The observed `root:mail 3777` and Arch's `root:root 1777` therefore work, while mode `0777`/`2777` without sticky, a non-root owner such as `mail:mail`, or a symlink escaping the two paths fails closed before `useradd`. Mail-delivery services and local identities authorized to write this directory are inside the trust boundary.

This compatibility covers only the traditional single-file mbox at `/var/mail/<username>` or `/var/spool/mail/<username>`. The tool does not traverse Maildir or treat aaPanel's `/www/vmail` as a mail spool. A complete revoke still removes the whole tool-managed Home under its separate Home-safety rules.

Arch Linux has no safe partial-upgrade mode, while `pacman -Syu` upgrades the whole system. The tool therefore never runs pacman automatically while creating an account. Complete the prompted upgrade and dependency installation deliberately first.

## Convenience install

Run this in a shell that supports `pipefail`:

```bash
set -o pipefail
curl -fsSL https://dl.ll.cd/linux-temp-admin/install.sh | /usr/bin/sudo /bin/sh
```

After installation, run:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin doctor
```

The convenience command obtains the script from the official mirror over HTTPS and streams it directly to a root shell. `pipefail` propagates curl DNS, TLS, HTTP, and transfer failures to the whole pipeline; it **does not authenticate the script or stop an already received partial script from beginning execution**. Before the first curl has obtained the installer, the installer is not running and cannot provide its own GitHub fallback.

Once started, the installer applies a separate strict verification chain to the binary. SHA-256, the detached ed25519 signature, architecture, and candidate version must all pass before an atomic installation to `/usr/local/sbin/linux-temp-admin`. There is no unsigned or checksum-only fallback.

Reinstallation allows the same or a newer version by default and refuses downgrades. Before executing the candidate, the installer reads its static version witness from the signed bytes and compares it with the installed file under the lifecycle lock. Custom `DEST` paths follow the same rule. An unknown installed version, unsafe installed metadata, or a historical candidate without a witness stops the default installation. The uninstall marker is validated before commit and cleared only after a successful, durable installation at the standard path; custom destinations do not reactivate that installation.

For an intentional downgrade or recovery of an unknown installation, independently verify the target version and installer, then set both an exact release and the recovery switch when running the verified local script:

```bash
/usr/bin/sudo env LTA_RELEASE=v2.10.7 LTA_ALLOW_DOWNGRADE=1 /bin/sh /root/verified-install.sh
```

`LTA_ALLOW_DOWNGRADE=1` cannot be combined with `latest` and does not bypass candidate signatures, architecture checks, or exact version matching. A first installation still has no trusted historical version floor; pin an exact release when replay resistance is required. The installer commits the verified file itself and does not invoke the candidate's local `install` command. Its exit status and output report the result; it does not emit that command's application audit event, so retain the output in deployment records.

## Official mirror and GitHub fallback

The compiled-in preferred release source is:

```text
https://dl.ll.cd/linux-temp-admin
```

For a `latest` install or upgrade:

1. read the canonical mirror `latest.json` and pin one exact tag; only a transport failure while obtaining the index queries GitHub Latest;
2. download `SHA256SUMS`, the current-architecture binary, and its signature from that mirror version directory;
3. verify the three files as one source set without mixing in GitHub files;
4. only a transport failure discards the whole mirror set and redownloads it from the same GitHub tag;
5. checksum, signature, manifest-semantic, and candidate-version failures stop immediately.

The mirror receiver, installer, and upgrader accept only final releases with major version 2 or higher in the stable index. `published_at` must be a valid UTC timestamp ending in `Z`, optionally with one to nine fractional digits. A timestamp more than 24 hours ahead of the local clock, compared in whole seconds, stops processing. Check the clock and release record. The time check cannot rule out replay of an older index. Pin an exact release tag when required.

If the mirror index cannot be downloaded, GitHub Latest must also provide a signed final release of v2 or later. The installer and upgrader check the version embedded in the signed binary before running it. To install a prerelease, pin its exact tag in the installer.

Transport failures include DNS, TLS, timeout, HTTP, empty or oversized responses, and incomplete downloads. A mirror redirect, noncanonical manifest, SHA-256 mismatch, ed25519 verification failure, or version mismatch is not a transport failure and must not be hidden by changing sources.

Official mirror files must be returned directly without redirects. Any HTTP 3xx response stops the download without GitHub fallback, even if `Location` is missing or malformed. GitHub Release CDN redirects remain HTTPS-only and must resolve to validated public addresses. Every download has connect and total timeouts, hard size limits, and bounded retries.

## High-assurance first install

Before execution, the convenience path trusts the mirror HTTPS endpoint and stable-installer deployment. When the script must be authenticated before root executes it, independently pin all three of these values:

- the audited 40-hex commit;
- the install script SHA-256 obtained through a separately authenticated channel;
- the exact `vX.Y.Z` release tag.

The single canonical command, protected by dynamic failure tests, is in [Host install and upgrade in the maintainer release guide](releasing.md#host-install-and-upgrade). It first enters a sanitized root shell, creates a bounded root-owned temporary file, verifies the independent hash before execution, and forces the exact release.

Do not obtain both the script and its "expected hash" from the same web page or download path; that is not independent authentication. Obtain the tag, commit, script hash, and version from the release audit record and another trusted channel.

## Routine upgrade

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin upgrade
/usr/bin/sudo /usr/local/sbin/linux-temp-admin upgrade --yes
```

The upgrader follows the same mirror-first, complete-source, fail-closed policy as the installer. By default it replaces only an older version. Use `--force` only for a deliberate same-version reinstall, downgrade, or repair of an unreadable target.

When run from another path, `upgrade` checks the standard installation directory and can create it safely before probing the candidate. If directory sync failed after replacement, check the filesystem. Retrying `install` or a routine `upgrade` syncs the parent again even when reusing the command. Special files such as FIFOs cannot be replaced with `--force`.

With interactive `upgrade --force`, the first confirmation authorizes the download and signature check only. The command compares the installed and signed candidate versions and warns of a downgrade or incomplete version information before asking for separate installation approval. It checks the installed version again under the lifecycle lock and stops if the version state changed. `--yes` skips the prompts and retains the warnings and recheck. A routine upgrade reports a skipped downgrade separately from an already installed version.

For a public custom source:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin upgrade --url https://downloads.example.com/linux-temp-admin
```

A URL containing credentials, tokens, or signed query values must not appear in argv, shell history, or logs. Put the binary URL in an absolute root-owned `0600` file; an optional second line can hold an independent signature URL:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin upgrade --url-file /root/lta-upgrade-url
```

Explicit `--url` and `--url-file` requests use only the operator-selected source and never silently switch to the official mirror or GitHub. They download the selected binary and its detached ed25519 signature and verify them against the embedded keyring, but do not fetch `SHA256SUMS`.

Choose at most one of `--url` and `--url-file` and supply a nonempty value. Each HTTPS URL, including an automatically derived signature URL, is limited to 2048 bytes. The file accepts LF or CRLF line endings.

## Install a local binary

```bash
/usr/bin/sudo ./linux-temp-admin install
```

`install` places the currently running binary at the standard path without network access or an additional signature check. It is intended for offline hosts and self-built binaries, and copies the current inode through `/proc/self/exe`. Use it only after independently trusting that binary. A different existing target requires explicit `--force`.

All scheduled revocations share the standard command path. During account operations a development build (`-dev`) may make a first installation or reuse an existing command only if both the version and bytes match. Use the installed command or, after verifying the build on an isolated test host, run `./linux-temp-admin install --force` separately to replace it.

## Diagnose installation failures

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin version
/usr/bin/sudo /usr/local/sbin/linux-temp-admin doctor
```

Classify the failure first:

- DNS, TLS, timeout, HTTP, or incomplete download: transport failure, eligible for the defined retry or fallback policy;
- checksum, signature, manifest, version, or architecture error: integrity failure, stop immediately and do not force a bypass;
- OpenSSL version, system tool, pidfd, or sshd condition: host-environment problem, follow the concrete `doctor` result.

If uninstall removed the command but reported a directory sync failure, retry with another verified copy of the binary. The retry syncs the existing parent directory even if the command is absent. See [Uninstall](operator-guide.en.md#uninstall) for teardown and managed-account handling.
