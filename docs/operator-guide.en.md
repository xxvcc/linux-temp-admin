# Operator Guide

[中文](operator-guide.md) | English

This guide covers routine account management with `linux-temp-admin`. See the [installation guide](installing.en.md) for installation and upgrades, and the [security model](security-model.en.md) for detailed guarantees.

## Interactive menu and language

Run without a subcommand to enter the interactive menu:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin
```

The menu is shown on entry and again after you press Enter, leaving the previous operation's result visible. The first interactive run asks for Chinese or English and stores the choice in `/var/lib/linux-temp-admin/v2/prefs`. The menu can switch languages later.

Language precedence is `--lang zh|en`, `LINUX_TEMP_ADMIN_LANG`, the saved choice, the first-run prompt, then Chinese. System `LANG` and `LC_ALL` do not select the interface language.

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin --lang en status
```

Non-interactive tasks cannot prompt and use the saved choice, or Chinese if no choice exists. Prefer an explicit `--lang` through sudo instead of broadly preserving the caller's environment.

## Create an invite

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo
```

The interactive flow:

1. chooses a username, using a random suffix by default;
2. detects or asks for the invite host and SSH port;
3. defaults to passwordless sudo only for interactive terminal invites. Use `--no-sudo` to opt out.
4. uses one terminal prompt for the lifetime: Enter keeps 24 hours, and an explicit `never` selects a permanent account;
5. shows the complete summary for confirmation;
6. creates the account and grants, creates a task when automatic revocation is enabled, and only then prints the invite credential.

`--auto-revoke` keeps automatic expiry enabled. Both `--no-auto-revoke` and `--auto-revoke=false` skip the lifetime question and create a **permanent account**. Piped input without `--yes` still receives the y/n prompt when applicable and requires a final confirmation. End-of-input cancels the operation.

- `--sudo=false`, `--sudo=0` and the legacy alias `--nopasswd-sudo=false` are equivalent to `--no-sudo`. Use `--fix-sshd=false` to disable automatic repairs and `--install-deps=false` to disable package installation.
- Specify each invite option only once. The tool rejects duplicates, opposing switches, an alias paired with its original name, and double negatives such as `--no-sudo=false`.
- Supply nonempty values when using `--user` or `--host`. Ports and hours use decimal even with leading zeros. For example, `--port 022 --hours 010` means port 22 for 10 hours. Specify `--port` if the listening port is ambiguous.

Before creating anything, the tool checks whether the planned credential is compatible with the effective sshd configuration. An unresolved blocker reported by the check refuses creation, and incomplete knowledge is reported as `UNVERIFIED`. "Verified against the effective sshd config" means only that this configuration check completed without a known blocker or unevaluated rule; it is not end-to-end proof of the network, firewall, PAM, SELinux, or running sshd state. Test the invite through the intended connection path before delivery.

### Host detection

Without `--host`, interactive mode first queries fixed-address cloud metadata endpoints and inspects local interfaces. Those endpoints are `http://169.254.169.254/latest/meta-data/public-ipv4` and `http://100.100.100.200/latest/meta-data/eipv4`, and both are requested before the create confirmation. The first is link-local; the second is in the `100.64.0.0/10` shared address space and is **not guaranteed to stop at the local link**, so on a non-cloud host these are two requests that may leave the machine. Interface inspection sends no traffic; metadata uses plaintext HTTP and avoids DNS, redirects, and environment proxies, but it may traverse the local or cloud-provider network and its response is unauthenticated. The detected value is only a default that the operator must confirm or replace. Especially for password login, verify the Host first through the cloud console, DNS, or another independent channel so the invitee is not directed to submit the password to the wrong SSH server. Only when no public address is found does the tool ask permission to query a public IP service, which exposes the server's egress address to that third party; that result also requires confirmation.

With `--yes` or non-terminal input, you must specify `--host`. Address detection is skipped. Use a plain domain, IPv4 or IPv6 address and pass the port separately with `--port`.

Without `--port`, the tool reads the effective port from `sshd -T`, then falls back to the static `sshd_config` or OpenSSH's default port 22. If the effective probe fails, the configuration is corrupt, or the sources cannot provide one reliable conclusion, invite fails and requires an explicit `--port`. `doctor` reports both the best-effort value and original diagnostic instead of presenting the fallback as confirmed. If static fallback encounters an unexpanded `Include`, a `Port` in the main file is only a hint. Verify the actual listener and specify `--port`.

### Common variants

```bash
# 12 hours with sudo
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo --hours 12

# Skip the managed sudo grant
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --no-sudo

# Explicit username, prefix, host, or port
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --user ops-a1b2c3d4e5 --sudo
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --prefix ops --sudo
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --host admin.example.com --port 2222 --sudo

# Permanent account: no expiry and no automatic removal
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo --no-auto-revoke
```

With automatic removal disabled, only `linux-temp-admin revoke` deletes the account and `--hours` is ignored.

The account-database entry is past-date expired and password-locked from `useradd`, and `/etc/skel` is not copied. Before that helper runs, the tool permanently burns a UID/GID in a root-only high-water file, then pins the account and private group to that same number. A default generated username has a long random suffix, so normal menu creation does not reuse a numeric identity previously released by this tool. With `<32hex>` denoting the 32 lowercase hexadecimal generation characters, the current version starts with the first four GECOS subfields empty and writes a compact generation witness in the fifth trailing/other field: `,,,,lta-m=<32hex>` when complete and `,,,,lta-p=<32hex>` while pending. An older binary sees no old-format marker in the first field and therefore fails closed on such a new account. While Home remains absent, two process-termination passes clear the same-name crontab and target-UID `at`/`batch` jobs without a 65-second foreground wait. An explicit `--user` may still reuse a historical name and a daemon-cached name-keyed job, so that exceptional path explains why it waits one polling cycle synchronously. The invite transaction keeps comparing the complete passwd snapshot captured after `useradd`; an empty mode-`0700` Home is created only after cleanup, exact-snapshot checks, and residual-process checks pass. The account is activated only after its password/key, grants, registry state, and automatic revoke task are complete. The requested lifetime starts after cleanup, so an explicit-name safety wait does not shorten the access requested by `--hours`.

## Deliver the invite

The header lists Host, Port, User, expiry, login verdict and `Managed sudo`. This last field indicates whether this tool added a sudoers grant. Even when the value is `no`, check existing host rules, supplementary groups and directory services separately.

Issue one invite per person and host. The server stores only the public key. The private key appears once. Deliver the credential separately from the connection details over an encrypted channel restricted to the intended recipient. Avoid screen recordings, clipboard sync and chat backups.

### How to sign in as the recipient

If you will use the key, sign in with your own local account on the device where you receive and save it and start the SSH connection. **Do not run the import or `ssh` command in the terminal of the VPS where the temporary account was created. Never paste the key there.** If you already have an SSH window connected to that VPS, you can leave it open and start a new terminal on the receiving device.

Choose one method. Copy the entire key from `-----BEGIN OPENSSH PRIVATE KEY-----` through `-----END OPENSSH PRIVATE KEY-----`, preserving line breaks. Do not copy the whole invite.

**Graphical SSH app** users can skip the commands. Open Keys, choose Import or Paste private key, paste the key and save it. Create a connection with the Host, Port and User from the invite and select the saved key.

**Local terminal** users on Linux, macOS or WSL need Bash, OpenSSL, `ssh` and standard terminal utilities.

1. Check that the invite came from a trusted administrator. Copy and run only the full line starting with `/bin/bash` under Option B. Check the current user, device name and save path shown on screen. If any of them looks wrong, press `Ctrl+C` to cancel. **Wait for “Paste only if correct” on a new line.** If the command fails or the shell prompt returns, do not paste the key. Shell history could record it.
2. Paste the complete key. Input stays hidden. Press Enter, then `Ctrl+D`. After checking SHA-256, the importer saves the key on the receiving device as `~/.ssh/<username>.key` with mode `0600`. The filename comes from the invite's User field. For example, `ops-demo` gives `~/.ssh/ops-demo.key`. On a mismatch, retry from step 1.
3. After “Saved”, run the `ssh` command from step 3 of this invite in the same terminal.

**If the import stops**, check these two things.

- The importer creates `~/.ssh` with mode `0700` if missing. An existing directory must belong to your local user, must not be a symlink and must not allow group or other users to write. The importer leaves its permissions unchanged.
- The importer stops if a file, directory or symlink already occupies the key path. This can happen across servers or with a replacement invite for the same username. Check which connections use the old key before renaming it, keeping it safe and updating those connections. You can also import the new key in an SSH app. Avoid deleting the old key.

With either method, verify the server's SSH host fingerprint with the administrator over an independent channel before accepting it on first connection.

### Revocation and interrupted delivery

The same key works repeatedly while access remains active. Revoke access as soon as work ends. If the credential may be lost or exposed, identify and revoke the original account before issuing another invite. Keep the complete bundle out of group chats, tickets, knowledge bases and public pages.

Before activation a `delivery-<username>.pending` file records only the name, UID and generation. Pipe writes have per-write deadlines of 10 seconds for stdout and 2 seconds for diagnostics. A short, broken or timed-out credential write triggers rollback. A complete write only confirms local output. Run `doctor` after interruption. If delivery is uncertain the account may be active. Verify identity, use `revoke` and discard the credentials.

If `doctor` reports a delivery marker without a corresponding completed record, name reuse is blocked. Keep the marker and check the account and registry against trusted backups. The marker alone cannot authorize deletion.

## Automation and non-interactive use

Both `--yes` and non-terminal stdin require an explicit `--host` and default to no managed sudo grant. Even with piped confirmation, granting sudo requires `--sudo` and an explicit `--user`. Repeat the same name with `--confirm-sudo`. Whenever you supply `--confirm-sudo`, all three options must agree.

The tool refuses to print a private key or password to non-terminal stdout by default. Only enable this output as shown below if the receiving process protects the credential. Keep it out of CI logs and ordinary text records.

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite \
  --user xxvcc-a1b2c3d4e5 \
  --host 203.0.113.10 --port 22 --hours 24 \
  --sudo --install-deps --yes \
  --confirm-sudo xxvcc-a1b2c3d4e5 \
  --allow-non-tty-private-key-output
```

Unattended installs and sshd repairs require explicit `--install-deps` and `--fix-sshd` respectively. Protect the output channel and all downstream processes as carefully as a private key.

## Inspect status

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin status
/usr/bin/sudo /usr/local/sbin/linux-temp-admin status --user xxvcc-a1b2c3d4e5
```

Status reports account identity, UID, expiry, auto-delete task, identity-quarantine deadline, and registry anomalies. An account created by v2.9.3 or earlier that still has only a first-field GECOS generation witness is shown as `generation-bound-first-field-compat`; `doctor` recommends revoking it promptly and issuing a new invite with the current version. `doctor` also reports orphaned sudoers files and sshd exceptions, plus orphaned, missing, or invalid expiry-revoke and quarantine-finalizer tasks; existing `at` jobs require atd to be running and persistently enabled at boot, and `doctor` observes service state without repairing it. With no account awaiting a schedule, it does not independently prove that the systemd or `at` backend is available.

In `status --user`, `recorded-sudo` and `recorded-auto-delete` are historical settings. `sudo-drop-in` and `sshd-drop-in` describe file presence only. Check effective policy separately. `expiry-task` and `finalizer-task` verify the respective schedules. During quarantine the original task may already be cancelled, so check the finalizer. An uncertain handoff or incomplete cleanup of the old task is audited as `partial`.

## Revoke an account

```bash
# Choose from a list
/usr/bin/sudo /usr/local/sbin/linux-temp-admin revoke

# Name one account
/usr/bin/sudo /usr/local/sbin/linux-temp-admin revoke --user xxvcc-a1b2c3d4e5
```

When the stable identity can still be checked, normal systemd revoke first removes and confirms sudoers/sshd grants, disables login, and performs two personal-crontab, target-UID `at`/`batch`, and process cleanup passes. It then establishes persistent identity quarantine and returns immediately. The current format requires the registered name, UID/GID, deterministic Home, and fifth-field `lta-m=` generation witness to remain exact. Supported standard account tools give ordinary users no path to rewrite that fifth field, so self-service full-name, room, work/home phone, or nonempty-shell changes, including a concurrent loop, do not hold revoke open. A stable-field or fifth-field-witness change fails closed. A local root that can directly rewrite the account database or program state remains inside the trust boundary. The list shows “access revoked; quarantined”; the passwd entry holds the name and UID/GID for at least 65 seconds (less than 125 seconds after minute rounding) while remaining expired, password-locked, and without a tool-managed sudo/sshd entry. At the deadline, a background timer repeats the checks and then removes the account, deterministic `/home/<username>` directory, UID-matched conventional mail spool, public key, and tasks. A persistent timer catches up after the host was down across the deadline. Without systemd, revoke still waits 65 seconds in the foreground and completes final deletion synchronously. Uninstall also finalizes synchronously so it cannot remove the command still needed by a background task. If the account disappeared outside the tool, revoke first cleans name-scoped grants and tasks that remain safely identifiable, but removes the registry row only after account-database inspection proves there is no same-name group or subuid/subgid residue. An existing deletion-recovery witness authorizes the narrow mail-spool sweep; only `SequentialID` additionally authorizes cleanup of a residual private group proved by the complete database-shape checks, while subuid/subgid residue is verified but never guessed away. Recursive Home cleanup proceeds only for a real directory owned by the registered account's UID/GID with no mount boundary underneath. Home cleanup uses directory descriptors and rejects a symlink at the Home root; an internal symlink is unlinked without following its target. Traversal checks cooperative budgets of 100,000 entries, 128 levels, and two minutes between filesystem calls, so the deadline cannot interrupt one blocked filesystem call. Cron/at and process results are repeated snapshots, not an atomic freeze. If an unconfirmed safety condition, resource limit, job/process inventory, or name-scoped grant prevents safe quarantine or completion of synchronous revoke, the command returns nonzero, attempts to disable the account, and retains any surviving account and the registry witness for recovery so username reuse cannot inherit old data, deferred work, or privilege.

Once access revocation and quarantine are confirmed, the command returns `0`. If the registry change is visible but its durability was not fully confirmed, or cleanup of the old auto-delete task failed, it warns about the handoff or cleanup, retains quarantine and the background finalizer, and still returns `0`. Exit code `0` does not mean background deletion or every cleanup step has finished; read warnings and check state with `status` and `doctor`.

Mail-specific cleanup handles only a traditional single-file mbox at `/var/mail/<username>` or `/var/spool/mail/<username>`. An existing mail spool must be root-owned and have no setuid bit; a world-writable spool must have sticky protection. Thus `root:mail 3777` and Arch Linux's `root:root 1777` work, while mode `0777`/`2777` without sticky and a non-root owner such as `mail:mail` fail closed. The target mailbox must also be a non-symlink regular file owned by the captured UID. `invite` checks the spool before `useradd` and again after the UID is known. A preflight failure leaves no account; a post-helper failure attempts rollback and retains an expired, locked, credential-less account plus its registry witness when cleanup cannot be confirmed. This specialized path neither searches nor traverses Maildir and never touches aaPanel's `/www/vmail`; a Maildir inside a tool-managed Home is still removed with the whole Home under the normal complete-revocation rules.

Before deleting an `at` job, the tool rereads its body and rechecks the UID or exact revoke command so a reused job ID cannot authorize deletion of an unrelated task. `at` has no atomic compare-and-delete interface, so a very short local-root trust-boundary interval remains between that read and `atrm`.

`atrm` deletes an entire job. If a root job contains multiple recognizable standalone revoke commands, the tool marks it invalid, preserves it during cancellation and rollback, and reports the conflict. Check every affected account and generation for that job ID.

For compatibility with old automatic tasks, a `linux-temp-admin revoke --yes` command without UID/generation arguments cannot prove that its old deletion intent still names the same account if it collides with a concurrent same-name `invite`. The command warns explicitly, deletes no account, and exits successfully so systemd cannot retry the old task against the new generation; a manually issued non-interactive command of the same shape follows the same rule. After the concurrent operation finishes, run `linux-temp-admin doctor` and invoke `linux-temp-admin revoke` again against the current account.

An account reported by `linux-temp-admin doctor` as `legacy-unverified` carries an old fixed identity marker, so same-name/same-UID reuse cannot be excluded. After manual inspection, it can be recovered only by running `linux-temp-admin revoke --user <name> --force` in an interactive terminal and typing the complete username. If the old v2 registry row still has only nine fields and therefore no recorded UID, this manual path is available only while the current account retains the exact fixed marker and has UID 1000 or greater. Before stripping a grant, disabling login, or deleting anything, the command formally migrates the registry to v5, creates `identity-sequence`, and rechecks both the semantic registry record and complete passwd snapshot; a migration or recheck failure leaves those account states untouched. The historical timer's `--yes --force --confirm-force` arguments and every other non-interactive invocation are denied deletion authority for this account class. If an old timer's UID/generation tuple exactly matches the unbound row, it only removes this tool's sudoers/sshd grants and then cancels the old expiry task; it never reads passwd deletion policy, disables or deletes the account, or changes the registry. A grant-removal failure does not actively cancel the task so systemd can retry; a fired `at` or legacy one-shot job still requires manual handling. Cancellation failure also returns nonzero, and the account and row always remain for manual recovery. Low or root UIDs, reserved names, and marker mismatches remain protected. When the live legacy marker and recorded UID still match, the task is retained to strip grants at expiry. For an unverifiable legacy identity, `doctor` can report an orphan task and `cleanup-expired --compact` can cancel it. A live account still needs manual attention.

A generation-bound account created by v2.9.3 or earlier has only the old full marker in its first GECOS field. While it remains unchanged, `status` reports `generation-bound-first-field-compat` and ordinary or automatic revoke can still use the recorded UID/generation plus the complete old snapshot. Every passwd reread during revoke must be byte-for-byte equal to the snapshot captured at its start, and `doctor` advises revoking the account promptly and issuing a new invite with the current version. `status` and `doctor` never rewrite an old account implicitly. If its first-field witness is already gone and it has no fifth-field witness, the account stays protected for operator inspection and manual handling. Same-name/same-UID guesses cannot recover it, and the tool never reconstructs the missing witness from registry contents.

After upgrading from v2.9.1 or another older release, manually verify any live pending creation row shown by `status` or `doctor` really came from a failed invite. Selecting that row in the menu automatically enters the same recovery gate as `linux-temp-admin revoke --user <name> --force`, and an interactive terminal must still type the full username. The tool also checks the random pending generation, GECOS, recorded UID (zero or the current UID), managed Home, non-root UID/GID, and nonempty shell. With systemd, a proved pending identity is immediately stripped of access and retains its exact generation in background quarantine. Only the synchronous fallback weakens it to a UID-only deletion-recovery witness. `--yes`, automatic revoke, uninstall bulk removal, piped input, and every identity mismatch refuse the initial recovery authorization.

If a new account still has a `pending` row but passwd already contains the complete fifth-field `lta-m=` marker, invite rollback or the interactive recovery above also checks the sequentially reserved UID/GID pair, exact generation, managed Home, private group and complete passwd snapshot. Recovery proceeds synchronously with a durable generation-bound deletion witness. Scheduled jobs cannot initiate this transition.

After deletion authorization, identity checks, and the pre-artifact job/process quiescence pass succeed, the tool persists a deletion-recovery witness before controlled mail/Home cleanup and `userdel`. After the first Home cleanup it checks jobs, processes, and stable identity again immediately before `userdel` (name, UID/GID, Home, and fifth-field generation witness, or the complete snapshot for an old single-marker account), then reconfirms the same passwd identity and repeats UID/GID-bound Home cleanup in case the final quiescence pass recreated it. If account deletion, the post-deletion mail-spool sweep, or task cleanup is interrupted, `status` and `doctor` show the recovery state, a same-name `invite` refuses to overwrite the witness, and `cleanup-expired --compact` does not discard the witness. When the account is absent or still exactly matches the recorded generation, run `linux-temp-admin revoke --user <name>` to resume. For an absent account, every narrow mail sweep confirms before and after that neither the local passwd database nor NSS contains the name. An identifiable automatic task is retained in either state, but only a systemd job retries automatically under its restart policy; `at` and legacy one-shot jobs require a manual retry. Legacy and unregistered accounts and synchronous rollbacks with a still-pending marker retain only a UID witness. If that account is still live and passes checks including the name, UID, applicable primary GID, Home and lifecycle marker, inspect it and run `linux-temp-admin revoke --user <name> --force` in an interactive terminal, then type the complete username; every non-interactive invocation is refused. The old automatic task for such a live account is treated as orphaned and cancelled, while the registry witness remains for manual recovery.

If a generation-bound deletion record no longer matches the live account, even interactive `--force` cannot delete it. Keep the record and verify the identity against trusted backups.

For an account recorded with `SequentialID`, that bit also proves creation used one reserved number for both the UID and private GID. Before Home/mail cleanup, final deletion requires the same-name private group to remain present with that GID, an explicitly disabled `/etc/group` password (`x`, `*`, or an `!` prefix), no enabled gshadow password, explicit members, or administrators, and no other local account or group referring to the GID. An empty `/etc/group` password is not a trusted explicit lock value, and account-tool documentation differs on its semantics, so the tool fails closed. After the account disappears, repeated local-passwd and NSS checks must also show no same-name identity. Only if the group remains after `userdel --` does the tool run `groupdel --`, then verify that both account and group remain absent. It subsequently verifies that `/etc/subuid` and `/etc/subgid` contain no same-name assignment, but does not guess at and rewrite a residual range. Any account-database state that cannot be established reliably returns nonzero and retains the deletion-recovery row. An old or non-sequential row whose account is already absent does not prove which same-name group may be deleted, so it too remains for operator handling.

Deleting an unregistered account requires explicit `--force` and an additional username confirmation; it does not override protection for reserved names, UID 0, or unregistered/legacy-identity low-UID accounts. If a system assigns a new tool-created account a low UID, it remains normally revocable only while the registered name, current UID/GID, deterministic Home, random generation, and exact compatible GECOS witness are fully bound. A real account without the tool's exact witness is never treated as managed.

## Clean anomalous state

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin cleanup-expired --compact
```

`linux-temp-admin cleanup-expired --compact` removes stale registry rows and orphaned sudoers files, sshd exceptions, and revoke tasks. It **never deletes an account**. Without `--compact`, the command only displays registry entries and guidance; it performs no cleanup. Use `linux-temp-admin revoke` to delete an account and `linux-temp-admin status` to list them.

If an account disappears after cleanup has retained one of its grants, the command exits with an error and preserves the registry entry and any outstanding task. Check the account change and run `cleanup-expired --compact` again.

When the sequence proves prior use and `registry.tsv` is missing, reads, invites, scheduled revocations and compaction fail. Restore the registry from a trusted backup of this host and reconcile accounts, grants and the high-water mark. Do not create an empty file or roll the sequence back. `recover-identity-sequence` cannot rebuild the registry.

### Recover a missing identity sequence

If `linux-temp-admin doctor` explicitly reports that an otherwise valid v5 registry is missing `identity-sequence`, invites and registry mutations fail closed. This genuinely absent object is the only state eligible for the dedicated recovery command. If an object exists but is corrupt, has unsafe ownership or permissions, is a symlink, or carries a high-water mark below a registered UID, the command never overwrites it. Restore trusted state or preserve and investigate the host instead; do not delete or hand-edit the object to bypass the check.

Establish `N` independently from trusted history as the highest UID/GID the tool has **ever reserved**, including accounts that were later deleted and numbers burned by failed creations. The current passwd/group databases and surviving registry rows provide only a lower bound; they cannot prove the historical maximum. Do not guess or treat the largest surviving UID as complete history. After establishing that evidence, run this from a real interactive terminal:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin recover-identity-sequence --highest N
```

The command displays the highest registered UID, current local allocation range, and observed floor, and refuses a value below those observations. It warns when the value reaches or exceeds the allocation maximum and would leave later invites exhausted. Continuing requires typing the exact `RECOVER IDENTITY-SEQUENCE HIGHEST=N` phrase it prints. Only after confirmation does the process acquire the global lifecycle lock, reread registry and local UID/GID state, reject any intervening change, and publish a root:root mode `0600` sequence with no-replace semantics. The reported `safe-after` starts an identity-isolation window of at least 65 seconds; until it passes, the next generated-name invite does not skip the synchronous deferred-job drain. Success and in-lock failures are recorded as `registry.identity-sequence.recover` audit events. Run `linux-temp-admin doctor` again afterward and confirm that the integrity error is gone.

## Public-key login is disabled

If sshd disables public-key login, changes the `authorized_keys` path, or uses an AllowUsers list, the tool reports it before creation; an unresolved blocker refuses the invite.

**Review the host authentication policy first.** An exception can enable public keys, change their lookup path, permit Ed25519 or relax user and group allowlists. Setting `AuthenticationMethods` to public key alone removes any requirement for a second factor. Decline that change where multi-factor authentication (MFA) is mandatory.

The summary lists the planned changes. When actual group membership is needed to determine the restrictions, an explicit repair request discloses the range of possible changes in advance. Only use the following command if a per-account exception is permitted.

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo --fix-sshd
```

The tool writes an account-specific drop-in, checks syntax with `sshd -t`, then verifies the effective configuration with `sshd -T -C user=...`. An explicit denial via `DenyUsers`, `DenyGroups` or `RefuseConnection yes` blocks the invite. Unresolved conditions such as source address result in an `UNVERIFIED` key invite.

The tool only requests a reload of a persistent sshd. If it cannot notify a daemon, the file remains for socket activation or the next start, and the invite says `UNVERIFIED`. Other grant failures trigger an attempt to remove the file and abort. A failed removal or restorative reload returns nonzero and retains recovery evidence. Successful revocation removes the exception and requests a reload.

`doctor` reports a `.remove-pending` marker even for a live registered account. Check the account identity and sshd configuration. Retry `linux-temp-admin revoke --user <name>` only if you intend to revoke the account.

Do not create exceptions by hand under managed filenames. Reusing a name clears prior files before creating the account, and the next generated username will differ.

When public keys cannot be used, password login can be selected explicitly:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin invite --sudo --password-login
```

The tool sets and displays a random password once only after the effective sshd configuration check confirms compatibility. Test the actual connection separately. Prefer public keys because passwords are exposed to online guessing throughout their lifetime.

## Expiry and automatic revocation

After submission the tool reads back the command, identity, generation, trigger and backend state. It requires a verified expiry task before activating a timed account and a verified finalizer before handing off quarantine. Investigate errors and residual jobs after a scheduling failure. The fallback account date is the next UTC midnight, up to 24 hours later, and cannot guarantee termination of existing sessions.

When preparing the shared revoke command, development builds allow first installation or reuse of identical bytes and version. On conflict, use the installed command. For a deliberate replacement, verify the build independently and use `install --force` separately on an isolated test host. Revoke attempts synchronous cleanup when a safe handoff is unavailable.

The default lifetime is 24 hours with automatic revocation scheduled. A persistent systemd timer is preferred; an existing `at`/`atd` service is used only when systemd is unavailable or its failed scheduling attempt was safely rolled back. `at` is never installed automatically. If neither backend can schedule revocation successfully, the invite enters fail-closed rollback. If account, grant, or task cleanup cannot be confirmed, the command returns nonzero and, when necessary, retains a disabled account and registry witness for manual recovery instead of reporting an incomplete cleanup as success.

Each `doctor` report reads the registry once and looks up each registered account once. If needed, it reads the `at` queue once and reuses the atd health check. These checks happen at different times. Rerun `doctor` if the registry, accounts or jobs change during inspection. Revocation, uninstall, cleanup and job changes all verify current state independently.

A default random-name invite computes its lifetime once after immediate job cleanup and no longer has a 65-second foreground wait. An explicit `--user` computes it after the name-reuse defense, so that safety wait does not shorten the requested duration. The target is rounded upward to a whole minute, adding less than one minute. Display, systemd, and `at` share that absolute target; `at` uses an absolute UTC minute so daylight-saving changes cannot make it run early. `chage -E` provides only a possibly later, day-granularity lock fallback. Scheduler load, host downtime, and retries can delay actual removal; revoke access manually as soon as it is no longer needed. The task binds the original name, UID/GID, deterministic Home, random generation token, GECOS witness, and registry record. The current format permits ordinary user-field changes but refuses deletion after a stable-identity mismatch or account removal and recreation.

## Uninstall

```bash
# Interactive: scan and show the uninstall inventory, then type YES
/usr/bin/sudo /usr/local/sbin/linux-temp-admin uninstall

# Non-interactive; managed accounts require explicit removal authorization
/usr/bin/sudo /usr/local/sbin/linux-temp-admin uninstall --yes --remove-users

# Remove managed accounts and also delete the audit log retained by default
/usr/bin/sudo /usr/local/sbin/linux-temp-admin uninstall --yes --remove-users --purge-audit
```

Uninstall first applies the same identity checks and cleanup as a normal `revoke` to each account in the inventory. It deletes state and the program only after confirming that every account, grant, exception, and task is gone. Any item that cannot be confirmed during account cleanup aborts the uninstall and keeps the management command and state. Use an independent administrator session or console. The self-session check relies on `SUDO_USER` and may miss the original account when other elevation methods are used.

Before each revocation, uninstall checks the confirmed registry entry and account identity. If a previously absent account appears or the identity changes, the tool refuses that revocation and keeps the installed command and state. Earlier revocations remain in effect. Review the updated inventory before retrying.

A live account whose NAMED BY column reads `passwd-marker-block-only` is named only by the lifecycle marker in its passwd GECOS field: no registry row, and none of this tool's sudo grants, sshd exceptions, or auto-delete tasks. Such an account is never deleted automatically, and by default it also aborts the uninstall — it may be a permanent account whose registry row was lost, but it may equally be **any local user** who wrote the same text onto their own account with `chfn`. Once you have confirmed it is not an account this tool created, clear the marker (`usermod -c '' <name>`) or skip it explicitly:

```bash
/usr/bin/sudo /usr/local/sbin/linux-temp-admin uninstall --yes --ignore-foreign-markers
```

The switch applies only to that one shape, and every skipped account is printed by name. As soon as the username also carries any grant, exception, task, or registry row of this tool's, it blocks the uninstall as before. Skipping never deletes an account; it only stops it from blocking.

The audit log remains at `/var/log/linux-temp-admin/audit.log` by default. The lifecycle lock and uninstall marker also remain; current binaries check the marker after taking the lock and refuse to recreate state. A previously loaded binary from before this protocol may not check it, so the marker does not guarantee control over every historically queued process. An explicit reinstall handles the marker.

## Written paths

```text
/usr/local/sbin/linux-temp-admin
/var/lib/linux-temp-admin/v2/registry.tsv
/var/lib/linux-temp-admin/v2/delivery-<username>.pending
/var/lib/linux-temp-admin/v2/identity-sequence
/var/lib/linux-temp-admin/v2/prefs
/var/log/linux-temp-admin/audit.log
/run/linux-temp-admin.lock
/run/linux-temp-admin.lock.uninstalled
/etc/systemd/system/linux-temp-admin-v2-revoke-USER.service
/etc/systemd/system/linux-temp-admin-v2-revoke-USER.timer
/etc/systemd/system/linux-temp-admin-v2-quarantine-USER.service
/etc/systemd/system/linux-temp-admin-v2-quarantine-USER.timer
/etc/sudoers.d/linux-temp-admin-USER
/etc/ssh/sshd_config.d/10-linux-temp-admin-USER.conf
/home/USER/.ssh/authorized_keys
```

An `at` queue entry may also exist when systemd is unavailable. An sshd exception is written only with explicit `--fix-sshd` or explicit consent to the per-account repair during interactive use; `--no-fix-sshd` prevents it. The sudoers file exists only for a sudo-enabled account.
