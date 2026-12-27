# Changelog

All notable changes to this project are documented here.

## v2.11.0 - 2026-12-28

- Bind each uninstall revocation to the confirmed account and registry
  entry. Recheck absent names and stop incomplete identities from entering
  a quarantine that cannot be finalized.
- Preserve the registry row and retry task if an account disappears after
  a grant was retained during compaction. Rerun cleanup after checking the
  change.
- Reject malformed expiry offsets and incomplete SSH listener data. Report
  the actual deadline failure and preserve both errors if scheduling falls
  back or sudo policy rollback fails.
- Read the registry once and look up each registered account once per
  `doctor` report. Keep live identity checks for changes to the system.
- Consolidate account identity checks and separate the steps of uninstall,
  invite rollback and registry compaction. Cover partial failures and retries.
- Preserve shared `at` jobs on cancellation and rollback. Report ambiguous
  revoke commands and SysV probe errors. Reuse the queue and atd checks
  within one `doctor` report. Recognize Debian's `atspool` output directory.
- Diagnose unmatched delivery markers and pending sshd removals. Give
  interactive recovery instructions only for eligible UID-only deletion
  records. Require an explicit port when static SSH detection cannot
  expand an Include. Preserve wide characters on narrow terminals.
- Reject all official mirror 3xx responses without switching sources.
  Recheck directory durability when reusing an installation, prepare a
  missing install directory before the upgrade probe, and refuse special
  files even with `--force`.
- Exercise the intended failure paths in installer, SSH, invite and
  uninstall tests, including a short write inside a private key.

## v2.10.11 - 2026-12-16

- Handle immediate cancellation during hidden key input, restore terminal
  settings and bound the paste buffer. Reject incomplete credential bundles.
  Verify every home path component before writing authorized keys and retry
  the home directory sync even when the SSH directory is already visible.
- Read ports, hours and UID options as decimal. Reject duplicate options,
  incomplete revoke identity pairs and empty explicit users, hosts or upgrade
  sources. Reject malformed address replies and ambiguous SSH ports.
- Retain recorded timers and recovery data when cleanup cannot be confirmed.
  Remove residual grants during quarantine, recheck file removal after sync,
  and distinguish failed account and cron queries from confirmed absence.
- Require signed stable v2 or newer binaries on GitHub Latest fallback.
  Check signing key consistency, reject noncanonical checksum files and stop
  release automation on failed tool checks or stable release lookups.
- Add SSH app instructions and a local Bash importer to key invites. Keep the
  private key separate from commands, hide pasted input and check SHA-256
  before saving `~/.ssh/<username>.key` with mode `0600`. Create a missing
  `~/.ssh` with mode `0700`, check existing directories without changing their
  permissions and refuse to overwrite a key path. Include a matching SSH command.
  Tell recipients to run both commands under their own account on the device
  they connect from. Warn against pasting keys or running either command on
  the target VPS. Show the current user, device name and save path
  before pasting so they can cancel with `Ctrl+C`.
- Honor explicit negative invite flags, reject duplicate choices and require
  named sudo consent with non-terminal input. Report SSH refusal and remaining
  uncertainty after a repair, and disclose changes to MFA and access rules
  before applying them.
- Bound invitation pipe writes, roll back on broken or short writes and
  preserve a credential-free delivery marker across crashes for `doctor`.
  Block reuse until cleanup. Refuse to recreate a lost registry when the
  identity sequence shows prior use.
- Recover an interrupted passwd marker transition only with matching identity
  and private group evidence. Recheck identity around login disable, verify
  timers and queued jobs after submission, and distinguish historical settings,
  observed grants, expiry, quarantine and partial cleanup in status and audit.
  Recognize standard cron spool subdirectories.
- Prevent implicit replacement of shared commands by development builds.
  Recheck forced upgrade consent, retry directory sync after a previous unlink,
  align stable manifest validation and verify the independent digest before
  reading a signing manifest. Check complete mirror copies before publication.
- Raise the Go build and release floor to 1.26.12 and update x/crypto to
  v0.62.0 with its x/sys and x/term dependencies. Isolate privileged test
  accounts by run and exercise mirror fallback under ARM64 emulation.

## v2.10.10 - 2026-10-29

- Prevent default local subordinate UID/GID allocation for new invitations and verify its
  absence before login activation. Include kernel user-namespace ownership in
  per-thread process cleanup so older accounts remain safely revocable after a
  namespace changes its effective credentials. Unverifiable scans retain the
  disabled account and recovery state instead of releasing its identities.
- Make `doctor` require persistent atd boot enablement as well as a running
  daemon, using the same native systemd/OpenRC/SysV checks as scheduling without
  changing service state.
- Reuse the bounded process runner for installed/candidate version probes,
  cleaning up same-group descendants before reaping an exited leader. Bound both
  output streams and isolate the helper environment.
- Disable Linux process dumpability in both Go entrypoints before handling
  credentials or signing keys, supplementing the core-size limit. Clarify that
  shell release phases still require a host policy for piped core collectors.

## v2.10.9 - 2026-10-23

- Refuse bootstrap reinstalls that would lower the installed version before
  executing the signed candidate. Hold the lifecycle lock through the version
  decision, atomic installation and uninstall-marker reactivation; require an
  exact release and explicit consent for historical or unknown-version recovery.
- Preserve OpenSSH Include path semantics through symlink parents and globbed
  `.` / `..` components. Distinguish recursive includes from completely scanned
  inodes, and verify the scanner against real sshd configurations.
- Restore Latest after HUP, INT or TERM interrupts an unfinished publication,
  including repeated signals. Preserve a private record of release identities
  when restoration fails while removing credential-bearing temporary files.
- Raise the Go security floor and reproducible release/rebuild pins to 1.26.10;
  check that these pins remain aligned.
- Remove the unused direct-at-ID cancellation API and adapters; keep cancellation
  bound to verified job ownership and command contents. Document the compatibility
  matrix and requirements for future lifecycle-concurrency changes.

## v2.10.8 - 2026-09-26

- Keep automatic cleanup scheduled until absent-account database, sudoers and
  sshd cleanup has succeeded, so a failed step remains retryable.
- Require persistent systemd timer enablement, and distinguish a booted systemd
  manager from an installed systemctl when reporting the init system.
- Exit the menu after an uninstall visibly removes the command even if a later
  durability or audit-log cleanup step fails. Track visible implicit installs
  before reporting their durability failure.
- Bound the mirror installer scan through its final validation, skip hashing
  unrelated release binaries, and propagate termination signals through scans.
- Fix Linux executable ownership inspection and integration account-file parsing;
  check shell syntax one file at a time in CI and contributor instructions.
- Group invite choices in one plan; remove unused account-creation wrappers,
  output fields, registry accessors and single-key configuration. Split CLI,
  account lifecycle and self-management files by responsibility, and keep release
  tooling tests in their own package without changing public commands, state
  formats, signing-key rotation, supported backends or recovery checks.
- Align both operator-guide languages with explicit registry compaction,
  interactive sshd-change consent and successful quarantine handoffs.
- Read each account once per status display, sharing that observation between
  table and narrow-terminal layouts while refreshing it on the next display.
- Return explicit upgrade outcomes and exit the menu after a visible executable
  replacement even if its directory sync fails; retain the failure exit status.
- Combine the default terminal invite's automatic-removal and lifetime questions
  into one prompt. Enter keeps 24 hours; `never` explicitly selects permanence.
  Preserve existing CLI flags and piped-input behavior; EOF cancels the prompt.
- Separate invite argument parsing and preconditions from planning and execution;
  share timer file validation and the final controlled account-deletion steps
  without changing backend compatibility, identity policy, or recovery rules.
- Summarize successful dependency checks and show each shared doctor cleanup
  suggestion once, retaining individual failure diagnostics and exit statuses.

## v2.10.7 - 2026-09-26

- Close the remaining audit findings: clean up helper process groups before
  reaping their leader on errors or inherited-pipe timeouts; retain orphan
  auto-revoke retries until sshd removal has a confirmed reload.
- Require persistent atd enablement as well as a running daemon before accepting
  an at fallback. Distinguish a positively absent systemd manager from a broken
  manager so non-systemd hosts can use their native init backend.
- Create delivered private-key files with umask 077 and no-clobber semantics;
  refuse existing files and links before writing any credential.
- Keep the mirror deployment lock until signal-triggered transfer cleanup has
  killed and reaped its writer. Apply the correct shell file-limit units to every
  release download and source archive, including POSIX Bash environments.
- Require complete process credentials before accepting an empty UID scan;
  a /proc directory owner cannot exclude mixed-UID processes. Accept ASCII blank
  lines and indented comments in account databases without relaxing real records.
- Make doctor verify the queued revoke deadline against the registry, including
  minute rounding. Legacy ambiguous timezone abbreviations now report an
  unverifiable deadline instead of silently passing that check.
- Preserve the full unsigned kernel login UID in audit records on every Go
  architecture, avoiding an int conversion that could wrap on 32-bit builds.
- Upgrade golang.org/x/crypto to v0.56.0 and update the security-model
  descriptions to the current expiry date, v5 registry and reserved UID/GID flow.

- Skip the lines the system's own readers skip when parsing group, gshadow and
  the subordinate-ID databases. glibc ignores blank and `#` lines and both glibc
  and shadow-utils accept the `+`/`-` NIS compatibility entries, but any of them
  was treated as a malformed record and hard-failed every sequential invite on a
  host that carries one. The same rule was missing from the integration
  suite's own group reader.
- Show revoke's account picker through the narrow-terminal view every other
  picker already uses, and label a row the uninstall plan is going to excuse as
  left alone rather than listing it under what will be removed.
- Reject a mirror manifest whose `published_at` is in the future, bound the
  published-installer scan that hashes one file per release while holding the
  deployment lock, and pass `-munge` to rrsync so a transferred symlink cannot
  name a path outside the staging directory.
- Carry the invite password as bytes end to end so it can be zeroed, the way the
  private key already is. A Go string cannot be cleared, and the secret was
  copied into several of them.
- Bind the install directory's safety verdict to a single inode in the version
  probe, closing the window between the check and the write in the one
  privileged write-and-exec that works by name rather than through a pinned
  directory descriptor.
- Refuse to delete an account outside this suite's own namespace from the
  integration cleanup helper, which runs `userdel -r -f` as root from every
  fixture in the tree and previously took whatever name it was handed.
- Sweep the quarantine unit namespace in the uninstall test fixture, as
  production does, so the one prefix naming a disabled-but-still-present account
  is no longer absent from every uninstall case.
- Anchor the expiry model to what `chage` actually stores rather than to its own
  assumption, and pin the sshd drop-in's trailing `Match all` directly. Both
  tests previously agreed with the code by construction and could not fail.
- Record the kernel's audit login uid alongside the actor. The actor name comes
  from `SUDO_USER`, which the invoking environment supplies; loginuid is set once
  per login session by PAM and is the value to reconcile against when an actor
  name is in question. The unset sentinel is recorded as absent, not as a uid.
- Bound the GID that may authorize removing a private group to the same floor the
  account protection and the identity allocator use. `validate.AccountID` only
  asks for a positive value, so a system-range GID could have authorized
  `groupdel` for a group this tool never created.
- Refuse a symlinked systemd unit directory when scanning for orphans, the
  discipline the sudoers and sshd managers already apply to every directory they
  open.
- Give the downloaded upgrade candidate `/dev/null` for stdin. On the documented
  `curl … | sh` install path, stdin is the pipe still carrying the rest of the
  installer, and the candidate is untrusted at that point.
- Probe the shell's `ulimit -f` block unit in `bounded_copy` instead of assuming
  1024 bytes. Under POSIX or sh mode the unit is 512, which halved the effective
  cap and rejected files that were within the limit; `install.sh` already probed
  it the same way.
- Add `chmod` to publish-release.sh's required-command preflight, sanitize
  `GNUPGHOME` alongside the other trust-affecting variables, and stop closing an
  already-closed descriptor number in `atomic_write`'s handler, where a later
  open can inherit it.
- Refuse a corrupt quarantine deadline instead of letting it choose a teardown.
  The discarded parse error left the zero time, which is before every real clock
  reading, so an unparseable value silently selected the path that skips the
  synchronous drain.
- Stop reporting an account as disabled when disabling it is what failed. The
  quarantine handoff calls `DisableLogin` first, so that error reached the branch
  claiming "the account is disabled and retained" — the one thing that message
  must never say while the door may still be open.
- Recognise every form of `--yes` when deciding a run is unattended. Go's flag
  package accepts `--yes=true` and friends, and an exact token match let those
  runs be stopped by the first-run language prompt.
- Say so when the official mirror index offers a version older than the installed
  one, instead of reporting "already up to date" and exiting silently. A stale,
  rolled-back or tampered index is exactly what an operator would want to see.
- Print usage instead of panicking when the process is exec'd with `argc == 0`.
- Fail closed on an sshd config line whose keyword is empty. sshd treats a
  leading `=` as the keyword/value separator and honours the directive after it,
  but the Match/Include scan skipped such a line as if it were blank — hiding a
  connection-scoped `Match` and letting an invite report a verified login that
  sshd denies.
- Arm `atd` for later boots on OpenRC and sysvinit hosts, as the systemd branch
  already did. Those are exactly the hosts where the `at` fallback is the
  auto-revoke mechanism, so an atd that ran only until the next reboot meant
  every queued revocation silently stopped firing.
- Stop reporting a legacy registry beside an existing identity sequence as an
  unrepairable integrity failure. The sequence becomes mandatory only once a v5
  header is visible — `Init` reseeds it on the migration path — and neither
  recovery command would touch the state the check was flagging.
- Adopt a committed-but-unsynced registry write in invite instead of abandoning
  it. `AtomicWriteFileAt` renames the new registry into place before the
  directory fsync, so a durability failure leaves the row on disk while `Record`
  reports an error; the creation-intent row then had no release cleanup, and the
  pending-to-completed row left the transaction comparing against a superseded
  shape, which aborted invite's own rollback and left a live account behind.
- Read the SSH port from the listeners rather than the reported default.
  OpenSSH's `ListenAddress addr:port` creates a listener without adding to
  `options->ports`, so `sshd -T` prints `port 22` on a host that listens only on
  2222 — verified against OpenSSH 9.2 — and the invite handed the collaborator a
  port nothing was listening on, confidently and without a warning. Every
  listener sshd reports is now read; several distinct ports fail closed and ask
  for an explicit `--port` rather than guessing.
- Parse `mountinfo` on the separator the kernel writes. The mount-boundary check
  that stops a recursive removal split on any Unicode space, while the kernel
  escapes only space, tab, newline and backslash inside path fields, so an
  unescaped vertical tab or form feed added a field and shifted the positional
  mountpoint — reporting no mount under a removal root that had one.
- Match the numeric-owner form when checking that `userdel` left no
  subordinate-ID assignments. `subuid(5)`/`subgid(5)` define the first field as
  "login name or UID" and recommend the numeric form on hosts with many
  entries, but only the login name was compared, so real residue was reported
  clean and the caller then dropped the registry row that was its last recovery
  pointer.
- Reload sshd when a failed grant rolls back over a drop-in that was already
  live. The rollback skipped the reload on the invariant that the daemon cannot
  have seen a file this call just created, but the write replaces an existing
  drop-in in place, and one left by an earlier granted-and-reloaded call may
  already be in daemon memory — unlinking it silently left sshd enforcing a
  grant this tool believed it had removed.
- Stop writing the one account-expiry value shadow documents as unusable.
  `DisableLogin` expired an account with `chage -E 1970-01-01`, and chage stores
  that field as days since the epoch, so the literal date encoded to `0` —
  the value `shadow(5)` describes as "interpreted as either an account with no
  expiration, or as an expiration on Jan 1, 1970", and which shadow's own
  `isexpired()` reads the first way because it requires `sp_expire > 0`. That
  expiry is the gate which stops a public-key login on a disabled account; the
  password lock does not. The date moves one day past the epoch, which is
  equally in the past and encodes as `1`. The old comment reached for exactly
  this ambiguity and avoided it only in the argument, not in the stored field.

## v2.10.6 - 2026-09-06

- Attribute `/proc` snapshot instability to the process directory's owner so an
  unrelated account's churn can no longer deny every invite and every account
  deletion. The scan needs two consecutive stable empty snapshots, and any
  vanishing entry used to invalidate the whole snapshot, so ordinary background
  activity on a busy host — or a deliberate fork loop from any local account —
  made the scan fail outright. A cheap first pass now records each entry's
  owner while the listing is fresh; only root, the target UID, and entries that
  vanished before they could be attributed still count, because changing a
  thread to another UID needs privilege an unprivileged account does not have.
  Measured on a four-core host: continuous unrelated forking went from 27-29
  failures in 30 scans to 2-3, and a steady 50 processes per second from 8-19
  to none. The refusal also now reports how many attempts were disturbed, so
  the operator can tell host churn from a fault in the account being revoked.
- Never allocate an identity below the boundary the deletion protection uses.
  The allocator honoured `login.defs` `UID_MIN`/`GID_MIN` down to 1, while a
  system-range UID is protected unless its registry row is present,
  identity-bound and marker-matched — so on a host configured with the legacy
  500 floor the tool could mint an account that a lost or legacy-degraded row
  would make permanently undeletable, where the same situation above the
  boundary still has recovery paths. Both sides now read one constant.
- Report a registry data file that was recreated while its identity sequence
  already recorded allocations. That is not a fresh install: it is the mirror of
  the state this tool already treats as corruption in the other direction, and
  every account created before the loss no longer has the row that proves this
  tool owns it. `Init` cannot fail closed without taking `doctor` and
  `uninstall` down with it, so it records the condition and `doctor` reports it
  with the surviving high-water mark.

- Bind the quarantine re-gating to the identity the revoke transaction captured.
  `honorExistingQuarantine` disabled the login by name alone while every other
  destructive-adjacent step in that file re-confirms the passwd snapshot first,
  so an account replaced out of band between the load and the re-gate would have
  been disabled and then reported as a successfully re-gated quarantine. The
  phase had no test at all; it has three now.

- Reserve the invite render up front so the one-time private key cannot survive
  in an orphaned buffer. `clear` reaches only a `bytes.Buffer`'s current backing
  array, and writes continue after the private-key heredoc, so each growth left
  an unreachable array still holding the complete PEM for the rest of the
  process's life — in menu mode across every later privileged action, and into
  any swap image.

- Keep the auto-revoke task armed when an invite rollback must retain the
  account. Rollback runs its cleanups in reverse, so the cancellation registered
  at scheduling time ran first — before the teardown that decides whether the
  account may be deleted at all. That teardown may only delete once both grant
  removals are confirmed, so a failed sudo removal retained a disabled account
  whose live drop-in now had nothing scheduled to come back for it. The
  cancellation moves to the first-registered cleanup, which runs last and only
  after every confirmation passes, matching the rule revoke already states:
  only once the account is provably gone is the fallback safe to remove.

- Close three latent gaps found alongside it. `planLogin`'s deferred Match-Group
  branch carried a repair authorization without the `a.SSHD == nil` guard its
  sibling path applies, so an unwired manager would have dereferenced nil after
  the account and its key already existed; `MatchBlock` now validates the
  username like `Grant` and `Remove` do, because its output is handed to the
  operator as a copy-paste heredoc for a privileged sshd config where an
  embedded newline would carry extra directives; and the stale-unit lookup in
  invite's username reuse path is removed, since the registry check above it
  already refuses every username that could have produced a non-empty result.

- Record why the `at` inventory bound is not raised and what it does and does
  not risk: each job costs one probe under a 30-second deadline, so a larger
  bound would only trade a fast refusal for a slow timeout, and the refusal now
  says the count spans every account's jobs and points at `atq`. This cleanup
  runs only after revoke has already removed the sudo grant and the sshd
  exception and disabled the login, so a filled queue delays deletion and
  leaves the account retained and disabled rather than privileged.

## v2.10.5 - 2026-09-06

- Keep a live legacy account's auto-revoke task instead of sweeping it as an
  orphan. `compact` and the matching `doctor` scan classified a migrated v2
  legacy identity as manual-only and cancelled its expiry task, while the
  sudoers and sshd sweeps deliberately preserved that same account's
  `NOPASSWD:ALL` drop-in and sshd exception. The cancelled task is what strips
  those grants at expiry, so the one state that kept the grant also destroyed
  the only mechanism that removes it: a time-limited sudo grant became
  permanent, `status` and the manage table kept reporting `AUTO-DELETE=yes`
  with a future expiry, and the run that caused it reported the deletion as a
  removed orphan. Auto-revoke retention now applies the same recorded-UID test
  the grant sweeps already use, so an account whose grants are preserved keeps
  the task that removes them, and a UID-mismatched row still has its grants and
  its task swept together.

## v2.10.4 - 2026-08-20

- Fail closed when the SSH port cannot be established reliably, while preserving
  the effective-config and static-config diagnostics for `doctor`; an invite now
  requires an explicit `--port` instead of silently presenting a guessed value.
  Preserve both `apt-get update` and install failures, and make a no-op upgrade
  fail when the installed version cannot be rechecked.
- Reject invalid UTF-8 registry rows, centralize the append-only field indexes
  and valid lifecycle-state combinations, and share one bounded, fail-closed
  parser for `atq` inventories, job IDs, and root-controlled owner headers.
- Close the account-deletion Home recreation window by revalidating the passwd
  identity and repeating owner-checked Home cleanup after the final job/process
  quiescence pass. Process-name fallback detection now ignores unprivileged
  `cron`/`atd` lookalikes and validates root credentials plus trusted executable
  metadata before treating a daemon as present.
- Reconcile account-database residue explicitly after `userdel`: only a registry
  `SequentialID` witness can authorize removing the corresponding same-name,
  same-GID private group with `groupdel`, and the group shape and absence are
  verified before and after the helper. A candidate private group must also have
  an explicitly disabled `/etc/group` password field and no enabled `gshadow`
  password, administrators, or members. Status, doctor, and
  revoke now reject primary-GID drift on a `SequentialID` identity before it can
  be reported active or handed to quarantine. Deletion also verifies that no
  same-name `/etc/subuid` or `/etc/subgid` assignment remains; ambiguous legacy
  recovery state stays registered instead of guessing which group to delete.
  `groupdel` is now a checked, installable core dependency.
- Prevent narrow-terminal rendering from panicking or exceeding the requested
  display width on invalid UTF-8 and wide runes. Make lifecycle-lock tests prove
  that a waiter reached lock acquisition, and make destructive integration tests
  refuse unresolved stale users and report post-test cleanup failures.
- Harden mirror synchronization by validating each GitHub asset's name, numeric
  ID, authenticated API URL, digest, and exact size before a bounded authenticated
  download under one aggregate deadline. Release scripts now stop when a file
  size limit cannot be installed and generate their self-contained shared safety
  primitives from one audited source.
- Track installer redirect deadlines as integer centiseconds so a tiny positive
  remainder cannot round to `0.00` and start another `timeout`/`curl` process;
  zero-centisecond budgets now fail before the network call.
- Split the invite, revoke, and doctor orchestration into explicit ordered phases,
  group injectable `App` dependencies by responsibility, split the release-policy
  test suite by subject, and add behavioral regression coverage for every changed
  failure boundary.

## v2.10.3 - 2026-08-17

- Fix the v2.10.2 registry migration regression that could publish a v5 row
  without first creating `identity-sequence`, leaving later invites fail-closed
  with a missing-sequence error. Every v2/v3/v4 mutation now commits or advances
  the sequence before publishing v5; every v5 mutation rejects a missing,
  corrupt, unsafe, or too-low sequence. A UID-only deletion transition also
  advances the sequence before it records the identity being retired, and each
  UID/GID reservation revalidates the v5 registry and its covering sequence
  while holding the registry lock.
- Add the root-only, real-TTY `recover-identity-sequence --highest <N>` recovery
  command for the one repairable state: an otherwise valid v5 registry whose
  sequence object is genuinely absent. It requires an independently established
  historical high-water mark, checks it against surviving registry and local
  UID/GID state, demands an exact confirmation, replans under the lifecycle lock,
  publishes root-owned mode `0600` state without replacement, starts an identity-
  isolation window of at least 65 seconds, and records the result in the audit log.
  Existing corrupt, unsafe, too-low, legacy, or concurrently changed state is never
  overwritten; `doctor` distinguishes these cases and prints the eligible command.
- Keep released legacy rows unbound even when they contain UID or
  generation-shaped columns: current automatic deletion now requires the explicit
  v5 identity-bound bit. Interactive legacy and UID-only recovery rejects UIDs
  below 1000, while the account-management menu supplies the required `--force`
  only for protected recovery rows and all operator guidance names the complete
  `linux-temp-admin` command.
- Fix a matching legacy UID/generation timer so it cannot leave a live fixed-marker
  account holding this tool's NOPASSWD sudo or sshd exception. The task now strips
  both name-scoped grants before cancelling only its old expiry schedule; it never
  reads passwd deletion policy, disables or deletes the account, or changes the
  registry row. Incomplete grant cleanup does not actively cancel the task so
  systemd can retry; `at` and legacy one-shot jobs still require manual handling.
  Every cleanup or cancellation failure returns nonzero.

## v2.10.2 - 2026-08-16

- Restore the documented manual recovery path for a deployed nine-field v2
  registry row whose account still carries the legacy fixed GECOS marker but
  has no recorded UID. Deletion remains limited to a direct interactive
  `revoke --user <name> --force` with the complete username confirmation and a
  current UID of at least 1000; timers, `--yes`, uninstall, low/root UIDs,
  reserved names, and marker mismatches still fail closed. Before removing any
  grant or account state, the command formally migrates the registry to v5,
  creates the monotonic `identity-sequence`, and rechecks both the semantic
  registry record and exact passwd snapshot.

## v2.10.1 - 2026-08-16

- Rebuild the v2.10.0 changes with Go 1.26.6. The release gate now rejects the
  four reachable Go 1.26.5 standard-library vulnerabilities reported as
  GO-2026-6218, GO-2026-6090, GO-2026-5972, and GO-2026-5026.

## v2.10.0 - 2026-08-15

- Stop an unprivileged local account from permanently blocking `uninstall`. The
  legacy fixed GECOS marker contains no `=`, `,` or `:`, so any user can write it
  into their own full-name field with `chfn` and appear in the teardown
  inventory. A marker on a name this tool could never have created (one that
  fails `validate.Username`) is now ignored instead of reported as an inventory
  read failure, and the new `uninstall --ignore-foreign-markers` explicitly
  excuses a live account named ONLY by a passwd marker — no registry row, no sudo
  grant, no sshd exception, no auto-delete task. Skipped accounts are printed by
  name and are never deleted; anything carrying a second witness still blocks.
  The refusal without the flag now names the account, the witness doing the
  blocking, and both remedies.
- Split the two opposite questions a GECOS marker answers. The blocking
  predicate stays permissive about which field the marker sits in, while
  deletion authority for an unregistered `--force` target now requires the
  authoritative position: once the root-only fifth field carries a value it
  decides, so a user-writable full-name copy cannot re-establish generation
  evidence that field contradicts.
- Use shadow's own built-in 1000..60000 range when `/etc/login.defs` is
  confirmed absent, instead of failing every invite on a minimal image whose
  `useradd` works from its compiled-in defaults. A file that exists but is
  unreadable, oversized, or not a regular file still fails closed.
- Return the passwd snapshot that was actually read when a newly created account
  mismatches the requested name, home, shell, or marker. Discarding it left
  invite's rollback with nothing to verify, so one unexpected field turned into
  an account only manual recovery could ever clean up.
- Pin PATH to the trusted system directories for non-root runs too. `doctor` and
  `status` have no root gate yet exec sshd, systemctl, atq, at, id, and the
  installed command, so their verdict must not be steerable through the caller's
  environment.
- Use the injected account-snapshot source in `cleanup-expired --compact`, and
  pass `--` to the `id -Gn` group probe, matching every other identity read.
- Document the two fixed cloud-metadata addresses invite probes before the
  create confirmation, including that `100.100.100.200` is shared address space
  that is not guaranteed to stop at the local link.

## v2.9.5 - 2026-08-12

- Embed one canonical version witness inside each signed release binary. Routine
  upgrades now read that authenticated witness and reject an equal or older
  candidate before executing it; an allowed candidate's bounded `version` probe
  must still match both the witness and selected release. Historical signed
  binaries without the witness require an explicit `--force` recovery.
- Reconcile a registry durability error after the quarantine row's rename is
  already visible. A fully matching row now retains its systemd finalizer and
  reports the uncertain directory sync, while unproved state preserves both
  timer and registry evidence for fail-closed operator recovery.
- Bound all current and residual mirror deployment staging trees together by
  aggregate allocated/logical bytes, file count, directory-entry count, time,
  and one serialized receiver session at a time. The receiver checks before
  creating a new stage, scans while rsync is running, kills an over-budget
  process group, rechecks the completed tree before publication, terminates the
  process group on every catchable monitor failure, and reports cleanup failures
  explicitly.
  Published version storage is also bounded by aggregate bytes, files, entries,
  version count, and a required free-space reserve.
- Sync prepared and offline-signed release transfer files plus their output and
  parent directories before reporting success. Custom installer destinations
  likewise sync every destination-directory ancestor, the verified staging
  inode, and the committed file/directory before success; the managed install
  continues to use the Go atomic durability path.
- Move root installer end-to-end tests that write below `/usr/local/lib` behind
  the disposable-host `integration` tag, and document that ordinary tests must
  not mutate fixed system paths.
- Clarify the distinct trust checks for the official complete release set,
  custom binary/signature upgrade URLs, and local already-running binary
  installation in the security and installation documentation.
- Bound canonical release versions to 128 ASCII bytes across binary witnesses,
  manifests, installers, workflows, trusted release scripts, and the mirror.

## v2.9.4 - 2026-08-06

- Prevent ordinary `chfn`/`chsh` changes from postponing revoke indefinitely by
  storing a compact, phase-specific generation witness in the fifth GECOS field
  and comparing only the stable name, UID/GID, Home, and witness during teardown.
  Generation-bound accounts created by v2.9.3 and earlier retain strict
  first-field-marker and byte-for-byte passwd-snapshot compatibility; a lost old
  witness remains a manual-inspection boundary.
- Prevent a false-positive NOPASSWD verification with multiple sudoers NSS
  sources by first mirroring sudo's own nsswitch stop-control semantics to prove
  the local `files` source is reachable, then strictly parsing `sudo -n -l -U`.
- Correct the embedded release-keyring comment: a signature from any one trusted
  key is accepted, and verification fails closed when none of the keys match.

## v2.9.3 - 2026-08-01

- Replace the normal invite's foreground 65-second deferred-job drain with a
  durable monotonic UID/GID allocator. The allocator advances a root-owned
  high-water file before `useradd`, pins the account and its private group to the
  same explicit ID, and never returns a burned ID to this tool after rollback or
  deletion. Default generated usernames use substantially more entropy and take
  two immediate process/job cleanup passes before activation. An explicit
  `--user` can reuse historical name-keyed cron state, so that exceptional path
  retains the synchronous drain and says why. Upgrading a pre-v5 registry starts
  one 65-second isolation window for identities that older releases may already
  have retired; a generated-name invite attempted inside that one-time window
  still drains synchronously, while later generated-name invites do not wait.
- Make ordinary revoke return promptly without releasing a possibly reusable
  identity too early. It immediately strips sudo and sshd grants, disables login,
  terminates UID processes, and clears cron/at work, then keeps the passwd name,
  UID, and GID in a durable systemd-backed quarantine for at least one daemon
  polling cycle. A separate persistent timer repeats the checks and finishes
  Home/mail/account deletion after the deadline, including after reboot. Hosts
  without systemd retain the fail-closed synchronous drain. Before handing work
  to that timer, revoke installs or verifies a sufficiently new stable command;
  if it cannot, deletion stays synchronous. Uninstall likewise finalizes
  synchronously before removing the command required by the timer.
- Upgrade the registry to v5 with the monotonic-identity and quarantine state,
  separate expiry and quarantine unit namespaces, exact `doctor` validation,
  menu recovery for proved pending generations, and status output for
  quarantined or externally removed accounts. A v5 registry whose high-water
  file is missing fails closed rather than reconstructing a value that could
  reuse an already retired identity.

## v2.9.2 - 2026-08-01

- Validate conventional mail-spool roots before `useradd`, then reopen and
  revalidate them during cleanup bound to the newly selected UID. Accept the
  root-owned layouts used by supported systems, including `root:mail 3777` and
  Arch Linux's `root:root 1777`; a world-writable root now requires sticky-bit
  protection. Continue to reject a non-root owner, setuid, world-write without
  sticky, and a `/var/mail` or `/var/spool/mail` alias that escapes those two
  accepted locations. Mail cleanup remains limited to a non-symlink regular mbox
  file whose owner matches the captured UID.
- Return a proved post-`useradd` passwd identity with mail or Home preparation
  failures so invite rollback can safely use it, while classifying failures that
  occur before the helper runs so a confirmed-absent account does not leave a
  stale creation-intent row. Persist the deletion-recovery witness before
  controlled mail/Home cleanup, preserving narrow post-disappearance recovery
  when an account vanishes during teardown.
- Permit manual recovery of a live pending creation row retained by a release
  before v2.9.2 only through a direct interactive `revoke --user <name> --force`
  and full-name confirmation. Require the row's random generation to match the
  pending GECOS marker plus the exact safe account shape, then convert it to a
  generation-less UID-only `DeletionStarted` witness before artifact cleanup.
  `--yes`, automatic tasks, uninstall bulk removal, non-TTY input, and every
  mismatched or incomplete pending identity remain fail-closed.
- Recheck both the local passwd database and NSS between absent-account mail
  sweeps, and recheck mailbox absence after syncing its parent directory. A
  same-name NSS identity or a mailbox recreated during durability confirmation
  now stops cleanup and retains the recovery witness instead of being reported as
  a completed deletion.
- Make immutable mirror-file publication crash-recoverable: commit each missing
  version file with Linux `renameat2(RENAME_NOREPLACE)` instead of a transient
  two-link state, and recover only strictly named, owner/mode/size/link-checked
  private temporaries under the deployment lock. This also repairs the exact
  double-hard-link state an interrupted older receiver could leave. Create new
  version directories, private temporaries, incoming stages, and the deployment
  lock with their final safe modes so even an extreme process umask cannot leave
  an unrecoverable crash state. Require an actual no-replace probe on the mirror
  document-root filesystem before receiver installation, and repeat the parent
  directory sync when resuming a visible version directory whose original
  `mkdir` may not have become durable. Reject release and stable metadata below
  v2 consistently, including when selecting a stable installer from complete
  version directories; compare arbitrary-length numeric components without an
  interpreter-dependent integer conversion.

## v2.9.1 - 2026-08-01

- Accept the exact C-locale diagnostic emitted by systemd 256 and later when
  `systemctl disable --now` targets an already-absent timer, then retain the
  existing explicit stop and inactive confirmation before treating cleanup as
  complete. This restores invitation creation on Debian 13 without hiding
  permission, D-Bus, wrong-unit, or otherwise non-exact systemctl failures.

## v2.9.0 - 2026-08-01

- Repair an incomplete audit-log tail before the next append so a crash cannot
  leave subsequent JSON records permanently joined to a partial line. Document
  that audit writes are best-effort and an operation may be missing after a size
  limit or write failure, and refuse a hard-linked log inode before metadata or
  content repair could mutate its alias.
- Clarify that SSH verification is an effective-configuration verdict, not an
  end-to-end login test covering the network, PAM, SELinux, or running daemon.
  Replace unconditional expiry-deletion wording with scheduled revocation, and
  document the `UNVERIFIED` no-running-daemon path plus rollback cleanup failure.
  Make sshd grant validation fail closed when any syntax, effective-config, or
  reload probe is not configured, including a nil effective-config result, and
  reject an overflowing `/proc` process-start timestamp before using a pid file
  to select the sshd reload target.
- When no known blocker already decides the credential, defer future-account
  `Match Group` decisions until the credential-less account exists, then re-check
  its real groups before installing a password or key; keep password fallback
  behind an explicit default-No risk confirmation.
- Treat a public IP returned by plaintext cloud metadata or found on a local
  interface only as an interactive Host default that the operator must confirm
  or replace, rather than silently directing an invite and its password to it.
- Re-check the complete account identity around revoke and failed-create
  rollback, refusing an observable same-name replacement before a helper or
  fallback can continue. System account helpers remain name-scoped and are not
  an atomic compare-and-swap. Bind interactive revoke and uninstall approval to
  the complete registry record and passwd snapshot visible at confirmation;
  any change before the locked mutation phase requires a new confirmation.
- Reserve an absent deterministic `/home/<user>` before creation. Create the
  account entry with `useradd -M` already past-date expired and password-locked,
  never copy `/etc/skel`, and keep Home absent while inherited cron/at work and
  daemon-cached jobs are drained. Create an empty `0700` Home through a pinned
  parent descriptor only after the selected UID is proved idle and that cleanup
  is rechecked, so an old generation cannot plant credentials or startup files
  for the new account to inherit. Require the created real
  directory to belong to the new non-root UID/GID, reject nested
  mounts, and remove that Home plus any UID-matched conventional mail spool under
  the still-bound account identity before invoking account deletion helpers. Sweep
  mail again after the helper confirms account absence. Invoke only `userdel --`
  without `-r/-f`: a distro `deluser` can re-enable recursive Home or
  whole-filesystem UID cleanup, while shadow's `-f` can remove a same-name group
  still used as another account's primary group. Do not accept arbitrary BusyBox
  account applets because their compiled shadow/group semantics cannot be proven
  from the applet name.
  Traverse Home through directory descriptors without following symlinks, and
  bound cleanup to 100,000 entries, 128 levels, and a cooperative two-minute
  deadline checked between filesystem calls; a single blocked call cannot be
  interrupted by that deadline. Exceeding any budget retains the disabled account
  and registry witness for a later retry.
- Retain a credential-less, past-date-expired, password-locked pending account
  without a Home to keep its UID occupied when a residual process already carries
  that UID or `/proc` cannot be scanned reliably, rather than freeing the number
  for immediate reuse. Inspect every
  live thread so a zombie thread-group leader cannot hide an executable worker,
  and re-check the group after binding its leader with pidfd. Re-scan the UID
  after every SIGKILL sweep so a parent that forks and exits between snapshots
  cannot hide its new child. Require two consecutive stable empty snapshots
  before declaring the UID free; a disappearing TGID/TID resets that confirmation.
- Before issuing credentials or releasing an account identity, remove and verify
  its personal crontab and every queued `at`/`batch` job carrying the UID. Wait
  65 seconds for daemon-cached due work, then repeat job and process cleanup;
  partial tooling, malformed inventories, surviving known-spool evidence, or jobs
  and processes that survive retain the disabled account. Start the requested
  invite lifetime after this drain, and document that process/job checks are
  repeated snapshots rather than a kernel-atomic freeze. Detect a still-running
  cron/at daemon through `/proc` even if its executable has disappeared, and wait
  conservatively when that inventory is unreliable. Re-read each `at` job before
  `atrm` so ID reuse cannot redirect deletion, and recognize a managed auto-revoke
  job only when its generated owner header binds it to root. Probe the owner under
  a 64 KiB limit so an oversized non-root body cannot block inventory, while root
  jobs remain subject to the bounded full-body check and the external interface's
  remaining non-atomic interval. Keep the account expired until its
  credential, grants, registry state, and revoke task are complete, then explicitly
  clear the temporary safety expiry for a permanent invite so `--no-auto-revoke`
  does not leave it unable to log in. Check openSUSE's actual
  `/var/spool/cron/tabs` layout rather than the unrelated `/var/spool/tabs` path.
- Serialize same-name creation and revocation with an account reader/writer
  barrier in front of the global lifecycle lock. A legacy `revoke --yes` without
  UID/generation binding that collides with same-name creation now deletes
  nothing and exits successfully so an old systemd job cannot retry against the
  new generation. The same safe skip applies to a manual non-interactive command;
  its warning and the bilingual guides require `doctor` plus a fresh revoke after
  the concurrent operation. Accounts migrated with an unverified fixed identity
  marker now require interactive full-name confirmation: the historical
  `--yes --force --confirm-force` timer command can no longer be mistaken for
  direct operator authorization. Report and sweep that now-unauthorized task as
  stale instead of retaining a systemd service that can only retry forever.
- Upgrade the registry to schema v4 and persist a deletion-started witness after
  the final identity/job checks but before `userdel`. This lets an interrupted
  post-deletion owner-checked mail sweep retry without allowing an ordinary stale
  row to remove UID-owned data; recovery for an absent account never recursively
  removes its old Home path. Exact generations remain bound; legacy, unregistered,
  and pending rollback paths retain only a UID witness and require interactive
  `--force` recovery while the account is live; their old unattended tasks are
  cancelled as stale. Ordinary upsert, removal, compaction, and same-name invite
  cannot discard or overwrite the witness.
- Reconcile visible-but-not-yet-durable file deletions and directory creation on
  retry in inode-before-parent order, including an absent unlink target, missing
  Home/mail artifact, an intermediate directory whose inode or parent sync failed,
  and an already-absent state/audit tree after recursive-removal parent sync failed.
  Refuse recursive uninstall through a symlinked ancestor before checking mounts,
  and fail closed on an empty or malformed mount inventory.
- Require `visudo` as the pre-commit parser for `--sudo` grants, keep both
  `sudo` and `visudo` optional for non-sudo invites, keep numerically equivalent
  suffix spellings distinct in natural version ordering, and correct documentation
  for host-detection helpers. Refuse to inventory sudoers through a symlinked
  directory or silently ignore a malformed artifact in the managed namespace.
  Fail the complete effective-policy proof when a root/ALL RunAs user is combined
  with any negation, so exclusions such as `(ALL, !root)`
  cannot be mistaken for root NOPASSWD access or skipped in favor of an earlier
  apparently valid line.
  Honor sudoers' last-match ordering when checking `sudo -l` output, so a later
  `PASSWD: ALL`, restricted PASSWD command, or unparsed command list cannot be
  hidden by an earlier `NOPASSWD: ALL` match; only a later exact NOPASSWD grant
  restores the full-policy proof. Treat numeric UID `#0` as root as sudoers does,
  and fail closed on dynamic RunAs groups, netgroups, aliases, or malformed
  entries whose root membership cannot be proven locally.
- Require `chpasswd` during dependency planning only for password-login invites,
  so a missing password helper is reported or installed before account creation;
  keep it optional for key-only invites and the base `doctor` verdict.
- Treat every non-empty `atq` line as inventory evidence, reject malformed or
  duplicate job IDs, and roll back an exact matching revoke job when `at` reports
  an ambiguous submission result. Treat a lone `batch` command as a partial at
  installation that must fail closed during inventory, and bind the last-resort
  `pgrep` atd probe to a process started by real UID 0 so an unprivileged process
  cannot spoof only the daemon name. Inventory loaded systemd manager units as
  well as unit files, reload the manager after cancellation even when files
  already disappeared, and explicitly stop and confirm a still-loaded timer when
  `systemctl disable --now` reports that its unit file is missing.
- Compute one minute-ceiled absolute revoke deadline for display, `chage`,
  systemd, and `at`. Submit `at` jobs by absolute UTC time instead of `now + N
  hours`, which could run almost a minute early and, across daylight-saving
  changes, up to an hour early or late. Tighten systemd's timer accuracy window
  and fail closed if account setup consumes the whole requested lifetime before
  scheduling.
- Clarify that permanent accounts have no automatic revoke task and that an
  incomplete uninstall inventory can leave accounts, grants, or now-unrunnable
  tasks behind. A failed invite rollback reports nonzero and may retain a disabled
  account plus its registry witness when cleanup cannot be confirmed. Clarify
  that the uninstall marker blocks current binaries that check it under the
  lifecycle lock, but cannot constrain every already-loaded historical binary.
- Preflight deletion authority for every live account in an uninstall plan before
  revoking the first one, so a later marker-only, pending, legacy, or mismatched
  identity cannot leave an earlier valid account already deleted. Complete the
  mirror-receiver maintenance example with a root-owned same-directory temporary
  file, metadata checks, sync, and atomic rename.
- Prevent a cancelled upgrade retry from blocking on the pre-Go-1.23 timer-drain
  pattern, and require the online publisher to observe an immutable GitHub
  Release before it reports publication complete.
- Bind every publication mutation to an explicitly verified numeric GitHub
  Release ID: pin the candidate before the first write, and bind any failure
  restoration target before changing Latest. Never use a tag-addressed mutation;
  tag reads select or cross-check numeric identities. Return an unexpectedly
  public mutable candidate to draft by its pinned ID, and require repository
  immutable Releases to be enabled before staging. Replace draft assets one at a
  time after first filling missing entries, allowing an interrupted attempt with
  at most one of the five final assets absent to resume without ever deleting the
  whole draft asset set at once.
- Discover both staged drafts and published Releases through the authenticated,
  paginated Release list. GitHub's tag-specific REST endpoint hides drafts, so it
  is no longer used either to bind the publisher's target or to prove that the CI
  staging job may create a new draft.
- Make the manual Latest incident procedure re-enumerate all stable Releases after
  its mutation and verify that the same immutable numeric Release is still the
  highest fallback, including the no-fallback case, before accepting the final
  Latest route.

## v2.8.4 - 2026-07-27

- Run mirror synchronization only from an explicit protected-`main` dispatch.
  GitHub binds a `release` event workflow to the released tag, so the automatic
  trigger could not satisfy the default-branch trust check and must not receive
  the mirror deployment credential.
- Restore a genuine 30-second quick start through the built-in official mirror:
  propagate curl failure with `pipefail`, run the installer as root, and create
  the first invitation only after installation succeeds.
- Document the convenience stream's exact first-install trust boundary: it does
  not authenticate the installer or retract partial script bytes, and GitHub
  fallback begins only after the installer is running. Retain the commit-,
  independent-hash-, and exact-release-pinned high-assurance procedure.
- Align security, contribution, pull-request, and release guidance
  with mirror-first complete-source downloads, protected-main mirror dispatch,
  the full script/receiver checks, and the `v2.8.4` release examples. Enforce the
  approved convenience command and high-assurance bootstrap properties in tests.
- Refocus the bilingual README files on first-time users. Move detailed install,
  upgrade, operator, and security behavior into paired user guides while keeping
  vulnerability reporting, contribution, and release procedures in their own
  documents.
- Ignore third-party sudoers drop-ins whose names happen to be valid usernames.
  Only files in the `linux-temp-admin-` namespace are now inventoried, so
  `doctor`, cleanup, and uninstall do not report or act on unrelated policy.

## v2.8.3 - 2026-07-27

- Run the release artifact handoff on the official actions' native Node.js 24
  versions. The signed `v2.8.2` tag exposed the upload action's Node.js 20
  deprecation warning after the read-only gate produced an unsigned artifact;
  its unsigned draft was deliberately removed before release signing or
  publication, and no published v2.8.2 assets exist.

## v2.8.2 - 2026-07-27

- Serialize root integration test packages because they share the host account
  databases. The signed `v2.8.1` tag exposed a cross-package `useradd` lock
  timeout in the release gate before any binary, draft, or Release was created
  and remains only as an audit record; no published v2.8.1 artifacts exist.
- Record that the current v1 ed25519 release key has historical network-host
  exposure instead of claiming an air-gapped custody history it does not have.
- Keep documented root integration runs uncached and package-serialized, and
  scan every workflow plus the contributor commands for unsafe parallel forms.
- Adopt the single-maintainer release model: protected `main` requires no
  independent approval, CODEOWNERS remains metadata, last-push approval is not
  required, and neither protected release environment has required reviewers.

## v2.8.1 - 2026-07-27

- Keep the release-only root integration workspace below a fresh root-owned
  `/tmp` directory. The signed `v2.8.0` tag exposed the runner-ownership gate
  before any binary, draft, or Release was created and remains only as an audit
  record; no published v2.8.0 artifacts exist.

- Make account creation and revocation fail closed across UID reuse and process
  races. New users remain explicitly pending until their UID is durably
  registered, all four Linux process credential UIDs are checked, and pidfds
  bind termination to the inspected process generation. `doctor` reports pidfd
  availability and `invite` refuses to create an account when safe revocation
  is unavailable.
- Keep interactive confirmation, release downloads, signature verification, and
  candidate probing outside the global lifecycle lock. Destructive operations
  rebuild and compare their complete inventory under the lock, while upgrades
  recheck the installed version immediately before the atomic commit.
- Bound every privileged helper command by time and output, terminate its whole
  process group on failure, use stable locale output where diagnostics are
  classified, and cap registry, SSH configuration, installed-binary reads,
  registry rewrites, individual audit records, and the retained audit log.
- Upgrade the registry to schema v3 with locked v2 migration, a 16 MiB file
  ceiling, strict row width, and rejection of duplicate headers, usernames, and
  malformed comments. Every new account, including one without auto-revoke, is
  bound to a per-account generation in its GECOS marker; migrated fixed-marker
  accounts remain legacy-unverified and are never auto- or bulk-deleted. Status
  distinguishes pending, missing, marker-mismatch, UID-mismatch, untrusted-UID,
  legacy-unverified, and active identities.
- Harden filesystem durability and uninstall behavior. Atomic writes and
  removals fsync the required metadata, uncertain durability is reported,
  recursive deletion refuses live mount boundaries, uninstall records its
  fail-closed tombstone before removable state is deleted, and changed
  inventories require a fresh operator confirmation.
- Validate interactive yes/no answers instead of treating typos as permanent
  accounts, and treat EOF at the first-run language prompt as a clean
  cancellation instead of entering a second blocking prompt. Validate stored
  systemd/at schedules before reporting them healthy, recognize Alpine/musl's
  exact GNU `id` missing-user diagnostic, keep key-only accounts usable on
  Alpine while password authentication remains impossible, and tighten orphan,
  preferences, audit, sudoers, sshd, and SSH-key cleanup. Successful account
  deletion helpers are rechecked against the local passwd database, `at`
  validation fails closed without a backend, sshd Include traversal has depth,
  inode, and aggregate-byte budgets; pacman dependency installation is refused
  because Arch requires a deliberate full-system upgrade. Cancelling a persistent
  systemd timer also removes its per-unit timestamp under
  `/var/lib/systemd/timers`, including during partial-enable rollback; uninstall
  also sweeps timestamps stranded by older releases after their accounts and
  unit files were already gone.
- Harden self-install and self-upgrade with HTTPS dial-point filtering, bounded
  retries and probes, strict signature keyrings, missing-install repair, exact
  target metadata checks, and explicit reporting when replacement is visible
  but directory durability cannot be proven. Sensitive custom URLs can be read
  from a root-only file instead of argv, GitHub-only cache recovery no longer
  rewrites signed mirror queries, and the main process disables core dumps
  before it handles one-time private keys or passwords. The bootstrap now
  requires curl's HTTPS redirect policy, disables core dumps, enforces exact
  byte limits across Bash/dash/BusyBox, can pin an exact `LTA_RELEASE` tag, and
  refuses to run child commands when a kernel limit cannot be installed. A
  verified bootstrap reinstall now delegates the managed-path activation to the
  candidate so lifecycle locking and the uninstall tombstone protocol remain
  authoritative.
- Make `https://dl.ll.cd/linux-temp-admin` the built-in official source for
  normal installation and self-upgrade, with GitHub retained only as a
  transport-failure fallback. Each attempted source must provide the complete
  `SHA256SUMS`, binary, and detached-signature set; invalid mirror metadata,
  checksums, signatures, or candidate versions fail closed without fallback,
  and explicit `--url` or `--url-file` upgrades never switch sources. Mirror
  endpoints must return canonical files directly without redirects, while the
  GitHub fallback retains public HTTPS Release-CDN redirects.
- Replace the online one-step release signer with reproducible online
  preparation, descriptor-pinned air-gapped ed25519 signing, and separately
  protected publication. Candidate workflows are read-only; a default-branch
  receiver stages immutable unsigned drafts, and publication verifies signed
  tags, exact signer identities, manifests, remote assets, public downloads, and
  monotonic Latest behavior. Trusted phases disable core dumps; clear inherited
  proxy, TLS, Git, archive, and GitHub configuration; validate signer, source,
  and output ancestry; hash exported source back to its Git blobs; and bound
  final removable-media copies, permission changes, hashing, cleanup, and
  verification. Exact REST status and command-exit parsing prevents mixed,
  timed-out, or killed requests from becoming an empty Latest, while a read-only
  resume can no longer demote a release that was already Latest before the run.
  Draft staging and manual Latest recovery now accept a REST 404 only with the
  GitHub CLI's exact HTTP-error status, and the staging pre-write recheck pins
  the tag to a GitHub-recognized OpenPGP signature again.

## v2.7.3 - Idempotent orphan schedule cleanup

- Treat the exact `systemctl disable --now` "unit file does not exist" result as
  idempotent success when cleaning an orphaned auto-delete task. A fired revoke
  can intentionally leave only its `.service` file behind after removing the
  timer; compact now removes that service without falsely reporting failure.
- Preserve every other `systemctl` failure, including permission and D-Bus
  errors, and cover both the service-only cleanup and fail-closed paths with
  regression tests.

## v2.7.2 - Serialized lifecycle and release hardening

- Serialize every account, grant, schedule, registry, and installed-command
  mutation with one root-owned lifecycle lock under `/run`, including scheduled
  revokes and full uninstall. This closes invite/revoke and invite/uninstall
  interleavings that could leave a live account without a registry row or task.
- Read install bytes from `/proc/self/exe` rather than reopening the mutable launch
  pathname. Account creation also checks NSS before touching stale grants or
  creating a local identity, preventing LDAP/SSSD username shadowing.
- Refuse and fully roll back an auto-delete invite when neither systemd nor `at`
  can schedule the requested revoke target. Document `chage` accurately as a
  later, day-granularity backstop rather than the scheduled revoke mechanism.
- Parse sshd `Match` criterion/value positions and treat `LocalAddress`,
  `LocalPort`, routing-domain, and unknown connection criteria as unverifiable.
  sshd grant rollback now reports removal and restore-reload failures, and the
  invite path independently retries cleanup before removing the account.
- Gate the Release workflow on ordinary, race, root integration, formatting, and
  shell checks; refuse to overwrite published assets; require the offline signer
  to match clean HEAD/local tag/remote tag/draft state; generate publishable notes
  and preserve prerelease status.

## v2.7.1 - Fail-closed account lifecycle hardening

- **Auto-revoke is bound to one account generation.** New scheduled jobs carry
  the creation UID and a random 128-bit generation token, both recorded in the
  registry. A missing row, changed token, changed UID, recreated account, or
  missing exact managed GECOS marker safely skips/refuses deletion. Failed
  systemd revokes retry with rate limiting, and `doctor` now detects missing `at`
  jobs as well as missing systemd timers.

- **Registry and account reads fail closed.** The v2 registry strictly validates
  its header, row shape, usernames, ports, booleans, UIDs, and generation tokens;
  corrupt or unreadable v1/v2 inventory blocks uninstall. NSS-backed group lookup
  now uses `id -Gn`, and sshd `Match` analysis follows nested explicit `Include`s,
  refusing an unreadable include instead of guessing.

- **Invite and revoke cleanup is transactional and observable.** Registry or
  invite-output failure triggers full rollback. Rollback, scheduler cancellation,
  sudoers, sshd, registry, and compact/status/doctor cleanup errors propagate as
  nonzero results. A surviving name-scoped grant keeps the account and registry
  row in place while login is disabled when possible, preventing privilege from
  re-arming after username reuse.

- **Installed-command and filesystem safety is stricter.** Auto-delete refuses a
  stable command unless it is a root-owned regular non-symlink with a readable
  valid version. Development builds install their exact current bytes. SSH home
  directories must belong exactly to the target UID and can never resolve to a
  root/UID-0 directory.

- **Install and release tooling is hardened.** The bootstrap installer requires
  root, HTTPS-only redirects, a 64 MiB response limit, and successful root chown.
  Release key generation is create-only and rejects symlinks; release versions
  and tags must use the documented semantic-version form. Upgrade redirect
  address validation rejects additional reserved, documentation, benchmarking,
  NAT64, and 6to4 ranges at dial time.

- The Go security floor is now 1.26.5, with CI using the latest 1.26.x patch.

## v2.7.0 - A shorter invite flow, and "no auto-delete" means permanent

- **The interactive invite asks less.** The public IP, when detected locally
  (cloud metadata or a routable interface address — authoritative), is used
  without a prompt (`--host` still overrides for a domain or another address, and
  the summary prints the Host so a wrong guess is visible). The sudo question is
  gone: this tool creates admin accounts, so an interactive invite grants sudo by
  default — the pre-create summary still shows `Sudo: yes` and can be declined, and
  `--no-sudo` still makes a plain account. And the lifetime is asked only when
  auto-delete is on.

- **"No auto-delete" now means permanent, not "login expires anyway".** Previously
  a `--no-auto-revoke` account still got a `chage` login-expiry after `--hours`, so
  it was neither temporary nor permanent — it stopped working but was never
  removed, surprising operators who read "no auto-delete" as "keep it". Now
  auto-delete off sets no expiry at all: the account is genuinely permanent, the
  bundle says so, and there is no lifetime to ask for. `--hours` with
  `--no-auto-revoke` is ignored, with a warning.

  This is a real behavior change to that flag combination — hence the minor bump —
  but it matches what "not auto-deleting" reads as, and a temporary account is
  still the default (auto-delete defaults to yes).

- **The invite bundle is trimmed.** The SSH login command, the revoke command, and
  the standalone Sudo note were removed. The bundle keeps the header (Host / Port /
  User / Expires / Sudo / Login / … — everything needed to build the connection),
  the save-private-key command, and the security reminder. A permanent account
  shows `Expires: never` and a note that it must be revoked by hand.

## v2.6.2 - The manage screen shows the orphans doctor sees

- **「管理临时用户」now lists orphaned leftovers with no registry row**, below the
  table. The table reads the registry; `doctor` globs the filesystem — so an
  orphaned sudo grant / sshd exception / auto-delete unit whose account is gone
  and whose row is gone showed up in `doctor` but was invisible on the very screen
  whose `c` sweeps it. (A common source: a fired auto-revoke leaves its `.service`
  behind — the running unit cannot delete the file it is executing from — so every
  expired account can leave one.) The three views — table, `doctor`, and `c` — now
  agree, keyed on the same "a live account we manage" predicate.

- **An empty registry no longer hides the cleanup.** When every account had
  expired but orphans remained, the screen printed "(none)" and returned before
  ever offering `c`, so the leftovers could not be cleaned from there at all. It
  now shows them and prompts; only a truly empty host (no rows, no orphans) is a
  dead end.

  Patch: additive interactive output and a fixed dead-end; the CLI contract is
  unchanged.

## v2.6.1 - What a three-round audit of the whole program found

A line-by-line audit of all 7142 lines (three rounds — correctness, cross-module
invariants, adversarial/supply-chain — each finding verified by independent
refuters) turned up one critical and five high-severity defects, all fixed here.
Round 3 (adversarial and supply-chain) found nothing that survived verification:
the ed25519 upgrade chain, the symlink-safe write layer, input validation, and
the unprivileged-invitee surface all held.

- **Critical — a reused name no longer inherits a stale grant.** invite cleared a
  reused username's stale auto-revoke *unit* but not its stale sudo grant or sshd
  exception. So a `--no-sudo` invite reusing a name that still carried an orphaned
  `/etc/sudoers.d` NOPASSWD:ALL drop-in (left by an out-of-band deletion, or a
  revoke whose grant removal failed) created an account that silently held
  passwordless root — while the registry row, `status`, and the audit all recorded
  sudo=no. invite now clears both the grant and the exception before the account
  exists, so a reused name starts clean.

- **High — the auto-revoke no longer strands a root-capable account on a lost
  row.** The auto-revoke task ran `revoke --user X --yes`; if the registry row was
  gone by expiry (the uninstall-witness design assumes rows vanish), revoke refused
  the "unregistered" account *before* stripping its grants, and a fired one-shot
  timer does not retry. The task now runs with `--force --confirm-force`, so it
  deletes a GECOS/UID-proven managed account and strips its grant even with no row —
  while revoke's protection gate still refuses any real account, --force or not.

- **High — uninstall verifies the artifacts are gone, not just the accounts.** The
  survivor check keyed only on `user.Exists`, so a NOPASSWD grant that survived a
  failed or blocked removal (an immutable file, an EPERM) let the binary come off
  while the passwordless-root file stayed — re-arming on name reuse. The teardown
  now re-inventories every witness (grants, exceptions, units) after the revoke
  loop and blocks the binary on anything left; this also catches an account created
  by a concurrent invite between the plan and the teardown.

- **High — uninstall refuses early on a binary it cannot remove.** A symlinked
  install path (ordinary on versioned/Nix layouts) without --force used to let the
  teardown delete every account and all state, then fail at the last step. The
  blocker is now a gate before anything is torn down, not a warning after.

- **High — orphaned auto-revoke units are finally swept.** `schedule.Orphans`
  existed but nothing called it: doctor reported an orphaned unit as clean and
  `cleanup-expired --compact` never removed it, so a unit whose account was gone
  fired forever against the installed binary. Both now sweep and report it, v1
  units included.

- **Medium — orphan detection sees a name taken over by a real account.** The
  sweeps keyed on "does an account with this name exist", so an orphaned grant
  whose name a real, unmanaged account later reused was reported by nobody while it
  handed that account our root. The predicate is now "a live account *we* manage".

- **Medium — the version gate rejects 4-part versions**, as its doc always
  promised; a 4-part release used to be mis-ordered as an older prerelease and the
  upgrade silently declined. **Medium —** uninstall writes its "ok" audit only
  after the binary is actually gone (and a "fail" on every abort), and
  `cleanup-expired --compact` now audits every grant/exception/unit/row it removes.
  **Medium —** doctor reports an account set to auto-delete whose task is gone
  (chage still blocks its login, so this is tidiness, not exposure).

- **Low —** three `/etc/passwd`- and `/proc`-reading helpers switched from a
  scanner that silently swallowed a mid-file read error (an existing account could
  read as absent) to whole-file reads; `DisableLogin` now attempts the password
  lock even if the expiry step fails; `Delete` returns the real `deluser` error
  instead of a misleading "no tool available"; `Schedule` keeps the real systemd
  error instead of a misleading "no systemctl or at"; the release `keygen` tightens
  an existing key file's mode to 0600; and the upgrade downloader pins its
  public-IP check to the address actually dialed (a DNS-rebinding hardening —
  defense in depth; the fetch was already https-only and signature-gated).

  Patch: every change is a defect fix or hardening. The CLI contract is unchanged.

- **`doctor` now prints the version.** Two lines: the running process's version,
  and — more usefully — the version of the command installed at
  `/usr/local/sbin/linux-temp-admin`, which is the one the auto-revoke timer
  actually runs. A mismatch between them (a stale installed copy) is flagged, since
  this release spent its length closing installed-vs-running divergences. It is
  additive output only; `doctor`'s exit code is unchanged.

- **The menu's upgrade entry is now just 「升级」 / "Upgrade".** It read "从 GitHub
  验签升级稳定命令" / "Verify and upgrade the stable command from GitHub" — the whole
  mechanism spelled into the label, the same "stable command" phrasing 卸载 already
  shed. The command still prints "will download, verify, and upgrade from <url>"
  and asks for YES before touching anything, so the signature-verified part is
  stated at the point of action, not carried as ballast in the menu line.

## v2.6.0 - Uninstall means uninstall

- **`uninstall` removes what this tool put on the host, instead of one file.** It
  deleted `/usr/local/sbin/linux-temp-admin` and left the accounts, their sudo
  grants, their sshd exceptions, their auto-delete tasks, the registry, the
  language preference and v1's leftovers exactly where they were. The menu entry
  had to be called 「卸载稳定命令」 — "uninstall the stable command" — because the
  opaque object was the only honest part of the label. It is now just 「卸载」.

  It takes an inventory first, shows it, and asks once:

  ```text
  [信息] 卸载将移除：
  ┌────────────┬────────────────────────┬─────────────────────┐
  │ 账号       │ 状态                   │ 依据                │
  ├────────────┼────────────────────────┼─────────────────────┤
  │ ltademo-a1 │ 在册（连同家目录删除） │ registry sudo-grant │
  └────────────┴────────────────────────┴─────────────────────┘
    状态目录： /var/lib/linux-temp-admin
    已安装的命令： /usr/local/sbin/linux-temp-admin
  确认卸载请输入 YES:
  ```

- **`uninstall --force` was a trap and is now not one.** The auto-delete unit
  hardcodes `ExecStart=/usr/local/sbin/linux-temp-admin revoke --user X --yes`, and
  `--force` skipped the "registered users still exist" refusal — so it deleted the
  binary out from under every timer on the box. Those timers then fired against a
  missing path forever: the accounts never expired, and a NOPASSWD-sudo account was
  left with nothing coming for it. `--force` no longer bypasses the accounts; it
  keeps only its original meaning (remove a target that is not a safe root-owned
  regular file).

- **The invariant: the binary is never removed while a managed account survives.**
  Leaving a sudo-capable account behind while deleting the only thing that manages
  it is worse than not uninstalling at all. If any account cannot be removed, the
  binary and the state directory stay, the account is named, and the uninstall
  stops. Survival is decided by asking the system (`user.Exists`) rather than by
  revoke's exit code, which answers 0 for a deletion, for cleaning up an account
  that was already gone, AND for a confirmation the operator declined.

- **The inventory is a union of witnesses, and the registry is the weakest one.**
  Every way a file goes wrong — hand-edited, truncated, restored from an old
  backup — makes accounts *vanish* from it rather than announce themselves, and an
  inventory that under-reports is exactly how a teardown strands what it never saw.
  So an account named by its sudo grant, its sshd exception, its auto-delete unit
  or v1's registry is torn down too. A witness that cannot be READ refuses the
  whole uninstall rather than proceeding half-blind.

  The managed GECOS marker is deliberately **not** a witness, and that is a
  security property, not an omission: it is the one signal an account can write to
  itself, so `usermod -c 'linux-temp-admin temporary admin' realadmin` would
  otherwise enlist a real administrator's account — and their home directory — into
  a teardown.

- **v1's leftovers are read before they are deleted.** `/var/lib/linux-temp-admin/users.tsv`
  is not litter: it is v1's account registry. v1's units carry no `-v2-` infix, so
  the v2 glob walks straight past them, and v1's install path was byte-identical to
  v2's — a v1 timer on an upgraded host invokes *this* binary. Deleting that
  registry while globbing only the v2 prefix would have reproduced this release's
  own footgun for v1 accounts, and shredded the only record naming them.
  `schedule` gained the `Orphans`/`UnitUsers` sweep that `sudoers` and `sshdconf`
  always had, and it globs both prefixes.

- **The audit log survives an uninstall by default.** It preserves a best-effort
  trail of attempts to open and close root-capable accounts; erasing it on the way
  out is what covering your tracks looks like. `--purge-audit` removes it, and
  teardown attempts to write its own record *before* the purge, so a successful
  purge does not intentionally leave exactly one line.

- **`uninstall` refuses when run from the account it would delete.** A temp admin
  has sudo and can run it; deleting its own account mid-teardown reaps the sudo
  front-end relaying the signals and leaves the box half dismantled with nobody
  able to log in and finish. This is an interlock for the honest operator and not a
  security boundary — `sudo su -` drops `SUDO_USER`, the only identity signal this
  tool has — and the code says so rather than implying a guarantee it cannot keep.

- **`sudoers.Remove` reports failure, and every caller listens.** It returned
  nothing, so failing to delete a file that hands out passwordless root the instant
  its username exists was silent. `revoke` strips that grant *first*, deliberately,
  so an account surviving a refused revoke cannot survive holding root — and the
  error saying it had survived was discarded. `cleanup-expired` was worse: it
  printed "removed an orphaned sudo grant" whichever way the removal went.

- **A recorded UID now decides in both directions** (this was to be v2.5.1; it
  ships here). The registry pins a `(name, uid)` pair at creation and that release
  treated it as a stronger creation-time witness than the account-writable GECOS
  marker. The pair detects a contradiction but cannot prove identity across
  deletion and recreation because Linux may reuse a UID; current releases also
  bind a random per-creation generation. Previously, a matching UID was honoured; a
  contradicting one fell through and asked the marker instead, so an account
  carrying a UID this tool never issued was deleted anyway, on the say-so of the
  weaker witness. A contradiction is not a missing witness but a disproof.

  It reached past deleting the wrong account: `revoke` aims its SIGKILL sweep at the
  UID standing in passwd, so an account whose UID no longer matched had that sweep
  pointed wherever the UID now pointed — at a real user's processes where the two
  collide, fired unattended by the 3am timer. Not an escalation (changing a UID
  needs `usermod`, so a `--no-sudo` invitee cannot and a `--sudo` one is
  root-equivalent already), but a tool that could be aimed somewhere it never
  should. `UIDTampered`'s report — which lived inside the branch something else had
  already refused, so on the one path where the tamper was the whole story it never
  spoke — now fires. Only rows that recorded no UID still fall back to the marker,
  because those predate the UID being recorded.

  Minor, not patch: `uninstall` does substantially more than it did, `--force` and
  the menu's fifth entry change meaning, and `--remove-users`/`--purge-audit` are
  new. The other subcommands' CONTRACT is unchanged — same flags, same exit codes,
  same on-disk formats. `revoke` and `cleanup-expired` gained one internal change
  described above (a sudo-grant removal that used to fail silently now speaks), but
  nothing an `invite`/`revoke`/`status`/`cleanup-expired` caller invokes differently.

## v2.5.0 - The temp users are one screen

- **Menu items 2, 3 and 4 are one entry: 「管理临时用户（查看 / 撤销 / 清理）」.**
  They were three ways into one list. Revoke opened by printing a bare column of
  names to pick from; the list itself was the entry beside it; and cleanup acted
  on rows of that same list. Now the table is the screen, and the two things
  anyone does with it are answers to one prompt:

  ```text
  [信息] 已登记的临时用户：
  ┌───┬──────────────┬──────┬──────┬──────────┬──────────────────────┬─────────────┬──────┐
  │ # │ 用户         │ 状态 │ SUDO │ 自动删除 │ 到期                 │ 主机        │ 端口 │
  ├───┼──────────────┼──────┼──────┼──────────┼──────────────────────┼─────────────┼──────┤
  │ 1 │ xxvcc-a1b2c3 │ 在册 │ 是   │ 是       │ 2026-07-18 17:00 CST │ 203.0.113.5 │ 22   │
  │ 2 │ xxvcc-d4e5f6 │ 缺失 │ 是   │ 是       │ 2026-07-16 09:00 CST │ 203.0.113.5 │ 22   │
  └───┴──────────────┴──────┴──────┴──────────┴──────────────────────┴─────────────┴──────┘
  输入编号或用户名撤销 · c 清理失效登记与孤儿授权 · 回车返回:
  ```

  Looking is the default — a bare Enter leaves, having changed nothing.

- **`revoke` picks from the table too**, instead of a bare list of names. Choosing
  what to delete used to mean reading names with none of the facts next to them:
  which account was expiring within the hour anyway, which carried sudo, which was
  already gone. Same rows, same numbering, in both places.

- **v2.4.0 argued the opposite of this, and was wrong on the facts.** It kept
  `revoke` a separate entry because "making delete a mode inside a viewer is a
  footgun" — but deleting a real account does not happen on a keystroke: revoke
  makes you type the account's full name, and a mistyped one is refused. A number
  that opens a confirmation is not a misclick. It also treated cleanup as a
  different subject from the list, when what `--compact` prunes is *precisely* the
  rows the table marks 缺失 — a registry row whose account is gone. Two tests now
  pin that equivalence from both sides: cleanup takes every missing row, and
  spares every row whose account exists.

- **What a number does depends on the row, and the difference is stated rather
  than smoothed over.** A 在册 row is a real account: revoke deletes it, behind the
  full-name confirmation. A 缺失 row has no account left to lose — only a registry
  row and any grant it left behind — so picking it sweeps those with no prompt,
  exactly as `c` sweeps every missing row without asking. Demanding a name for one
  of them and not for all of them would be ceremony, not safety. An earlier draft
  of this entry claimed the confirmation covered every row; a review caught that,
  and the behaviour is now pinned by its own test instead of being folklore.

- The renumbering is the cost, and it lands on operators who just learned v2.4.0's
  numbers: the menu goes from 9 entries to 7, and everything below 2 shifts up.
  Nothing scriptable moved — `status`, `revoke`, `cleanup-expired --compact` are
  unchanged as subcommands, and the menu has never been an interface a script can
  drive.

- **The gates this rests on are now actually tested.** The full-name confirmation
  — the whole safety argument above — was executed by no test in this repo: delete
  the block from `revoke` and the entire suite, `e2e` included, still passed. It is
  reachable only with a real account (a fake registry row takes revoke's
  "already gone" branch first), so the new tests create one, and one of them
  reproduces that mutation as a failure. The same went for the table's numbering:
  the old test asserted `recs[n-1]` and never read the screen, so inverting the
  rendered `#` column alone left every test green while the display told the
  operator to type the number of a different account. The new test reads the number
  off the rendered table and feeds it back in.

- `doctor` keeps its own orphan check. Orphaned grants are found by globbing
  `/etc/sudoers.d` and `/etc/ssh/sshd_config.d`, not by reading the registry, so a
  grant whose registry row is gone appears in doctor but in no table — which is
  exactly the case doctor exists to catch.

  Minor, not patch: the menu's entries changed meaning and position. That should
  not arrive as a patch.

## v2.4.0 - One list, one table

- **The registered temp users are shown as a table**, and the two commands that
  printed that list now share one renderer. `cleanup-expired` used to print its
  own strictly-poorer copy — `user`, `exists`, `expires`, `auto`, every one of
  them already a column of `status` under a different name (its `exists` is
  status's `active`/`missing`). Two views of the same rows, free to drift apart.

  ```text
  ┌──────────────┬──────┬──────┬──────────┬──────────────────────┬─────────────┬──────┐
  │ 用户         │ 状态 │ SUDO │ 自动删除 │ 到期                 │ 主机        │ 端口 │
  ├──────────────┼──────┼──────┼──────────┼──────────────────────┼─────────────┼──────┤
  │ xxvcc-a1b2c3 │ 在册 │ 是   │ 是       │ 2026-07-18 17:00 CST │ 203.0.113.5 │ 22   │
  └──────────────┴──────┴──────┴──────────┴──────────────────────┴─────────────┴──────┘
  ```

  The auto-revoke unit is deliberately not a column: 40-odd characters,
  mechanically derived from the username, and it would double the table's width to
  restate what the reader already knows. `status --user <name>` still prints it.

- **The menu's two entries become one view and one action.** "查看用户状态" and
  "查看账号过期/自动删除状态" showed the same rows; the second now does the thing
  only it can do:

  | | before | after |
  |---|---|---|
  | 3 | 查看用户状态 | **查看临时用户** — the table |
  | 4 | 查看账号过期/自动删除状态 | **清理失效登记与孤儿授权** — `--compact` |

  Item 4 is `doctor`'s remediation partner, which is what doctor already tells
  operators to run when it finds an orphaned grant. The old name promised a
  deletion the command opened by disclaiming ("this only shows expiry status; it
  does not delete users"); the banner now says what it is rather than what it is
  not. **`cleanup-expired` and `--compact` still work as subcommands — no script
  breaks.** `revoke` stays its own entry: making "delete" a mode inside a viewer is
  the footgun the language entry was moved to avoid.

- New `internal/table`, ~60 lines, **no new dependency** (the module graph stays
  `x/crypto`, `x/term`, `x/sys`). `fmt` cannot align this: `%-8s` pads by rune
  count while a terminal draws CJK two columns wide, so a Chinese cell overruns its
  column — untidy in key=value output, but it visibly breaks a box-drawn table's
  vertical rules. `table.Width` measures display columns, and a test pins every
  rendered line to exactly its top border's width with mixed zh/en rows. The width
  function covers the CJK ranges only, which is provably enough here (the cells are
  this tool's own zh/en labels plus fields `validate` constrains to ASCII); that
  scope is documented at `Width`, pointing at `x/text/width` for anyone who later
  feeds it arbitrary text.

  Minor, not patch: `status`'s output format changed and menu item 4 now *acts*
  where it used to *look*. Upgrading should not spring either of those on someone
  who asked for a patch.

## v2.3.0 - You pick the language, not the server

- **The language is Chinese by default, whatever the server's locale says, and the
  tool asks you once instead of guessing.** The host locale (`LANG`/`LC_ALL`) used
  to sit above the default in the precedence chain, so a plain
  `LANG=en_US.UTF-8` server — the overwhelming majority — silently overrode this
  project's own primary language, and an operator who wanted Chinese had to
  discover `--lang`. What language a box was installed in says little about the
  language of the person holding the invite, so the locale is no longer consulted
  at all.

  Instead, the first interactive run asks:

  ```text
  Language / 语言:
    1) 中文 (默认)
    2) English
  选择 / select [1-2]:
  ```

  The answer is remembered in `/var/lib/linux-temp-admin/v2/prefs` (root:root
  0600) and never asked again. A new interactive-menu entry, labelled
  bilingually as "切换语言 / Switch language" so it is findable even by someone
  who picked the language they cannot read, changes it later. It is appended
  rather than slotted in beside the other settings-ish entries: every existing
  digit keeps its meaning, and the only shifted key — Exit, 8 to 9 — now lands on
  the harmless language switcher instead of "uninstall the stable command".

  Precedence is now `--lang` > `LINUX_TEMP_ADMIN_LANG` > the remembered choice >
  the question > Chinese. The question is skipped wherever asking would be wrong —
  no terminal (a script, CI, the cron-fired auto-revoke) or a `--yes` run that
  said not to prompt — and those fall back to the remembered choice or Chinese.

  Note the consequence: a non-interactive run on an English server now prints
  Chinese unless `--lang`/`LINUX_TEMP_ADMIN_LANG` says otherwise. That is the
  intended trade for not letting the box's locale outrank the operator.

  This is a minor release, not a patch, deliberately: `upgrade` from 2.2.x brings
  a changed default, a question that was never asked before, and one more menu
  entry. A patch number would have promised none of that was in the box.

## v2.2.6 - Revoke actually revokes

A three-round adversarial security audit of the whole tool. The cryptographic
supply chain (signature-verified upgrade/install), the symlink/TOCTOU-hardened
write layer, the never-delete-a-real-account guarantee, and secret handling all
held up. Everything it did find was in the revoke path, and this release fixes it.

- **An invitee could make its own account permanently unrevocable.** The
  protection gate decided from `/etc/passwd` fields the account itself can rewrite:
  erase the managed GECOS marker (with the granted sudo, or plain `chfn` where
  `CHFN_RESTRICT` permits) and the tool concluded "not mine" and refused to delete
  it — forever. Worse, an invitee with NOPASSWD sudo could `usermod -o -u 0` itself
  into a permanently-root, permanently-protected account. And because the gate ran
  *before* the cleanup, the refusal left the NOPASSWD sudoers drop-in, the sshd
  `Match` exception, and the auto-revoke timer live with nothing left to remove
  them.

  The registry now records each account's UID at creation — fixed before the
  invitee ever had access, and unlike GECOS it cannot be rewritten retroactively.
  That (name, uid) pair detects a changed UID but is not reuse-proof because Linux
  may later allocate the same UID again. Current releases additionally bind a
  per-creation generation in GECOS and the registry and compare a complete passwd
  snapshot around name-scoped helpers.
  A registry row written before this field still parses (the field is appended;
  the parser's minimum stays at nine), so accounts already on deployed hosts remain
  revocable, and a row written now still parses under an older build. The privilege
  grants are now stripped *before* the gate can refuse, so an account that survives
  never survives still holding sudo and an sshd exception. An account that rewrote
  its own UID is reported as tampered rather than silently refused.

- **A reconnect loop defeated revoke — and revoke destroyed its own fallback
  first.** The account stayed SSH-reachable throughout: nothing locked it, so a
  login landing in the window between the kill and the delete made `userdel` (which
  lacked `-f`) exit 8, and revoke returned failure *after* having already cancelled
  the auto-revoke timer. No sudo needed — a plain reconnect loop left the account
  alive indefinitely with nothing coming for it. Revoke now shuts the door first
  (`chage -E` to a past date, which is what stops a *key* login — locking the
  password alone would not — plus `usermod -L`), deletes with `-f`, and cancels the
  auto-revoke task only once the account is provably gone: a failed delete leaves
  the fallback armed to retry.

- **Orphaned NOPASSWD sudo grants were invisible.** `sshdconf` could enumerate its
  orphans; `sudoers` could not, so `cleanup-expired --compact` pruned the registry
  row and the sshd file while leaving `/etc/sudoers.d/linux-temp-admin-<user>` on
  disk — re-arming full root the moment that username was reused — and `doctor`
  only checked that the *directory* looked safe, never what was in it. Both now
  enumerate, report, and remove sudo orphans the same way they already did for sshd.

- Hardening from the same audit: `TerminateProcesses` re-scans after each SIGKILL
  (bounded) instead of one snapshot, so an actively-forking process cannot outlive
  the sweep; an invite that writes an sshd exception refreshes the installed
  command even without `--auto-revoke`, so an older binary cannot revoke the account
  and orphan the exception; sshd Allow/Deny patterns are matched with sshd's own
  semantics (only `*` and `?` are special — Go's `path.Match` honours `[...]`
  classes that sshd treats literally, which could print "verified" for a login sshd
  refuses); the silent metadata probe no longer queries a DNS-named endpoint, which
  exposed the lookup to resolver traffic and let a DNS spoofer seed the invite's
  Host; and the interactive menu no longer spins on a non-TTY stream of invalid
  input.

## v2.2.5 - The invite stops promising a login it never checked

- **`invite` now checks whether the effective sshd configuration admits the
  planned credential — before it creates anything.** The tool wrote the public
  key to `~/.ssh/authorized_keys` and printed
  `Login: SSH key only` as a hardcoded literal, without ever asking sshd whether it
  would accept that key. On a host with `PubkeyAuthentication no`, an
  `AuthorizedKeysFile` pointing somewhere else, an `AllowUsers`/`AllowGroups`
  whitelist, an `AuthenticationMethods` demanding a second factor (which the
  tool's own `usermod -L` makes unsatisfiable), or a crypto policy without
  `ssh-ed25519`, the invite was printed anyway — reporting success, handing over a
  one-time private key, and locking the password, for an account with no usable way
  in. The irony was that `sysinfo` already ran `sshd -T` and threw away every line
  but `port`. It now reads sshd's effective configuration for the account
  (`sshd -T -C user=<name>`, which resolves `Include`, `Match`, and distro crypto
  policy) and refuses up front, naming the directive that blocks it. Nothing has
  been created at that point, so a refusal leaves the host untouched. The invite's
  `Login:` line is now a computed verdict and says `UNVERIFIED` when the config
  could not be read, instead of asserting a login method nobody checked.
- **`--fix-sshd` opens a door for one account, and only that account.** It writes a
  separate drop-in (`/etc/ssh/sshd_config.d/10-linux-temp-admin-<user>.conf`)
  holding nothing but a `Match User` block that lifts exactly the blockers found.
  sshd's global configuration is never edited, so every other account keeps the
  operator's baseline byte for byte — and "restoring" is deleting our own file, so
  there is no backup to go stale and clobber a later change. The grant is
  syntax-checked with `sshd -t`, confirmed in the effective configuration with
  `sshd -T -C user=`, and
  only then reloaded (`reload`, never `restart`: live sessions survive). Any failure
  removes the file and refuses the invite. `revoke` — including the auto-revoke
  timer — deletes the drop-in and reloads sshd. An interactive run asks first; a
  `--yes` run refuses unless `--fix-sshd` was passed explicitly, so a script can
  never quietly rewrite a remote host's sshd configuration. An explicit
  `DenyUsers`/`DenyGroups` rule is never bypassed: not being on an allow list is a
  default nobody spoke about, an explicit deny is a decision.
- **`--password-login` is the opt-in fallback for hosts you would rather not
  touch.** It checks that the effective sshd configuration permits password
  authentication (refusing otherwise),
  issues a 24-character password from `crypto/rand` shown once, and hands it to
  `chpasswd` on stdin so it never appears in the process table. The invite says
  `Login: password` truthfully and warns that this is the weakest grant the tool
  issues.
- **A doomed invite is refused before the operator is asked anything.** The sshd
  preflight only reads, so it now runs before the Host is resolved and before the
  sudo and auto-delete questions — not after them. On a host whose sshd explicitly
  denies the account (a rule the tool will never bypass), the refusal is immediate
  and silent: no questions, and no asking an external echo service for this server's
  public IP, which resolving the Host can otherwise do. Phoning home on behalf of an
  invite that was always going to be refused is precisely the disclosure this tool
  promises not to make. Values passed explicitly on the command line (`--host`,
  `--port`) are still validated first — a bad flag is a usage error, and a malformed
  command should never reach a question at all.

- **The interactive flow no longer dead-ends a menu-driven operator on a
  locked-down host.** When the effective-config check reports a key-credential
  blocker — with an unfixable deny, or after the operator declines the per-account
  sshd exception — but conclusively admits a password credential, the interactive
  run now offers one (defaulting to No, behind the same
  "weakest grant this tool issues" warning). Previously the only route to a working
  invite there was `--password-login`, a flag the menu cannot reach, so a menu-only
  operator was stranded.

- **The interactive flow asks for the account lifetime.** A menu-driven run never
  touches `--hours`, so it was always fixed at 24h; it now prompts `Lifetime in hours
  [24]` when the flag was not given. The prompt is gated on a real TTY — an
  unbounded non-terminal stdin of invalid lines would otherwise spin the re-ask loop
  forever — so a piped run keeps the default rather than hanging.

- **Missing dependencies are named in the confirmation summary and installed only
  after YES.** The read-only dependency check moved ahead of the summary, which now
  lists the packages it would install; the install itself still waits until after the
  confirmation. The consent is the single YES rather than a separate install prompt.

- **The confirmation prompt now states the login method — and its price.** The sshd
  preflight running early also means the summary can carry a `login=` line naming the
  method and, when sshd has to be touched, the exact drop-in file that will appear on
  the host:

  ```text
  即将创建一次性临时账号：
    user=xxvcc-a1b2c3 host=203.0.113.10 port=22 hours=24 sudo=yes auto-delete=yes
    login=ssh 密钥；将为该账号写入 sshd 例外（全局策略不变）：/etc/ssh/sshd_config.d/10-linux-temp-admin-xxvcc-a1b2c3.conf
  确认创建请输入 YES:
  ```

  Previously the operator typed YES and was only then asked whether sshd could be
  modified — agreeing to the account before seeing what it would cost the host. And
  when the post-creation re-check against the account's real groups finds that the
  effective config already admits the credential, the promised exception is not
  written and the invite says so, rather than quietly skipping a file the summary
  had named.

- **No path in a root-run tool may panic, and none may hang.** The sshd probe is
  reached through a guard that reports an unwired collaborator instead of
  dereferencing it, and the `<InstallPath> version` probe — which executes a binary
  at an operator-controlled path, as root, after the account already exists — is
  bounded by a timeout. A binary that never returned would otherwise leave the invite
  suspended with the account created and nothing printed.

- **Host detection now finds IPv6, not only IPv4.** Detection was v4-only: the
  local-interface scan skipped anything `To4()` returned nil for, and the
  external-echo filter rejected every address with a colon — so on a v6-only host
  detection always came up empty and the operator had to type the address by hand.
  Two of the three legs now try IPv6 as well: the interface scan accepts a
  global-unicast v6 (via a new `validate.PublicIPv6` gate that excludes loopback,
  link-local, unique-local `fc00::/7`, and the `2001:db8::/32` documentation range),
  and the external echo services accept a v6 reply. IPv4 is still preferred on a
  dual-stack box as the more universally reachable choice, and a detected v6 flows
  through the same `[addr]` bracketing the invite already applied to a hand-entered
  one.

  Cloud metadata is deliberately *not* consulted for IPv6: unlike a public IPv4
  (often NAT'd and visible only through metadata), a global v6 sits on the interface
  itself, so the interface scan already covers it — and the three clouds expose no v6
  at a fixed leaf (AWS/Alibaba under `network/interfaces/macs/<mac>/ipv6s`, Tencent
  under `.../local-ipv6s`, each needing a per-provider two-hop lookup that buys
  nothing here).

- **`doctor` reports the effective sshd configuration verdict for a key
  credential** on a freshly created temporary account, so the result is available
  before an invite is needed, and names any sshd exception that outlived its
  account. `cleanup-expired --compact` removes those orphans.

  Safety properties worth stating, because they are what make the sshd write
  defensible at all:

  - **Every reload is gated on `sshd -t` — on the way out as well as in.** A reload
    re-execs sshd against whatever is on disk. If an operator left a typo in
    sshd_config this afternoon and never reloaded, the running daemon is still
    happily serving its old in-memory config; an ungated reload fired at 3am by the
    auto-revoke timer would be the thing that finally takes SSH off the machine. A
    missed reload is recoverable; a dead sshd on a remote box is not.
  - **The SIGHUP fallback confirms the pid is really sshd** before signalling it.
    SIGHUP's default action is to terminate, pid files go stale, and pids are
    recycled — so signalling a number on faith is not a no-op that might miss, it is
    a root-privileged kill aimed at whatever inherited it.
  - **"Nothing to reload" is not reported as success.** If no init system took the
    reload and no live sshd could be signalled, the drop-in stays (a socket-activated
    sshd reads it on the next connection) but the invite says UNVERIFIED rather than
    claiming a running daemon adopted a file it never saw.
  - **A narrowed crypto policy is preserved.** Lifting a `PubkeyAcceptedAlgorithms`
    restriction re-states the operator's effective list and appends `ssh-ed25519`,
    rather than writing `+ssh-ed25519` — OpenSSH's `+` appends to its *compiled-in
    default* set, so on precisely the FIPS/crypto-policy hosts where this can fire it
    would have handed the account sshd's entire default algorithm list. The directive
    is written back under the name that host's own sshd used for it (it was renamed
    in 8.5).
  - **An address-qualified `AllowUsers user@host` rule yields no verdict, not a pass.**
    The tool cannot know which IP the invitee will connect from, so it reports the
    login as UNVERIFIED instead of claiming a conclusive result — and does not
    "fix" it either,
    since writing `AllowUsers <account>` would quietly cancel the operator's network
    restriction. Deny rules fail closed for the same reason, in the other direction.
  - **The login is re-checked against the account's real groups** once it exists.
    The preflight has to predict them (it runs before the account does), and
    `useradd` only gives an account a group of its own name where `USERGROUPS_ENAB`
    is on — so a host that drops new accounts into a shared group plus a
    `DenyGroups users` rule would otherwise have been stamped "verified" on a login
    sshd refuses.
  - **The auto-revoke timer is kept able to clean up after this invite.** It executes
    whatever binary sits at `InstallPath`, and an older one would delete the account
    and its registry row while leaving the sshd exception behind forever — so an
    older installed binary is now upgraded to this one.
  - **`--fix-sshd` is not defeated by a network-scoped `AllowUsers`.** An
    address-qualified rule such as `AllowUsers *@10.0.0.0/8` ("SSH only from the VPN")
    cannot be evaluated without knowing the invitee's address, so it is treated as a
    reason to print UNVERIFIED — never as a blocker to "repair" (which would silently
    cancel the network restriction) and never as something that fails the drop-in's
    effective-config check (the drop-in still removes the known key blocker; that is
    what this check confirms). A bare `AllowUsers <account>` alongside it still
    counts as an unconditional configuration pass.
  - **An address- or host-scoped `Match` block downgrades the invite to UNVERIFIED.**
    `sshd -T -C user=X` cannot evaluate `Match Address`/`Match Host` — the invitee's
    source address is unknown — so a host that, say, denies the account from the
    public internet would otherwise read as "verified" from a no-address probe. The
    tool now detects the presence of such a block (in the main config and the drop-in
    directory) and says UNVERIFIED rather than overclaiming. A block hidden in a
    deeply nested Include this scan does not reach falls back to the prior behaviour;
    it is never made worse.
  - **A revoke that cannot safely reload no longer tells the operator to hand-delete a
    file that is already gone.** When `Remove()` deletes the exception but skips the
    reload because the host's sshd config is invalid, the message now states exactly
    that, instead of a "removal failed; delete it by hand" that named a vanished path
    and buried the real problem.

  Two residual trade-offs, stated rather than hidden: an init-system `reload` command
  that exits 0 is trusted as success even though a SysV `service` script could in
  principle no-op on a host whose sshd is not running (a socket-activated sshd reads
  the new config on the next connection regardless, so this is not a false promise for
  that case); and when the binary already installed at `InstallPath` is an OLDER
  version, an `invite --auto-revoke` upgrades it in place (printing an INFO line) so
  the timer can clean up — which replaces a deliberately-placed older wrapper at that
  tool-owned path.

## v2.2.4 - Signature-verified bootstrap install

- **`install.sh` now verifies an ed25519 signature at first install.** The
  bootstrap installer previously trusted the release with only a same-origin
  SHA-256 checksum (trust-on-first-use). It now also verifies a detached ed25519
  signature against the release public key embedded in the script — the same
  offline key `upgrade` uses — failing closed on any mismatch, so a tampered or
  maliciously re-published binary is rejected even if the release host is
  compromised. When openssl (>= 3.0, for `pkeyutl -rawin`) is unavailable the
  install fails closed unless `LTA_ALLOW_UNVERIFIED=1` opts into checksum-only
  trust; the wget path probes for `--https-only` so BusyBox-only hosts still
  install. The Go binary is unchanged from v2.2.3.
- **Docs.** The security policy drops the removed v1 (bash) support line, and the
  README is reorganized as a focused user manual.

## v2.2.3 - invite refuses names revoke would protect

- **`invite` no longer creates an account the tool could never revoke.** A
  username in a reserved namespace — an explicit `--user root` / `--user
  systemd-*`, or any name generated from `--prefix systemd` — passed creation but
  is refused by the revoke path, which protects `systemd-*` and well-known system
  names. The account (optionally with NOPASSWD sudo) could be created but never
  deleted: not by a manual `revoke`, nor by its own auto-revoke timer, which
  failed silently at fire time while the invite reported success and scheduled it.
  Creation now shares a single `IsReservedName` predicate with revoke and refuses
  these names up front — the prefix is checked on the name-generation path (an
  explicit `--user` leaves the prefix unused), and the final username is checked
  authoritatively so an explicit `--user` cannot slip a reserved name through.

## v2.2.2 - The menu stops scrolling your results away

- **The interactive menu no longer redraws after every action.** It is drawn on
  entry, and again whenever you press Enter on an empty line. Previously each
  action's output was immediately buried under eight lines of menu, so you had to
  scroll back to read it — worst of all for `invite`, whose bundle carries the
  one-time private key. Now the result is the last thing on screen, directly above
  a one-line prompt (`请选择 [1-8]（回车显示菜单）` / `select [1-8] (Enter shows
  the menu)`), and results are framed with blank lines that do not depend on the
  terminal echoing your Enter, so piped and scripted runs read the same.
- A blank line at the prompt now redraws the menu instead of reporting an invalid
  choice.

## v2.2.1 - install tells the truth; the menu drops it

- **`install` no longer claims a write it did not make.** Running `install` from
  the already-installed binary finds the target byte-identical and does nothing —
  that short-circuit precedes the `--force` check — yet it printed "installed the
  stable command" and appended a matching `install ok` line to the audit log. It
  now reports "already the stable command; nothing to install" and audits nothing.
  `Manager.Install` returns whether it wrote, mirroring `Upgrade`'s `("", nil)`.
- **The interactive menu drops `install`.** Reaching the menu means a binary is
  already running as root, so `install` there was either the no-op above or a
  one-time bootstrap better done as `/usr/bin/sudo ./linux-temp-admin install`. That made
  it look like a duplicate of `upgrade`, which its old label ("Install/update the
  current binary...") reinforced. `upgrade` is now the menu's single,
  signature-verified update path; the prompt range follows the table, so entries
  renumber and the menu is now `[1-8]`.

  `install` remains a subcommand: it is the only way to place a binary you already
  hold — an air-gapped host, or a self-built binary that carries no release
  signature (`upgrade` is HTTPS-only and fails closed without one). And
  `Manager.Install` stays what both `upgrade` and auto-revoke's
  `ensureStableInstalled` are built on.

## v2.2.0 - Full Chinese UI; v1 removed

- **Chinese is now the default UI language.** Precedence is unchanged (`--lang` >
  `LINUX_TEMP_ADMIN_LANG` > `LC_ALL`/`LANG` > fallback), but the fallback is now
  Chinese instead of English. Most servers run with no `LANG` set, so the Chinese
  UI of this Chinese-first project was almost never reached. An `en*` flag, env
  var, or locale still selects English; a locale in some third language (say
  `de_DE`) now gets Chinese where it previously got English.
- **Interactive menu is now fully localized.** Menu entries 1–8 previously printed
  bare English subcommand names in both languages, so `--lang zh` (or a `zh_*`
  locale) produced a Chinese title and heading over an English menu body. Each
  entry now carries a translated description, and label and dispatch live in one
  table so a reordered entry can no longer run the wrong command.
- **Host detection no longer interrogates before it looks.** `invite` without
  `--host` used to ask "detect public IP? [y/N]" before doing anything, so the
  common case cost an extra keystroke and defaulted to No. Local interfaces and
  fixed-address cloud metadata are now probed silently, and what they find
  prefills the host prompt (Enter accepts, or type over it). Interface inspection
  sends no traffic; metadata avoids public DNS and echo services but may traverse
  the local or provider network. External echo services (`api.ipify.org` and
  friends) still require an explicit yes because they disclose the server to a
  third party. `--yes` mode is unchanged: it never reaches out and still requires
  `--host`.
- Restored the `TerminateProcesses` uid guard test that was lost with the v1
  unit-test suite: `kill` is now indirected so a test can prove a non-positive
  uid signals nothing, without signalling every root process when the guard
  regresses.
- **v1 (bash) tool removed.** `temp-admin.sh`, its unit tests, and its ShellCheck
  workflow are deleted, along with the `internal/legacy` detector and the leftover
  v1 artifact warnings `doctor` used to print. The ShellCheck workflow now lints
  `scripts/` instead. Both READMEs are rewritten to document the Go tool directly
  rather than carrying the v1 manual below a deprecation banner.
  - Upgrading from v1 is no longer assisted: drain v1 accounts with a v1 checkout
    (git tag `v1.2.3`) before removing its registry at
    `/var/lib/linux-temp-admin/users.tsv` and its
    `linux-temp-admin-revoke-*` systemd units. This tool never touched them; it
    only reported them.

## v2.1.0 - Operation audit log; v1 deprecation

- **Operation audit log (new).** Each privileged mutating operation — account
  create/delete, and install / uninstall / upgrade — is submitted to a best-effort
  JSONL logger at `/var/log/linux-temp-admin/audit.log` (root-owned, 0600), recording
  the timestamp, actor (the invoking user under sudo, plus the effective uid),
  action, target, result, and key parameters. Writes are best-effort and never
  block or fail the operation itself. (An on-host log is tamperable by root;
  forward it to a remote collector for tamper-evidence.)
- **v1 (bash) tool deprecated.** `temp-admin.sh` is no longer maintained and now
  prints a deprecation notice at startup pointing to the v2 Go tool (suppress with
  `LTA_SUPPRESS_DEPRECATION=1`). It still runs; no further features or fixes.

## v2.0.2 - Audit follow-up hardening

Low-severity hardening from the follow-up audit:

- **upgrade: reject redirects to private/reserved addresses.** An `upgrade` HTTPS
  redirect is refused if it resolves to a loopback / private / link-local / CGNAT
  address, so a compromised release host cannot use the root-run fetch as an SSRF
  pivot (e.g. to cloud metadata). The initial, operator-supplied `--url` is
  unaffected, so a deliberate internal mirror still works.
- **auto-revoke: stop orphaning systemd `.service` files.** `revoke` now precisely
  detects whether it is the firing auto-revoke service for a unit (via the process
  cgroup) rather than treating any systemd scope as such, so a manual `revoke` run
  from a systemd-managed shell no longer leaves an orphaned `.service` behind.
- **SSH port hint: consistent selection.** With multiple `Port` directives in
  `sshd_config`, the config fallback now reports the first (matching `sshd -T`)
  instead of the last.

## v2.0.1 - Security & correctness audit fixes

Follow-up hardening from a multi-pass security audit of the v2 rewrite. No new
features and no command/flag changes; existing behavior is unchanged except for the
`revoke` protection fix noted below.

- **revoke: stop trusting a stale registry name alone.** A UID>=1000 account in
  that release was protected unless it carried the tool's exact managed GECOS
  marker, instead of trusting a name-keyed registry entry that can outlive a
  deleted temp account and be inherited by a later real user of the same name.
  That marker was an additional per-account check, not reuse-proof identity: it
  can be rewritten and copied. Current releases also require the registry UID and
  a random per-creation generation.
- **invite: a failed sudo grant can no longer leave a NOPASSWD drop-in behind.** The
  drop-in is removed on any grant/verification failure, and a removal failure is
  reported rather than silently swallowed.
- **upgrade: version comparison is numeric-aware for prereleases** (`rc10` > `rc9`),
  closing an anti-rollback gap where a signed older prerelease could pass the
  "not newer" gate and a genuine prerelease upgrade could be skipped.
- **public-IP auto-detection rejects private/reserved addresses** on the external
  echo path too (previously only the cloud-metadata path filtered them).
- Fail-closed hardening: refuse the SSH-key write when the home directory's owner
  cannot be determined; refuse to replace an installed binary that cannot be read
  back unless `--force` is given.

## v2.0.0 - Go rewrite

Full rewrite of the tool in Go, shipped as a single static binary. The bash tool
remains as the `v1.x` maintenance line; the two can coexist.

- Same commands and behavior as v1.2.3 (invite / revoke / status / cleanup-expired
  / doctor / install / upgrade / uninstall / menu, bilingual zh/en, `--lang`).
- Native implementations replace the external tools the bash version shelled out
  to: ed25519 keygen (no `ssh-keygen`), HTTP with context timeouts (no
  `curl`/`wget`), Go `time` (no `date`), `/etc/passwd` parsing (no `getent`),
  atomic fd-based writes (no `install`), `syscall.Flock` (no `flock`), and a
  `/proc` scan (no `pkill`) — eliminating whole classes of shell/`set -e`/BusyBox
  portability bugs. Only the account tools (`useradd`/`usermod`/`chage`/`userdel`
  or BusyBox `adduser`/`deluser`), `systemctl`/`at`, and `visudo`/`sudo` are still
  invoked, via argv (no shell).
- **Signature-verified self-upgrade**: `upgrade` downloads over HTTPS and verifies
  a detached ed25519 signature against an embedded release key before installing,
  failing closed — the authenticated upgrade the bash tool never had.
- The one-time private key stays in memory and is printed once (never written to
  disk). TOCTOU-safe atomic root writes (fd-based owner/mode, `O_NOFOLLOW`,
  rename-not-follow). flock-guarded registry with atomic rewrite.
- Clean break from v1 state: separate registry directory
  (`/var/lib/linux-temp-admin/v2/`) and systemd unit namespace; `doctor` detects
  and reports leftover v1 artifacts without touching them.
- Tested: per-package unit tests, a 119-input differential parity harness vs the
  bash validators, root integration tests (symlink-attack, concurrent-flock,
  real invite→revoke lifecycle, signature accept/reject), all under `-race`;
  static amd64/arm64 cross-builds. Reviewed by a multi-agent parity/security audit.
- Release/signing: `docs/releasing.md`, `scripts/release.sh`, `scripts/install.sh`.

## v1.2.3 - 2026-07-07

- Fixed the `wget` upgrade download and public-IP autodetection failing on BusyBox/musl (Alpine): the GNU-only `--timeout`/`--tries`/`--dns-timeout`/`--connect-timeout` options are now probed, and on BusyBox wget the fetch is bounded with `timeout(1)` instead (BusyBox `-T` segfaults on some builds).
- Made the `/proc` kill fallback and the `getent`->/etc/passwd helpers errexit-safe, so an empty `/proc` status read (process vanished mid-scan) or a non-zero `getent` can no longer abort a revoke/rollback or `status` under `set -e`.
- Added `install(1)` to the dependency check, `doctor`, and the package map (coreutils), so a BusyBox build without the `install` applet is reported and auto-installable instead of failing cryptically mid-invite.
- Made the BusyBox `wget` path fail fast when it cannot be time-bounded (no `--timeout` support and no `timeout(1)`) instead of running an unbounded fetch that could hang for minutes on a stalled connect.
- Aligned the future-date capability probe with the compound `date` expression actually used for expiry, so a `date` that supports simple but not compound offsets can no longer report OK and then fail mid-invite.
- Hardened the `/proc` kill fallback to no-op for an empty or root (0) UID, and tightened the `at`-job cleanup to match the exact queued revoke command rather than a loose substring.
- Reworked account expiry to a timezone-aware date (first midnight after `now + hours`) that is never set before the requested window on any creation time, replacing the day-rounding that could lock a `--no-auto-revoke` account early (or, on scheduling failure, keep it loginable ~1 day too long).
- Made `cancel_auto_revoke` clean up both the systemd units and any matching `at` job, so reusing a username can no longer leave a stale auto-delete task that later removes a freshly created account.
- Cancelled the pre-created auto-delete task when the registry write fails, so a partly-created account is not left with a task that could never delete an unregistered user.
- Made `cleanup-expired --compact` prune under a single held lock (re-checking existence inside it) so a concurrent invite cannot lose its fresh registry entry.
- Documented `--lang`, `version`, `upgrade --force/--url`, and `expiry-status --compact` in `help`/usage; aligned `valid_installed_version` with the 3-component version comparator; matched real-or-effective UID in the pkill fallback; and hardened the getent fallback against duplicate rows.

## v1.2.2 - 2026-07-07

- Fixed `upgrade` silently refusing to replace an existing older install (reported `installed=none` and no-op'd): `installed_revoke_version` shadowed the caller's variable, so the version comparison never saw the installed version.
- Added a `getent`->/etc/passwd fallback so `invite`/`status`/`revoke` work on musl/BusyBox systems (Alpine) where `getent` is absent, instead of failing mid-creation and rolling back.
- Added a `/proc`-scanning fallback for forcing off a user's sessions when `pkill` is unavailable (BusyBox/Alpine), so revoke no longer deletes an account while leaving its processes running.
- Hardened the managed-account check to require the full GECOS tag rather than a bare substring.
- Avoided running `sshd -T` twice per `doctor` (a bilingual message double-evaluated the port probe).
- Fixed the auto-delete unit name being corrupted by the "stable command installed" banner, which had let stdout from the install step leak into the recorded systemd/at unit and broke later revoke cleanup and status lookups.
- Tightened `--no-auto-revoke` account expiry: the extra day-granular safety buffer is now added only when an auto-delete timer will remove the account first, so expiry-only accounts no longer stay loginable up to a day past the requested window.
- Bounded `wget` upgrade downloads to the configured size limit during transfer instead of only after writing the whole file.
- Blocked HTTP-downgrade redirects on the `wget` upgrade fallback (`--max-redirect=0` where supported), matching curl's HTTPS-only redirect policy.
- Added unit coverage for install stdout cleanliness, buffered vs. unbuffered expiry dates, and the wget redirect guard.

## v1.2.1 - 2026-07-07

- Hardened upgrade downloads with a 1 MiB size limit and cleanup of failed or oversized downloads.
- Made critical write paths explicitly check copy, append, chmod, and rename failures instead of relying on `errexit`.
- Ensured interactive-menu invite/install/upgrade failure paths abort cleanly and preserve rollback behavior.
- Corrected invite/revoke/uninstall status reporting when registry cleanup or file removal fails.
- Added unit coverage for failed upgrade downloads, oversized downloads, and registry append failures.

## v1.2.0 - 2026-07-07

- Added `doctor`, `install`, `upgrade`, and `uninstall` commands.
- Added interactive menu entries for system diagnosis, installation, upgrade, and uninstall.
- Hardened upgrade/install behavior with HTTPS-only downloads, version parsing, Bash syntax validation, and root-owned path checks.
- Added project governance files: `SECURITY.md`, `CONTRIBUTING.md`, GitHub issue templates, and a pull request template.
- Expanded unit tests for upgrade URL validation, version comparison, help output, and command argument errors.
- Updated Chinese and English README maintenance documentation.

## v1.1.2 - 2026-07-07

- Hardened NOPASSWD sudo handling by validating the effective sudo policy and cleaning up on failure.
- Required safely root-owned files/directories before executing or writing managed root paths.
- Rejected invalid `--lang` values instead of silently ignoring them.
- Excluded additional non-public IPv4 documentation ranges from auto-detection.
- Added unit tests and CI coverage for Bash syntax, ShellCheck, and function-level checks.
- Ignored local runtime/test fixture directories via `.gitignore`.

## v1.1.1

- Prompted for UI language on interactive operational subcommands.
- Preserved non-interactive behavior for `--yes`, CI, and piped runs.

## v1.1.0

- Merged Chinese and English behavior into a single bilingual script.

## v1.0.0

- Hardened the temporary admin workflow after security review.
- Added registry, revoke, auto-expiry, rollback, and safety checks for managed system files.
