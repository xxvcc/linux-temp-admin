# Contributing

Thanks for helping improve `linux-temp-admin`.

This project changes system users, sudoers files, SSH keys, and auto-revoke jobs. Keep changes small, auditable, and conservative.

The tool lives in `cmd/` and `internal/`, and ships as a signed static Go binary. The shell in `scripts/` is release and install tooling only.

## Before You Start

- Read `README.md` / `README.en.md`, the paired user guides under `docs/`, and `SECURITY.md`.
- Do not commit real invite bundles, private keys (including the release signing key), hostnames, server IPs, `/etc/shadow` data, or `authorized_keys` from real systems.
- Prefer focused pull requests: one behavior change, hardening fix, or documentation improvement at a time.

## Local Checks

**Go** — requires Go 1.26.12+:

```bash
go build ./...
go vet -printf.funcs=printf,errorf,warnf ./...
go vet -tags integration -printf.funcs=printf,errorf,warnf ./...
test -z "$(gofmt -l .)"            # gofmt must be clean
go test -count=1 ./...
go test -count=1 -race ./...
sudo -E env "PATH=$PATH" go test -count=1 -p 1 -tags integration ./...
sudo -E env "PATH=$PATH" go test -count=1 -race -p 1 -tags integration ./...
staticcheck ./...
staticcheck -tags integration ./...
govulncheck ./...
```

Integration tests create accounts with random names and share host account
databases. A name collision stops the test. Cleanup requires evidence of a
successful creation in this run and a matching identity. Discard the test host
if the fixture state is uncertain. Each command serializes packages with `-p 1`. Run the
two commands themselves serially, never concurrently, and only on a disposable
host. Ordinary `go test` runs must not mutate host account databases or fixed
system paths. Root installer tests that create temporary destinations below
`/usr/local/lib` are therefore available only with the `integration` build tag.

To benchmark the account checks in `doctor`, run the following in a disposable
root environment. The benchmark uses temporary registry and grant files and
simulates account lookups and the job queue. It excludes host and SSH probes.

```bash
go test -run '^$' -bench '^BenchmarkDoctorAccounts$' -benchmem -benchtime=500ms -count=5 ./internal/cli
```

**Release/install scripts**, if you touch `scripts/`:

```bash
for script in scripts/*.sh; do
  bash -n "$script" || exit
done
sh -n scripts/install.sh
python3 -B -m unittest -v scripts/mirror_receiver_test.py
shellcheck -S warning scripts/*.sh
```

If a workflow changes, run `actionlint` too. Release changes must also exercise invalid version/tag rejection and static `linux/amd64` plus `linux/arm64` builds.

For changes that touch account creation, revoke, sudoers, systemd timers, or `at`, also test in a disposable VM/container. Do not test destructive paths on a machine with real users unless you fully understand the impact.

## Design Rules

- Keep the tool dependency-light and portable across Debian/Ubuntu, RHEL-compatible systems, Alpine (musl/BusyBox), and Arch where practical. It depends only on the Go stdlib plus `golang.org/x/sys`, `golang.org/x/crypto`, and `golang.org/x/term`.
- Validate all user-controlled values before using them in paths, shell commands, systemd units, sudoers, or registry records. In Go, never build a shell command string — use `os/exec` with an argv slice.
- Prefer root-owned temporary files plus atomic rename for managed root files; set owner/mode on the file descriptor and never follow a symlink at the target.
- Do not silently overwrite an existing installed command if doing so could break another registered user's auto-revoke task.
- Keep non-interactive automation explicit: dangerous actions need `--yes` plus a specific confirmation value when relevant.
- Update both languages of every affected user document when user-facing behavior changes.
- Add or update tests for validation, parsing, quoting, and safety boundary changes.

Keep compatibility and recovery decisions in their existing owners: registry
cross-field validation belongs in `Record.lifecycleState`, live-account
classification in `classifyRegisteredAccount`, and at cancellation in the
owner/body-checked scheduler path. Do not add another ID-only cancellation API or
another independent interpretation of the same lifecycle flags.

The supported compatibility matrix includes v2–v5 registry input, v1 task
namespaces, systemd and at scheduling, and native atd enablement on systemd,
OpenRC and SysV hosts. Removing a legacy branch requires an explicit supported
upgrade floor and a tested migration that leaves no old account, grant or task
without recovery. Consolidate equal contracts and shared test vectors first;
do not remove backend or identity checks merely to shorten the code.

Explicit-name creation and legacy identity migration can hold the global
lifecycle lock during the cron/at drain. Other revocations queue behind that
operation; the 65-second drain is not an upper bound on total lock time. A future
concurrency change must persist a disabled intermediate identity, retain the
same-name barrier, and revalidate generation, uninstall state and scheduler
ownership after reacquiring the lock. The existing generated-name fast path and
asynchronous quarantine are the preferred ways to avoid that wait.

Release and offline reconstruction use the exact patched Go version declared in
`go.mod`. Update both pins and their operator instructions together; ordinary CI
uses the latest patch within the supported Go series and cannot substitute for
checking the release pin. Test semantic boundaries with real signals and sshd
where available, in addition to checking the release scripts' structure.

## Pull Request Checklist

- [ ] `build`, `vet` (with `-printf.funcs`), `gofmt`, and `test -race` pass; integration tests pass or are unaffected. (`scripts/` changes: syntax checks, mirror receiver tests, and ShellCheck pass.)
- [ ] README, affected user-guide pair, and CHANGELOG updated when behavior changes.
- [ ] Security-sensitive behavior was tested in a disposable environment or clearly explained.
