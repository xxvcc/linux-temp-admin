package cli

import (
	"errors"
	"flag"
	"fmt"
	"sort"

	"github.com/xxvcc/linux-temp-admin/internal/fsutil"
	"github.com/xxvcc/linux-temp-admin/internal/registry"
)

func (a *App) cleanupExpired(args []string) int {
	if !a.requireRoot() {
		return 1
	}
	fs := flag.NewFlagSet("cleanup-expired", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	var compact bool
	fs.BoolVar(&compact, "compact", false, "")
	uniqueFlags(fs)
	if !a.parseFlags(fs, args) {
		return 1
	}
	a.warnf("%s", a.P.M("此命令不删除用户；账号请用 linux-temp-admin revoke，状态请用 linux-temp-admin status。",
		"This never deletes a user: linux-temp-admin revoke deletes accounts; linux-temp-admin status shows them."))
	// The account list is status's job — this used to print its own poorer copy of
	// it. Show it here too, but through the one renderer, so the two can never
	// drift apart.
	recs, err := a.Registry.List()
	if err != nil {
		a.warnf("%s: %v", a.P.M("读取注册表失败", "reading registry failed"), err)
		return 1
	}
	if len(recs) > 0 {
		a.printf("%s", a.usersView(recs, false))
	}
	if compact {
		return a.compact()
	}
	return 0
}

// Cleanup must re-read the registry and passwd at each decision. Only doctor
// reuses observations, and only within a single read-only report.
func (a *App) lookupRegisteredAccount(name string) accountObservation {
	if a.Registry == nil {
		return accountObservation{err: fmt.Errorf("no registry available to verify %s", name)}
	}
	rec, found, err := a.Registry.Lookup(name)
	if err != nil || !found {
		return accountObservation{err: err}
	}
	return a.observeAccount(rec)
}

func (a *App) accountIsOursAndLive(name string) (bool, error) {
	return a.lookupRegisteredAccount(name).keepGrants()
}

func (a *App) accountNeedsAutoRevoke(name string) (bool, error) {
	return a.lookupRegisteredAccount(name).keepTask()
}

// completedAccountIdentity returns whether name currently resolves to the
// completed v2 identity recorded by this tool, and whether a local account with
// that name exists at all. The UID and marker are checked on the same passwd
// snapshot; splitting them across two lookups would let a concurrent name reuse
// splice facts from two different accounts into one apparent identity.
func (a *App) completedAccountIdentity(name string) (ours, live bool, err error) {
	if a.Registry == nil {
		return false, false, fmt.Errorf("no registry available to verify %s", name)
	}
	rec, found, err := a.Registry.Lookup(name)
	if err != nil {
		return false, false, err
	}
	pw, exists, err := a.lookupUser(name)
	if err != nil {
		return false, false, err
	}
	if !exists {
		return false, false, nil
	}
	if !found {
		return false, true, nil
	}
	state := classifyRegisteredAccount(rec, pw, true, nil)
	return state.completedIdentity(), true, nil
}

// orphanArtifact is a leftover the tool wrote for a name with no registry row —
// a sudo grant, an sshd exception, or an auto-delete unit whose account is gone.
type orphanArtifact struct {
	name  string
	kinds []string
}

// orphanArtifacts returns the leftovers `c`/compact would sweep that the registry
// table cannot show: managed grants/exceptions/units whose account is not a live
// account of ours AND whose name has no registry row (rows are already in the
// table, marked 缺失). It is the same union of sweeps compact() acts on and doctor
// reports, so the three views agree.
func (a *App) orphanArtifacts(recs []registry.Record) ([]orphanArtifact, error) {
	inRegistry := make(map[string]bool, len(recs))
	for _, r := range recs {
		inRegistry[r.User] = true
	}
	kinds := map[string][]string{}
	var scanErrs []error
	addKind := func(users []string, label string) {
		for _, u := range users {
			if !inRegistry[u] {
				kinds[u] = append(kinds[u], label)
			}
		}
	}
	if a.Sudoers != nil {
		if o, err := a.Sudoers.Orphans(a.accountIsOursAndLive); err != nil {
			scanErrs = append(scanErrs, fmt.Errorf("sudoers: %w", err))
		} else {
			addKind(o, a.P.M("sudo 授权", "sudo grant"))
		}
	}
	if a.SSHD != nil {
		if o, err := a.SSHD.Orphans(a.accountIsOursAndLive); err != nil {
			scanErrs = append(scanErrs, fmt.Errorf("sshd: %w", err))
		} else {
			addKind(o, a.P.M("sshd 例外", "sshd exception"))
		}
	}
	if a.Scheduler != nil {
		if o, err := a.Scheduler.Orphans(a.accountNeedsAutoRevoke); err != nil {
			scanErrs = append(scanErrs, fmt.Errorf("scheduler: %w", err))
		} else {
			addKind(o, a.P.M("自动删除任务", "auto-delete task"))
		}
	}
	names := make([]string, 0, len(kinds))
	for n := range kinds {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]orphanArtifact, 0, len(names))
	for _, n := range names {
		out = append(out, orphanArtifact{name: n, kinds: kinds[n]})
	}
	return out, errors.Join(scanErrs...)
}

// compact is the sweep itself, with none of the framing the cleanup-expired
// subcommand wraps it in. It is split out for the manage screen, which has just
// drawn the table and is where revoke already lives: re-printing the list under a
// banner that sends the reader off to `revoke` and `status` would repeat what is
// already on screen and point away from where they are.
//
// The subcommand's root gate does NOT come with it. Every caller has to keep its
// own — this function sweeps.
func (a *App) compact() int {
	return a.withLifecycleLock(a.compactLocked)
}

func (a *App) compactLocked() int {
	// Check under the lifecycle lock before touching any name-scoped grants.
	// A missing registry can otherwise make an entire live fleet look orphaned.
	records, err := a.Registry.List()
	if err != nil {
		a.errorf("%s: %v", a.P.M("无法读取注册表，停止清扫", "cannot read registry; stopping cleanup"), err)
		a.audit("registry.compact", "", "fail", "registry unavailable before sweep", nil)
		return 1
	}
	// Always attempt both sweeps. An unconfirmed removal only pins that
	// account's task, but any incomplete sweep preserves the entire registry.
	grants := a.sweepOrphanedGrants()
	recorded, tasksComplete := a.sweepOrphanedTasks(records, grants)
	if grants.scanFailed || len(grants.unconfirmed) != 0 || !tasksComplete {
		a.warnf("%s", a.P.M("孤儿扫描或清理未完整成功；为保留恢复线索，本次不压缩注册表。",
			"orphan scanning or cleanup did not complete; the registry was not compacted so recovery evidence is retained."))
		return 1
	}

	removed, err := a.Registry.Compact(func(rec registry.Record) (bool, error) {
		return a.keepRecordOnCompact(rec, recorded[rec.User] != "", grants.retained[rec.User])
	})
	if err != nil {
		a.warnf("%v", err)
		return 1
	}
	a.info(fmt.Sprintf(a.P.M("已压实注册表：移除 %d 条指向已不存在用户的记录。",
		"Compacted the registry: removed %d entries for users that no longer exist."), removed))
	if removed > 0 {
		a.audit("registry.compact", "", "ok", fmt.Sprintf("removed %d stale rows", removed), nil)
	}
	return 0
}

// A failed inventory leaves every account's grants uncertain. An individual
// removal or reload failure leaves only that name's grants uncertain.
type compactGrantSweep struct {
	scanFailed  bool
	unconfirmed map[string]bool
	retained    map[string]bool
}

func (a *App) sweepOrphanedGrants() compactGrantSweep {
	grants := compactGrantSweep{unconfirmed: make(map[string]bool), retained: make(map[string]bool)}
	// An external deletion can change the answer between sweeps. Remember
	// which grants we left in place so a later absence cannot discard the
	// corresponding task or registry row before a fresh grant sweep.
	keepGrant := func(name string) (bool, error) {
		keep, err := a.accountIsOursAndLive(name)
		if keep {
			grants.retained[name] = true
		}
		return keep, err
	}
	collect := func(orphans []string, err error) []string {
		if err != nil {
			a.warnf("%v", err)
			grants.scanFailed = true
		}
		return orphans
	}

	if a.SSHD != nil {
		orphans := collect(a.SSHD.Orphans(keepGrant))
		for _, u := range orphans {
			if err := a.SSHD.Remove(u); err != nil {
				// The file may already be gone while a reload remains unconfirmed.
				a.warnf("%s: %v", a.P.M("清理孤儿 sshd 例外时", "while cleaning up the orphaned sshd exception"), err)
				grants.unconfirmed[u] = true
				continue
			}
			a.info(a.P.M("已移除孤儿 sshd 例外："+a.SSHD.FilePath(u),
				"removed an orphaned sshd exception: "+a.SSHD.FilePath(u)))
			a.audit("sshd.cleanup", u, "ok", "orphaned sshd exception removed", nil)
		}
	}
	if a.Sudoers != nil {
		orphans := collect(a.Sudoers.Orphans(keepGrant))
		for _, u := range orphans {
			if err := a.Sudoers.Remove(u); err != nil {
				a.errorf("%s: %v", a.P.M("无法确认孤儿 sudo 授权已持久删除，请在复用用户名之前核实",
					"could not confirm durable removal of an orphaned sudo grant; verify before reusing the name"), err)
				grants.unconfirmed[u] = true
				continue
			}
			a.info(a.P.M("已移除孤儿 sudo 授权："+a.Sudoers.FilePath(u),
				"removed an orphaned sudo grant: "+a.Sudoers.FilePath(u)))
			a.audit("grant.cleanup", u, "ok", "orphaned sudo drop-in removed", nil)
		}
	}
	return grants
}

// Return the recorded tasks still outstanding and whether the sweep succeeded.
// Inventory alone cannot see a recorded timer when its backend is unavailable.
func (a *App) sweepOrphanedTasks(records []registry.Record, grants compactGrantSweep) (map[string]string, bool) {
	recorded := make(map[string]string)
	var names []string
	for _, rec := range records {
		if rec.AutoUnit != "" {
			recorded[rec.User] = rec.AutoUnit
			names = append(names, rec.User)
		}
	}
	if a.Scheduler == nil {
		// Leave every recorded task for the final account check. Only an
		// absent account needs proof of cancellation before pruning.
		return recorded, true
	}

	orphans, err := a.Scheduler.Orphans(a.accountNeedsAutoRevoke, names...)
	complete := err == nil
	if err != nil {
		a.warnf("%v", err)
	}
	for _, u := range orphans {
		if grants.scanFailed || grants.unconfirmed[u] || grants.retained[u] {
			// This task may be the only way to strip an outstanding grant.
			a.warnf("%s%s", a.P.M(
				"保留自动删除任务，因为本次未能确认该账号的授权已清除：",
				"keeping the auto-delete task because this run could not confirm the account's grants were removed: "), u)
			complete = false
			continue
		}
		// A previous unlink may have succeeded without syncing its parent.
		// Such a grant is invisible to today's directory enumeration.
		if a.Sudoers != nil {
			if err := fsutil.SyncParentIfAbsent(a.Sudoers.FilePath(u)); err != nil {
				a.warnf("%s: %v", a.P.M("无法确认 sudo 授权已删除，保留自动删除任务", "cannot confirm sudo grant removal, keeping auto-delete task"), err)
				complete = false
				continue
			}
		}
		if err := a.Scheduler.Cancel(u, recorded[u]); err != nil {
			a.warnf("%s: %v", a.P.M("无法移除孤儿自动删除任务", "could not remove orphaned auto-delete task"), err)
			complete = false
			continue
		}
		delete(recorded, u)
		a.info(a.P.M("已移除孤儿自动删除任务："+u, "removed an orphaned auto-delete task: "+u))
		a.audit("schedule.cleanup", u, "ok", "orphaned auto-revoke unit removed", nil)
	}
	return recorded, complete
}

// Store.Compact holds the registry lock here. Recheck the account databases
// without re-entering Store or reusing earlier account observations.
func (a *App) keepRecordOnCompact(rec registry.Record, taskUnverified, grantRetained bool) (bool, error) {
	_, exists, err := a.lookupUser(rec.User)
	if err != nil || exists {
		return exists, err
	}
	if grantRetained {
		return false, fmt.Errorf(a.P.M("已保留账号 %s 的授权，但随后找不到该账号。请重新运行清理",
			"account %s disappeared after its grant was retained. Run cleanup again"), rec.User)
	}
	// The scheduler may be missing, or a live account may have disappeared
	// between the orphan pass and this final lookup.
	if taskUnverified {
		return false, fmt.Errorf("unverified recorded auto-revoke task for %s", rec.User)
	}
	if a.Users == nil {
		return false, fmt.Errorf("verify absent account database for %s: user manager is unavailable", rec.User)
	}
	if err := a.Users.VerifyAccountDatabaseAfterExternalDeletion(rec.User, rec.UID, rec.UID, rec.SequentialID); err != nil {
		return false, fmt.Errorf("verify absent account database for %s: %w", rec.User, err)
	}
	return false, nil
}
