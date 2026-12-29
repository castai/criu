/*
 * Live-migration: inotify restore differs from upstream in three ways.
 *
 * 1. CRIU creates each restored inotify instance under the dumped euid of its task.
 *    The kernel then charges the instance and its watches to the same user as before the dump.
 *    See the comment above live_inotify_save_dumped_euid().
 *
 * 2. With --live-inotify-raise-limits, CRIU raises fs.inotify.max_user_watches when a watch fails with ENOSPC,
 *    and fs.inotify.max_user_instances when an instance fails with EMFILE.
 *    See the comment above live_inotify_raise_limit().
 *
 * 3. CRIU arms inotify watches on ghost files again after ghost cleanup.
 *
 * A watch whose target was dumped as a ghost file (an unlinked or
 * O_TMPFILE inode that is still open) is armed on the re-created ghost
 * name, like upstream does. The last opener of the ghost unlinks that
 * name in open_path(), and the unlink can run fsnotify_inoderemove() on
 * the inode, which drops the watch: the restored task keeps writing to
 * a file whose watch no longer fires.
 *
 * So each such watch is recorded here, and the restorer arms it again
 * after the CR_STATE_RESTORE_SIGCHLD barrier, when every task has opened
 * its files and every ghost name is gone, through /proc/self/fd/N of
 * the task's own fd of the ghost file. Re-adding is idempotent:
 * inotify_add_watch() on an inode that still has the watch returns the
 * same wd. The IN_ATTRIB / IN_IGNORED events of the unlinks were queued
 * before cleanup_current_inotify_events() drained the queue.
 *
 * The re-arm needs an fd of the ghost file in the task that owns the
 * inotify fd. A task that watches a ghost file another task holds keeps
 * the upstream behavior: the watch armed by path, which the unlink may
 * drop. That is reported, not failed: before this, such a dump did not
 * pass at all.
 *
 * This file is included directly into fsnotify.c.
 */

#include <sys/prctl.h>

struct live_ghost_watch {
	struct list_head list;
	u32 inotify_id;
	u32 wd;
	u32 mask;
	struct file_remap *remap;
};

static LIST_HEAD(live_ghost_watches);

static int live_fsnotify_record_ghost_watch(u32 inotify_id, const InotifyWdEntry *iwe, struct file_remap *remap)
{
	struct live_ghost_watch *watch;

	if (!kdat.has_inotify_setnextwd) {
		pr_warn("No INOTIFY_IOC_SETNEXTWD: ghost watch wd %#x is not re-armed after ghost cleanup\n",
			iwe->wd);
		return 0;
	}

	watch = xzalloc(sizeof(*watch));
	if (!watch)
		return -1;
	watch->inotify_id = inotify_id;
	watch->wd = iwe->wd;
	watch->mask = iwe->mask & IN_ALL_EVENTS;
	watch->remap = remap;
	list_add_tail(&watch->list, &live_ghost_watches);
	return 0;
}

/* The task's own fd of the ghost file behind remap, or -1. */
static int live_ghost_target_fd(struct file_remap *remap)
{
	struct fdinfo_list_entry *fle;

	list_for_each_entry(fle, &rsti(current)->fds, ps_list) {
		struct reg_file_info *rfi;

		if (fle->desc->ops->type != FD_TYPES__REG)
			continue;
		rfi = container_of(fle->desc, struct reg_file_info, d);
		if (rfi->remap == remap)
			return fle->fe->fd;
	}
	return -1;
}

static struct fsnotify_file_info *live_inotify_master(u32 inotify_id, int *fd)
{
	struct fdinfo_list_entry *fle;

	list_for_each_entry(fle, &rsti(current)->fds, ps_list) {
		struct fsnotify_file_info *info;

		if (fle->desc->ops->type != FD_TYPES__INOTIFY || fle != file_master(fle->desc))
			continue;
		info = container_of(fle->desc, struct fsnotify_file_info, d);
		if (info->ife->id == inotify_id) {
			*fd = fle->fe->fd;
			return info;
		}
	}
	return NULL;
}

/*
 * Hand the recorded ghost watches to the restorer. Runs after
 * collect_inotify_fds() has allocated its whole array: both arrays come
 * from RM_PRIVATE and must each stay contiguous.
 */
int live_fsnotify_collect_restorer_args(struct task_restore_args *ta)
{
	struct live_ghost_watch *watch;

	ta->ghost_watches = (struct live_inotify_watch_args *)rst_mem_align_cpos(RM_PRIVATE);
	ta->ghost_watches_n = 0;

	list_for_each_entry(watch, &live_ghost_watches, list) {
		struct live_inotify_watch_args *args;
		int inotify_fd, target_fd;

		if (!live_inotify_master(watch->inotify_id, &inotify_fd))
			continue;

		target_fd = live_ghost_target_fd(watch->remap);
		if (target_fd < 0) {
			pr_warn("Ghost watch wd %#x of inotify %#x: the task has no fd of %s, "
				"the watch may be lost after ghost cleanup\n",
				watch->wd, watch->inotify_id, watch->remap->rpath);
			continue;
		}

		args = rst_mem_alloc(sizeof(*args), RM_PRIVATE);
		if (!args)
			return -1;
		args->inotify_fd = inotify_fd;
		args->target_fd = target_fd;
		args->wd = watch->wd;
		args->mask = watch->mask;
		ta->ghost_watches_n++;
		pr_debug("Re-arm ghost watch wd %#x on fd %d via fd %d after ghost cleanup\n",
			 watch->wd, inotify_fd, target_fd);
	}
	return 0;
}

/*
 * Live-migration: CRIU charges restored inotify instances to the dumped euid.
 * Documentation/under-the-hood/fsnotify_live.md describes the scheme and its limits.
 *
 * The kernel charges an instance and its watches to the euid that calls inotify_init1().
 * So only the instance creation needs the dumped euid, and the watches stay with CRIU's creds.
 * The calling thread switches its euid around inotify_init1(), like restore_fown() in files.c.
 *
 * The switch resets the dumpable flag of the mm until the task sets it again.
 * In that window, an open of /proc/<pid>/ files of the task needs CAP_SYS_PTRACE in the initial user namespace.
 * Without a restored user namespace, the other restored tasks are still real root and have it. In one, they do not.
 * So CRIU does not switch in a restored user namespace.
 * There the kernel charges the owner of the namespace in the parent anyway, whatever the euid inside.
 */

void live_inotify_save_dumped_euid(CoreEntry *core)
{
	/* Old images keep the creds in a separate image: no dumped euid then */
	if (core->thread_core && core->thread_core->creds) {
		rsti(current)->has_inotify_euid = true;
		rsti(current)->inotify_euid = core->thread_core->creds->euid;
	}
}

/* Set after a failed switch: the task then creates its other instances under CRIU's euid. */
static bool live_inotify_switch_failed;

/* The euid that the kernel charges for an inotify instance this task creates. */
static uid_t live_inotify_euid(void)
{
	if (rsti(current)->has_inotify_euid && !(root_ns_mask & CLONE_NEWUSER) && !live_inotify_switch_failed)
		return rsti(current)->inotify_euid;
	return geteuid();
}

/* Marks an euid in the error lines that is CRIU's own, not the dumped one. */
static const char *live_inotify_euid_note(void)
{
	if (!rsti(current)->has_inotify_euid)
		return " (not dumped, CRIU's euid)";
	if (root_ns_mask & CLONE_NEWUSER)
		return " (user namespace, CRIU's euid)";
	if (live_inotify_switch_failed)
		return " (switch failed, CRIU's euid)";
	return "";
}

/*
 * Sets the euid of the calling thread only, with the raw syscall.
 * glibc setresuid() sets it in every thread of the process, and the root task also runs the async daemon threads.
 */
static int live_inotify_setresuid(uid_t euid)
{
#ifdef __NR_setresuid32
	return syscall(__NR_setresuid32, -1, euid, -1);
#else
	return syscall(__NR_setresuid, -1, euid, -1);
#endif
}

/*
 * One inotify_init1() under the dumped euid of the task, see the comment above live_inotify_save_dumped_euid().
 * Returns -1 with the errno of the failed call.
 */
static int live_inotify_try_init1(InotifyFileEntry *ife)
{
	uid_t euid = live_inotify_euid(), own = geteuid();
	bool switched = false;
	int fd, err, dumpable = -1;

	if (euid != own) {
		dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
		if (fault_injected(FI_LIVE_INOTIFY_NO_SETUID))
			errno = EPERM;
		else if (dumpable >= 0 && !live_inotify_setresuid(euid))
			switched = true;
		if (!switched) {
			pr_pwarn("Can't switch to euid %u for inotify %#08x, "
				 "CRIU creates the remaining inotify instances of this task under its euid %u",
				 euid, ife->id, own);
			live_inotify_switch_failed = true;
			euid = own;
		}
	}

	fd = inotify_init1(ife->flags);
	err = errno;

	/* Back to CRIU's euid, then set the dumpable flag again: the euid change reset it */
	if (switched && (live_inotify_setresuid(own) || prctl(PR_SET_DUMPABLE, dumpable, 0, 0, 0))) {
		pr_perror("Can't restore euid %u and the dumpable flag after inotify %#08x", own, ife->id);
		if (fd >= 0)
			close(fd);
		return -1;
	}

	if (fd < 0) {
		errno = err;
		return -1;
	}
	if (switched)
		pr_info("Created inotify %#08x under euid %u\n", ife->id, euid);
	return fd;
}

/*
 * Live-migration: --live-inotify-raise-limits.
 * A watch fails with ENOSPC when a counter of the instance's user reaches fs.inotify.max_user_watches.
 * inotify_init1() fails with EMFILE when a counter of the caller's user reaches fs.inotify.max_user_instances.
 * Both limits belong to the initial user namespace and apply to every user of the node.
 * The kernel does not show how much of a counter is in use, so CRIU reacts to the error, not to a computed need:
 * it raises the limit by one step through its own /proc and retries the call.
 * CRIU writes only a higher value than it read. cri-proxy may write the same files before the restore.
 * A write of another writer between the read and the write can still be lost.
 */
#define LIVE_INOTIFY_RAISE_MIN 8

struct live_inotify_limit {
	const char *name;
	/* Relative to /proc */
	const char *path;
	long step;
	/* What the whole container restores. Counted when CRIU reads the images, before it forks the tasks. */
	unsigned long need;
	/* The raises of this task, at most live_inotify_max_raises() */
	unsigned long raises;
};

static struct live_inotify_limit live_inotify_max_watches = {
	.name = "fs.inotify.max_user_watches",
	.path = "sys/fs/inotify/max_user_watches",
	.step = 1L << 18,
};

/* The step is the one of cri-proxy. */
static struct live_inotify_limit live_inotify_max_instances = {
	.name = "fs.inotify.max_user_instances",
	.path = "sys/fs/inotify/max_user_instances",
	.step = 1L << 8,
};

/* Set after the fault injection faked its one ENOSPC */
static bool live_inotify_enospc_faked;

/*
 * Room for twice the need of the container, like cri-proxy, but at least LIVE_INOTIFY_RAISE_MIN raises:
 * other restores of the same user can use up the room of a raise before this task does.
 */
static unsigned long live_inotify_max_raises(const struct live_inotify_limit *l)
{
	unsigned long raises = DIV_ROUND_UP(2 * l->need, (unsigned long)l->step);

	return max(raises, (unsigned long)LIVE_INOTIFY_RAISE_MIN);
}

/* Returns 0 after a raise, -1 with errno unchanged when CRIU does not raise. Needs CRIU's own euid. */
static int live_inotify_raise_limit(struct live_inotify_limit *l)
{
	long limit, raised;
	char buf[32];
	int fd, saved = errno, ret = -1;
	ssize_t n;

	if (!opts.live_inotify_raise_limits)
		goto out;
	if (l->raises >= live_inotify_max_raises(l)) {
		pr_warn("Not raising %s again: %lu raises in this task\n", l->name, l->raises);
		goto out;
	}

	/* CRIU's own /proc: the restored mount namespace may have a read-only /proc/sys */
	fd = openat(get_service_fd(CR_PROC_FD_OFF), l->path, O_RDWR);
	if (fd < 0) {
		pr_pwarn("Can't open %s to raise it", l->name);
		goto out;
	}

	n = pread(fd, buf, sizeof(buf) - 1, 0);
	if (n <= 0) {
		pr_pwarn("Can't read %s", l->name);
		goto close;
	}
	buf[n] = '\0';
	limit = strtol(buf, NULL, 10);
	if (limit <= 0 || limit >= INT_MAX) {
		pr_warn("Not raising %s %ld\n", l->name, limit);
		goto close;
	}

	/* The sysctl accepts at most INT_MAX */
	raised = min(limit + l->step, (long)INT_MAX);
	n = snprintf(buf, sizeof(buf), "%ld", raised);
	if (pwrite(fd, buf, n, 0) != n) {
		pr_pwarn("Can't raise %s from %ld to %ld", l->name, limit, raised);
		goto close;
	}

	l->raises++;
	pr_warn("Raised %s from %ld to %ld after %s (raise %lu of %lu in this task)\n", l->name, limit, raised,
		saved == EMFILE ? "EMFILE" : "ENOSPC", l->raises, live_inotify_max_raises(l));
	ret = 0;
close:
	close(fd);
out:
	errno = saved;
	return ret;
}

/* Creates a restored instance, raises the instance limit on EMFILE. */
static int live_inotify_init1(InotifyFileEntry *ife)
{
	int fd;

	do {
		fd = live_inotify_try_init1(ife);
	} while (fd < 0 && errno == EMFILE && !live_inotify_raise_limit(&live_inotify_max_instances));

	if (fd < 0)
		pr_perror("Can't create inotify fd for id %#08x (flags %#x, euid %u%s)", ife->id, ife->flags,
			  live_inotify_euid(), live_inotify_euid_note());
	return fd;
}

/*
 * inotify_add_watch() that raises the watch limit on ENOSPC, see live_inotify_raise_limit().
 * The kernel allocates the wd before it checks the limit, so a failed call uses up the wd set by the caller.
 * Set want_wd again before each retry.
 */
static int live_inotify_add_watch(int fd, const char *path, uint32_t mask, int want_wd)
{
	int wd;

	while (1) {
		if (fault_injected(FI_LIVE_INOTIFY_ENOSPC) && !live_inotify_enospc_faked) {
			live_inotify_enospc_faked = true;
			errno = ENOSPC;
			wd = -1;
		} else {
			wd = inotify_add_watch(fd, path, mask);
		}
		if (wd >= 0 || errno != ENOSPC || live_inotify_raise_limit(&live_inotify_max_watches))
			return wd;
		if (kdat.has_inotify_setnextwd && ioctl(fd, INOTIFY_IOC_SETNEXTWD, want_wd)) {
			pr_perror("Can't set next inotify wd to %#x again after ENOSPC", want_wd);
			return -1;
		}
	}
}
