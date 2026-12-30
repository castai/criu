/*
 * Live-migration: inotify restore differs from upstream in three ways.
 *
 * Documentation/under-the-hood/fsnotify_live.md describes 1 and 2.
 *
 * 1. CRIU creates an inotify instance under the dumped euid of its task, except as live_inotify_euid() says.
 *    Upstream creates all of them as root, so the watches of all restored tasks fill root's limit on the node.
 *
 * 2. With --live-inotify-raise-limits, CRIU raises an inotify limit of the node when it is full.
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

void live_inotify_save_dumped_euid(CoreEntry *core)
{
	/* Old images keep the creds in a separate image: no dumped euid then */
	if (core->thread_core && core->thread_core->creds) {
		rsti(current)->has_inotify_euid = true;
		rsti(current)->inotify_euid = core->thread_core->creds->euid;
	}
}

/* After one failed switch, the task does not try again: one warning per task, not one per instance. */
static bool live_inotify_switch_failed;

/*
 * The euid for inotify_init1(). The kernel charges the instance and all its watches to it.
 *
 * It is CRIU's own euid in a restored user namespace. A switch resets the dumpable flag of the task for a moment.
 * The other restored tasks then need CAP_SYS_PTRACE in the initial user namespace to open its /proc/<pid>/ files,
 * and inside a user namespace they do not have it.
 */
static uid_t live_inotify_euid(void)
{
	if (rsti(current)->has_inotify_euid && !(root_ns_mask & CLONE_NEWUSER) && !live_inotify_switch_failed)
		return rsti(current)->inotify_euid;
	return geteuid();
}

/* For the error lines: why live_inotify_euid() is CRIU's own euid. */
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

/* Returns -1 on failure. errno is EMFILE only when inotify_init1() failed with it. */
static int live_inotify_try_init1(InotifyFileEntry *ife)
{
	uid_t euid = live_inotify_euid(), own = geteuid();
	bool switched = false;
	int fd, err;

	if (euid != own) {
		if (fault_injected(FI_LIVE_INOTIFY_NO_SETUID))
			errno = EPERM;
		else if (!setresuid(-1, euid, -1))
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
	if (switched && (setresuid(-1, own, -1) || prctl(PR_SET_DUMPABLE, 1, 0, 0, 0))) {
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
 * --live-inotify-raise-limits. The kernel does not show how full the counter of a user is,
 * so CRIU cannot raise a limit in advance: it waits for the error, raises by one step and retries.
 * Two tasks can raise at the same time, and one raise is then lost. No lock: the next error raises again.
 */
#define LIVE_INOTIFY_RAISE_MIN 8

struct live_inotify_limit {
	const char *name;
	/* Relative to /proc */
	const char *path;
	long step;
	/* Of the whole container: CRIU counts it while it reads the images, before it forks the tasks */
	unsigned long need;
	/* Of this task only */
	unsigned long raises;
};

static struct live_inotify_limit live_inotify_max_watches = {
	.name = "fs.inotify.max_user_watches",
	.path = "sys/fs/inotify/max_user_watches",
	/* A quarter of the highest kernel default */
	.step = 1L << 18,
};

static struct live_inotify_limit live_inotify_max_instances = {
	.name = "fs.inotify.max_user_instances",
	.path = "sys/fs/inotify/max_user_instances",
	/* Twice the kernel default */
	.step = 1L << 8,
};

/*
 * Room for twice the need of the container, but at least LIVE_INOTIFY_RAISE_MIN raises:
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

/* EMFILE can also mean that the task has no free fd. CRIU cannot open the sysctl then, and does not raise. */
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
 * The kernel allocates the wd before it checks the limit. So a failed call uses up the wd that the caller set
 * with INOTIFY_IOC_SETNEXTWD, and a retry must set it again.
 */
static int live_inotify_add_watch(int fd, const char *path, uint32_t mask, int want_wd)
{
	int wd;

	while (1) {
		wd = inotify_add_watch(fd, path, mask);
		if (wd >= 0 || errno != ENOSPC || live_inotify_raise_limit(&live_inotify_max_watches))
			return wd;
		if (kdat.has_inotify_setnextwd && ioctl(fd, INOTIFY_IOC_SETNEXTWD, want_wd)) {
			pr_perror("Can't set next inotify wd to %#x again after ENOSPC", want_wd);
			return -1;
		}
	}
}
