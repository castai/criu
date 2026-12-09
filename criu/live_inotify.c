/*
 * Live-migration: inotify watches on ghost files.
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
