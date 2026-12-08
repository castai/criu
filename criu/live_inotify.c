/*
 * Ghost names are unlinked during restore. Watches on nameless inodes
 * therefore have to be attached by the restorer after the
 * CR_STATE_RESTORE_SIGCHLD barrier, once the parent finishes that cleanup.
 */
struct live_ghost_watch {
	struct list_head list;
	uint32_t inotify_id;
	uint32_t wd;
	uint32_t mask;
	struct file_remap *remap;
	int target_fd;
	bool deferred;
};

static LIST_HEAD(live_ghost_watches);

static int live_fsnotify_collect_ghost_watches(const InotifyFileEntry *ife)
{
	unsigned int i;

	for (i = 0; i < ife->n_wd; i++) {
		const InotifyWdEntry *iwe = ife->wd[i];
		struct live_ghost_watch *watch;

		/* Actual ghost-backed watches are selected once remaps resolve. */
		watch = xzalloc(sizeof(*watch));
		if (!watch)
			return -1;
		watch->inotify_id = ife->id;
		watch->wd = iwe->wd;
		watch->mask = iwe->mask;
		watch->target_fd = -1;
		list_add_tail(&watch->list, &live_ghost_watches);
	}
	return 0;
}

static int live_fsnotify_defer_ghost_watch(uint32_t inotify_id, const InotifyWdEntry *iwe,
					   struct file_remap *remap)
{
	struct live_ghost_watch *watch;

	if (!kdat.has_inotify_setnextwd) {
		pr_err("Cannot preserve ghost-watch wd %d without INOTIFY_IOC_SETNEXTWD\n", iwe->wd);
		return -1;
	}

	list_for_each_entry(watch, &live_ghost_watches, list) {
		if (watch->inotify_id != inotify_id || watch->wd != iwe->wd)
			continue;
		watch->remap = remap;
		watch->deferred = true;
		return 0;
	}

	pr_err("No deferred metadata for inotify %#x wd %#x\n", inotify_id, iwe->wd);
	return -1;
}

int live_fsnotify_collect_restorer_args(struct file_desc *d, int inotify_fd,
					struct task_restore_args *ta)
{
	struct fsnotify_file_info *info = container_of(d, struct fsnotify_file_info, d);
	struct live_ghost_watch *watch;

	list_for_each_entry(watch, &live_ghost_watches, list) {
		struct live_inotify_watch_args *args;

		if (watch->inotify_id != info->ife->id || !watch->deferred)
			continue;
		if (watch->target_fd < 0) {
			struct fdinfo_list_entry *fle;

			list_for_each_entry(fle, &rsti(current)->fds, ps_list) {
				struct reg_file_info *rfi;
				struct stat st;

				if (fle->desc->ops->type != FD_TYPES__REG)
					continue;
				rfi = container_of(fle->desc, struct reg_file_info, d);
				if (rfi->remap != watch->remap || fstat(fle->fe->fd, &st))
					continue;
				watch->target_fd = fle->fe->fd;
				break;
			}
			if (watch->target_fd < 0) {
				pr_err("No restored ghost-file fd for inotify watch %d\n", watch->wd);
				return -1;
			}
		}

		if (!ta->ghost_watches)
			ta->ghost_watches = (struct live_inotify_watch_args *)rst_mem_align_cpos(RM_PRIVATE);
		args = rst_mem_alloc(sizeof(*args), RM_PRIVATE);
		if (!args)
			return -1;
		args->inotify_fd = inotify_fd;
		args->target_fd = watch->target_fd;
		args->wd = watch->wd;
		args->mask = watch->mask & IN_ALL_EVENTS;
		ta->ghost_watches_n++;
	}
	return 0;
}
