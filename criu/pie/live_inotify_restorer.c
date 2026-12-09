/*
 * Live-migration: re-arm inotify watches on ghost files once the parent
 * has unlinked every ghost name (see criu/live_inotify.c). Included into
 * restorer.c.
 */
#ifndef INOTIFY_IOC_SETNEXTWD
#define INOTIFY_IOC_SETNEXTWD _IOW('I', 0, __s32)
#endif

static int live_rearm_ghost_watch(const struct live_inotify_watch_args *watch)
{
	char path[32] = "/proc/self/fd/";
	char digits[12];
	int fd = watch->target_fd;
	int pos = 14, n = 0;
	long ret;

	do {
		digits[n++] = '0' + fd % 10;
		fd /= 10;
	} while (fd);
	while (n)
		path[pos++] = digits[--n];
	path[pos] = '\0';

	/*
	 * A watch that survived the unlinks is returned as is; a dropped one
	 * is added again with its original wd.
	 */
	ret = sys_ioctl(watch->inotify_fd, INOTIFY_IOC_SETNEXTWD, watch->wd);
	if (ret) {
		pr_err("Can't set next inotify wd %d on fd %d: %ld\n", watch->wd, watch->inotify_fd, ret);
		return -1;
	}
	ret = sys_inotify_add_watch(watch->inotify_fd, path, watch->mask);
	if (ret != watch->wd) {
		pr_err("Can't re-arm ghost watch wd %d on fd %d via %s: %ld\n", watch->wd, watch->inotify_fd,
		       path, ret);
		return -1;
	}
	return 0;
}

static int live_restore_ghost_inotify_watches(const struct task_restore_args *args)
{
	unsigned int i;

	for (i = 0; i < args->ghost_watches_n; i++) {
		if (live_rearm_ghost_watch(&args->ghost_watches[i]))
			return -1;
		/*
		 * The ghost unlink can land after the first drain, leaving an
		 * IN_IGNORED for the wd just re-armed. No task runs its own
		 * code yet, so every queued event is ours.
		 */
		if (cleanup_inotify_events(args->ghost_watches[i].inotify_fd))
			return -1;
	}
	return 0;
}
