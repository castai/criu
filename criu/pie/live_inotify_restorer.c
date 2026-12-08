/* Rearm ghost-backed inotify watches after the last ghost-name unlink. */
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

	if (fd < 0)
		return -1;
	do {
		digits[n++] = '0' + fd % 10;
		fd /= 10;
	} while (fd);
	while (n)
		path[pos++] = digits[--n];
	path[pos] = '\0';

	ret = sys_ioctl(watch->inotify_fd, INOTIFY_IOC_SETNEXTWD, watch->wd);
	if (ret) {
		pr_err("Cannot set next ghost-watch wd %u: %ld\n", watch->wd, ret);
		return -1;
	}
	ret = sys_inotify_add_watch(watch->inotify_fd, path, watch->mask);
	if (ret != watch->wd) {
		pr_err("Cannot rearm ghost watch %u: %ld\n", watch->wd, ret);
		return -1;
	}
	return 0;
}

static int live_restore_ghost_inotify_watches(const struct task_restore_args *args)
{
	unsigned int i;

	for (i = 0; i < args->ghost_watches_n; i++)
		if (live_rearm_ghost_watch(&args->ghost_watches[i]))
			return -1;
	return 0;
}
