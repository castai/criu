/* Rearm ghost-backed inotify watches after the last ghost-name unlink. */
#ifndef INOTIFY_IOC_SETNEXTWD
#define INOTIFY_IOC_SETNEXTWD _IOW('I', 0, __s32)
#endif

static void live_trace_ghost_watch(const struct live_inotify_watch_args *watch)
{
	char path[48] = "/proc/self/fdinfo/";
	char state[1024], digits[12];
	int fd = watch->inotify_fd;
	int pos = 18, n = 0, trace_fd, ret;

	do {
		digits[n++] = '0' + fd % 10;
		fd /= 10;
	} while (fd);
	while (n)
		path[pos++] = digits[--n];
	path[pos] = '\0';

	trace_fd = sys_open(path, O_RDONLY, 0);
	if (trace_fd < 0) {
		pr_err("ghost trace: cannot open %s: %d\n", path, trace_fd);
		return;
	}
	ret = sys_read(trace_fd, state, sizeof(state) - 1);
	sys_close(trace_fd);
	if (ret < 0)
		return;
	state[ret] = '\0';
	pr_err("ghost rearm: wd=%u inotify_fd=%d target_fd=%d mask=%#x; fdinfo:\n%s",
	       watch->wd, watch->inotify_fd, watch->target_fd, watch->mask, state);
}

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

	live_trace_ghost_watch(watch);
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
