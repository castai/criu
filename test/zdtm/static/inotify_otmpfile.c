#include <unistd.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/inotify.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <poll.h>
#include <time.h>

#include "zdtmtst.h"

const char *test_doc = "Preserve inotify watches on nameless tmpfs inodes (O_TMPFILE, unlinked) and their content";
const char *test_author = "CAST AI";

#define TARGET_CONTENT	      "live-watch-payload"
#define EVENT_POLL_TIMEOUT_MS 5000

/*
 * Each watched file. The nameless ones (O_TMPFILE and unlinked) are dumped
 * as ghost files: on castai/criu before the fix, check_open_handle()
 * rejected their watches and the dump failed with
 * "Dump files (pid: N) failed with -1" at cr-dump.c:1551. After restore,
 * the ghost name is unlinked again, which must not drop the watch.
 *
 * The unlinked file is watched from a second inotify fd: the restorer
 * gets the inotify fds and the ghost watches as two arrays, and a second
 * inotify fd catches them overlapping.
 */
struct watched {
	const char *what;
	int fd;
	int inotify_fd;
	int wd;
};

static int watch_fd_path(struct watched *w, uint32_t mask)
{
	char path[64];

	snprintf(path, sizeof(path), "/proc/self/fd/%d", w->fd);
	w->wd = inotify_add_watch(w->inotify_fd, path, mask);
	if (w->wd < 0) {
		pr_perror("inotify_add_watch %s", w->what);
		return -1;
	}
	if (write(w->fd, TARGET_CONTENT, sizeof(TARGET_CONTENT)) != sizeof(TARGET_CONTENT)) {
		pr_perror("write %s", w->what);
		return -1;
	}
	return 0;
}

/* An fdinfo check does not block, unlike read() on a dropped watch. */
static int assert_watch_present(struct watched *w)
{
	char path[64], line[512];
	FILE *f;

	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", w->inotify_fd);
	f = fopen(path, "r");
	if (!f) {
		pr_perror("open %s", path);
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		int wd;

		if (sscanf(line, "inotify wd:%x", &wd) == 1 && wd == w->wd) {
			fclose(f);
			return 0;
		}
	}
	fclose(f);
	fail("%s: watch wd %d is absent from the restored inotify fd", w->what, w->wd);
	return -1;
}

static long long monotonic_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Read the next event without hanging the test after a bad restore. */
static int read_event(struct watched *w, struct inotify_event *event)
{
	struct pollfd pfd = { .fd = w->inotify_fd, .events = POLLIN };
	long long deadline = monotonic_ms() + EVENT_POLL_TIMEOUT_MS;

	for (;;) {
		long long left = deadline - monotonic_ms();
		int ret;

		if (left <= 0) {
			fail("%s: no inotify event after %d ms", w->what, EVENT_POLL_TIMEOUT_MS);
			return -1;
		}
		ret = poll(&pfd, 1, left);
		if (ret < 0 && errno == EINTR)
			continue;
		if (ret < 0) {
			pr_perror("poll");
			return -1;
		}
		if (!(pfd.revents & POLLIN))
			continue;
		ret = read(w->inotify_fd, event, sizeof(*event));
		if (ret == sizeof(*event))
			return 0;
		if (ret < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		pr_perror("%s: read inotify event (%d)", w->what, ret);
		return -1;
	}
}

static int check_restored(struct watched *w)
{
	char buf[sizeof(TARGET_CONTENT)];
	struct inotify_event event;

	if (pread(w->fd, buf, sizeof(buf), 0) != sizeof(buf) || memcmp(buf, TARGET_CONTENT, sizeof(buf))) {
		fail("%s: content was not preserved", w->what);
		return -1;
	}
	if (assert_watch_present(w))
		return -1;
	if (pwrite(w->fd, "X", 1, 0) != 1) {
		pr_perror("%s: write after restore", w->what);
		return -1;
	}
	/* The restored watch must still fire, not just be listed. */
	for (;;) {
		if (read_event(w, &event))
			return -1;
		if (event.wd != w->wd)
			continue; /* another watch of the same inotify fd */
		if (event.mask & IN_IGNORED) {
			fail("%s: restored watch was dropped", w->what);
			return -1;
		}
		if (event.mask & IN_MODIFY)
			return 0;
	}
}

int main(int argc, char *argv[])
{
	struct watched otmp = { .what = "O_TMPFILE" };
	struct watched named = { .what = "named file" };
	struct watched unlinked = { .what = "unlinked file" };
	int ino_a, ino_b;

	test_init(argc, argv);

	if (mkdir("/tmp", 0777) && errno != EEXIST) {
		pr_perror("Unable to create /tmp");
		return 1;
	}
	if (mount("zdtm-otmpfile", "/tmp", "tmpfs", 0, NULL)) {
		pr_perror("Unable to mount tmpfs on /tmp");
		return 1;
	}

	ino_a = inotify_init1(IN_NONBLOCK);
	ino_b = inotify_init1(IN_NONBLOCK);
	if (ino_a < 0 || ino_b < 0) {
		pr_perror("inotify_init1");
		return 1;
	}

	otmp.inotify_fd = ino_a;
	otmp.fd = open("/tmp", O_TMPFILE | O_RDWR, 0600);
	if (otmp.fd < 0) {
		pr_perror("open O_TMPFILE");
		return 1;
	}
	if (watch_fd_path(&otmp, IN_MODIFY | IN_ATTRIB))
		return 1;

	named.inotify_fd = ino_a;
	named.fd = open("/tmp/named", O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (named.fd < 0) {
		pr_perror("open named");
		return 1;
	}
	if (watch_fd_path(&named, IN_MODIFY))
		return 1;

	unlinked.inotify_fd = ino_b;
	unlinked.fd = open("/tmp/unlinked", O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (unlinked.fd < 0) {
		pr_perror("open unlinked");
		return 1;
	}
	if (watch_fd_path(&unlinked, IN_MODIFY) || unlink("/tmp/unlinked")) {
		pr_perror("unlink");
		return 1;
	}

	/* Drop the events of the setup above. */
	while (read(ino_a, (char[4096]){}, 4096) > 0)
		;
	while (read(ino_b, (char[4096]){}, 4096) > 0)
		;

	test_daemon();
	test_waitsig();

	if (check_restored(&otmp) || check_restored(&named) || check_restored(&unlinked))
		return 1;

	pass();
	return 0;
}
