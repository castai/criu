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

const char *test_doc = "Preserve inotify watch and content of an O_TMPFILE inode";
const char *test_author = "CAST AI";

#define TARGET_CONTENT "live-watch-payload"

/* An fdinfo check is non-blocking, unlike read() of an inotify fd whose
 * watch was detached or invalidated during ghost cleanup. */
static int assert_watch_present(int watch_fd, int wd)
{
	FILE *f;
	char path[64], line[512];

	test_msg("checking restored inotify fd=%d for wd=%d\n", watch_fd, wd);
	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", watch_fd);
	f = fopen(path, "r");
	if (!f) {
		pr_perror("open %s", path);
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		int entry_wd;

		test_msg("restored fdinfo: %s", line);
		if (sscanf(line, "inotify wd:%x", &entry_wd) != 1)
			continue;
		if (entry_wd != wd)
			continue;
		fclose(f);
		return 0;
	}
	fclose(f);
	fail("restored watch is absent from fdinfo");
	return -1;
}

#define EVENT_POLL_TIMEOUT_MS 5000

static long long monotonic_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return -1;
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Read the next inotify event without hanging the test after a bad restore. */
static int read_inotify_event(int inotify_fd, struct inotify_event *event)
{
	struct pollfd pfd = { .fd = inotify_fd, .events = POLLIN, .revents = 0 };
	long long deadline = monotonic_ms() + EVENT_POLL_TIMEOUT_MS;

	for (;;) {
		long long deadline_left = deadline - monotonic_ms();
		int ret;

		if (deadline_left <= 0) {
			fail("no inotify event after %d ms", EVENT_POLL_TIMEOUT_MS);
			return -1;
		}

		ret = poll(&pfd, 1, deadline_left);
		if (ret < 0) {
			if (errno == EINTR) {
				pfd.revents = 0;
				continue;
			}
			pr_perror("poll inotify fd");
			return -1;
		}
		if (!(pfd.revents & POLLIN))
			continue;

		ret = read(inotify_fd, event, sizeof(*event));
		if (ret == sizeof(*event))
			return 0;
		if (ret < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (ret < 0) {
			pr_perror("read inotify event");
		} else {
			fail("short inotify event read: %d", (int)ret);
		}
		return -1;
	}
}

/*
 * The target remains live (target_fd is open) and the inotify watch remains
 * registered, but O_TMPFILE supplies no ordinary pathname. On castai/criu
 * before the fix, check_open_handle rejects this at fsnotify.c:520 and
 * cr-dump.c:1551 instead of allowing the target's ghost-file remap to supply
 * the inode at restore.
 */
int main(int argc, char *argv[])
{
	int target_fd, ordinary_fd, watch_fd, wd, ordinary_wd;
	char target_proc_path[64], buf[sizeof(TARGET_CONTENT)];
	struct inotify_event event;

	test_init(argc, argv);

	if (mkdir("/tmp", 0777) && errno != EEXIST) {
		pr_perror("Unable to create /tmp");
		return -1;
	}
	if (mount("zdtm-otmpfile", "/tmp", "tmpfs", 0, NULL)) {
		pr_perror("Unable to mount tmpfs on /tmp");
		return -1;
	}

	target_fd = open("/tmp", O_TMPFILE | O_RDWR, 0600);
	if (target_fd < 0) {
		pr_perror("open O_TMPFILE");
		return -1;
	}
	if (write(target_fd, TARGET_CONTENT, sizeof(TARGET_CONTENT)) != sizeof(TARGET_CONTENT)) {
		pr_perror("write target");
		return -1;
	}
	snprintf(target_proc_path, sizeof(target_proc_path), "/proc/self/fd/%d", target_fd);

	watch_fd = inotify_init1(IN_NONBLOCK);
	if (watch_fd < 0) {
		pr_perror("inotify_init1");
		return -1;
	}
	wd = inotify_add_watch(watch_fd, target_proc_path, IN_MODIFY | IN_ATTRIB);
	if (wd < 0) {
		pr_perror("inotify_add_watch");
		return -1;
	}
	ordinary_fd = open("/tmp/ordinary", O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (ordinary_fd < 0) {
		pr_perror("open ordinary watch target");
		return -1;
	}
	ordinary_wd = inotify_add_watch(watch_fd, "/tmp/ordinary", IN_MODIFY);
	if (ordinary_wd < 0) {
		pr_perror("inotify_add_watch for ordinary file");
		return -1;
	}

	test_daemon();
	test_waitsig();

	if (pread(target_fd, buf, sizeof(TARGET_CONTENT), 0) != sizeof(TARGET_CONTENT) ||
	    memcmp(buf, TARGET_CONTENT, sizeof(TARGET_CONTENT))) {
		fail("O_TMPFILE content was not preserved");
		return -1;
	}

	/* The restored watch must still be effective, not just the watch fd. */
	if (assert_watch_present(watch_fd, wd) || assert_watch_present(watch_fd, ordinary_wd))
		return -1;
	if (pwrite(target_fd, "X", 1, 0) != 1) {
		pr_perror("write restored target");
		return -1;
	}
	/* Rebuilding the ghost inode can deliver IN_ATTRIB first; the next
	 * notify on this watch must still include this modify. */
	for (;;) {
		if (read_inotify_event(watch_fd, &event))
			return -1;
		if (event.mask & IN_IGNORED) {
			fail("restored watch was invalidated during restoration");
			return -1;
		}
		if (event.wd != wd) {
			fail("unexpected restored inotify wd=%d (expected %d)", event.wd, wd);
			return -1;
		}
		if (event.mask & IN_MODIFY)
			break;
	}

	close(watch_fd);
	close(ordinary_fd);
	close(target_fd);
	pass();
	return 0;
}
