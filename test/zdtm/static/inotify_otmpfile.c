#include <unistd.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/inotify.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>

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
		if (entry_wd != wd) {
			fclose(f);
			fail("restored watch wd changed: %#x != %#x", entry_wd, wd);
			return -1;
		}
		fclose(f);
		return 0;
	}
	fclose(f);
	fail("restored watch is absent from fdinfo");
	return -1;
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
	int target_fd, watch_fd, wd;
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

	watch_fd = inotify_init1(0);
	if (watch_fd < 0) {
		pr_perror("inotify_init1");
		return -1;
	}
	wd = inotify_add_watch(watch_fd, target_proc_path, IN_MODIFY | IN_ATTRIB);
	if (wd < 0) {
		pr_perror("inotify_add_watch");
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
	if (assert_watch_present(watch_fd, wd))
		return -1;
	if (pwrite(target_fd, "X", 1, 0) != 1) {
		pr_perror("write restored target");
		return -1;
	}
	/* Rebuilding the ghost inode can deliver IN_ATTRIB first; the next
	 * notify on this watch must still include this modify. */
	for (;;) {
		if (read(watch_fd, &event, sizeof(event)) < 0) {
			pr_perror("inotify event not delivered after restore");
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
	close(target_fd);
	pass();
	return 0;
}
