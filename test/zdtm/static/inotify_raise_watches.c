#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/inotify.h>

#include "zdtmtst.h"
#include "inotify_euid.h"

const char *test_doc = "Check that --live-inotify-raise-watches raises the watch limit on ENOSPC";
const char *test_author = "CAST AI";

char *dirname;
TEST_OPTION(dirname, string, "directory name", 1);

/*
 * The restore runs with --live-inotify-raise-watches (ropts in the .desc).
 * Without a fault, no watch fails and CRIU leaves the limit as it is.
 * With --fault 202, the first watch fails with a fake ENOSPC: CRIU must raise the limit by RAISE_STEP and retry.
 * Either way the watch must restore, and the limit must be the old one or the old one plus RAISE_STEP.
 * fs.inotify.max_user_watches is a host limit, so the test writes the old value back (flags: excl).
 */
#define MAX_WATCHES "/proc/sys/fs/inotify/max_user_watches"
#define RAISE_STEP  (1L << 18)

static int read_limit(long *limit)
{
	char buf[32];
	ssize_t n;
	int fd;

	fd = open(MAX_WATCHES, O_RDONLY);
	if (fd < 0) {
		pr_perror("Can't open %s", MAX_WATCHES);
		return -1;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) {
		pr_perror("Can't read %s", MAX_WATCHES);
		return -1;
	}
	buf[n] = '\0';
	*limit = strtol(buf, NULL, 10);
	return 0;
}

static int write_limit(long limit)
{
	char buf[32];
	int fd, n;

	fd = open(MAX_WATCHES, O_WRONLY);
	if (fd < 0) {
		pr_perror("Can't open %s", MAX_WATCHES);
		return -1;
	}
	n = snprintf(buf, sizeof(buf), "%ld", limit);
	if (write(fd, buf, n) != n) {
		pr_perror("Can't write %ld to %s", limit, MAX_WATCHES);
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

int main(int argc, char *argv[])
{
	long before, after, raised;
	int fd;

	test_init(argc, argv);

	if (mkdir(dirname, 0755)) {
		pr_perror("Can't create %s", dirname);
		return 1;
	}
	if (read_limit(&before))
		return 1;

	fd = inotify_init1(IN_NONBLOCK);
	if (fd < 0) {
		pr_perror("Can't create an inotify instance");
		return 1;
	}
	if (inotify_add_watch(fd, dirname, IN_CREATE) < 0) {
		pr_perror("Can't add a watch on %s", dirname);
		return 1;
	}

	test_daemon();
	test_waitsig();

	if (read_limit(&after))
		return 1;
	if (after != before && write_limit(before))
		return 1;

	if (count_watches(fd) != 1) {
		fail("The restored inotify instance has no watch");
		return 1;
	}

	raised = before + RAISE_STEP < INT_MAX ? before + RAISE_STEP : INT_MAX;
	test_msg("Limit before the dump %ld, after the restore %ld\n", before, after);
	if (after != before && after != raised) {
		fail("The limit is %ld after the restore, expected %ld or %ld", after, before, raised);
		return 1;
	}

	pass();
	return 0;
}
