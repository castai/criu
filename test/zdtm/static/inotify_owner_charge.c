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
#include "sysctl.h"

const char *test_doc = "Check that a restored inotify instance is charged to the dumped euid";
const char *test_author = "CAST AI";

char *dirname;
TEST_OPTION(dirname, string, "directory name", 1);

/*
 * The kernel charges an inotify instance and its watches to the euid that called inotify_init1().
 * The limit is fs.inotify.max_user_watches of the initial user namespace, one value for every user of the host.
 * So the test runs in the ns flavor, as real root, and lowers the host limit only around each probe (flags: excl).
 *
 * TEST_UID holds one instance with NR_WATCHES watches over the dump.
 * A probe sets the limit to NR_WATCHES + SLACK, lets a new instance of TEST_UID add watches until ENOSPC,
 * and writes the old limit back. The test probes before the dump and after the restore.
 * Restored instance charged to TEST_UID: both probes get about SLACK watches.
 * Restored instance charged to root, as in upstream CRIU: the second probe gets about NR_WATCHES more.
 * TEST_UID is a uid that no host process uses, so that other watches of it do not fill the probe.
 */
#define TEST_UID   47000
#define NR_WATCHES 100
#define SLACK	   10
/* More files than the limit, so that a probe reaches ENOSPC in both outcomes */
#define NR_FILES   (2 * NR_WATCHES)

#define MAX_WATCHES "/proc/sys/fs/inotify/max_user_watches"

/* Adds watches on the test files until ENOSPC, returns the number added */
static int fill_watches(int fd, int nr_files)
{
	char path[PATH_MAX];
	int i;

	for (i = 0; i < nr_files; i++) {
		snprintf(path, sizeof(path), "%s/f%d", dirname, i);
		if (inotify_add_watch(fd, path, IN_MODIFY) < 0) {
			if (errno == ENOSPC)
				break;
			pr_perror("Can't add a watch on %s", path);
			return -1;
		}
	}
	return i;
}

/* Counts the watches a new instance of TEST_UID can add under the lowered host limit. Called with euid TEST_UID. */
static int probe(void)
{
	int saved, fd, n = -1;

	if (set_euid(0))
		return -1;
	if (sysctl_read_int(MAX_WATCHES, &saved))
		return -1;
	if (sysctl_write_int(MAX_WATCHES, NR_WATCHES + SLACK))
		return -1;

	/* The host limit is low from here: keep the window short and always write it back */
	if (set_euid(TEST_UID))
		goto restore;
	fd = inotify_init1(IN_NONBLOCK);
	if (fd < 0) {
		pr_perror("Can't create the probe inotify instance");
		goto restore;
	}
	n = fill_watches(fd, NR_FILES);
	close(fd);
restore:
	if (set_euid(0) || sysctl_write_int(MAX_WATCHES, saved)) {
		pr_err("Can't write the host limit %d back to %s\n", saved, MAX_WATCHES);
		return -1;
	}
	if (set_euid(TEST_UID))
		return -1;
	return n;
}

int main(int argc, char *argv[])
{
	char path[PATH_MAX];
	int fd, i, n, before, after;

	test_init(argc, argv);

	if (mkdir(dirname, 0755)) {
		pr_perror("Can't create %s", dirname);
		return 1;
	}
	for (i = 0; i < NR_FILES; i++) {
		snprintf(path, sizeof(path), "%s/f%d", dirname, i);
		fd = open(path, O_CREAT | O_WRONLY, 0644);
		if (fd < 0) {
			pr_perror("Can't create %s", path);
			return 1;
		}
		close(fd);
	}

	/*
	 * Keep TEST_UID as the euid over the dump.
	 * CRIU restores the instance under the euid that the task has at dump time.
	 */
	if (set_euid(TEST_UID))
		return 1;

	fd = inotify_init1(IN_NONBLOCK);
	if (fd < 0) {
		pr_perror("Can't create an inotify instance");
		return 1;
	}
	n = fill_watches(fd, NR_WATCHES);
	if (n != NR_WATCHES) {
		pr_err("Added %d watches, expected %d\n", n, NR_WATCHES);
		return 1;
	}

	before = probe();
	if (before < 0)
		return 1;
	if (before == 0) {
		pr_err("uid %d has other inotify watches on this host: the probe cannot measure\n", TEST_UID);
		return 1;
	}

	test_daemon();
	test_waitsig();

	n = count_watches(fd);
	if (n != NR_WATCHES) {
		fail("The restored instance has %d watches, expected %d", n, NR_WATCHES);
		return 1;
	}

	after = probe();
	if (after < 0)
		return 1;
	/* Back to root: zdtm renames the output file of the test, which TEST_UID cannot do */
	if (set_euid(0))
		return 1;
	test_msg("The probe of uid %d added %d watches before the dump and %d after the restore (limit %d)\n", TEST_UID,
		 before, after, NR_WATCHES + SLACK);

	if (after >= before + NR_WATCHES / 2) {
		fail("uid %d added %d watches after the restore, %d before: the restored watches are not charged to it",
		     TEST_UID, after, before);
		return 1;
	}

	pass();
	return 0;
}
