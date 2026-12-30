#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/inotify.h>
#include <sys/stat.h>

#include "zdtmtst.h"
#include "inotify_euid.h"

const char *test_doc = "Check that --live-inotify-raise-limits rescues a restore that gets ENOSPC from the kernel";
const char *test_author = "CAST AI";

char *dirname;
TEST_OPTION(dirname, string, "directory name", 1);

/*
 * inotify_raise_watches.hook sets fs.inotify.max_user_watches below NR_WATCHES for the restore,
 * checks that CRIU raised it, and writes the old limit back.
 * TEST_UID is a uid that no host process uses: only the restored watches count against the limit.
 */
#define TEST_UID   47000
#define NR_WATCHES 100

int main(int argc, char *argv[])
{
	char path[PATH_MAX];
	int fd, file, i, n;

	test_init(argc, argv);

	if (mkdir(dirname, 0755)) {
		pr_perror("Can't create %s", dirname);
		return 1;
	}

	/* CRIU restores the instance under the euid of the dump, so keep TEST_UID until then */
	if (set_euid(TEST_UID))
		return 1;
	fd = inotify_init1(IN_NONBLOCK);
	if (fd < 0) {
		pr_perror("Can't create an inotify instance");
		return 1;
	}
	if (set_euid(0))
		return 1;

	for (i = 0; i < NR_WATCHES; i++) {
		snprintf(path, sizeof(path), "%s/f%d", dirname, i);
		file = open(path, O_CREAT | O_WRONLY, 0644);
		if (file < 0) {
			pr_perror("Can't create %s", path);
			return 1;
		}
		close(file);
		if (inotify_add_watch(fd, path, IN_MODIFY) < 0) {
			pr_perror("Can't add a watch on %s", path);
			return 1;
		}
	}

	if (set_euid(TEST_UID))
		return 1;

	test_daemon();
	test_waitsig();

	/* Back to root: zdtm renames the output file of the test, which TEST_UID cannot do */
	if (set_euid(0))
		return 1;

	n = count_watches(fd);
	if (n != NR_WATCHES) {
		fail("The restored instance has %d watches, expected %d", n, NR_WATCHES);
		return 1;
	}

	pass();
	return 0;
}
