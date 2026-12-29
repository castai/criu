#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/inotify.h>
#include <sys/resource.h>
#include <sys/stat.h>

#include "zdtmtst.h"
#include "inotify_euid.h"
#include "sysctl.h"

const char *test_doc = "Check that --live-inotify-raise-limits rescues a restore that gets EMFILE for an instance";
const char *test_author = "CAST AI";

char *dirname;
TEST_OPTION(dirname, string, "directory name", 1);

/*
 * inotify_raise_instances.hook sets fs.inotify.max_user_instances below NR_INSTANCES for the restore,
 * checks that CRIU raised it, and writes the old limit back.
 * NR_INSTANCES needs 9 raises, more than the minimum cap of 8.
 * TEST_UID is a uid that no host process uses: only the restored instances count against the limit.
 */
#define TEST_UID     47000
#define NR_INSTANCES 2100

#define MAX_INSTANCES "/proc/sys/fs/inotify/max_user_instances"

int main(int argc, char *argv[])
{
	struct rlimit rlim = { .rlim_cur = NR_INSTANCES + 100, .rlim_max = NR_INSTANCES + 100 };
	int fds[NR_INSTANCES], limit, i, n;

	test_init(argc, argv);

	if (mkdir(dirname, 0755)) {
		pr_perror("Can't create %s", dirname);
		return 1;
	}

	if (setrlimit(RLIMIT_NOFILE, &rlim)) {
		pr_perror("Can't set RLIMIT_NOFILE");
		return 1;
	}

	/* The host limit can be below NR_INSTANCES. Instances that exist stay when the old limit comes back. */
	if (sysctl_read_int(MAX_INSTANCES, &limit))
		return 1;
	if (limit < NR_INSTANCES && sysctl_write_int(MAX_INSTANCES, NR_INSTANCES))
		return 1;

	/* CRIU restores the instances under the euid of the dump, so keep TEST_UID until then */
	if (set_euid(TEST_UID))
		return 1;
	for (i = 0; i < NR_INSTANCES; i++) {
		fds[i] = inotify_init1(IN_NONBLOCK);
		if (fds[i] < 0) {
			pr_perror("Can't create inotify instance %d", i);
			return 1;
		}
		if (inotify_add_watch(fds[i], dirname, IN_CREATE) < 0) {
			pr_perror("Can't add a watch on %s", dirname);
			return 1;
		}
	}

	if (limit < NR_INSTANCES) {
		if (set_euid(0) || sysctl_write_int(MAX_INSTANCES, limit) || set_euid(TEST_UID))
			return 1;
	}

	test_daemon();
	test_waitsig();

	/* Back to root: zdtm renames the output file of the test, which TEST_UID cannot do */
	if (set_euid(0))
		return 1;

	for (i = 0; i < NR_INSTANCES; i++) {
		n = count_watches(fds[i]);
		if (n != 1) {
			fail("The restored instance %d has %d watches, expected 1", i, n);
			return 1;
		}
	}

	pass();
	return 0;
}
