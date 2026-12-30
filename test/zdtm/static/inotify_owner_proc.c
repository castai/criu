#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <limits.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/inotify.h>

#include "zdtmtst.h"
#include "inotify_euid.h"

const char *test_doc = "Check that /proc/<pid>/environ of a task with a non-root inotify instance restores";
const char *test_author = "CAST AI";

char *dirname;
TEST_OPTION(dirname, string, "directory name", 1);

/*
 * Without a restored user namespace, CRIU creates a restored inotify instance under the dumped euid of the task:
 * the task switches its euid for the call. The switch resets the dumpable flag of the mm for a moment.
 * In a user namespace, another restored task cannot open /proc/<pid>/environ of a task that is not dumpable,
 * so CRIU does not switch there.
 *
 * Two tasks each hold an inotify instance of TEST_UID and an fd of /proc/<peer>/environ, with the inotify fd first.
 * Each task creates its instance before it opens the environ of the peer.
 * So whatever the order of the two tasks, one of the opens comes after the instance of the peer.
 * ns: the opens must pass the switch window. uns: CRIU must not switch, which inotify_owner_proc.hook checks.
 */
#define TEST_UID 1000

/* Creates the inotify instance under TEST_UID, then opens the peer's environ */
static int prepare(pid_t peer, int *ifd, int *efd)
{
	char path[64];

	if (set_euid(TEST_UID))
		return -1;
	*ifd = inotify_init1(IN_NONBLOCK);
	if (*ifd < 0) {
		pr_perror("Can't create an inotify instance");
		return -1;
	}
	if (inotify_add_watch(*ifd, dirname, IN_CREATE) < 0) {
		pr_perror("Can't add a watch on %s", dirname);
		return -1;
	}
	if (set_euid(0))
		return -1;

	snprintf(path, sizeof(path), "/proc/%d/environ", peer);
	*efd = open(path, O_RDONLY);
	if (*efd < 0) {
		pr_perror("Can't open %s", path);
		return -1;
	}

	/* Hold TEST_UID over the dump, so that CRIU restores the instance under it */
	if (set_euid(TEST_UID))
		return -1;
	/* The euid switch reset the flag: keep /proc/<pid>/ of this task open to the peer */
	if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0)) {
		pr_perror("Can't set PR_SET_DUMPABLE");
		return -1;
	}
	return 0;
}

static int check(int ifd, int efd)
{
	char buf[16];

	if (count_watches(ifd) != 1) {
		pr_err("The restored inotify instance has no watch\n");
		return -1;
	}
	if (lseek(efd, 0, SEEK_SET) < 0 || read(efd, buf, sizeof(buf)) < 0) {
		pr_perror("Can't read the restored environ fd");
		return -1;
	}
	return 0;
}

int main(int argc, char *argv[])
{
	int ifd, efd, ready[2], go[2], status;
	pid_t parent, child;
	char c;

	test_init(argc, argv);

	if (mkdir(dirname, 0755)) {
		pr_perror("Can't create %s", dirname);
		return 1;
	}
	if (pipe(ready) || pipe(go)) {
		pr_perror("Can't create pipes");
		return 1;
	}

	parent = getpid();
	child = test_fork();
	if (child < 0) {
		pr_perror("Can't fork");
		return 1;
	}

	/* Each side closes the pipe ends of the other, so that a read ends when the other side dies */
	if (child == 0) {
		close(ready[0]);
		close(go[1]);
		if (prepare(parent, &ifd, &efd))
			_exit(1);
		c = 0;
		if (write(ready[1], &c, 1) != 1) {
			pr_perror("Can't report ready");
			_exit(1);
		}
		if (read(go[0], &c, 1) != 1) {
			pr_perror("Can't wait for the check");
			_exit(1);
		}
		_exit(check(ifd, efd) ? 1 : 0);
	}

	close(ready[1]);
	close(go[0]);
	if (prepare(child, &ifd, &efd))
		goto err;
	if (read(ready[0], &c, 1) != 1) {
		pr_perror("The child failed before the dump");
		goto err;
	}

	test_daemon();
	test_waitsig();

	if (check(ifd, efd)) {
		fail("The parent's fds are broken after the restore");
		goto err;
	}

	c = 0;
	if (write(go[1], &c, 1) != 1) {
		pr_perror("Can't start the child's check");
		goto err;
	}
	if (waitpid(child, &status, 0) != child) {
		pr_perror("Can't wait for the child");
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		fail("The child's fds are broken after the restore (status %#x)", status);
		return 1;
	}

	pass();
	return 0;
err:
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
	return 1;
}
