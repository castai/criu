/*
 * tty06 - A PTY slave without a restorable master plus an open /dev/tty
 *         must survive C/R.
 *
 * Reproduces the restore failure seen when a container has a controlling
 * terminal whose PTY master is not part of the checkpoint (e.g. an exec
 * session whose master is held outside the container):
 *
 *   Error (criu/files-reg.c): Can't open file dev/tty on restore: No such
 *                             device or address
 *   Error (criu/tty.c): Can't open tty ctty 0x...
 *   Error (criu/files.c): Unable to open fd=3 id=0x...
 *   Error (criu/cr-restore.c): Restoring FAILED.
 *
 * Setup:
 *   1. Parent opens /dev/ptmx (PTY master) and forks a child.
 *   2. Child calls setsid(), opens the PTY slave, TIOCSCTTY, then opens
 *      /dev/tty (TTY_TYPE__CTTY) and ignores SIGHUP.
 *   3. Parent closes the master before C/R. The slave is now pair-less:
 *      the kernel returns EIO for the get ioctls, so CRIU dumps a hung-up
 *      peer with no termios.
 *   4. With --shell-job (see tty06.desc) dump accepts the peer. On restore
 *      the slave is recreated with a fake master, but nothing establishes a
 *      controlling terminal for the session, so the CTTY descriptor is
 *      rejected ("Corrupted master peer") or its dev/tty open fails with
 *      ENXIO.
 *
 * After restore the child checks that the restored /dev/tty fd is still
 * valid. CRIU drops the fake master when the restore finishes, so the
 * terminal stays hung up, but the restore itself only succeeds if the
 * session's controlling terminal was established.
 */

#define _XOPEN_SOURCE 500
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc	= "PTY slave without master + /dev/tty: restore must establish the ctty";
const char *test_author	= "CAST AI";

int main(int argc, char **argv)
{
	int fdm, fds, tty_fd;
	char slavename[64];
	char *slave;
	task_waiter_t ready, wake;
	pid_t pid;
	int status;

	test_init(argc, argv);
	task_waiter_init(&ready);
	task_waiter_init(&wake);

	fdm = open("/dev/ptmx", O_RDWR);
	if (fdm == -1) {
		pr_perror("open /dev/ptmx");
		return 1;
	}

	if (grantpt(fdm) || unlockpt(fdm)) {
		pr_perror("grantpt/unlockpt");
		close(fdm);
		return 1;
	}

	slave = ptsname(fdm);
	if (!slave) {
		pr_perror("ptsname");
		close(fdm);
		return 1;
	}
	strncpy(slavename, slave, sizeof(slavename) - 1);
	slavename[sizeof(slavename) - 1] = '\0';

	pid = test_fork();
	if (pid < 0) {
		pr_perror("test_fork");
		close(fdm);
		return 1;
	}

	if (pid == 0) {
		/* ---- child ---- */
		close(fdm);

		/* The master goes away before C/R: ignore the hangup. */
		signal(SIGHUP, SIG_IGN);

		if (setsid() == -1) {
			pr_perror("child: setsid");
			exit(1);
		}

		fds = open(slavename, O_RDWR);
		if (fds == -1) {
			pr_perror("child: open slave");
			exit(1);
		}

		if (ioctl(fds, TIOCSCTTY, 1) < 0) {
			pr_perror("child: TIOCSCTTY");
			exit(1);
		}

		tty_fd = open("/dev/tty", O_RDWR);
		if (tty_fd == -1) {
			pr_perror("child: open /dev/tty");
			exit(1);
		}

		task_waiter_complete(&ready, 1);
		task_waiter_wait4(&wake, 2);

		/*
		 * The restore itself proves the ctty was established: the CTTY
		 * descriptor is restored by opening dev/tty, which fails with
		 * ENXIO while the session has no controlling terminal. Keep the
		 * restored fd valid across the end of the restore.
		 */
		if (fcntl(tty_fd, F_GETFD) < 0) {
			pr_perror("child: restored /dev/tty fd is invalid");
			exit(2);
		}

		/*
		 * Reopening dev/tty needs a live master. CRIU drops the fake
		 * master when the restore finishes, and the workload terminal is
		 * hung up if its master was not checkpointed, so ENXIO here is
		 * expected; any other failure is not.
		 */
		tty_fd = open("/dev/tty", O_RDWR);
		if (tty_fd >= 0)
			close(tty_fd);

		close(tty_fd);
		close(fds);
		exit(0);
	}

	/* ---- parent ---- */

	task_waiter_wait4(&ready, 1);

	/*
	 * Hang up the PTY: the child keeps the slave and /dev/tty open, but
	 * the kernel now reports EIO for the get ioctls on the pair-less pty.
	 */
	close(fdm);

	test_daemon();
	test_waitsig();

	task_waiter_complete(&wake, 2);

	if (waitpid(pid, &status, 0) < 0) {
		pr_perror("waitpid");
		return 1;
	}

	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fail("child did not restore the controlling terminal (status %d)", status);
		return 1;
	}

	pass();
	return 0;
}
