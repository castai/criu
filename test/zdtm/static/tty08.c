/*
 * tty08 - A non-leader task with /dev/tty open must restore it from the
 *         session leader's unpaired slave.
 *
 * The CTTY descriptor and the slave it refers to can live in different
 * tasks. The task that restores the slave recreates the terminal with a
 * fake master and sends the descriptor to the task that holds /dev/tty,
 * which must restore it instead of reopening dev/tty.
 *
 * Setup:
 *   - Parent opens /dev/ptmx (master) and forks the leader.
 *   - Leader calls setsid(), opens the slave, TIOCSCTTY and forks a
 *     grandchild.
 *   - Grandchild opens /dev/tty (the CTTY descriptor lives here).
 *   - Parent closes the master before C/R, so the slave and the CTTY are
 *     both hung up.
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

const char *test_doc	= "non-leader /dev/tty: the CTTY fd must be delivered from the slave's task";
const char *test_author	= "CAST AI";

int main(int argc, char **argv)
{
	int fdm, fds, tty_fd, reopen_fd;
	char slavename[64], *slave;
	task_waiter_t g_ready, l_ready, wake, g_wake;
	pid_t pid, gpid;
	int status;

	test_init(argc, argv);
	task_waiter_init(&g_ready);
	task_waiter_init(&l_ready);
	task_waiter_init(&wake);
	task_waiter_init(&g_wake);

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
		close(fdm);

		if (setsid() == -1) {
			pr_perror("leader: setsid");
			exit(1);
		}

		/* Survive the deliberate dump-time hangup. */
		signal(SIGHUP, SIG_IGN);

		fds = open(slavename, O_RDWR);
		if (fds == -1) {
			pr_perror("leader: open slave");
			exit(1);
		}

		if (ioctl(fds, TIOCSCTTY, 1) < 0) {
			pr_perror("leader: TIOCSCTTY");
			exit(1);
		}

		gpid = fork();
		if (gpid < 0) {
			pr_perror("leader: fork grandchild");
			exit(1);
		}

		if (gpid == 0) {
			tty_fd = open("/dev/tty", O_RDWR);
			if (tty_fd == -1) {
				pr_perror("grandchild: open /dev/tty");
				exit(1);
			}

			task_waiter_complete(&g_ready, 1);
			task_waiter_wait4(&g_wake, 1);

			if (fcntl(tty_fd, F_GETFD) < 0) {
				pr_perror("grandchild: restored /dev/tty fd is invalid");
				exit(2);
			}

			errno = 0;
			reopen_fd = open("/dev/tty", O_RDWR);
			if (reopen_fd >= 0)
				close(reopen_fd);
			else if (errno != ENXIO) {
				pr_perror("grandchild: unexpected /dev/tty open failure");
				exit(2);
			}

			close(tty_fd);
			exit(0);
		}

		task_waiter_wait4(&g_ready, 1);
		task_waiter_complete(&l_ready, 1);
		task_waiter_wait4(&wake, 2);

		task_waiter_complete(&g_wake, 1);

		if (waitpid(gpid, &status, 0) < 0) {
			pr_perror("leader: waitpid grandchild");
			exit(1);
		}
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fail("grandchild did not restore /dev/tty (status %d)", status);
			exit(1);
		}

		close(fds);
		exit(0);
	}

	task_waiter_wait4(&l_ready, 1);

	/* Hang up the pty: the grandchild already holds /dev/tty. */
	close(fdm);

	test_daemon();
	test_waitsig();

	task_waiter_complete(&wake, 2);

	if (waitpid(pid, &status, 0) < 0) {
		pr_perror("waitpid");
		return 1;
	}

	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fail("leader did not restore the session (status %d)", status);
		return 1;
	}

	pass();
	return 0;
}
