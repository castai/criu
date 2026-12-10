/*
 * tty07 - A session with a live controlling terminal and an additional
 *         hung-up orphan slave must restore the live terminal as its ctty.
 *
 * Guards the CTTY fallback: a CTTY descriptor may only be restored from the
 * session's slave when no controlling terminal can be re-established. A
 * session that still has its master must keep its live terminal, otherwise
 * dev/tty would be reopened on the wrong pty.
 *
 * Setup:
 *   - Parent opens /dev/ptmx (master A) and keeps it open, like tty05.
 *   - Child setsid(), creates a second pty B and closes master B, so B's
 *     slave is a hung-up orphan in the same session.
 *   - Child opens slave A, TIOCSCTTY (A is the controlling terminal) and
 *     then /dev/tty.
 *   - After restore, dev/tty must still refer to A: it is a tty, its
 *     foreground group is the leader's, and a fresh /dev/tty open works.
 *     Slave B must still be the hung-up, unusable peer.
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

const char *test_doc	= "live ctty + hung orphan slave: the live terminal must stay the ctty";
const char *test_author	= "CAST AI";

int main(int argc, char **argv)
{
	int fdm, slave_fd, orphan_slave, orphan_master, tty_fd, reopen_fd;
	char slavename[64], *slave;
	struct termios tio;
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
		close(fdm);

		if (setsid() == -1) {
			pr_perror("child: setsid");
			exit(1);
		}

		/* A second pty whose master goes away: a hung orphan slave. */
		orphan_master = open("/dev/ptmx", O_RDWR);
		if (orphan_master == -1) {
			pr_perror("child: open second /dev/ptmx");
			exit(1);
		}
		if (grantpt(orphan_master) || unlockpt(orphan_master)) {
			pr_perror("child: grantpt/unlockpt second pty");
			exit(1);
		}
		slave = ptsname(orphan_master);
		if (!slave) {
			pr_perror("child: ptsname second pty");
			exit(1);
		}
		/* O_NOCTTY: the orphan must not become the controlling terminal. */
		orphan_slave = open(slave, O_RDWR | O_NOCTTY);
		if (orphan_slave == -1) {
			pr_perror("child: open second slave");
			exit(1);
		}
		close(orphan_master);

		/* The live terminal: master A stays open in the test process. */
		slave_fd = open(slavename, O_RDWR | O_NOCTTY);
		if (slave_fd == -1) {
			pr_perror("child: open slave");
			exit(1);
		}
		if (ioctl(slave_fd, TIOCSCTTY, 1) < 0) {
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

		/* dev/tty must still be the live terminal. */
		if (!isatty(tty_fd)) {
			fail("restored /dev/tty is not a tty");
			exit(2);
		}
		if (tcgetpgrp(tty_fd) != getpgrp()) {
			fail("restored /dev/tty foreground group is not the leader's");
			exit(2);
		}
		reopen_fd = open("/dev/tty", O_RDWR);
		if (reopen_fd < 0) {
			pr_perror("child: reopen /dev/tty");
			exit(2);
		}
		close(reopen_fd);

		/* The orphan stays hung up and unusable. */
		errno = 0;
		if (tcgetattr(orphan_slave, &tio) == 0 || errno != EIO) {
			fail("orphan slave is no longer hung up");
			exit(2);
		}

		close(tty_fd);
		close(slave_fd);
		close(orphan_slave);
		exit(0);
	}

	task_waiter_wait4(&ready, 1);

	/*
	 * Master A stays open: the terminal is live through C/R. The second
	 * pty's master is already gone and its slave is hung up.
	 */
	test_daemon();
	test_waitsig();

	task_waiter_complete(&wake, 2);

	if (waitpid(pid, &status, 0) < 0) {
		pr_perror("waitpid");
		return 1;
	}

	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fail("child did not keep the live controlling terminal (status %d)", status);
		return 1;
	}

	close(fdm);
	pass();
	return 0;
}
