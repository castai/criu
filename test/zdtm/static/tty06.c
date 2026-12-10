/*
 * tty06 - A PTY slave without a restorable master plus an open /dev/tty
 *         must survive C/R with the default SIGHUP action.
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
 *   1. Parent opens /dev/ptmx (PTY master).
 *   2. Child calls setsid(), ignores SIGHUP, opens the slave, TIOCSCTTY,
 *      then /dev/tty (TTY_TYPE__CTTY).
 *   3. Parent closes the master. That hangs the pty up and signals the
 *      ignored SIGHUP; TCGETS, TIOCGSID and TIOCGPGRP now return EIO, so
 *      CRIU dumps the slave and the CTTY without termios, sid or pgrp.
 *   4. The child then resets SIGHUP to the default action before the
 *      checkpoint, so both the image and the restore carry SIG_DFL.
 *   5. On restore the slave is recreated with a fake master and the CTTY
 *      descriptor is restored from that slave. Nothing re-attaches the
 *      session: doing so would hang the terminal up and signal the leader
 *      when the fake master is dropped. The leader must survive, which it
 *      can only do if the restore generates no SIGHUP.
 *
 * The test does not pass --shell-job: dump accepts a hung peer without it,
 * and the restore must not depend on CRIU inheriting a terminal from its
 * own stdin.
 */

#define _XOPEN_SOURCE 500
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc	= "PTY slave without master + /dev/tty: restore must not signal the leader";
const char *test_author	= "CAST AI";

int main(int argc, char **argv)
{
	int fdm, fds, tty_fd, reopen_fd;
	int sv[2];
	char slavename[64];
	char *slave;
	char c;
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

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) {
		pr_perror("socketpair");
		close(fdm);
		return 1;
	}

	pid = test_fork();
	if (pid < 0) {
		pr_perror("test_fork");
		close(fdm);
		return 1;
	}

	if (pid == 0) {
		close(fdm);
		close(sv[0]);

		if (setsid() == -1) {
			pr_perror("child: setsid");
			exit(1);
		}

		/*
		 * Survive the deliberate dump-time hangup; the action goes back
		 * to the default before the checkpoint.
		 */
		signal(SIGHUP, SIG_IGN);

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

		/* The parent answers after closing the master. */
		if (read(sv[1], &c, 1) != 1) {
			pr_perror("child: wait for hangup");
			exit(1);
		}
		signal(SIGHUP, SIG_DFL);
		if (write(sv[1], "a", 1) != 1) {
			pr_perror("child: ack");
			exit(1);
		}

		task_waiter_wait4(&wake, 2);

		/* The restored /dev/tty descriptor must still be open. */
		if (fcntl(tty_fd, F_GETFD) < 0) {
			pr_perror("child: restored /dev/tty fd is invalid");
			exit(2);
		}

		/*
		 * The terminal was hung up at dump, so a fresh /dev/tty open
		 * can only fail with ENXIO; anything else means the restore
		 * left the session broken.
		 */
		errno = 0;
		reopen_fd = open("/dev/tty", O_RDWR);
		if (reopen_fd >= 0)
			close(reopen_fd);
		else if (errno != ENXIO) {
			pr_perror("child: unexpected /dev/tty open failure");
			exit(2);
		}

		close(tty_fd);
		close(fds);
		close(sv[1]);
		exit(0);
	}

	close(sv[1]);

	task_waiter_wait4(&ready, 1);

	/*
	 * Hang up the PTY, then let the child switch SIGHUP back to SIG_DFL.
	 * The hangup signal is generated while it is still ignored.
	 */
	close(fdm);
	if (write(sv[0], "g", 1) != 1 || read(sv[0], &c, 1) != 1) {
		pr_perror("parent: hangup handshake");
		return 1;
	}

	test_daemon();
	test_waitsig();

	task_waiter_complete(&wake, 2);

	if (waitpid(pid, &status, 0) < 0) {
		pr_perror("waitpid");
		return 1;
	}

	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fail("child did not restore the /dev/tty descriptor (status %d)", status);
		return 1;
	}

	pass();
	return 0;
}
