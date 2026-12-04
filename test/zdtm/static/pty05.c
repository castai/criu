#define _XOPEN_SOURCE 500
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <termios.h>
#include <signal.h>

#include "zdtmtst.h"

const char *test_doc = "Check a pty with index >= 32 restores in a fresh devpts";
const char *test_author = "Filipe Augusto Lima de Souza";

/*
 * LIVE fix ptty limit: CRIU used to keep at most 32 spare ptmx fds while
 * walking up to the wanted index, so a fresh devpts instance could not
 * reach index >= 32. Allocate NR_PTYS ptys, keep only the last one (the
 * high index) and a low one, and check both come back with their index.
 */
#define NR_PTYS	 40
#define LOW_IDX	 3
#define HIGH_IDX (NR_PTYS - 1)

static const char teststr[] = "ping\n";

static int pty_index(int master)
{
	int idx;

	if (ioctl(master, TIOCGPTN, &idx)) {
		pr_perror("Can't get pty index");
		return -1;
	}
	return idx;
}

static int check_pty(int master, int slave, int want)
{
	char buf[sizeof(teststr)];
	int idx;

	idx = pty_index(master);
	if (idx != want) {
		fail("pty index %d, expected %d", idx, want);
		return -1;
	}

	if (write(master, teststr, sizeof(teststr) - 1) != sizeof(teststr) - 1) {
		pr_perror("write(master) failed");
		return -1;
	}

	if (read(slave, buf, sizeof(teststr) - 1) != sizeof(teststr) - 1) {
		pr_perror("read(slave) failed");
		return -1;
	}

	if (strncmp(teststr, buf, sizeof(teststr) - 1)) {
		fail("data mismatch on pty %d", want);
		return -1;
	}

	return 0;
}

int main(int argc, char *argv[])
{
	int masters[NR_PTYS];
	int low_slave, high_slave;
	int i, idx;

	test_init(argc, argv);

	for (i = 0; i < NR_PTYS; i++) {
		masters[i] = open("/dev/ptmx", O_RDWR);
		if (masters[i] < 0) {
			pr_perror("open(/dev/ptmx) failed");
			return 1;
		}

		idx = pty_index(masters[i]);
		if (idx < 0)
			return 1;
		if (idx != i) {
			pr_err("devpts is not fresh: got index %d, expected %d\n", idx, i);
			return 1;
		}

		grantpt(masters[i]);
		unlockpt(masters[i]);
	}

	low_slave = open(ptsname(masters[LOW_IDX]), O_RDWR);
	if (low_slave < 0) {
		pr_perror("open(%s) failed", ptsname(masters[LOW_IDX]));
		return 1;
	}

	high_slave = open(ptsname(masters[HIGH_IDX]), O_RDWR);
	if (high_slave < 0) {
		pr_perror("open(%s) failed", ptsname(masters[HIGH_IDX]));
		return 1;
	}

	/* Free every other index, so restore has to walk past them. */
	for (i = 0; i < NR_PTYS; i++) {
		if (i == LOW_IDX || i == HIGH_IDX)
			continue;
		close(masters[i]);
	}

	test_daemon();
	test_waitsig();

	signal(SIGHUP, SIG_IGN);

	if (check_pty(masters[LOW_IDX], low_slave, LOW_IDX))
		return 1;
	if (check_pty(masters[HIGH_IDX], high_slave, HIGH_IDX))
		return 1;

	pass();
	return 0;
}
