#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Resolve the paths of many inotify watches with irmap";
const char *test_author = "CAST AI";

char *dirname;
TEST_OPTION(dirname, string, "directory name", 1);

/*
 * Enough watches that resolving each one with its own walk of the scan root
 * would take minutes, as with an IDE watching a source checkout.
 */
#ifndef NR_DIRS
#define NR_DIRS 20000
#endif
#define FANOUT	 100
#define NR_CHECK 3

static int dir_path(char *buf, size_t size, int i)
{
	return snprintf(buf, size, "%s/d%04d/d%03d", dirname, i / FANOUT, i % FANOUT);
}

static int check_event(int fd, int i, int wd)
{
	char path[PATH_MAX], buf[sizeof(struct inotify_event) + NAME_MAX + 1];
	struct inotify_event *ev = (void *)buf;
	int file, ret;

	dir_path(path, sizeof(path), i);
	strncat(path, "/file", sizeof(path) - strlen(path) - 1);
	file = open(path, O_CREAT | O_WRONLY, 0600);
	if (file < 0) {
		pr_perror("Can't create %s", path);
		return -1;
	}
	close(file);

	ret = read(fd, buf, sizeof(buf));
	if (ret < (int)sizeof(*ev)) {
		pr_perror("No event for %s", path);
		return -1;
	}
	if (ev->wd != wd || !(ev->mask & IN_CREATE) || strcmp(ev->name, "file")) {
		pr_err("Unexpected event for %s: wd %d (want %d) mask %#x name %s\n", path, ev->wd, wd, ev->mask,
		       ev->len ? ev->name : "");
		return -1;
	}
	return 0;
}

int main(int argc, char *argv[])
{
	int check[NR_CHECK] = { 0, NR_DIRS / 2, NR_DIRS - 1 };
	char path[PATH_MAX];
	int *wds, fd, i;

	test_init(argc, argv);

	wds = malloc(NR_DIRS * sizeof(*wds));
	if (!wds) {
		pr_perror("Can't allocate watch descriptors");
		return 1;
	}

	if (mkdir(dirname, 0700)) {
		pr_perror("Can't create %s", dirname);
		return 1;
	}

	fd = inotify_init1(0);
	if (fd < 0) {
		pr_perror("inotify_init1 failed");
		return 1;
	}

	for (i = 0; i < NR_DIRS; i++) {
		if (i % FANOUT == 0) {
			snprintf(path, sizeof(path), "%s/d%04d", dirname, i / FANOUT);
			if (mkdir(path, 0700)) {
				pr_perror("Can't create %s", path);
				return 1;
			}
		}
		dir_path(path, sizeof(path), i);
		if (mkdir(path, 0700)) {
			pr_perror("Can't create %s", path);
			return 1;
		}
		wds[i] = inotify_add_watch(fd, path, IN_CREATE);
		if (wds[i] < 0) {
			pr_perror("Can't watch %s", path);
			return 1;
		}
	}

	test_daemon();
	test_waitsig();

	for (i = 0; i < NR_CHECK; i++) {
		if (check_event(fd, check[i], wds[check[i]])) {
			fail("Watch %d was not restored", check[i]);
			return 1;
		}
	}

	pass();
	return 0;
}
