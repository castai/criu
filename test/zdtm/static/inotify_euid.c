#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "zdtmtst.h"
#include "inotify_euid.h"

int set_euid(uid_t euid)
{
	if (setresuid(-1, euid, -1)) {
		pr_perror("Can't set euid %u", euid);
		return -1;
	}
	return 0;
}

int count_watches(int fd)
{
	char path[64], line[256];
	int n = 0;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
	f = fopen(path, "r");
	if (!f) {
		pr_perror("Can't open %s", path);
		return -1;
	}
	while (fgets(line, sizeof(line), f))
		if (!strncmp(line, "inotify wd:", 11))
			n++;
	fclose(f);
	return n;
}
