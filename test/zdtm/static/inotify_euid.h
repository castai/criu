#ifndef ZDTM_INOTIFY_EUID_H_
#define ZDTM_INOTIFY_EUID_H_

#include <sys/types.h>

/* Sets only the euid, so that the test can switch back to root */
extern int set_euid(uid_t euid);
/* The number of watches of an inotify fd, from its fdinfo */
extern int count_watches(int fd);

#endif /* ZDTM_INOTIFY_EUID_H_ */
