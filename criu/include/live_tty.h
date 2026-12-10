#ifndef __LIVE_TTY_H__
#define __LIVE_TTY_H__

#include <stdbool.h>

struct tty_info;

/* A hung-up CTTY entry is accepted: it is restored from the session's slave. */
bool live_tty_hung_up_ctty_ok(int type, unsigned int sid, bool all_missing);

/* Mark CTTY descriptors that must be delivered by the slave's task. */
int live_tty_setup_ctty_from_slave(void);

/* Deliver the CTTY descriptors backed by this slave to their tasks. */
int live_tty_serve_ctty(struct tty_info *slave, int slave_fd);

#endif
