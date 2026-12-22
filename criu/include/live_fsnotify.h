
#ifndef __LIVE_FSNOTIFY_H__
#define __LIVE_FSNOTIFY_H__

#include "images/core.pb-c.h"

struct task_restore_args;

/* Ghost-file inotify watches the restorer re-arms after ghost cleanup. */
int live_fsnotify_collect_restorer_args(struct task_restore_args *ta);

/* Remember the dumped euid of the task: its inotify instances are created under it. */
void live_inotify_save_dumped_euid(CoreEntry *core);

#endif
