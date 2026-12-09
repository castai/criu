#ifndef __LIVE_FSNOTIFY_H__
#define __LIVE_FSNOTIFY_H__

struct task_restore_args;

/* Ghost-file inotify watches the restorer re-arms after ghost cleanup. */
int live_fsnotify_collect_restorer_args(struct task_restore_args *ta);

#endif
