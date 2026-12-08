#ifndef __LIVE_FSNOTIFY_H__
#define __LIVE_FSNOTIFY_H__

struct file_desc;
struct task_restore_args;

int live_fsnotify_collect_restorer_args(struct file_desc *d, int inotify_fd,
					struct task_restore_args *ta);

#endif
