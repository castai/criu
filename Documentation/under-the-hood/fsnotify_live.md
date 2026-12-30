# FSNotify: inotify limits on restore (Live)

This page describes the Live-only inotify behavior of `criu/live_inotify.c`.
Upstream behavior is in [fsnotify.md](fsnotify.md).

## Who pays for a restored instance

The kernel charges an inotify instance to the `(user namespace, euid)` of the task that calls `inotify_init1()`.
It charges every watch to the instance that holds it, not to the task that adds the watch.
`fs.inotify.max_user_instances` and `max_user_watches` limit each user of the initial user namespace.
A charge in a child user namespace also counts against the owner of that namespace in the parent.

Upstream CRIU calls `inotify_init1()` before it restores the task's credentials,
so root pays for every restored instance.
The Live code switches the euid of the task to the dumped euid for the `inotify_init1()` call,
then switches back.
CRIU adds the watches with its own credentials, and the kernel charges them to the instance.
If the switch fails, CRIU logs a warning and creates the remaining instances of the task under its own euid.

The switch resets the dumpable flag of the mm, and the task sets it back after the call.
In that window, an open of the task's `/proc/<pid>/` files needs `CAP_SYS_PTRACE` in the initial user namespace.
Without a restored user namespace, the other restored tasks are still real root and have it.

Limits:
- **User namespaces:** CRIU does not switch when the restore has a user namespace (`CLONE_NEWUSER` in `root_ns_mask`).
  The other restored tasks would fail to open `/proc/<pid>/` files in the window.
  The parent level charges the namespace owner anyway.
- **Fd master and threads:** CRIU uses the dumped euid of the fd master's thread-group leader.
  A shared fd that another task created, or an instance that a thread with another euid created,
  gets another payer than before the dump.
- **Old images:** credentials in a separate image give no dumped euid. CRIU then uses its own euid.
- **Fanotify:** groups stay with CRIU's credentials, because `fanotify_init()` needs `CAP_SYS_ADMIN` for some flags.
- **Full counters:** when the dumped user is at its limit on the node, CRIU raises the limit, as described below.
  It does not charge root instead, also when root has room. If CRIU cannot raise the limit, the restore fails.

## Raise of the limits

When a limit is full on restore, CRIU raises it and retries the call:
- `ENOSPC` from `inotify_add_watch()` adds 2^18 to `fs.inotify.max_user_watches`.
- `EMFILE` from `inotify_init1()` adds 2^8 to `fs.inotify.max_user_instances`.

The kernel exports no per-user usage, so CRIU cannot raise a limit in advance. It reacts to the error.
CRIU writes through its own `/proc` fd, and never above `INT_MAX`.
Each restored process raises a limit at most `max(8, roundup(2 * need / step))` times.
`need` is the number of watches or instances in the images of the container. A shared instance counts once.
The limits apply to every user of the node and stay until the node restarts.

CRIU writes only a higher value than it read.
Another writer (for example cri-proxy of castai/live) can write between the read and the write,
and CRIU then overwrites that raise. The next failed call raises the limit again.
The write needs euid 0 of the initial user namespace.
In a restored user namespace whose root does not map to host uid 0, the write fails, and CRIU does not raise.
CRIU logs each raise at warning level: `Raised fs.inotify.max_user_watches from <old> to <new> after ENOSPC`,
or `Raised fs.inotify.max_user_instances from <old> to <new> after EMFILE`.
