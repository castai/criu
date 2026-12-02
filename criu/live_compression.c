/*
 * Live-migration decode threading.
 *
 * Decode threads default to auto (see live_init_opts()), so a large
 * compressed object such as a shared memory segment is not decoded by one
 * thread while the root task waits for it.
 *
 * Restored task processes must not start decode workers: a task creates
 * its children after preparing its memory, and a worker thread takes a TID
 * in the restored pid namespace, which can be a pid criu still has to give
 * to a task or thread ("Can't fork for N: File exists"). asyncd runs after
 * every task exists and exits before threads are restored, so it lifts the
 * ban for itself.
 *
 * This file is included directly into compression.c.
 */

static bool live_decompress_threads_forbidden;

void live_decompress_threads_forbid(bool forbid)
{
	live_decompress_threads_forbidden = forbid;
}
