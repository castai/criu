/*
 * Live-migration option defaults.
 *
 * This file is included directly into config.c.
 */

/* Called at the end of init_opts(). */
static void live_init_opts(void)
{
	/*
	 * Auto: a restore of one large compressed object (e.g. a shared
	 * memory segment) is otherwise decoded by one thread while the root
	 * task waits for it. See live_compression.c for where threads run.
	 */
	opts.decompress_threads = 0;
}
