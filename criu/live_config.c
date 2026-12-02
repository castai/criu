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

/* Smaller than DEFAULT_BLOCK_SIZE: same ratio on memory images, finer restore jobs. */
#define PAGE_SERVER_BLOCK_SIZE (64UL * 1024)

/*
 * A dump to a page server sends multi-page blocks when the page server
 * accepts them (PS_IOV_ADD_F_COMPRESSED_BLOCKS, see live_page_xfer.c) and
 * falls back to one page per block otherwise. Lazy pages are served page
 * by page and the image streamer assumes one block per page: those keep
 * the upstream page-sized default and limit.
 */
static bool live_page_server_takes_blocks(void)
{
	return opts.use_page_server && !opts.lazy_pages && !opts.stream;
}

#ifdef CONFIG_LZ4
/* Called by check_options() before the upstream block size default. */
static void live_compress_block_default(void)
{
	if (opts.compress_block_size == 0 && live_page_server_takes_blocks())
		opts.compress_block_size = PAGE_SERVER_BLOCK_SIZE;
}
#endif
