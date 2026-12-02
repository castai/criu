/*
 * Live-migration page-server transfer.
 *
 * Sender: compressed pages are encoded by a pool of threads, a chunk at a
 * time, and sent in a few large writes. When the page server accepts it
 * (PS_IOV_OPEN2 with PS_OPEN2_F_BLOCKS), a dump without parent images
 * sends multi-page blocks (PS_IOV_ADD_F_COMPRESSED_BLOCKS); otherwise one
 * page per block, as upstream. Pre-dump chains and auto-dedup against
 * parents keep one page per block.
 *
 * Page server: compressed records are read through a connection buffer
 * instead of two recv() calls and one write() per record, and the pagemap
 * entry carries the block sizes and pages_per_block, as the local dump
 * writes them.
 *
 * TLS keeps the upstream per-page path on both sides.
 *
 * This file is included directly into page-xfer.c, at its end: it uses
 * the page-server helpers defined there.
 */

#include <pthread.h>
#include <sched.h>

/* Most pages read from the page pipe and encoded per round of sends. */
#define PS_COMPRESS_CHUNK_PAGES 1024
/* Fewer pages than this per slice cost more in hand-off than they save. */
#define PS_COMPRESS_MIN_SLICE_PAGES 64
#define PS_COMPRESS_MAX_THREADS	    8

/* Pages per compressed block of the open page-server xfer. */
static unsigned int live_ps_block_pages = 1;
static bool live_ps_want_blocks;

static u32 live_ps_open2_cmd(void)
{
	unsigned int block_pages = opts.compress_block_size / PAGE_SIZE;

	/*
	 * Multi-page blocks only for a dump without parent images: pre-dump
	 * chains and auto-dedup against parents keep one page per block.
	 */
	live_ps_want_blocks = opts.compress_mode && block_pages > 1 && !opts.tls && opts.mode == CR_DUMP &&
			      !opts.img_parent;
	return encode_ps_cmd(PS_IOV_OPEN2, live_ps_want_blocks ? PS_OPEN2_F_BLOCKS : 0);
}

static void live_ps_open2_done(char reply)
{
	live_ps_block_pages = 1;
	if (!live_ps_want_blocks)
		return;
	if ((reply & PS_OPEN2_REPLY_BLOCKS) && !(reply & PS_OPEN2_REPLY_PARENT))
		live_ps_block_pages = opts.compress_block_size / PAGE_SIZE;
	else
		pr_info("Page server takes one page per compressed block\n");
}

static u32 live_ps_add_cmd(u32 flags)
{
	if (!opts.compress_mode)
		return PS_IOV_ADD_F;
	if (live_ps_block_pages > 1 && (flags & PE_PRESENT))
		return PS_IOV_ADD_F_COMPRESSED_BLOCKS;
	return PS_IOV_ADD_F_COMPRESSED;
}

/* Largest wire record for one block of @pages pages: size field + payload. */
static size_t ps_record_bound(unsigned int pages)
{
	return sizeof(uint32_t) + BLOCK_COMPRESSED_SIZE_BOUND(pages);
}

/*
 * Compresses the blocks of one chunk in parallel. Slice k covers blocks
 * [k * nr_blocks / slices, (k + 1) * nr_blocks / slices) and writes its
 * records to its own region of the wire buffer, starting at its first
 * block times the record bound, so the slices are sent in order without
 * being moved. The pool lives while one page-server xfer is open: criu
 * forks between xfers, and must not do so with worker threads around.
 */
struct ps_compress_pool;

/* What a helper thread gets: its pool and its slice number. */
struct ps_compress_worker {
	struct ps_compress_pool *pool;
	unsigned int k;
};

struct ps_compress_pool {
	pthread_t threads[PS_COMPRESS_MAX_THREADS];
	struct ps_compress_worker workers[PS_COMPRESS_MAX_THREADS];
	unsigned int nr_threads;
	pthread_mutex_t lock;
	pthread_cond_t start;
	pthread_cond_t done;
	unsigned long gen;
	unsigned int pending;
	bool stop;

	unsigned int block_pages;
	unsigned long chunk_pages;
	size_t record_bound;

	/* The batch being compressed. */
	const char *src;
	char *wire;
	unsigned long nr_pages;
	unsigned long nr_blocks;
	unsigned int slices;
	int acceleration;
	bool force_raw;
	size_t used[PS_COMPRESS_MAX_THREADS + 1];
	int err[PS_COMPRESS_MAX_THREADS + 1];
};

static struct ps_compress_pool *ps_pool;
static char *ps_src, *ps_wire;

static unsigned long slice_first(struct ps_compress_pool *pool, unsigned int k)
{
	return pool->nr_blocks * k / pool->slices;
}

static void compress_slice(struct ps_compress_pool *pool, unsigned int k)
{
	unsigned long first = slice_first(pool, k), last = slice_first(pool, k + 1), b;
	char *out = pool->wire + first * pool->record_bound;
	size_t used = 0;

	pool->err[k] = 0;
	for (b = first; b < last; b++) {
		unsigned long first_page = b * pool->block_pages;
		unsigned int pages = min((unsigned long)pool->block_pages, pool->nr_pages - first_page);
		const char *block = pool->src + first_page * PAGE_SIZE;
		size_t block_bytes = (size_t)pages * PAGE_SIZE;
		char *payload = out + used + sizeof(uint32_t);
		uint32_t size;

		if (pool->force_raw) {
			/* Same as the local writer: zero blocks have no payload. */
			if (block_is_all_zero(block, pages)) {
				size = 0;
			} else {
				memcpy(payload, block, block_bytes);
				size = block_bytes;
			}
		} else {
			int r = compress_block(block, pages, payload, BLOCK_COMPRESSED_SIZE_BOUND(pages),
					       pool->acceleration);

			if (r < 0) {
				pool->err[k] = -1;
				break;
			}
			size = r;
		}
		memcpy(out + used, &size, sizeof(size));
		used += sizeof(size) + size;
	}
	pool->used[k] = used;
}

static void *compress_worker(void *arg)
{
	struct ps_compress_worker *w = arg;
	struct ps_compress_pool *pool = w->pool;
	unsigned int k = w->k;
	unsigned long seen = 0;

	pthread_mutex_lock(&pool->lock);
	while (1) {
		while (!pool->stop && pool->gen == seen)
			pthread_cond_wait(&pool->start, &pool->lock);
		if (pool->stop)
			break;
		seen = pool->gen;
		if (k >= pool->slices)
			continue;
		pthread_mutex_unlock(&pool->lock);
		compress_slice(pool, k);
		pthread_mutex_lock(&pool->lock);
		if (--pool->pending == 0)
			pthread_cond_signal(&pool->done);
	}
	pthread_mutex_unlock(&pool->lock);
	return NULL;
}

static void ps_compress_pool_destroy(void)
{
	struct ps_compress_pool *pool = ps_pool;
	unsigned int i;

	if (pool) {
		pthread_mutex_lock(&pool->lock);
		pool->stop = true;
		pthread_cond_broadcast(&pool->start);
		pthread_mutex_unlock(&pool->lock);
		for (i = 0; i < pool->nr_threads; i++)
			pthread_join(pool->threads[i], NULL);
		pthread_mutex_destroy(&pool->lock);
		pthread_cond_destroy(&pool->start);
		pthread_cond_destroy(&pool->done);
		xfree(pool);
		ps_pool = NULL;
	}
	xfree(ps_src);
	xfree(ps_wire);
	ps_src = ps_wire = NULL;
}

static unsigned int compress_thread_limit(void)
{
	cpu_set_t set;
	int cpus = 1;

	if (sched_getaffinity(0, sizeof(set), &set) == 0)
		cpus = CPU_COUNT(&set);
	return max(1, min(cpus, PS_COMPRESS_MAX_THREADS));
}

static int ps_compress_pool_init(unsigned int block_pages)
{
	struct ps_compress_pool *pool;
	unsigned int i, want;
	unsigned long chunk_pages = block_pages * max(1UL, (unsigned long)(PS_COMPRESS_CHUNK_PAGES / block_pages));
	size_t record_bound = ps_record_bound(block_pages);

	ps_src = xmalloc(chunk_pages * PAGE_SIZE);
	ps_wire = xmalloc(chunk_pages / block_pages * record_bound);
	pool = xzalloc(sizeof(*pool));
	if (!ps_src || !ps_wire || !pool) {
		xfree(pool);
		ps_compress_pool_destroy();
		return -1;
	}
	pthread_mutex_init(&pool->lock, NULL);
	pthread_cond_init(&pool->start, NULL);
	pthread_cond_init(&pool->done, NULL);
	pool->block_pages = block_pages;
	pool->chunk_pages = chunk_pages;
	pool->record_bound = record_bound;
	ps_pool = pool;

	/* The caller compresses slice 0 itself; helpers take the others. */
	want = compress_thread_limit() - 1;
	for (i = 0; i < want; i++) {
		pool->workers[i].pool = pool;
		pool->workers[i].k = i + 1;
		if (pthread_create(&pool->threads[i], NULL, compress_worker, &pool->workers[i])) {
			pr_warn("Compressing with %u threads: can't start more\n", i + 1);
			break;
		}
		pool->nr_threads++;
	}
	return 0;
}

static int compress_chunk(struct ps_compress_pool *pool, unsigned long nr_pages, bool force_raw, int acceleration)
{
	unsigned long min_slice_blocks = max(1UL, (unsigned long)(PS_COMPRESS_MIN_SLICE_PAGES / pool->block_pages));
	unsigned int k, slices;

	pool->src = ps_src;
	pool->wire = ps_wire;
	pool->nr_pages = nr_pages;
	pool->nr_blocks = DIV_ROUND_UP(nr_pages, pool->block_pages);
	pool->force_raw = force_raw;
	pool->acceleration = acceleration;
	slices = min((unsigned long)pool->nr_threads + 1, max(1UL, pool->nr_blocks / min_slice_blocks));
	pool->slices = slices;

	if (slices > 1) {
		pthread_mutex_lock(&pool->lock);
		pool->pending = slices - 1;
		pool->gen++;
		pthread_cond_broadcast(&pool->start);
		pthread_mutex_unlock(&pool->lock);
	}

	compress_slice(pool, 0);

	if (slices > 1) {
		pthread_mutex_lock(&pool->lock);
		while (pool->pending)
			pthread_cond_wait(&pool->done, &pool->lock);
		pthread_mutex_unlock(&pool->lock);
	}

	for (k = 0; k < slices; k++)
		if (pool->err[k])
			return -1;
	return 0;
}

/*
 * The wire format is one record per block (a page, unless the page server
 * accepted PS_IOV_ADD_F_COMPRESSED_BLOCKS): a uint32_t size, then the LZ4
 * payload (size < block bytes), the raw block (size == block bytes) or
 * nothing for a zero block (size == 0). Records of a whole chunk are built
 * in one buffer, in parallel, and sent in a few large writes.
 */
static int live_write_pages_to_server_compressed(struct page_xfer *xfer, int p, unsigned long len)
{
	int acceleration = LZ4_DEFAULT_ACCELERATION;
	unsigned long off = 0;

	if (opts.tls)
		return write_pages_to_server_compressed(xfer, p, len);

	if (opts.compress_acceleration)
		acceleration = opts.compress_acceleration;

	/* The pool is sized for the block size the page server took. */
	if (ps_pool && ps_pool->block_pages != live_ps_block_pages)
		ps_compress_pool_destroy();
	if (!ps_pool && ps_compress_pool_init(live_ps_block_pages))
		return -1;

	if (live_ps_block_pages > 1) {
		uint32_t block_pages = live_ps_block_pages;

		if (send_full(xfer->sk, &block_pages, sizeof(block_pages), "pages per block"))
			return -1;
	}

	while (off < len) {
		unsigned long nr = min((len - off) / PAGE_SIZE, ps_pool->chunk_pages);
		unsigned int k;

		if (nr == 0) {
			pr_err("Page data length %lu is not page aligned\n", len);
			return -1;
		}
		if (read_pipe_full(p, ps_src, nr * PAGE_SIZE))
			return -1;
		off += nr * PAGE_SIZE;

		if (compress_chunk(ps_pool, nr, xfer->force_raw, acceleration))
			return -1;

		for (k = 0; k < ps_pool->slices; k++) {
			const char *region = ps_wire + slice_first(ps_pool, k) * ps_pool->record_bound;

			if (send_full(xfer->sk, region, ps_pool->used[k], "compressed pages"))
				return -1;
		}
	}

	return 0;
}

static void live_ps_close_xfer(void)
{
	ps_compress_pool_destroy();
	live_ps_block_pages = 1;
}

/* Answer the blocks bit only when asked: older senders test the reply for non-zero. */
static char live_ps_open2_reply(struct page_server_iov *pi)
{
	if ((decode_ps_flags(pi->cmd) & PS_OPEN2_F_BLOCKS) && !opts.tls)
		return PS_OPEN2_REPLY_BLOCKS;
	return 0;
}

/* Holds at least one whole record of the largest block. */
#define PS_RECV_WINDOW (2 * MAX_BLOCK_SIZE)

/*
 * Bytes the page server read from its socket ahead of the command that
 * owns them. Only the compressed-pages receive fills it: it reads the
 * stream in large chunks, past the end of its own records, and every
 * later reader of the socket takes the leftover first.
 */
static struct {
	char *buf;
	size_t off;
	size_t len;
} ps_rbuf;

static size_t ps_rbuf_avail(void)
{
	return ps_rbuf.len - ps_rbuf.off;
}

static void live_ps_rbuf_reset(void)
{
	ps_rbuf.off = ps_rbuf.len = 0;
}

/* Read more of the stream until at least @need bytes are buffered. */
static int ps_rbuf_fill(int sk, size_t need)
{
	if (!ps_rbuf.buf) {
		ps_rbuf.buf = xmalloc(PS_RECV_WINDOW);
		if (!ps_rbuf.buf)
			return -1;
	}
	if (ps_rbuf.off + need > PS_RECV_WINDOW) {
		memmove(ps_rbuf.buf, ps_rbuf.buf + ps_rbuf.off, ps_rbuf_avail());
		ps_rbuf.len -= ps_rbuf.off;
		ps_rbuf.off = 0;
	}
	while (ps_rbuf_avail() < need) {
		ssize_t n = recv(sk, ps_rbuf.buf + ps_rbuf.len, PS_RECV_WINDOW - ps_rbuf.len, 0);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			pr_perror("Can't read compressed pages");
			return -1;
		}
		if (n == 0) {
			pr_err("Unexpected EOF reading compressed pages\n");
			return -1;
		}
		ps_rbuf.len += n;
	}
	return 0;
}

/* Copy up to @size buffered bytes to @buf; returns how many were copied. */
static size_t ps_rbuf_take(void *buf, size_t size)
{
	size_t n = min(size, ps_rbuf_avail());

	memcpy(buf, ps_rbuf.buf + ps_rbuf.off, n);
	ps_rbuf.off += n;
	return n;
}

/* recv_full_or_eof() that takes what ps_rbuf holds first. */
static ssize_t live_ps_recv_full_or_eof(int sk, void *buf, size_t size, const char *what)
{
	size_t n = ps_rbuf_take(buf, size);
	ssize_t ret;

	if (n == size)
		return n;
	ret = recv_full_or_eof(sk, (char *)buf + n, size - n, what);
	if (ret == 0 && n) {
		pr_err("Unexpected EOF reading %s\n", what);
		return -1;
	}
	return ret < 0 ? ret : (ssize_t)(n + ret);
}

/*
 * page_server_add() reads raw pages with splice from the socket: hand it
 * what ps_rbuf already holds first.
 */
static int live_page_server_add_buffered(struct page_xfer *lxfer, size_t *len)
{
	while (*len > 0 && ps_rbuf_avail()) {
		size_t chunk = min(min(*len, ps_rbuf_avail()), (size_t)cxfer.pipe_size);

		if (write_fd_full(cxfer.p[1], ps_rbuf.buf + ps_rbuf.off, chunk))
			return -1;
		ps_rbuf.off += chunk;
		if (write_pages_loc(lxfer, cxfer.p[0], chunk))
			return -1;
		*len -= chunk;
	}
	return 0;
}

static int append_payload(struct page_xfer *lxfer, char *out, size_t *out_len, const char *src, size_t size)
{
	if (*out_len + size > PS_RECV_WINDOW) {
		if (write_pages_image_data(lxfer, out, *out_len))
			return -1;
		*out_len = 0;
	}
	memcpy(out + *out_len, src, size);
	*out_len += size;
	return 0;
}

/*
 * Receive the records of one PS_IOV_ADD_F_COMPRESSED(_BLOCKS) command
 * (see live_write_pages_to_server_compressed()) through ps_rbuf. Payloads
 * are compacted and written to the pages image in large writes.
 */
static int recv_compressed_records(int sk, struct page_xfer *lxfer, unsigned long nr_pages, unsigned int block_pages,
				   uint32_t *sizes, uint64_t *total, bool *all_raw, u32 *flags)
{
	static char *out;
	unsigned long nr_blocks = DIV_ROUND_UP(nr_pages, block_pages);
	bool payload_started = false;
	size_t out_len = 0;
	unsigned long b;

	if (!out) {
		out = xmalloc(PS_RECV_WINDOW);
		if (!out)
			return -1;
	}

	for (b = 0; b < nr_blocks; b++) {
		unsigned int pages = min((unsigned long)block_pages, nr_pages - b * block_pages);
		size_t block_bytes = (size_t)pages * PAGE_SIZE;
		uint32_t cs;

		if (ps_rbuf_avail() < sizeof(cs) && ps_rbuf_fill(sk, sizeof(cs)))
			return -1;
		memcpy(&cs, ps_rbuf.buf + ps_rbuf.off, sizeof(cs));
		if (cs > block_bytes) {
			pr_err("Invalid compressed size %u from network for a %zu-byte block\n", cs, block_bytes);
			return -1;
		}
		if (ps_rbuf_avail() < sizeof(cs) + cs && ps_rbuf_fill(sk, sizeof(cs) + cs))
			return -1;
		ps_rbuf.off += sizeof(cs);

		sizes[b] = cs;
		*total += cs;
		if (cs != block_bytes)
			*all_raw = false;

		if (cs > 0) {
			if (!payload_started) {
				payload_started = true;
				if (cs == block_bytes && align_pages_image_payload(lxfer, flags))
					return -1;
			}
			if (append_payload(lxfer, out, &out_len, ps_rbuf.buf + ps_rbuf.off, cs))
				return -1;
			ps_rbuf.off += cs;
		}
	}

	if (out_len && write_pages_image_data(lxfer, out, out_len))
		return -1;
	return 0;
}

/*
 * page_server_add_compressed() for one or @multi_page pages per block,
 * received through ps_rbuf. Over TLS the upstream per-page path is used.
 */
static int live_page_server_add_compressed(int sk, struct page_server_iov *pi, u32 flags, bool multi_page)
{
	unsigned int block_pages = 1;
	unsigned long nr_blocks;
	struct page_xfer *lxfer = &cxfer.loc_xfer;
	struct iovec iov;
	uint32_t *compressed_size;
	uint64_t total_compressed_size = 0;
	bool all_raw = true;

	if (opts.tls) {
		if (multi_page) {
			pr_err("Compressed blocks are not supported over TLS\n");
			return -1;
		}
		return page_server_add_compressed(sk, pi, flags);
	}

	if (validate_page_server_iov(pi, flags))
		return -1;
	pr_debug("Adding compressed %" PRIx64 " - %" PRIx64 "\n", pi->vaddr, pi->vaddr + pi->nr_pages * PAGE_SIZE);

	if (prep_loc_xfer(pi))
		return -1;

	psi2iovec(pi, &iov);

	if (!(flags & PE_PRESENT)) {
		/* Non-present pages: write pagemap immediately */
		if (write_pagemap_loc(lxfer, &iov, flags))
			return -1;
		return 0;
	}

	if (opts.auto_dedup && lxfer->parent != NULL) {
		int ret = dedup_one_iovec(lxfer->parent, encode_pointer(iov.iov_base), iov.iov_len);

		if (ret == -1) {
			pr_err("Auto-deduplication failed\n");
			return -1;
		}
	}

	if (multi_page) {
		uint32_t bp;

		if (live_ps_recv_full_or_eof(sk, &bp, sizeof(bp), "pages per block") != sizeof(bp))
			return -1;
		if (bp == 0 || bp > MAX_BLOCK_PAGES) {
			pr_err("Invalid pages per block %u from network\n", bp);
			return -1;
		}
		block_pages = bp;
	}
	nr_blocks = DIV_ROUND_UP(pi->nr_pages, block_pages);

	compressed_size = xmalloc(nr_blocks * sizeof(uint32_t));
	if (!compressed_size)
		return -1;

	if (recv_compressed_records(sk, lxfer, pi->nr_pages, block_pages, compressed_size, &total_compressed_size,
				    &all_raw, &flags)) {
		xfree(compressed_size);
		return -1;
	}

	/* Write pagemap entry with compression metadata */
	{
		PagemapEntry pe = PAGEMAP_ENTRY__INIT;
		PagemapBlocks blocks = PAGEMAP_BLOCKS__INIT;

		pe.vaddr = encode_pointer(iov.iov_base);
		pe.nr_pages = pi->nr_pages;
		pe.has_flags = true;
		pe.flags = flags;
		pe.has_nr_pages = true;
		if (!all_raw) {
			blocks.block_sizes = compressed_size;
			blocks.n_block_sizes = nr_blocks;
			blocks.total_payload_size = total_compressed_size;
			blocks.pages_per_block = block_pages;
			pe.blocks = &blocks;
		}

		if (pb_write_one(lxfer->pmi, &pe, PB_PAGEMAP) < 0) {
			xfree(compressed_size);
			return -1;
		}
	}

	xfree(compressed_size);
	return 0;
}
