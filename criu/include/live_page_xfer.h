#ifndef __CR_LIVE_PAGE_XFER_H__
#define __CR_LIVE_PAGE_XFER_H__

/*
 * Live-migration page-server transfer, see live_page_xfer.c.
 *
 * This file is included into page-xfer.c after the page-server commands
 * are defined; live_page_xfer.c is included at its end.
 */

/*
 * Like PS_IOV_ADD_F_COMPRESSED, but the payload starts with a uint32_t
 * pages-per-block and then has one record per block instead of per page.
 * Sent only to a page server that accepted PS_OPEN2_F_BLOCKS.
 */
#define PS_IOV_ADD_F_COMPRESSED_BLOCKS 9

/*
 * PS_IOV_OPEN2 flag: the sender can use PS_IOV_ADD_F_COMPRESSED_BLOCKS.
 * Older page servers mask command flags off and answer with plain 0/1,
 * newer ones set PS_OPEN2_REPLY_BLOCKS only when asked, so neither side
 * ever sees a reply or a command it does not understand.
 */
#define PS_OPEN2_F_BLOCKS     1
#define PS_OPEN2_REPLY_PARENT 1
#define PS_OPEN2_REPLY_BLOCKS 2

/* Sender. */
static u32 live_ps_open2_cmd(void);
static void live_ps_open2_done(char reply);
static u32 live_ps_add_cmd(u32 flags);
static int live_write_pages_to_server_compressed(struct page_xfer *xfer, int p, unsigned long len);
static void live_ps_close_xfer(void);

/* Page server. */
static char live_ps_open2_reply(struct page_server_iov *pi);
static void live_ps_rbuf_reset(void);
static ssize_t live_ps_recv_full_or_eof(int sk, void *buf, size_t size, const char *what);
static int live_page_server_add_compressed(int sk, struct page_server_iov *pi, u32 flags, bool multi_page);
static int live_page_server_add_buffered(struct page_xfer *lxfer, size_t *len);

#endif /* __CR_LIVE_PAGE_XFER_H__ */
