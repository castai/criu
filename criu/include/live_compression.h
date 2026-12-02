#ifndef __CR_LIVE_COMPRESSION_H__
#define __CR_LIVE_COMPRESSION_H__

#include <stdbool.h>

/*
 * Live-migration decode threading, see live_compression.c: restored task
 * processes decode serially, asyncd lifts the ban for itself.
 */
#ifdef CONFIG_LZ4
void live_decompress_threads_forbid(bool forbid);
#else
static inline void live_decompress_threads_forbid(bool forbid)
{
}
#endif

#endif /* __CR_LIVE_COMPRESSION_H__ */
