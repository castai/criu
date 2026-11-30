/*
 * IRMAP -- inode reverse mapping.
 *
 * Helps us to map inode number (and device) back to path
 * so that we can restore inotify/fanotify-s.
 *
 * Scanning _is_ slow, so we limit it with hints, which are
 * heuristically known places where notifies are typically put.
 */

#include <stdbool.h>
#include <fcntl.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#include "xmalloc.h"
#include "irmap.h"
#include "mount.h"
#include "log.h"
#include "util.h"
#include "image.h"
#include "stats.h"
#include "pstree.h"
#include "cr_options.h"

#include "protobuf.h"
#include "images/fsnotify.pb-c.h"
#include "images/fh.pb-c.h"

#include "live_irmap.c"

#undef LOG_PREFIX
#define LOG_PREFIX "irmap: "

/*
 * Every scanned node lands in the cache, so a container watching a large
 * tree (an IDE on a source checkout) fills it with hundreds of thousands of
 * entries. Keep the chains short.
 */
#define IRMAP_CACHE_BITS 16
#define IRMAP_CACHE_SIZE (1 << IRMAP_CACHE_BITS)
#define IRMAP_CACHE_MASK (IRMAP_CACHE_SIZE - 1)

static inline int irmap_hashfn(unsigned int s_dev, unsigned long i_ino)
{
	return (s_dev + i_ino) & IRMAP_CACHE_MASK;
}

struct irmap_walk;

struct irmap {
	unsigned int dev;
	unsigned long ino;
	char *path;
	struct irmap *next;
	bool revalidate;
	int nr_kids;
	struct irmap *kids;
	/* Progress of the scan rooted at this node, see irmap_scan(). */
	struct irmap_walk *walk;
};

/*
 * A pre-order walk of a scan root that can stop at a match and resume
 * there on the next lookup. Nodes already visited are in the cache, so no
 * lookup has to walk them again: resolving N watches under a root costs
 * one walk of the root instead of up to N.
 */
struct irmap_walk {
	bool started;
	bool done;
	int depth;
	int size;
	/* Directories being walked and the index of their next child. */
	struct irmap **dirs;
	int *next_kid;
};

static struct irmap *cache[IRMAP_CACHE_SIZE];

static struct irmap hints[] = {
	{
		.path = "/etc",
		.nr_kids = -1,
	},
	{
		.path = "/var/spool",
		.nr_kids = -1,
	},
	{
		.path = "/var/log",
		.nr_kids = -1,
	},
	{ .path = "/usr/share/dbus-1/services", .nr_kids = -1 },
	{ .path = "/usr/share/dbus-1/system-services", .nr_kids = -1 },
	{ .path = "/var/lib/polkit-1/localauthority", .nr_kids = -1 },
	{ .path = "/usr/share/polkit-1/actions", .nr_kids = -1 },
	{
		.path = "/lib/udev",
		.nr_kids = -1,
	},
	{
		.path = "/.",
		.nr_kids = 0,
	},
	{
		.path = "/no-such-path",
		.nr_kids = -1,
	},
	{},
};

/*
 * Update inode (and device) number and cache the entry
 */
static int irmap_update_stat(struct irmap *i)
{
	struct stat st;
	int mntns_root;
	unsigned hv;

	if (i->ino)
		return 0;

	mntns_root = get_service_fd(ROOT_FD_OFF);

	pr_debug("Refresh stat for %s\n", i->path);
	if (fstatat(mntns_root, i->path + 1, &st, AT_SYMLINK_NOFOLLOW)) {
		pr_pwarn("Can't stat %s", i->path);
		return -1;
	}

	i->revalidate = false;
	i->dev = MKKDEV(major(st.st_dev), minor(st.st_dev));
	i->ino = st.st_ino;
	if (!S_ISDIR(st.st_mode))
		i->nr_kids = 0; /* don't irmap_update_dir */

	hv = irmap_hashfn(i->dev, i->ino);
	i->next = cache[hv];
	cache[hv] = i;

	return 0;
}

/*
 * Update list of children, but don't cache any. Later
 * we'll scan them one-by-one and cache.
 */
static int irmap_update_dir(struct irmap *t)
{
	int fd, nr = 0, mntns_root;
	DIR *dfd;
	struct dirent *de;

	if (t->nr_kids >= 0)
		return 0;

	mntns_root = get_service_fd(ROOT_FD_OFF);

	pr_debug("Refilling %s dir\n", t->path);
	fd = openat(mntns_root, t->path + 1, O_RDONLY);
	if (fd < 0) {
		pr_pwarn("Can't open %s", t->path);
		return -1;
	}

	dfd = fdopendir(fd);
	if (!dfd) {
		pr_perror("Can't opendir %s", t->path);
		close(fd);
		return -1;
	}

	errno = 0;
	while ((de = readdir(dfd)) != NULL) {
		struct irmap *k;

		if (dir_dots(de))
			continue;

		nr++;
		if (xrealloc_safe(&t->kids, nr * sizeof(struct irmap)))
			goto out_err;

		k = &t->kids[nr - 1];

		k->kids = NULL;	 /* for xrealloc above */
		k->ino = 0;	 /* for irmap_update_stat */
		k->nr_kids = -1; /* for irmap_update_dir */
		k->path = xsprintf("%s/%s", t->path, de->d_name);
		if (!k->path)
			goto out_err;
	}

	if (errno) {
		pr_perror("Readdir failed");
		goto out_err;
	}

	closedir(dfd);
	t->nr_kids = nr;
	return 0;

out_err:
	xfree(t->kids);
	closedir(dfd);
	return -1;
}

static int irmap_walk_push(struct irmap_walk *w, struct irmap *t)
{
	if (w->depth == w->size) {
		int size = w->size ? w->size * 2 : 16;

		if (xrealloc_safe(&w->dirs, size * sizeof(*w->dirs)))
			return -1;
		if (xrealloc_safe(&w->next_kid, size * sizeof(*w->next_kid)))
			return -1;
		w->size = size;
	}

	w->dirs[w->depth] = t;
	w->next_kid[w->depth] = 0;
	w->depth++;
	return 0;
}

/*
 * Visit nodes under the root t, in the order a recursive pre-order walk
 * would, until one matches dev:ino. The walk resumes where the previous call
 * stopped; nodes visited before are found through the cache instead.
 */
static struct irmap *irmap_scan(struct irmap *t, unsigned int dev, unsigned long ino)
{
	struct irmap_walk *w = t->walk;

	if (!w) {
		w = xzalloc(sizeof(*w));
		if (!w)
			return NULL;
		t->walk = w;
	}

	if (w->done)
		return NULL;

	if (!w->started) {
		w->started = true;
		if (irmap_update_stat(t) || irmap_walk_push(w, t)) {
			w->done = true;
			return NULL;
		}
		if (t->dev == dev && t->ino == ino)
			return t;
	}

	while (w->depth > 0) {
		struct irmap *d = w->dirs[w->depth - 1];
		struct irmap *k;

		if (irmap_update_dir(d) || w->next_kid[w->depth - 1] >= d->nr_kids) {
			w->depth--;
			continue;
		}

		k = &d->kids[w->next_kid[w->depth - 1]++];
		if (irmap_update_stat(k))
			continue;
		/*
		 * Descend into k on the next step, also when it matches now:
		 * the next lookup resumes below it.
		 */
		if (irmap_walk_push(w, k)) {
			w->done = true;
			return (k->dev == dev && k->ino == ino) ? k : NULL;
		}
		if (k->dev == dev && k->ino == ino)
			return k;
	}

	w->done = true;
	return NULL;
}

static int irmap_revalidate(struct irmap *c, struct irmap **p)
{
	struct stat st;
	int mntns_root;

	mntns_root = get_service_fd(ROOT_FD_OFF);

	pr_debug("Revalidate stat for %s\n", c->path);
	if (fstatat(mntns_root, c->path + 1, &st, AT_SYMLINK_NOFOLLOW)) {
		/* File can be (re)moved, so just treat it as invalid */
		pr_perror("Can't stat %s", c->path);
		goto invalid;
	}

	if (c->dev != MKKDEV(major(st.st_dev), minor(st.st_dev)))
		goto invalid;
	if (c->ino != st.st_ino)
		goto invalid;

	c->revalidate = false;
	return 0;

invalid:
	pr_debug("\t%x:%lx is invalid\n", c->dev, c->ino);
	*p = c->next;
	xfree(c->path);
	xfree(c);
	return 1;
}

static bool doing_predump = false;


char *irmap_lookup(unsigned int s_dev, unsigned long i_ino)
{
	struct irmap *c, *h, **p;
	char *path = NULL;
	int hv;
	struct irmap_path_opt *o;

	pr_debug("Resolving %x:%lx path\n", s_dev, i_ino);

	/*
	 * If we're in predump, then processes already run
	 * and the root_item is already freed by that time.
	 * But the root service fd is already set by the
	 * irmap_predump_prep, so we just go ahead and scan.
	 */
	if (!doing_predump && __mntns_get_root_fd(root_item->pid->real) < 0)
		goto out;

	timing_start(TIME_IRMAP_RESOLVE);

	hv = irmap_hashfn(s_dev, i_ino);
	for (p = &cache[hv]; *p;) {
		c = *p;
		if (!(c->dev == s_dev && c->ino == i_ino)) {
			p = &(*p)->next;
			continue;
		}

		if (c->revalidate && irmap_revalidate(c, p))
			continue;

		pr_debug("\tFound %s in cache\n", c->path);
		path = c->path;
		goto out;
	}

	/* Let's scan any user provided paths first; since the user told us
	 * about them, hopefully they're more interesting than our hints.
	 */
	list_for_each_entry(o, &opts.irmap_scan_paths, node) {
		if (!live_irmap_root_covers_dev(o->ir->path, s_dev)) {
			pr_debug("Skipping %s: no mount of %#x under it\n", o->ir->path, s_dev);
			continue;
		}
		c = irmap_scan(o->ir, s_dev, i_ino);
		if (c) {
			pr_debug("\tScanned %s\n", c->path);
			path = c->path;
			goto out;
		}
	}

	for (h = hints; h->path; h++) {
		if (!live_irmap_root_covers_dev(h->path, s_dev)) {
			pr_debug("Skipping %s hint: no mount of %#x under it\n", h->path, s_dev);
			continue;
		}
		pr_debug("Scanning %s hint\n", h->path);
		c = irmap_scan(h, s_dev, i_ino);
		if (c) {
			pr_debug("\tScanned %s\n", c->path);
			path = c->path;
			goto out;
		}
	}

out:
	timing_stop(TIME_IRMAP_RESOLVE);
	return path;
}

/*
 * IRMAP pre-cache -- do early irmap scan on pre-dump to reduce
 * the freeze time on dump
 */

struct irmap_predump {
	unsigned int dev;
	unsigned long ino;
	FhEntry fh;
	struct irmap_predump *next;
};

static struct irmap_predump *predump_queue;

int irmap_queue_cache(unsigned int dev, unsigned long ino, FhEntry *fh)
{
	struct irmap_predump *ip;

	ip = xmalloc(sizeof(*ip));
	if (!ip)
		return -1;

	ip->dev = dev;
	ip->ino = ino;
	ip->fh = *fh;
	ip->fh.handle = xmemdup(fh->handle, FH_ENTRY_SIZES__min_entries * sizeof(uint64_t));
	if (!ip->fh.handle) {
		xfree(ip);
		return -1;
	}

	pr_debug("Queue %x:%lx for pre-dump\n", dev, ino);

	ip->next = predump_queue;
	predump_queue = ip;
	return 0;
}

int irmap_predump_prep(void)
{
	/*
	 * Tasks are about to get released soon, but
	 * we'll need to do FS scan for irmaps. In this
	 * scan we will need to know the root dir tasks
	 * live in. Need to make sure the respective fd
	 * (service) is set to that root, so that the
	 * scan works and doesn't race with the tasks
	 * dying or changind root.
	 */

	doing_predump = true;
	return __mntns_get_root_fd(root_item->pid->real) < 0 ? -1 : 0;
}

int irmap_predump_run(void)
{
	int ret = 0;
	struct cr_img *img;
	struct irmap_predump *ip;

	img = open_image_at(AT_FDCWD, CR_FD_IRMAP_CACHE, O_DUMP);
	if (!img)
		return -1;

	pr_info("Running irmap pre-dump\n");

	for (ip = predump_queue; ip; ip = ip->next) {
		pr_debug("\tchecking %x:%lx\n", ip->dev, ip->ino);
		ret = check_open_handle(ip->dev, ip->ino, &ip->fh);
		if (ret) {
			pr_err("Failed to resolve %x:%lx\n", ip->dev, ip->ino);
			break;
		}

		if (ip->fh.path) {
			IrmapCacheEntry ic = IRMAP_CACHE_ENTRY__INIT;

			pr_info("Irmap cache %x:%lx -> %s\n", ip->dev, ip->ino, ip->fh.path);
			ic.dev = ip->dev;
			ic.inode = ip->ino;
			ic.path = ip->fh.path;

			ret = pb_write_one(img, &ic, PB_IRMAP_CACHE);
			if (ret)
				break;
		}
	}

	close_image(img);
	return ret;
}

static int irmap_cache_one(IrmapCacheEntry *ie)
{
	struct irmap *ic;
	unsigned hv;

	ic = xmalloc(sizeof(*ic));
	if (!ic)
		return -1;

	ic->dev = ie->dev;
	ic->ino = ie->inode;
	ic->path = xstrdup(ie->path);
	if (!ie->path) {
		xfree(ic);
		return -1;
	}

	ic->nr_kids = 0;
	/*
	 * We've loaded entry from cache, thus we'll need to check
	 * whether it's still valid when find it in cache.
	 */
	ic->revalidate = true;

	pr_debug("Pre-cache %x:%lx -> %s\n", ic->dev, ic->ino, ic->path);

	hv = irmap_hashfn(ic->dev, ic->ino);
	ic->next = cache[hv];
	cache[hv] = ic;

	return 0;
}

static int open_irmap_cache(struct cr_img **img)
{
	int dir = AT_FDCWD;

	pr_info("Searching irmap cache in work dir\n");
in:
	*img = open_image_at(dir, CR_FD_IRMAP_CACHE, O_RSTR);
	if (dir != AT_FDCWD)
		close(dir);

	if (empty_image(*img)) {
		close_image(*img);
		if (dir == AT_FDCWD) {
			pr_info("Searching irmap cache in parent\n");
			if (open_parent(get_service_fd(IMG_FD_OFF), &dir))
				return -1;
			if (dir >= 0)
				goto in;
		}

		pr_info("No irmap cache\n");
		return 0;
	}

	if (!*img)
		return -1;

	pr_info("... done\n");
	return 1;
}

int irmap_load_cache(void)
{
	int ret;
	struct cr_img *img;

	/*
	 * The cache is a pure optimization: every entry is revalidated with
	 * fstatat before use. irmap_predump_run() rewrites it with O_TRUNC at
	 * the end of every pre-dump, so a dump killed between truncate and
	 * rewrite leaves it short. Skip a short file before open_image_at()
	 * prints an error for it: the log line alone is enough for callers
	 * that collect CRIU error output to fail the whole dump.
	 */
	{
		struct stat st;

		if (!stat("irmap-cache", &st) && st.st_size < 3 * sizeof(u32)) {
			/*
			 * Drop the short work-dir copy so open_irmap_cache()
			 * falls back to the parent images dir, which may hold
			 * a usable cache from an earlier pre-dump.
			 */
			pr_info("irmap cache is short (%ld bytes), ignoring\n", (long)st.st_size);
			unlink("irmap-cache");
		}
	}

	ret = open_irmap_cache(&img);
	if (ret < 0) {
		pr_err("irmap cache unreadable, ignoring\n");
		return 0;
	}
	if (ret == 0)
		return ret;

	pr_info("Loading irmap cache\n");
	while (1) {
		IrmapCacheEntry *ic;

		ret = pb_read_one_eof(img, &ic, PB_IRMAP_CACHE);
		if (ret <= 0)
			break;

		ret = irmap_cache_one(ic);
		if (ret < 0)
			break;

		irmap_cache_entry__free_unpacked(ic, NULL);
	}

	close_image(img);
	/*
	 * The cache is a pure optimization: every entry is revalidated with
	 * fstatat before use. A truncated or corrupt file — a dump retry can
	 * rewrite it while a straggling reader is still in it — must skip the
	 * rest of the cache, not fail the dump.
	 */
	if (ret < 0) {
		if (ret == -ENOMEM)
			pr_err("irmap cache: out of memory, ignoring the rest\n");
		else
			pr_err("irmap cache corrupt, ignoring the rest\n");
		ret = 0;
	}
	return ret;
}

int irmap_scan_path_add(char *path)
{
	struct irmap_path_opt *o;

	o = xzalloc(sizeof(*o));
	if (!o)
		return -1;

	o->ir = xzalloc(sizeof(*o->ir));
	if (!o->ir) {
		xfree(o);
		return -1;
	}

	o->ir->path = xstrdup(path);
	if (!o->ir->path) {
		xfree(o->ir);
		xfree(o);
		return -1;
	}
	o->ir->nr_kids = -1;
	list_add_tail(&o->node, &opts.irmap_scan_paths);
	return 0;
}
