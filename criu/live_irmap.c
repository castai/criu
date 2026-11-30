/*
 * Live-migration irmap scan-root coverage.
 *
 * A file with st_dev == dev can only live at or under a mount of that
 * device, so a scan root can reach the watch only when the mount the
 * root itself sits in is of that device (the walk stays inside it), or
 * when a mount of the device hangs below the root (the walk descends
 * into it). Path chains are cut at mount boundaries, so a root under
 * the NFS mount cannot reach overlay files, however the mount tree
 * looks. Roots that cover nothing are skipped before any walk.
 *
 * ns_mountpoint values are relative to the mount namespace root and
 * carry a "./" prefix ("." alone for the root mount), while scan roots
 * are absolute: normalize before comparing, or every containment test
 * fails and the root mount ends up covering everything.
 *
 * Also here: the resumable scan that replaces upstream irmap_scan().
 *
 * This file is included directly into irmap.c, after irmap_update_dir():
 * the scan needs struct irmap and the update helpers.
 */

static bool live_irmap_root_covers_dev(char *root, unsigned int dev)
{
	struct mount_info *m, *containing = NULL;
	bool known = false;
	char root_buf[PATH_MAX];
	char *root_norm;
	size_t containing_len = 0;

	root_norm = root;
	if (root[0] != '/') {
		snprintf(root_buf, sizeof(root_buf), "/%s", root);
		root_norm = root_buf;
	}

#define nsmp(m) (!strcmp((m)->ns_mountpoint, ".") ? "/" : \
		 strncmp((m)->ns_mountpoint, "./", 2) ? (m)->ns_mountpoint : (m)->ns_mountpoint + 1)

	for (m = mntinfo; m; m = m->next) {
		if (m->s_dev != dev)
			continue;
		known = true;
		if (is_sub_path(nsmp(m), root_norm))
			return true;
	}

	for (m = mntinfo; m; m = m->next) {
		char *mnp = nsmp(m);
		size_t len = strlen(mnp);

		if (!is_sub_path(root_norm, mnp))
			continue;
		/*
		 * Overmounts share a mountpoint, so ties ARE possible: skip
		 * shadowed mounts and keep the visible (topmost) one, the
		 * only one whose contents the scan can actually see.
		 */
		if (mnt_is_overmounted(m))
			continue;
		if (!containing || len >= containing_len) {
			containing = m;
			containing_len = len;
		}
	}

#undef nsmp

	if (containing && containing->s_dev == dev)
		return true;

	/* Device missing from the mount table keeps the blind behavior. */
	return !known;
}

/*
 * Resumable irmap scan.
 *
 * Upstream irmap_scan() walks a scan root from the top on every lookup.
 * A container watching a large tree (an IDE on a source checkout) has one
 * watch per directory, so resolving N watches walks the root up to N times.
 *
 * live_irmap_scan() keeps one pre-order walk per scan root that stops at a
 * match and resumes there on the next lookup. Nodes already visited are in
 * the cache, so no lookup has to walk them again: resolving N watches under
 * a root costs one walk of the root.
 *
 * The walk state lives in a list keyed by the root node, so struct irmap
 * stays as upstream defines it. There are only a few scan roots (the user
 * paths and the hints).
 */
/* Replaced by live_irmap_scan(), kept to stay close to upstream. */
static __maybe_unused struct irmap *irmap_scan(struct irmap *t, unsigned int dev, unsigned long ino);

struct irmap_walk {
	struct irmap *root;
	bool started;
	bool done;
	int depth;
	int size;
	/* Directories being walked and the index of their next child. */
	struct irmap **dirs;
	int *next_kid;
	struct irmap_walk *next;
};

static struct irmap_walk *irmap_walks;

static struct irmap_walk *irmap_walk_get(struct irmap *root)
{
	struct irmap_walk *w;

	for (w = irmap_walks; w; w = w->next)
		if (w->root == root)
			return w;

	w = xzalloc(sizeof(*w));
	if (!w)
		return NULL;
	w->root = root;
	w->next = irmap_walks;
	irmap_walks = w;
	return w;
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
 * Drop-in for irmap_scan(): visits nodes under the root t, in the order a
 * recursive pre-order walk would, until one matches dev:ino. The walk resumes
 * where the previous call stopped; nodes visited before are found through
 * the cache instead.
 */
static struct irmap *live_irmap_scan(struct irmap *t, unsigned int dev, unsigned long ino)
{
	struct irmap_walk *w = irmap_walk_get(t);

	if (!w || w->done)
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
