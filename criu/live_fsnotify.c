/*
 * Live-migration inotify/fanotify watch handling.
 *
 * Upstream CRIU fails the whole dump when a watch target has no
 * resolvable path, and drops ghost-file watches at restore when the
 * ghost name is unlinked. Both are wrong for live migration:
 *
 *  - A watch with no path is only dumpable when its target was dumped
 *    as a ghost file (deleted while still open) — anything else is a
 *    resolution bug that must fail loudly instead of silently losing
 *    the watch. The decision needs the ghost registry, which is only
 *    complete after every file of every task has been dumped, so the
 *    watch is deferred to fsnotify_resolve_pending().
 *
 *  - At restore, the ghost-file remap re-arms the watch on the
 *    re-created ghost file, and the restorer unlinks the ghost name
 *    twice afterwards. Either unlink can run fsnotify_inoderemove()
 *    on the inode and IN_IGNORED the just-armed watch: the restored
 *    task keeps writing to an fd whose watch no longer fires. The
 *    target fd is pinned above the task's fd range so the ghost
 *    dentry survives both unlinks; FD_CLOEXEC releases it at the
 *    final exec, after every ghost unlink has happened.
 *
 * Also here: the irmap scan-root coverage test. A file with
 * st_dev == dev lives only inside mounts of that device, so a scan
 * root can reach the watch only when the mount the root sits in is
 * of that device, or when a mount of the device hangs below the
 * root. Roots that cover nothing are skipped before any walk: a path
 * list that includes an unrelated or network mount cannot stall the
 * dump on trees the watch cannot be in anyway.
 *
 * Also here: the overlay path lookup that replaces upstream's per-watch
 * find_path_on_overlay() walk with one resumable walk per mount.
 *
 * This file is included directly into fsnotify.c. The irmap hook
 * (live_irmap_root_covers_dev) is included into irmap.c from
 * live_irmap.c.
 */

static LIST_HEAD(pending_watches);
static LIST_HEAD(handle_failures);

struct pending_watch {
	struct list_head list;
	u32 s_dev;
	u64 i_ino;
};

/* Failure metadata is keyed by watch identity so no public function signature changes. */
struct handle_failure {
	struct list_head list;
	u32 s_dev;
	u64 i_ino;
	int code;
	int mnt_id;
	const char *mountpoint;
	const char *fstype;
	u32 bytes;
	u32 type;
};

static struct handle_failure *find_handle_failure(u32 s_dev, u64 i_ino)
{
	struct handle_failure *h;

	list_for_each_entry(h, &handle_failures, list) {
		if (h->s_dev == s_dev && h->i_ino == i_ino)
			return h;
	}
	return NULL;
}

static void forget_handle_failure(u32 s_dev, u64 i_ino)
{
	struct handle_failure *h = find_handle_failure(s_dev, i_ino);

	if (h) {
		list_del(&h->list);
		xfree(h);
	}
}

static void clear_handle_failures(void)
{
	struct handle_failure *h, *n;

	list_for_each_entry_safe(h, n, &handle_failures, list)
		xfree(h);
	INIT_LIST_HEAD(&handle_failures);
}

static void record_handle_failure(u32 s_dev, u64 i_ino, FhEntry *f_handle, const struct mount_info *m, int result)
{
	struct handle_failure *h;

	if (result >= 0)
		return;
	h = find_handle_failure(s_dev, i_ino);
	if (!h) {
		h = xzalloc(sizeof(*h));
		if (!h)
			return;
		h->s_dev = s_dev;
		h->i_ino = i_ino;
		list_add_tail(&h->list, &handle_failures);
	}
	h->code = result;
	h->mnt_id = m->mnt_id;
	h->mountpoint = m->ns_mountpoint;
	h->fstype = m->fstype->name;
	h->bytes = f_handle->bytes;
	h->type = f_handle->type;
}

void fsnotify_log_handle_attempt(u32 s_dev, u64 i_ino, const char *what)
{
	struct handle_failure *h = find_handle_failure(s_dev, i_ino);

	if (!h || !h->code) {
		pr_err("watch 0x%x:0x%" PRIx64 ": %s (no open_by_handle_at error was recorded)\n", s_dev, i_ino, what);
		return;
	}
	pr_err("watch 0x%x:0x%lx: %s; last open_by_handle_at on mnt %d (%s, %s) failed with %d (%s), handle type %#x bytes %#x\n",
	       s_dev, i_ino, what, h->mnt_id, h->mountpoint ?: "?", h->fstype ?: "?", -h->code,
	       strerror(-h->code), h->type, h->bytes);
}

/*
 * Per-watch resolution summary, built while alloc_openable() walks the
 * mounts and reported by live_fsnotify_report_unresolved_handle() when a
 * watch ends up with no path. Kept here so the upstream fsnotify.c only
 * carries one-line seams.
 */
static char res_summary[512];
static size_t res_off;
static int res_last_err;

void live_fsnotify_resolution_reset(void)
{
	res_off = 0;
	res_last_err = 0;
	res_summary[0] = '\0';
}

void live_fsnotify_resolution_mount_skip(struct mount_info *m, int err)
{
	res_last_err = err;
	if (res_off < sizeof(res_summary))
		res_off += snprintf(res_summary + res_off,
				    sizeof(res_summary) - res_off,
				    "mnt %d(%s): %s; ",
				    m->mnt_id, m->fstype->name, strerror(err));
}

/*
 * Directories on other filesystems (procfs, sysfs, tmpfs mounts under the
 * overlay root) cannot contain the target inode, and readdir on kernel
 * pseudo-files fails with EINVAL - don't descend into them.
 */
bool live_fsnotify_overlay_skip_dir(dev_t dev, unsigned int s_dev)
{
	return MKKDEV(major(dev), minor(dev)) != s_dev;
}

void live_fsnotify_resolution_overlay_walk(unsigned long entries)
{
	if (res_off < sizeof(res_summary))
		res_off += snprintf(res_summary + res_off,
				    sizeof(res_summary) - res_off,
				    "overlay walk: %lu entries, not found; ",
				    entries);
}

void live_fsnotify_resolution_no_mount(unsigned int s_dev)
{
	if (res_off == 0 && sizeof(res_summary) > 0)
		snprintf(res_summary, sizeof(res_summary),
			 "no mount with dev 0x%x", s_dev);
}

const char *live_fsnotify_handle_err_hint(int err)
{
	switch (err) {
	case ESTALE:
		return "stale handle: file deleted or handle captured on another export";
	case EINVAL:
		return "handle rejected by this filesystem";
	case ENOENT:
		return "inode not found on this mount";
	case EACCES:
	case EPERM:
		return "missing CAP_DAC_READ_SEARCH";
	default:
		return "";
	}
}

/*
 * Report a watch whose handle could not be resolved to any path: the full
 * handle (to correlate with the checkpoint image and the app's
 * name_to_handle_at output), what was tried on which mounts, and the most
 * likely cause. pr_err: must be visible at the production log level 1.
 */
void live_fsnotify_report_unresolved_handle(u32 s_dev, u64 i_ino, FhEntry *f_handle)
{
	const char *tried = res_off ? res_summary : "no attempts recorded";
	const char *hint = live_fsnotify_handle_err_hint(-res_last_err);

	pr_err("\tHandle 0x%x:0x%lx has no path yet: handle type %#x bytes %#x words %#llx:%#llx; tried: %s%s%s\n",
	       s_dev, i_ino, f_handle->type, f_handle->bytes,
	       f_handle->n_handle > 0 ? (unsigned long long)f_handle->handle[0] : 0,
	       f_handle->n_handle > 1 ? (unsigned long long)f_handle->handle[1] : 0,
	       tried, hint[0] ? " -- " : "", hint);
}

static int add_pending_watch(u32 s_dev, u64 i_ino)
{
	struct pending_watch *p;

	list_for_each_entry(p, &pending_watches, list) {
		if (p->s_dev == s_dev && p->i_ino == i_ino)
			return 0;
	}

	p = xzalloc(sizeof(*p));
	if (!p)
		return -1;
	p->s_dev = s_dev;
	p->i_ino = i_ino;
	list_add_tail(&p->list, &pending_watches);
	return 0;
}

/*
 * Decide the fate of the watches no resolution path could map. Must run
 * after every file of every task has been dumped, so the ghost registry
 * is complete. In the final dump a watch may stay pathless only when
 * its target was dumped as a ghost file; a live target that nothing
 * could map is a resolution bug and fails the dump instead of
 * silently dropping the watch. Pre-dump writes no ghost files, so
 * there the deferred list is only drained: the final dump decides.
 */
int fsnotify_resolve_pending(int strict)
{
	struct pending_watch *p, *n;

	list_for_each_entry_safe(p, n, &pending_watches, list) {
		if (lookup_ghost_remap(p->s_dev, p->i_ino)) {
			pr_err("watch 0x%x:0x%lx target dumped as ghost file, restore will re-attach\n",
				p->s_dev, p->i_ino);
		} else if (strict) {
			fsnotify_log_handle_attempt(p->s_dev, p->i_ino, "target is live but has no resolved path");
			clear_handle_failures();
			return -1;
		} else {
			pr_err("watch 0x%x:0x%" PRIx64 " unresolved in pre-dump\n", p->s_dev, p->i_ino);
		}
		list_del(&p->list);
		xfree(p);
	}
	clear_handle_failures();
	return 0;
}

/*
 * Pin the remap target fd above the task's fd range. The fd holds the
 * ghost file's dentry through the restorer's unlinks of the ghost
 * name (open_path() and try_clean_remaps()), so the kernel cannot run
 * fsnotify_inoderemove() on the inode and IN_IGNORED the just-armed
 * watch. It must not occupy a slot the task's own fd table restoration
 * wants. FD_CLOEXEC closes it at the final exec, after every ghost
 * unlink has happened — the task's own restored fd keeps the inode
 * alive from there on.
 */
/*
 * A restored watch with no path and no remap points at a target that is
 * gone: the watch entry was dumped without a path because the target
 * was deleted, and the ghost remap did not claim it. Dropping one
 * watch beats failing the restore of everything else;
 * INOTIFY_IOC_SETNEXTWD keeps the wd numbering of the remaining
 * watches exact across the gap.
 */
static bool live_fsnotify_mark_gone(FhEntry *f_handle, struct file_remap *remap)
{
	return !f_handle->path && !remap;
}

/*
 * Overlay file handles cannot be opened, so upstream finds the path of a
 * watched inode on an overlay mount with find_path_on_overlay(), which walks
 * the whole mount again for every watch. A container watching a large tree
 * (an IDE on a source checkout) has one watch per directory: that takes
 * hours with the pod frozen.
 *
 * Instead, each overlay mount gets one pre-order walk that stops at a match
 * and resumes there on the next lookup, and an index of every inode it
 * visited. Resolving N watches on a mount costs one walk of the mount.
 */
/* Replaced by live_fsnotify_find_path_on_overlay(), kept to stay close to upstream. */
static __maybe_unused char *find_path_on_overlay(struct mount_info *m, unsigned int s_dev, unsigned long i_ino);

#define LIVE_OVL_WALK_MAX_DEPTH	     64
#define LIVE_OVL_WALK_WARN_THRESHOLD 10000
#define LIVE_OVL_INDEX_BITS	     16
#define LIVE_OVL_INDEX_SIZE	     (1 << LIVE_OVL_INDEX_BITS)

struct ovl_index_entry {
	unsigned int dev;
	unsigned long ino;
	char *path;
	struct ovl_index_entry *next;
};

struct ovl_walk {
	int mnt_id;
	bool done;
	unsigned long visited;
	/* Directories being read, each with its path. */
	int depth;
	DIR *dirs[LIVE_OVL_WALK_MAX_DEPTH];
	char *bases[LIVE_OVL_WALK_MAX_DEPTH];
	struct ovl_index_entry *index[LIVE_OVL_INDEX_SIZE];
	struct ovl_walk *next;
};

static struct ovl_walk *ovl_walks;

static unsigned int ovl_index_hash(unsigned int dev, unsigned long ino)
{
	return (dev + ino) & (LIVE_OVL_INDEX_SIZE - 1);
}

static struct ovl_index_entry *ovl_index_find(struct ovl_walk *w, unsigned int dev, unsigned long ino)
{
	struct ovl_index_entry *e;

	for (e = w->index[ovl_index_hash(dev, ino)]; e; e = e->next)
		if (e->dev == dev && e->ino == ino)
			return e;
	return NULL;
}

/*
 * Index path for dev:ino unless the inode is already known: the first path
 * met in the walk wins, as with the walk that stopped at the first match.
 */
static struct ovl_index_entry *ovl_index_add(struct ovl_walk *w, unsigned int dev, unsigned long ino,
					     const char *path)
{
	struct ovl_index_entry *e = ovl_index_find(w, dev, ino);
	unsigned int hv;

	if (e)
		return e;

	e = xmalloc(sizeof(*e));
	if (!e)
		return NULL;
	e->path = xstrdup(path);
	if (!e->path) {
		xfree(e);
		return NULL;
	}
	e->dev = dev;
	e->ino = ino;
	hv = ovl_index_hash(dev, ino);
	e->next = w->index[hv];
	w->index[hv] = e;
	return e;
}

static int ovl_walk_push(struct ovl_walk *w, int dirfd, const char *base)
{
	DIR *dfd;
	char *b;

	if (w->depth == LIVE_OVL_WALK_MAX_DEPTH) {
		close(dirfd);
		return -1;
	}

	dfd = fdopendir(dirfd);
	if (!dfd) {
		pr_perror("Can't fdopendir for overlay walk");
		close(dirfd);
		return -1;
	}
	b = xstrdup(base);
	if (!b) {
		closedir(dfd);
		return -1;
	}
	w->dirs[w->depth] = dfd;
	w->bases[w->depth] = b;
	w->depth++;
	return 0;
}

static void ovl_walk_pop(struct ovl_walk *w)
{
	w->depth--;
	closedir(w->dirs[w->depth]);
	xfree(w->bases[w->depth]);
}

static struct ovl_walk *ovl_walk_get(struct mount_info *m)
{
	int root_fd, mount_fd;
	struct ovl_walk *w;
	const char *base;
	struct stat st;

	for (w = ovl_walks; w; w = w->next)
		if (w->mnt_id == m->mnt_id)
			return w;

	w = xzalloc(sizeof(*w));
	if (!w)
		return NULL;
	w->mnt_id = m->mnt_id;
	w->next = ovl_walks;
	ovl_walks = w;

	root_fd = mntns_get_root_fd(m->nsid);
	if (root_fd < 0) {
		w->done = true;
		return w;
	}

	/*
	 * ns_mountpoint has a leading dot, e.g. "./tmp/merged",
	 * which makes it relative to mntns root for openat.
	 */
	mount_fd = openat(root_fd, m->ns_mountpoint, O_RDONLY | O_DIRECTORY);
	if (mount_fd < 0) {
		pr_perror("Can't open overlay mountpoint %s", m->ns_mountpoint);
		w->done = true;
		return w;
	}

	/*
	 * The path stored in f_handle->path must be absolute so
	 * that get_mark_path() can strip the leading "/" and use
	 * openat(mntns_root, path + 1, O_PATH) on restore.
	 * ns_mountpoint + 1 gives us e.g. "/tmp/merged".
	 */
	base = m->ns_mountpoint + 1;

	/* The mountpoint directory itself can be the target */
	if (fstat(mount_fd, &st) == 0)
		ovl_index_add(w, MKKDEV(major(st.st_dev), minor(st.st_dev)), st.st_ino, base);

	if (ovl_walk_push(w, mount_fd, base))
		w->done = true;
	return w;
}

/*
 * Walk on from where the previous lookup on this mount stopped until an
 * entry matches (s_dev, i_ino). Returns an allocated path or NULL.
 */
static char *ovl_walk_find(struct ovl_walk *w, unsigned int s_dev, unsigned long i_ino)
{
	while (!w->done && w->depth > 0) {
		DIR *dfd = w->dirs[w->depth - 1];
		const char *base = w->bases[w->depth - 1];
		struct dirent *de;
		struct stat st;
		unsigned int dev;
		char *path;
		bool match;

		errno = 0;
		de = readdir(dfd);
		if (!de) {
			if (errno)
				pr_perror("overlay walk: readdir failed on %s", base);
			ovl_walk_pop(w);
			continue;
		}

		if (dir_dots(de))
			continue;

		if (fstatat(dirfd(dfd), de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
			pr_debug("overlay walk: fstatat(%s/%s) failed: %s\n", base, de->d_name, strerror(errno));
			continue;
		}

		w->visited++;
		if (w->visited == LIVE_OVL_WALK_WARN_THRESHOLD)
			pr_warn("overlay walk: examined %lu entries so far "
				"looking for ino %lx, mount may be large\n",
				w->visited, i_ino);

		path = xsprintf("%s/%s", base, de->d_name);
		if (!path) {
			pr_err("OOM building overlay path for ino %lx\n", i_ino);
			continue;
		}

		dev = MKKDEV(major(st.st_dev), minor(st.st_dev));
		match = dev == s_dev && st.st_ino == i_ino;
		/* Failing to index only costs a later lookup of this inode a miss. */
		ovl_index_add(w, dev, st.st_ino, path);

		/* Descend on the next step, also into a match: the next lookup resumes below it. */
		if (S_ISDIR(st.st_mode) && !live_fsnotify_overlay_skip_dir(st.st_dev, s_dev) &&
		    w->depth < LIVE_OVL_WALK_MAX_DEPTH) {
			int subfd = openat(dirfd(dfd), de->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

			if (subfd >= 0)
				ovl_walk_push(w, subfd, path);
		}
		if (match)
			return path;
		xfree(path);
	}

	w->done = true;
	return NULL;
}

/*
 * Drop-in for find_path_on_overlay(): returns an allocated absolute path
 * (e.g. "/tmp/merged/subdir/file") on success, NULL on failure.
 */
static char *live_fsnotify_find_path_on_overlay(struct mount_info *m, unsigned int s_dev, unsigned long i_ino)
{
	struct ovl_index_entry *e;
	struct ovl_walk *w;
	char *found;

	w = ovl_walk_get(m);
	if (!w)
		return NULL;

	e = ovl_index_find(w, s_dev, i_ino);
	found = e ? xstrdup(e->path) : ovl_walk_find(w, s_dev, i_ino);
	if (!found) {
		live_fsnotify_resolution_overlay_walk(w->visited);
		return NULL;
	}

	pr_debug("overlay walk: found ino %lx after %lu entries\n", i_ino, w->visited);
	return found;
}
