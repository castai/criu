/*
 * Live-migration controlling-terminal restore.
 *
 * Upstream CRIU reopens dev/tty and re-attaches it with TIOCSCTTY. That cannot
 * work when the checkpoint carries no PTY master for the session (for example
 * an exec session whose master is held outside the container): there is no
 * controlling terminal to reattach, and reattaching the fake master would make
 * its later close hang the terminal up and signal the resumed workload (SIGHUP
 * kills a shell that keeps the default action). It also fails with EPERM when
 * the session already has a controlling terminal from another tty.
 *
 * Instead the task that restores the session's unpaired slave opens the
 * terminal and sends the descriptor to the task that holds dev/tty, using the
 * same peer transport as pty slaves. The two descriptors may live in the same
 * task or in different tasks, and the session is left unattached, so the late
 * hangup is silent.
 *
 * The dump side accepts a fully hung-up CTTY entry (no termios, sid or pgrp):
 * there is nothing to restore on the descriptor itself, the slave carries the
 * terminal.
 */

static struct pstree_item *live_tty_owner(struct tty_info *info)
{
	struct fdinfo_list_entry *fle;

	fle = file_master(&info->d);
	return fle ? pstree_item_by_virt(fle->pid) : NULL;
}

static bool live_tty_same_session(struct tty_info *a, struct tty_info *b)
{
	struct pstree_item *oa, *ob;

	oa = live_tty_owner(a);
	ob = live_tty_owner(b);
	return oa && ob && oa->sid == ob->sid;
}

/*
 * A CTTY is backed by a PTY slave of the same session. A live CTTY names its
 * session, so only the slave with that sid can back it; a hung-up CTTY has no
 * sid left and can use any unpaired slave of the session.
 */
static bool live_tty_ctty_matches_slave(struct tty_info *ctty, struct tty_info *slave)
{
	if (ctty->tie->sid && slave->tie->sid != ctty->tie->sid)
		return false;
	return live_tty_same_session(ctty, slave);
}

static struct tty_info *live_tty_find_ctty_slave(struct tty_info *ctty)
{
	struct tty_info *info;

	list_for_each_entry(info, &all_ttys, list) {
		if (!is_pty(info->driver) || tty_is_master(info))
			continue;
		if (info->link)
			continue;
		if (live_tty_ctty_matches_slave(ctty, info))
			return info;
	}

	return NULL;
}

bool live_tty_hung_up_ctty_ok(int type, unsigned int sid, bool all_missing)
{
	return type == TTY_TYPE__CTTY && !sid && all_missing;
}

/*
 * A CTTY whose PTY master is not in the checkpoint cannot be reopened by path.
 * Its fd is delivered by the task that restores the session's slave instead,
 * which also allows the two to live in different tasks.
 */
int live_tty_setup_ctty_from_slave(void)
{
	struct tty_info *info;

	list_for_each_entry(info, &all_ttys, list) {
		if (info->driver->type != TTY_TYPE__CTTY)
			continue;
		if (!live_tty_find_ctty_slave(info))
			continue;
		info->create = false;
	}

	return 0;
}

int live_tty_serve_ctty(struct tty_info *slave, int slave_fd)
{
	struct tty_info *info;

	list_for_each_entry(info, &all_ttys, list) {
		int fd;

		if (info->driver->type != TTY_TYPE__CTTY || info->create)
			continue;
		/* Only the slave picked at setup may serve the CTTY. */
		if (live_tty_find_ctty_slave(info) != slave)
			continue;

		if (slave->inherit)
			fd = dup(slave_fd);
		else
			fd = open_tty_reg(slave->reg_d, info->tfe->flags);
		if (fd < 0)
			return -1;

		if (send_desc_to_peer(fd, &info->d)) {
			close(fd);
			return -1;
		}
		close(fd);
	}

	return 0;
}
