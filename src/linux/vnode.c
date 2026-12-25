/*
 * Copyright (c) 2009 Mark Heily <mark@heily.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <fcntl.h>

#include "private.h"

#ifndef NDEBUG
static char *
inotify_mask_dump(uint32_t mask)
{
    static __thread char buf[1024];

#define INEVT_MASK_DUMP(attrib) \
    if (mask & attrib) \
       strcat(buf, #attrib" ");

    snprintf(buf, sizeof(buf), "mask = %d (", mask);
    INEVT_MASK_DUMP(IN_ACCESS);
    INEVT_MASK_DUMP(IN_MODIFY);
    INEVT_MASK_DUMP(IN_ATTRIB);
    INEVT_MASK_DUMP(IN_CLOSE_WRITE);
    INEVT_MASK_DUMP(IN_CLOSE_NOWRITE);
    INEVT_MASK_DUMP(IN_OPEN);
    INEVT_MASK_DUMP(IN_MOVED_FROM);
    INEVT_MASK_DUMP(IN_MOVED_TO);
    INEVT_MASK_DUMP(IN_CREATE);
    INEVT_MASK_DUMP(IN_DELETE);
    INEVT_MASK_DUMP(IN_DELETE_SELF);
    INEVT_MASK_DUMP(IN_MOVE_SELF);
    buf[strlen(buf) - 1] = ')';

    return (buf);
}

static char *
inotify_event_dump(struct inotify_event *evt)
{
    static __thread char buf[1024];

    snprintf(buf, sizeof(buf), "wd=%d mask=%s", 
            evt->wd,
            inotify_mask_dump(evt->mask));

    return (buf);
}

#endif /* !NDEBUG */


#ifdef DARLING
/*
 * x86Sim: one inotify instance per kqueue, not one per knote.
 *
 * Upstream libkqueue gave every EVFILT_VNODE knote its own inotify instance. Linux limits a user to
 * fs.inotify.max_user_instances (1024 here) for all of their processes, and every simulator process of every phone
 * runs as the same user: two booted phones held ~940 (UserEventAgent 165 each, MobileSafari 56, ...). When the limit
 * was reached inotify_init() failed with EMFILE, kn_create failed, kevent_copyin reported it as EBADF, and libdispatch
 * (LIBDISPATCH_STRICT) crashed the registering process: fileproviderd's LaunchServices vnode source ~90 s into a
 * boot, "BUG in libdispatch client: kevent vnode monitor [9: Bad file descriptor]". XNU has no such limit.
 *
 * Now the kqueue's vnode filter has one inotify instance with a watch per watched file (inotify gives a file one
 * watch descriptor per instance; IN_MASK_ADD grows its mask for every knote on it) in the kqueue's epoll set behind
 * a sentinel knote. When it is readable, copyout drains it, adds each event's mask to the pending masks of the knotes
 * on that watch and raises the knote's eventfd; the knote's own epoll entry then reports it (with EV_CLEAR
 * coalescing, as XNU's knote hint does). Disabling a knote only takes its eventfd out of the epoll set, so the watch
 * survives (a file deleted while an EV_DISPATCH source was disabled still reports NOTE_DELETE on re-enable).
 */
#include <sys/eventfd.h>

struct vn_watch {
    struct knote *kn;
    int wd;            /* inotify watch descriptor, -1 once inotify dropped it (IN_IGNORED) */
    uint32_t self;     /* pending inotify events on the file itself */
    uint32_t child;    /* pending events naming an entry of the watched directory */
};

struct evfilt_data {
    int ifd;
    struct knote sentinel;
    struct vn_watch *w;
    int nw, cap;
};

static struct evfilt_data *
vn_data(struct filter *filt)
{
    struct evfilt_data *d = filt->kf_data;
    struct epoll_event ev;
    int e;

    if (d != NULL)
        return (d);
    if ((d = calloc(1, sizeof(*d))) == NULL) {
        errno = ENOMEM;
        return (NULL);
    }
    d->ifd = kq_internal_fd(inotify_init1(IN_NONBLOCK));
    if (d->ifd < 0) {
        e = errno;
        free(d);
        errno = e;
        return (NULL);
    }
    d->sentinel.kev.filter = EVFILT_VNODE;
    d->sentinel.kn_kq = filt->kf_kqueue;
    d->sentinel.kdata.kn_eventfd = -1;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = &d->sentinel;
    if (epoll_ctl(filter_epfd(filt), EPOLL_CTL_ADD, d->ifd, &ev) < 0) {
        e = errno;
        (void) __close_for_kqueue(d->ifd);
        free(d);
        errno = e;
        return (NULL);
    }
    filt->kf_data = d;
    return (d);
}

static void
evfilt_vnode_destroy(struct filter *filt)
{
    struct evfilt_data *d = filt->kf_data;
    int i;

    if (d == NULL)
        return;
    for (i = 0; i < d->nw; i++) {
        if (d->w[i].kn->kdata.kn_eventfd >= 0) {
            (void) __close_for_kqueue(d->w[i].kn->kdata.kn_eventfd);
            d->w[i].kn->kdata.kn_eventfd = -1;
        }
    }
    (void) __close_for_kqueue(d->ifd);
    free(d->w);
    free(d);
    filt->kf_data = NULL;
}

static struct vn_watch *
vn_find(struct evfilt_data *d, struct knote *kn)
{
    int i;

    for (i = 0; d != NULL && i < d->nw; i++)
        if (d->w[i].kn == kn)
            return (&d->w[i]);
    return (NULL);
}

static uint32_t
vn_mask(struct knote *kn)
{
    struct stat dsb;
    uint32_t mask = 0;

    /* not IN_CLOSE: the watch is on the inode, so any process closing the file fired it; close() drops our knotes */
    if (kn->kev.fflags & NOTE_DELETE)
        mask |= IN_ATTRIB | IN_DELETE_SELF;
    if (kn->kev.fflags & (NOTE_WRITE | NOTE_EXTEND))
        mask |= IN_MODIFY | IN_ATTRIB;
    if (kn->kev.fflags & (NOTE_ATTRIB | NOTE_LINK))
        mask |= IN_ATTRIB;
    if (kn->kev.fflags & NOTE_RENAME)
        mask |= IN_MOVE_SELF;
    /* on a directory, XNU's NOTE_WRITE is an entry added, removed or renamed */
    if ((kn->kev.fflags & NOTE_WRITE) && fstat(kn->kev.ident, &dsb) == 0 && S_ISDIR(dsb.st_mode))
        mask |= IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO;
    /* inotify needs some event; copyout drops events no requested fflag covers. Always IN_DELETE_SELF: the watch
       is shared, and a file's last knote must still learn that it is gone. */
    return (mask | IN_DELETE_SELF);
}

/* the watch on the knote's open file (Linux's /proc/self/fd magic link: Darling's inotify_add_watch() would expand
   a path into the prefix); returns wd or -errno */
static long
vn_add_watch(struct evfilt_data *d, struct knote *kn)
{
    char fdpath[64];

    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", (int) kn->kev.ident);
    return (__linux_syscall(254 /* __NR_inotify_add_watch, x86-64 */, d->ifd, (long) fdpath,
            (long) (vn_mask(kn) | IN_MASK_ADD)));
}

static int
vn_epoll(struct filter *filt, struct knote *kn, int op)
{
    struct epoll_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = kn;
    if (epoll_ctl(filter_epfd(filt), op, kn->kdata.kn_eventfd, &ev) < 0
            && !(op == EPOLL_CTL_ADD && errno == EEXIST) && !(op == EPOLL_CTL_DEL && errno == ENOENT))
        return (-1);
    return (0);
}

/* drain the instance: pending masks for every knote on each event's watch, and raise their eventfds */
static void
vn_drain(struct evfilt_data *d)
{
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    uint64_t one = 1;
    ssize_t n;
    int i;

    for (;;) {
        n = read(d->ifd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        for (char *p = buf; p + sizeof(struct inotify_event) <= buf + n; ) {
            struct inotify_event *ev = (struct inotify_event *) p;
            p += sizeof(*ev) + ev->len;
            dbg_printf("inotify event: %s", inotify_event_dump(ev));
            if (ev->wd < 0)  /* IN_Q_OVERFLOW */
                continue;
            for (i = 0; i < d->nw; i++) {
                struct vn_watch *w = &d->w[i];
                if (w->wd != ev->wd)
                    continue;
                if (ev->mask & IN_IGNORED) {
                    w->wd = -1;
                    continue;
                }
                if (ev->len > 0)
                    w->child |= ev->mask;
                else
                    w->self |= ev->mask;
                if (w->kn->kdata.kn_eventfd >= 0)
                    (void) !write(w->kn->kdata.kn_eventfd, &one, sizeof(one));
            }
        }
    }
}

int
evfilt_vnode_copyout(struct kevent64_s *dst, struct knote *src, void *ptr UNUSED)
{
    struct filter *filt = &src->kn_kq->kq_filt[~EVFILT_VNODE];
    struct evfilt_data *d = filt->kf_data;
    struct vn_watch *w;
    uint32_t self, child;
    uint64_t cnt;
    struct stat sb;

    if (d != NULL && src == &d->sentinel) {
        vn_drain(d);
        dst->filter = EVFILT_DROP;
        return (0);
    }
    if (src->kdata.kn_eventfd >= 0)
        (void) !read(src->kdata.kn_eventfd, &cnt, sizeof(cnt));
    w = vn_find(d, src);
    if (w == NULL || (w->self | w->child) == 0) {
        /* nothing pending (another thread's kevent() took it) */
        dst->filter = EVFILT_DROP;
        return (0);
    }
    self = w->self;
    child = w->child;
    w->self = w->child = 0;

    kevent_int_to_64(&src->kev, dst);
    dst->data = 0;
    dst->fflags = 0; /* what happened, not every requested flag */

    /* an entry of a watched directory added, removed or renamed is a write of the directory; a child's own data or
       attributes changing is not */
    if ((child & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)) && (src->kev.fflags & NOTE_WRITE))
        dst->fflags |= NOTE_WRITE;

    if ((self & (IN_ATTRIB | IN_MODIFY)) && fstat(src->kev.ident, &sb) == 0) {
        if (sb.st_nlink == 0 && (src->kev.fflags & NOTE_DELETE))
            dst->fflags |= NOTE_DELETE;
        if (sb.st_nlink != src->data.vnode.nlink && (src->kev.fflags & NOTE_LINK))
            dst->fflags |= NOTE_LINK;
        if (sb.st_size > src->data.vnode.size && (src->kev.fflags & NOTE_EXTEND))
            dst->fflags |= NOTE_EXTEND;
        src->data.vnode.nlink = sb.st_nlink;
        src->data.vnode.size = sb.st_size;
    }
    if ((self & IN_MODIFY) && (src->kev.fflags & NOTE_WRITE))
        dst->fflags |= NOTE_WRITE;
    if ((self & IN_ATTRIB) && (src->kev.fflags & NOTE_ATTRIB))
        dst->fflags |= NOTE_ATTRIB;
    if ((self & IN_MOVE_SELF) && (src->kev.fflags & NOTE_RENAME))
        dst->fflags |= NOTE_RENAME;
    if ((self & IN_DELETE_SELF) && (src->kev.fflags & NOTE_DELETE))
        dst->fflags |= NOTE_DELETE;

    if (dst->fflags == 0)  /* an event none of the requested fflags cover (XNU wouldn't fire) */
        dst->filter = EVFILT_DROP;
    return (0);
}

int evfilt_vnode_knote_delete(struct filter *, struct knote *);

static int
vn_errno(long r)
{
    return (r == -ENOENT || r == -EACCES || r == -ENOSPC || r == -ENOMEM) ? (int) -r : EINVAL;
}

int
evfilt_vnode_knote_create(struct filter *filt, struct knote *kn)
{
    struct evfilt_data *d;
    struct vn_watch *w;
    struct stat sb;
    long wd;
    int e;

    kn->kdata.kn_eventfd = -1;
    if (fstat(kn->kev.ident, &sb) < 0)
        return (-EBADF);
    kn->data.vnode.nlink = sb.st_nlink;
    kn->data.vnode.size = sb.st_size;

    if ((d = vn_data(filt)) == NULL)
        return (-(errno ? errno : ENOMEM));
    if (d->nw == d->cap) {
        int cap = d->cap ? d->cap * 2 : 16;
        struct vn_watch *nwp = realloc(d->w, cap * sizeof(*nwp));
        if (nwp == NULL)
            return (-ENOMEM);
        d->w = nwp;
        d->cap = cap;
    }
    wd = vn_add_watch(d, kn);
    if (wd < 0) {
        dbg_printf("inotify_add_watch(2): %ld", wd);
        return (-vn_errno(wd));
    }
    kn->kdata.kn_eventfd = kq_internal_fd(eventfd(0, EFD_NONBLOCK));
    if (kn->kdata.kn_eventfd < 0) {
        e = errno;
        kn->kdata.kn_eventfd = -1;
        return (-(e ? e : ENOMEM));
    }
    kn->kev.data = wd;
    w = &d->w[d->nw++];
    memset(w, 0, sizeof(*w));
    w->kn = kn;
    w->wd = (int) wd;
    if (vn_epoll(filt, kn, EPOLL_CTL_ADD) < 0) {
        e = errno;
        evfilt_vnode_knote_delete(filt, kn);
        return (-(e ? e : ENOMEM));
    }
    return (0);
}

int
evfilt_vnode_knote_modify(struct filter *filt, struct knote *kn, const struct kevent64_s *kev)
{
    /* EV_ADD on an existing vnode knote takes the new fflags (XNU's filt_vntouch) */
    struct evfilt_data *d = filt->kf_data;
    struct vn_watch *w = vn_find(d, kn);
    long wd;

    if (w == NULL)
        return (-1);
    if (kev->fflags == kn->kev.fflags)
        return (0);
    kn->kev.fflags = kev->fflags;
    wd = vn_add_watch(d, kn);
    if (wd < 0) {
        errno = vn_errno(wd);
        return (-1);
    }
    w->wd = (int) wd;
    kn->kev.data = wd;
    return (0);
}

int
evfilt_vnode_knote_delete(struct filter *filt, struct knote *kn)
{
    struct evfilt_data *d = filt->kf_data;
    struct vn_watch *w = vn_find(d, kn);
    int i, wd, shared = 0;

    if (kn->kdata.kn_eventfd >= 0) {
        (void) vn_epoll(filt, kn, EPOLL_CTL_DEL);
        (void) __close_for_kqueue(kn->kdata.kn_eventfd);
        kn->kdata.kn_eventfd = -1;
    }
    if (w == NULL)
        return (0);
    wd = w->wd;
    *w = d->w[--d->nw];
    for (i = 0; i < d->nw; i++)
        if (d->w[i].wd == wd)
            shared = 1;
    if (wd >= 0 && !shared)
        (void) __linux_syscall(255 /* __NR_inotify_rm_watch, x86-64 */, d->ifd, wd);
    return (0);
}

int
evfilt_vnode_knote_enable(struct filter *filt, struct knote *kn)
{
    if (kn->kdata.kn_eventfd < 0)
        return (-1);
    return (vn_epoll(filt, kn, EPOLL_CTL_ADD));
}

int
evfilt_vnode_knote_disable(struct filter *filt, struct knote *kn)
{
    if (kn->kdata.kn_eventfd < 0)
        return (0);
    return (vn_epoll(filt, kn, EPOLL_CTL_DEL));
}

const struct filter evfilt_vnode = {
    EVFILT_VNODE,
    NULL,
    evfilt_vnode_destroy,
    evfilt_vnode_copyout,
    evfilt_vnode_knote_create,
    evfilt_vnode_knote_modify,
    evfilt_vnode_knote_delete,
    evfilt_vnode_knote_enable,
    evfilt_vnode_knote_disable,
};

/* x86Sim: upstream's shared instance (the !DARLING code below) is driven from platform.c through these; ours has
   no tagged epoll entries, so platform.c never calls the first three for it */
void
linux_vnode_collect(struct filter *filt UNUSED)
{
}

struct knote *
linux_vnode_next_pending(struct filter *filt UNUSED)
{
    return (NULL);
}

void
linux_vnode_update_wake(struct filter *filt UNUSED)
{
}

/* a forked child (knote_free_all_atfork(), after its knotes and their eventfds are gone): it shares the parent's inotify
   instance, so only its descriptor is closed, no watch is removed */
void
linux_vnode_atfork(struct filter *filt)
{
    struct evfilt_data *d = filt->kf_data;

    if (d == NULL)
        return;
    (void) __close_for_kqueue(d->ifd);
    free(d->w);
    free(d);
    filt->kf_data = NULL;
}

#else /* !DARLING */


#ifdef __APPLE__
# define VNODE_MTIME(sb) ((sb)->st_mtimespec)
#else
# define VNODE_MTIME(sb) ((sb)->st_mtim)
#endif

/* Remember the state of the vnode that the next events are compared to */
static void
vnode_snapshot(struct knote *kn, const struct stat *sb)
{
    kn->data.vnode.nlink = sb->st_nlink;
    kn->data.vnode.size = sb->st_size;
    kn->data.vnode.mode = sb->st_mode;
    kn->data.vnode.uid = sb->st_uid;
    kn->data.vnode.gid = sb->st_gid;
    kn->data.vnode.mtime_sec = VNODE_MTIME(sb).tv_sec;
    kn->data.vnode.mtime_nsec = VNODE_MTIME(sb).tv_nsec;
}

/* Whether an attribute other than the link count and size changed */
static int
vnode_attrs_changed(const struct knote *kn, const struct stat *sb)
{
    return (sb->st_mode != kn->data.vnode.mode
            || sb->st_uid != kn->data.vnode.uid
            || sb->st_gid != kn->data.vnode.gid
            || VNODE_MTIME(sb).tv_sec != kn->data.vnode.mtime_sec
            || VNODE_MTIME(sb).tv_nsec != kn->data.vnode.mtime_nsec);
}

/* Changes to the entries of a watched directory */
#define IN_ENTRY_EVENTS (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)

/* Read every event queued on the (nonblocking) inotify descriptor into buf.
   Returns the byte count, 0 if nothing is queued, -1 on error. */
static ssize_t
read_events(char *buf, size_t len, int inofd)
{
    ssize_t n;

    for (;;) {
        n = read(inofd, buf, len);
        if (n >= 0)
            break;
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN)
            return (0);
        dbg_perror("read");
        return (-1);
    }
    dbg_printf("read(2) from inotify wd: %ld bytes", (long) n);

    return (n);
}

/*
 * All the vnode knotes of a kqueue share one inotify instance: the number of
 * instances a user may have is small (fs.inotify.max_user_instances), while a
 * process may watch hundreds of vnodes. inotify has one watch per inode and
 * instance, so knotes of one inode share a watch whose mask is the union of
 * theirs; each knote drops the events it did not ask for. The events read from
 * the instance are accumulated in the knotes they belong to until they are
 * copied out. Everything here runs with the kqueue locked.
 */
static void
close_instance(struct filter *filt)
{
    if (filt->kf_inotifyfd >= 0) {
        (void) __close_for_kqueue(filt->kf_inotifyfd);
        filt->kf_inotifyfd = -1;
    }
    if (filt->kf_vnode_wakefd >= 0) {
        (void) __close_for_kqueue(filt->kf_vnode_wakefd);
        filt->kf_vnode_wakefd = -1;
    }
}

static int
open_instance(struct filter *filt)
{
    struct epoll_event ev;

    if (filt->kf_inotifyfd >= 0)
        return (0);

    filt->kf_inotifyfd = kq_internal_fd(inotify_init1(IN_NONBLOCK));
    if (filt->kf_inotifyfd < 0) {
        dbg_perror("inotify_init1(2)");
        return (-1);
    }
    filt->kf_vnode_wakefd = kq_internal_fd(eventfd(0, 0));
    if (filt->kf_vnode_wakefd < 0
            || fcntl(filt->kf_vnode_wakefd, F_SETFL, O_NONBLOCK) < 0) {
        dbg_perror("eventfd(2)");
        goto errout;
    }
    (void) fcntl(filt->kf_inotifyfd, F_SETFD, FD_CLOEXEC);
    (void) fcntl(filt->kf_vnode_wakefd, F_SETFD, FD_CLOEXEC);

    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = (void *) ((uintptr_t) filt | LINUX_EPOLL_FILTER_TAG);
    if (epoll_ctl(filter_epfd(filt), EPOLL_CTL_ADD, filt->kf_inotifyfd, &ev) < 0
            || epoll_ctl(filter_epfd(filt), EPOLL_CTL_ADD, filt->kf_vnode_wakefd, &ev) < 0) {
        dbg_perror("epoll_ctl(2)");
        goto errout;
    }

    return (0);

errout:
    close_instance(filt);
    return (-1);
}

static void
queue_knote(struct filter *filt, struct knote *kn)
{
    if (!kn->kn_vn.queued) {
        kn->kn_vn.queued = 1;
        TAILQ_INSERT_TAIL(&filt->kf_vnode_pending, kn, kn_vn.pending);
    }
}

static void
clear_events(struct knote *kn)
{
    kn->kn_vn.mask = 0;
    kn->kn_vn.entries = 0;
    kn->kn_vn.subdirs = 0;
    kn->kn_vn.moved_dir = 0;
}

static void
accumulate_event(struct filter *filt, struct knote *kn, const struct inotify_event *evt)
{
    if (evt->len == 0) {
        kn->kn_vn.mask |= evt->mask;
        queue_knote(filt, kn);
        return;
    }

    /* A named event is about an entry of the watched directory. Writes
       to and attribute changes of the entries are not events of the
       directory; only adding, removing and renaming entries are. */
    if (!(evt->mask & IN_ENTRY_EVENTS))
        return;
    kn->kn_vn.entries = 1;
    queue_knote(filt, kn);
    if (!(evt->mask & IN_ISDIR))
        return;

    /* Adding or removing a subdirectory changes the directory's link
       count; renaming one within the directory does not. The two
       halves of such a rename are queued next to each other. */
    if ((evt->mask & IN_MOVED_TO) && kn->kn_vn.moved_dir
            && evt->cookie == kn->kn_vn.moved_cookie) {
        kn->kn_vn.moved_dir = 0;
        return;
    }
    if (kn->kn_vn.moved_dir)
        kn->kn_vn.subdirs = 1;
    kn->kn_vn.moved_dir = 0;
    if (evt->mask & IN_MOVED_FROM) {
        kn->kn_vn.moved_dir = 1;
        kn->kn_vn.moved_cookie = evt->cookie;
    } else {
        kn->kn_vn.subdirs = 1;
    }
}

/* Events were lost: work out what changed from the vnodes themselves */
static void
recover_from_overflow(struct filter *filt)
{
    struct knote *kn;
    struct stat sb;

    TAILQ_FOREACH(kn, &filt->kf_vnode_watching, kn_vn.watching) {
        if (fstat(kn->kev.ident, &sb) < 0)
            continue;
        if (VNODE_MTIME(&sb).tv_sec != kn->data.vnode.mtime_sec
                || VNODE_MTIME(&sb).tv_nsec != kn->data.vnode.mtime_nsec
                || sb.st_size != kn->data.vnode.size)
            kn->kn_vn.mask |= IN_MODIFY;
        if (sb.st_nlink != kn->data.vnode.nlink || sb.st_mode != kn->data.vnode.mode
                || sb.st_uid != kn->data.vnode.uid || sb.st_gid != kn->data.vnode.gid)
            kn->kn_vn.mask |= IN_ATTRIB;
        if (kn->kn_vn.mask != 0)
            queue_knote(filt, kn);
    }
}

/* Hand every event queued on the inotify instance to the knotes watching it */
void
linux_vnode_collect(struct filter *filt)
{
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    struct inotify_event *evt;
    struct knote *kn, *next;
    ssize_t n, off;

    if (filt->kf_inotifyfd < 0)
        return;
    while ((n = read_events(buf, sizeof(buf), filt->kf_inotifyfd)) > 0) {
        for (off = 0; off + (ssize_t) sizeof(*evt) <= n; off += sizeof(*evt) + evt->len) {
            evt = (struct inotify_event *) (buf + off);
            dbg_printf("inotify event: %s", inotify_event_dump(evt));
            if (evt->mask & IN_Q_OVERFLOW) {
                recover_from_overflow(filt);
                continue;
            }
            for (kn = TAILQ_FIRST(&filt->kf_vnode_watching); kn != NULL; kn = next) {
                next = TAILQ_NEXT(kn, kn_vn.watching);
                if (kn->kn_vn.wd != evt->wd)
                    continue;
                accumulate_event(filt, kn, evt);
                /* the kernel removed the watch; its number may be reused */
                if (evt->mask & IN_IGNORED) {
                    TAILQ_REMOVE(&filt->kf_vnode_watching, kn, kn_vn.watching);
                    kn->kn_vn.wd = -1;
                }
            }
        }
    }
    if (!TAILQ_EMPTY(&filt->kf_vnode_pending)) {
        uint64_t one = 1;

        (void) write(filt->kf_vnode_wakefd, &one, sizeof(one));
    }
}

struct knote *
linux_vnode_next_pending(struct filter *filt)
{
    struct knote *kn = TAILQ_FIRST(&filt->kf_vnode_pending);

    if (kn != NULL) {
        TAILQ_REMOVE(&filt->kf_vnode_pending, kn, kn_vn.pending);
        kn->kn_vn.queued = 0;
    }
    return (kn);
}

void
linux_vnode_update_wake(struct filter *filt)
{
    uint64_t count;

    if (filt->kf_vnode_wakefd >= 0 && TAILQ_EMPTY(&filt->kf_vnode_pending))
        (void) read(filt->kf_vnode_wakefd, &count, sizeof(count));
}

void
linux_vnode_atfork(struct filter *filt)
{
    /* The child shares the parent's inotify instance: only close its
       descriptors, never remove watches from it. */
    close_instance(filt);
    TAILQ_INIT(&filt->kf_vnode_watching);
    TAILQ_INIT(&filt->kf_vnode_pending);
}

static int
evfilt_vnode_init(struct filter *filt)
{
    filt->kf_inotifyfd = -1;
    filt->kf_vnode_wakefd = -1;
    TAILQ_INIT(&filt->kf_vnode_watching);
    TAILQ_INIT(&filt->kf_vnode_pending);
    return (0);
}

static void
evfilt_vnode_destroy(struct filter *filt)
{
    close_instance(filt);
}

static int
add_watch(struct filter *filt, struct knote *kn)
{
    char path[PATH_MAX];
    uint32_t mask;
    int wd;

    if (kn->kn_vn.wd >= 0)
        return (0);

    /* Convert the fd to a pathname */
    if (linux_fd_to_path(&path[0], sizeof(path), kn->kev.ident) < 0)
        return (-1);

    /* Convert the fflags to the inotify mask */
    /* Closing another descriptor for this inode is not a vnode event, so
       IN_CLOSE is not watched. */
    mask = 0;
    if (kn->kev.fflags & NOTE_DELETE)
        mask |= IN_ATTRIB | IN_DELETE_SELF;
    /* Adding, removing or renaming an entry of a directory writes to the
       directory; inotify reports those only for directories. */
    if (kn->kev.fflags & NOTE_WRITE)
        mask |= IN_MODIFY | IN_ENTRY_EVENTS;
    if (kn->kev.fflags & NOTE_EXTEND)
        mask |= IN_MODIFY;
    /* A truncation arrives as IN_MODIFY, see evfilt_vnode_copyout() */
    if (kn->kev.fflags & NOTE_ATTRIB)
        mask |= IN_ATTRIB | IN_MODIFY;
    /* A subdirectory's ".." is a link to its parent */
    if (kn->kev.fflags & NOTE_LINK)
        mask |= IN_ATTRIB | IN_ENTRY_EVENTS;
    if (kn->kev.fflags & NOTE_RENAME)
        mask |= IN_MOVE_SELF;
    /* No IN_ONESHOT: it would consume the watch on an event that copyout
       drops, while the core only deletes a one-shot knote on delivery. */
    if (mask == 0)
        mask = IN_ATTRIB; /* inotify rejects an empty mask; its events are dropped */

    if (open_instance(filt) < 0)
        return (-1);
    /* Events that happened before this registration are not its events */
    linux_vnode_collect(filt);

    dbg_printf("inotify_add_watch(2); inofd=%d, %s, path=%s",
            filt->kf_inotifyfd, inotify_mask_dump(mask), path);
    wd = inotify_add_watch(filt->kf_inotifyfd, path, mask | IN_MASK_ADD);
    if (wd < 0) {
        dbg_perror("inotify_add_watch(2)");
        return (-1);
    }

    kn->kn_vn.wd = wd;
    clear_events(kn);
    TAILQ_INSERT_TAIL(&filt->kf_vnode_watching, kn, kn_vn.watching);

    return (0);
}

static int
delete_watch(struct filter *filt, struct knote *kn)
{
    struct knote *other;
    int wd = kn->kn_vn.wd;

    if (kn->kn_vn.queued) {
        TAILQ_REMOVE(&filt->kf_vnode_pending, kn, kn_vn.pending);
        kn->kn_vn.queued = 0;
        linux_vnode_update_wake(filt);
    }
    if (wd < 0)
        return (0);
    TAILQ_REMOVE(&filt->kf_vnode_watching, kn, kn_vn.watching);
    kn->kn_vn.wd = -1;

    TAILQ_FOREACH(other, &filt->kf_vnode_watching, kn_vn.watching) {
        if (other->kn_vn.wd == wd)
            return (0);
    }
    /* fails only if the kernel already dropped the watch */
    (void) inotify_rm_watch(filt->kf_inotifyfd, wd);

    return (0);
}

int
evfilt_vnode_copyout(struct kevent64_s *dst, struct knote *src, void *ptr UNUSED)
{
    struct stat sb;
    uint32_t mask = src->kn_vn.mask;    /* events of the vnode itself */
    uint32_t fflags = 0;
    int entries = src->kn_vn.entries;
    int subdirs = src->kn_vn.subdirs || src->kn_vn.moved_dir;
    int attrib;
    int truncated = 0;

    clear_events(src);

    kevent_int_to_64(&src->kev, dst);
    dst->data = 0;

    /* No error checking because fstat(2) should rarely fail */
    //FIXME: EINTR
    attrib = mask & IN_ATTRIB;
    if ((mask & (IN_ATTRIB | IN_MODIFY) || entries)
        && fstat(src->kev.ident, &sb) == 0) {
        if (sb.st_nlink != src->data.vnode.nlink) {
            fflags |= NOTE_LINK;
            /* inotify reports a link count change as IN_ATTRIB; it is an
               attribute change only if something else changed too */
            if (!vnode_attrs_changed(src, &sb))
                attrib = 0;
        }
        /* Removing any name of a file is an unlink() of it, while a
           directory's link count also drops when a subdirectory is
           removed */
        if (sb.st_nlink == 0
            || (!S_ISDIR(sb.st_mode) && sb.st_nlink < src->data.vnode.nlink))
            fflags |= NOTE_DELETE;
#if HAVE_NOTE_TRUNCATE
        if (sb.st_nsize == 0)
            fflags |= NOTE_TRUNCATE;
#endif
        /* A directory grows with its entries, which is reported as
           NOTE_WRITE only */
        if (!S_ISDIR(sb.st_mode) && sb.st_size > src->data.vnode.size)
            fflags |= NOTE_EXTEND;
        /* QUIRK: a truncation is reported as NOTE_ATTRIB, not NOTE_WRITE
           (kqueue(2) does not say). inotify reports it as IN_MODIFY like a
           write; a write never makes a file smaller, so a smaller file
           after IN_MODIFY was truncated. Truncations that keep or grow
           the size cannot be told apart from writes and stay NOTE_WRITE.
           Evidence: black-box observation on macOS 27.0.1 arm64 (tier 2):
           ftruncate() to a smaller size and open(O_TRUNC) give only
           NOTE_ATTRIB with every vnode note requested.
           Test: test_kevent_vnode_truncate_is_attrib (test/vnode.c) */
        if (mask & IN_MODIFY && S_ISREG(sb.st_mode)
            && sb.st_size < src->data.vnode.size)
            truncated = 1;
        vnode_snapshot(src, &sb);
    }

    if ((mask & IN_MODIFY && !truncated) || entries)
        fflags |= NOTE_WRITE;
    if (subdirs)
        fflags |= NOTE_LINK;
    if (attrib || truncated)
        fflags |= NOTE_ATTRIB;
    if (mask & IN_MOVE_SELF)
        fflags |= NOTE_RENAME;
    if (mask & IN_DELETE_SELF)
        fflags |= NOTE_DELETE;
#ifdef NOTE_REVOKE
    /* inotify always reports an unmount, then IN_IGNORED as the watch
       goes away; IN_IGNORED itself is not reported */
    if (mask & IN_UNMOUNT)
        fflags |= NOTE_REVOKE;
#endif

    /* Report only the requested events that happened (an IN_ATTRIB may be
       seen only because inotify needs a mask, or nothing was queued) */
    dst->fflags = fflags & src->kev.fflags;
    if (dst->fflags == 0)
        dst->filter = EVFILT_DROP;

    return (0);
}

int
evfilt_vnode_knote_create(struct filter *filt, struct knote *kn)
{
    struct stat sb;

    if (fstat(kn->kev.ident, &sb) < 0) {
        dbg_puts("fstat failed");
        return (-1);
    }
    vnode_snapshot(kn, &sb);
    kn->kev.data = -1;
    kn->kn_vn.wd = -1;

    return (add_watch(filt, kn));
}

int
evfilt_vnode_knote_modify(struct filter *filt, struct knote *kn, 
        const struct kevent64_s *kev)
{
    /* Re-adding the registration replaces the events it watches for. An
       enabled knote gets a new watch with the new mask; a disabled one
       has no watch, and enabling it creates one from the new flags. */
    kn->kev.fflags = kev->fflags;
    if (kn->kev.flags & EV_DISABLE)
        return (0);
    if (delete_watch(filt, kn) < 0)
        return (-1);
    return (add_watch(filt, kn));
}

int
evfilt_vnode_knote_delete(struct filter *filt, struct knote *kn)
{   
    return delete_watch(filt, kn);
}

int
evfilt_vnode_knote_enable(struct filter *filt, struct knote *kn)
{
    return add_watch(filt, kn);
}

int
evfilt_vnode_knote_disable(struct filter *filt, struct knote *kn)
{
    return delete_watch(filt, kn);
}

const struct filter evfilt_vnode = {
    EVFILT_VNODE,
    evfilt_vnode_init,
    evfilt_vnode_destroy,
    evfilt_vnode_copyout,
    evfilt_vnode_knote_create,
    evfilt_vnode_knote_modify,
    evfilt_vnode_knote_delete,
    evfilt_vnode_knote_enable,
    evfilt_vnode_knote_disable,        
};

#endif /* DARLING */
