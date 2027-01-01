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

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "private.h"

#include "alloc.h"

int
knote_init(void)
{
    return 0;
//    return (mem_init(sizeof(struct knote), 1024));
}

/*
 * EV_UDATA_SPECIFIC asks for a separate registration per udata value (XNU keys
 * such a knote by ident, filter and udata). Every filter here keeps its state
 * per knote (its own descriptor duplicate, eventfd, signalfd, timerfd or
 * darlingserver kqchan; linux/vnode.c shares only the inotify watch), so two
 * registrations of one ident can live side by side.
 *
 * x86Sim: this used to cover EVFILT_READ and EVFILT_WRITE only. libdispatch
 * registers its proc, signal, vnode, mach receive, socket, memory-pressure and
 * vfs sources EV_UDATA_SPECIFIC (DISPATCH_EV_DIRECT), and two sources on one
 * target in a process were one knote: the later sources' EV_ADD only modified
 * the first registration (its udata kept), so only the first source ever
 * fired, and cancelling any of them deleted the knote of all. An app never saw
 * a simulated memory warning (every memory-pressure source is a vnode source
 * on the process's one $SIMULATOR_MEMORY_WARNINGS descriptor, and libmalloc,
 * UIKit, CoreAnimation, ... each have one); two DISPATCH_SOURCE_TYPE_PROC
 * sources on a child, two signal sources on one signal or two mach receive
 * sources on one port fired only the first (Apple's simulator fires both).
 * EVFILT_MEMORYSTATUS knotes own nothing, so they qualify too.
 */
static int
knote_udata_specific(const struct knote *kn)
{
    return ((kn->kev.flags & EV_UDATA_SPECIFIC) != 0);
}

static int
knote_cmp(struct knote *a, struct knote *b)
{
    int rv, as, bs;

    rv = memcmp(&a->kev.ident, &b->kev.ident, sizeof(a->kev.ident));
    if (rv != 0)
        return (rv);

    /* For one ident, the plain registration sorts before the udata-specific
     * ones, which are ordered by udata. */
    as = knote_udata_specific(a);
    bs = knote_udata_specific(b);
    if (as != bs)
        return (as - bs);
    if (as && a->kev.udata != b->kev.udata)
        return ((a->kev.udata < b->kev.udata) ? -1 : 1);
    return (0);
}

RB_GENERATE(knt, knote, kn_entries, knote_cmp)

struct knote *
knote_new(const struct filter *filt)
{
	struct knote *res;

    res = calloc(1, sizeof(*res) + filt->kf_knote_buffer_size);
	if (res == NULL)
        return (NULL);

    res->kn_ref = 1;

    return (res);
}

void
knote_release(struct knote *kn)
{
    assert (kn->kn_ref > 0);

	if (atomic_dec(&kn->kn_ref) == 0) {
        // This can happen if the note never made it into a filter
        if (/*kn->kn_flags & KNFL_KNOTE_DELETED*/ 1) {
            dbg_printf("freeing knote at %p (delayed)", kn);
            LIST_INSERT_HEAD(&kn->kn_kq->kq_tofree, kn, kn_entries2free);
            kn->kev.filter = EVFILT_DROP;
        } else {
            dbg_puts("this should never happen");
        }
    } else {
        dbg_printf("decrementing refcount of knote %p rc=%d", kn, kn->kn_ref);
    }
}

void
knote_insert(struct filter *filt, struct knote *kn)
{
    pthread_rwlock_wrlock(&filt->kf_knote_mtx);
    RB_INSERT(knt, &filt->kf_knote, kn);
    pthread_rwlock_unlock(&filt->kf_knote_mtx);
}

int
knote_delete(struct filter *filt, struct knote *kn)
{
    struct knote query;
    struct knote *tmp;

    if (kn->kn_flags & KNFL_KNOTE_DELETED) {
        dbg_puts("ERROR: double deletion detected");
        return (-1);
    }

    /*
     * Verify that the knote wasn't removed by another
     * thread before we acquired the knotelist lock.
     */
    query.kev = kn->kev;
    pthread_rwlock_wrlock(&filt->kf_knote_mtx);
    tmp = RB_FIND(knt, &filt->kf_knote, &query);
    if (tmp == kn) {
        RB_REMOVE(knt, &filt->kf_knote, kn);
    }
    pthread_rwlock_unlock(&filt->kf_knote_mtx);

    if (!(kn->kn_flags & KNFL_VANISHED))  /* x86Sim: a vanished knote's filter part went at close() */
        filt->kn_delete(filt, kn); //XXX-FIXME check return value

    kn->kn_flags |= KNFL_KNOTE_DELETED;

    knote_release(kn);

    return (0);
}

void
knote_free_all_atfork(struct filter *filt)
{
    struct knote *kn;

    /* In a forked child, kq->kq_id still shares the parent's kernel eventpoll
     * instance. Never call epoll_ctl(EPOLL_CTL_DEL) or acquire kf_knote_mtx
     * here: only close the child's duplicated helper descriptors and free
     * child-local memory. */
    while ((kn = RB_ROOT(&filt->kf_knote)) != NULL) {
        RB_REMOVE(knt, &filt->kf_knote, kn);
        if (filt->kf_id == EVFILT_TIMER) {
            if (kn->data.pfd >= 0) {
                (void) __close_for_kqueue(kn->data.pfd);
                kn->data.pfd = -1;
            }
        } else if (filt->kf_id == EVFILT_READ ||
                   filt->kf_id == EVFILT_WRITE ||
                   filt->kf_id == EVFILT_MACHPORT ||
                   filt->kf_id == EVFILT_PROC ||
                   filt->kf_id == EVFILT_USER ||
                   filt->kf_id == EVFILT_SIGNAL
#ifdef DARLING
                   || filt->kf_id == EVFILT_VNODE
#endif
                   ) {
            /* kdata is one union shared by every filter above (eventfd,
             * dupfd, signalfd; on DARLING, x86Sim's EVFILT_VNODE also holds a
             * per-knote eventfd in kdata.kn_eventfd that linux_vnode_atfork()
             * expects closed here, whereas upstream's !DARLING EVFILT_VNODE has
             * no per-knote descriptor and leaves kdata 0). Only created knotes
             * are in the tree, and every create/delete path of these filters
             * leaves a valid fd or -1, so descriptor 0 is a real descriptor to
             * close. */
            if (kn->kdata.kn_dupfd >= 0) {
                (void) __close_for_kqueue(kn->kdata.kn_dupfd);
                kn->kdata.kn_dupfd = -1;
            }
        }
        linux_machport_buffer_free(kn->kn_mp.buffer); /* x86Sim: EVFILT_MACHPORT's receive buffer (linux/machport.c), NULL for others */
        free(kn);
    }
#if defined(__linux__)
    if (filt->kf_id == EVFILT_VNODE)
        linux_vnode_atfork(filt);
#endif
    pthread_rwlock_init(&filt->kf_knote_mtx, NULL);
}

struct knote *
knote_lookup(struct filter *filt, const struct kevent64_s *kev)
{
    struct knote query;
    struct knote *ent = NULL;

    memset(&query, 0, sizeof(query));
    query.kev.ident = kev->ident;
    query.kev.filter = filt->kf_id;
    query.kev.flags = kev->flags & EV_UDATA_SPECIFIC;
    query.kev.udata = kev->udata;

    pthread_rwlock_rdlock(&filt->kf_knote_mtx);
    ent = RB_FIND(knt, &filt->kf_knote, &query);
    pthread_rwlock_unlock(&filt->kf_knote_mtx);

    dbg_printf("id=%" PRIuPTR " ent=%p", (uintptr_t) kev->ident, ent);

    return (ent);
}

/* Calls fn on every registration of ident in this filter, whatever its udata, but a vanished one (fn may not delete it) */
void
knote_foreach_ident(struct filter *filt, uintptr_t ident, void (*fn)(struct knote *))
{
    struct knote query;
    struct knote *kn;

    memset(&query, 0, sizeof(query));
    query.kev.ident = ident;
    query.kev.filter = filt->kf_id;

    pthread_rwlock_rdlock(&filt->kf_knote_mtx);
    for (kn = RB_NFIND(knt, &filt->kf_knote, &query); kn != NULL && kn->kev.ident == ident;
            kn = RB_NEXT(knt, &filt->kf_knote, kn))
        if (!(kn->kn_flags & KNFL_VANISHED))
            fn(kn);
    pthread_rwlock_unlock(&filt->kf_knote_mtx);
}

/*
 * x86Sim: what close() does to every registration of ident in this filter, whatever its udata (XNU's knote_fdclose):
 * deletes it, or, for one added with EV_VANISHED, detaches it from the filter and leaves it to its owner's EV_DELETE.
 * libdispatch adds its read, write, socket and vnode sources so, and defers a cancelled source's EV_DELETE|EV_ENABLE
 * to its thread's next kevent call, which comes after the cancel handler closed the descriptor: with the knote deleted
 * at close() that EV_DELETE failed with ENOENT ("BUG in libdispatch client: kevent delete", geod, cloudd, every
 * Network.framework connection). XNU also delivers an EV_VANISHED event if the knote is enabled; that is not done here.
 */
bool
knote_fdclose(struct filter *filt, uintptr_t ident)
{
    struct knote query;
    struct knote *kn;
    bool removed = false;

    memset(&query, 0, sizeof(query));
    query.kev.ident = ident;
    query.kev.filter = filt->kf_id;

    for (;;) {
        /* The plain registration sorts first; a vanished one stays until its owner deletes it */
        pthread_rwlock_rdlock(&filt->kf_knote_mtx);
        for (kn = RB_NFIND(knt, &filt->kf_knote, &query); kn != NULL && kn->kev.ident == ident;
                kn = RB_NEXT(knt, &filt->kf_knote, kn))
            if (!(kn->kn_flags & KNFL_VANISHED))
                break;
        pthread_rwlock_unlock(&filt->kf_knote_mtx);

        if (kn == NULL || kn->kev.ident != ident)
            break;
        if (kn->kn_flags & KNFL_REQVANISH) {
            filt->kn_delete(filt, kn);
            kn->kn_flags |= KNFL_VANISHED;
        } else if (knote_delete(filt, kn) < 0)
            break;
        removed = true;
    }
    return removed;
}
    
#if DEADWOOD
struct knote *
knote_get_by_data(struct filter *filt, intptr_t data)
{
    struct knote *kn;

    pthread_rwlock_rdlock(&filt->kf_knote_mtx);
    RB_FOREACH(kn, knt, &filt->kf_knote) {
        if (data == kn->kev.data) 
            break;
    }
    if (kn != NULL) {
        knote_retain(kn);
    }
    pthread_rwlock_unlock(&filt->kf_knote_mtx);

    return (kn);
}
#endif

int
knote_disable(struct filter *filt, struct knote *kn)
{
    assert(!(kn->kev.flags & EV_DISABLE));

    filt->kn_disable(filt, kn); //TODO: Error checking
    KNOTE_DISABLE(kn);
    return (0);
}

//TODO: knote_enable()

void
knote_delete_all(struct filter *filt)
{
    struct knote *kn, *next;

    /* knote_delete() does not free the knote, so next stays valid */
    for (kn = RB_MIN(knt, &filt->kf_knote); kn != NULL; kn = next) {
        next = RB_NEXT(knt, &filt->kf_knote, kn);
        knote_delete(filt, kn);
    }
}

