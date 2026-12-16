extern void opaque_action(int *);
enum operation { first, second, end };

static void guarded(int *p, enum operation op) {
    int unused;
    if ((int)op < 0 || op >= end)
        opaque_action(p);
}

void guard_safe(int *p) { guarded(p, second); }
void guard_unknown(int *p, enum operation op) { guarded(p, op); }
void guard_mixed(int *p) {
    guarded(p, end);
    guarded(p, first);
}

static void changed(int *p, int op) {
    ++op;
    if (op >= end)
        opaque_action(p);
}
void guard_changed(int *p) { changed(p, second); }

static void jumps(int *p, int op) {
    if (op >= end) {
    target:
        opaque_action(p);
        return;
    }
    goto target;
}
void guard_jump(int *p) { jumps(p, second); }

#if __has_include(<pthread.h>)
#include <pthread.h>
void mutex_release(pthread_mutex_t *m) { pthread_mutex_unlock(m); }
#endif
