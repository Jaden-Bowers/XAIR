#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

struct Flat { unsigned value; };
static struct Flat global;
static void observe(const struct Flat *p) { (void)p; }
void forward_state(void) { observe(&global); }
void read_setting(void) {
    const char *s = getenv("XAIR_TEST_SETTING");
    if (s)
        sscanf(s, "%u", &global.value);
}
void inspect_tag(void *p, unsigned *out) {
    if ((uintptr_t)p == 1)
        *out = 42;
}
struct Handler { void (*process)(unsigned *); };
static void increment(unsigned *p) { *p += 1; }
static struct Handler current = {increment};
void run_handler(unsigned *p) { current.process(p); }

#if __has_include(<pthread.h>)
#include <pthread.h>
void dispose_idle(void *m) {
    pthread_mutex_destroy((pthread_mutex_t *)m);
    free(m);
}
void dispose_twice(void *m) {
    pthread_mutex_destroy((pthread_mutex_t *)m);
    pthread_mutex_destroy((pthread_mutex_t *)m);
    free(m);
}
#endif
