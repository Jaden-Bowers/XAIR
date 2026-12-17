#include <stdlib.h>
#include <string.h>

struct Cursor { unsigned value; };
struct EnvelopeArg { void *data; };
static void update_cursor(void *p) {
    ((struct Cursor *)p)->value = 42;
}
static void invoke_cursor(struct EnvelopeArg *args, void (*fn)(void *)) {
    fn(args->data);
}
void forward_cursor(void *p) {
    struct EnvelopeArg args;
    args.data = p;
    invoke_cursor(&args, update_cursor);
}
void copy_next(struct Cursor *first, struct Cursor *alias, unsigned length) {
    struct Cursor *end = first + length;
    struct Cursor *next = first + 1;
    if (next < end && next->value == 7 && alias == first)
        first->value = 1;
}
void access_past(struct Cursor *first) {
    first[2].value = 1;
}
void move_empty(struct Cursor *first, unsigned bytes) {
    memmove(first + 1, first + 2, bytes);
    first->value = 1;
}

static void reset(unsigned **table) {
    table[0] = NULL;
}
void reset_handle(void *handle) {
    reset((unsigned **)handle);
}
struct Fixed { unsigned cells[6]; };
void copy_member(unsigned *dst, struct Fixed *src) {
    memcpy(dst, src->cells, sizeof(src->cells));
}
void release_member(unsigned *dst, struct Fixed *src) {
    copy_member(dst, src);
    free(dst);
}
struct Envelope { void *data; };
struct Payload { unsigned number; };
struct Other { unsigned second; };
struct LargeFields {
    unsigned result;
    unsigned a[128], b[128], c[128], d[128], e[128];
};
void large_fields(struct LargeFields *object, unsigned read_arrays) {
    object->result = read_arrays
        ? object->a[0] + object->b[0] + object->c[0] + object->d[0] + object->e[0]
        : 7;
}
static void replace(void *value) {
    struct Payload *p = value;
    p->number = 13;
}
static void forward(void *ptr, unsigned levels) {
    if (levels)
        forward(ptr, levels - 1);
    else
        replace(ptr);
}
void forwarded_field(struct Envelope *msg) {
    void *local = msg->data;
    forward(local, 2);
}
void conflicting_field(struct Envelope *msg, unsigned kind) {
    if (kind) {
        struct Other *other = msg->data;
        other->second = 1;
    } else
        forwarded_field(msg);
}
