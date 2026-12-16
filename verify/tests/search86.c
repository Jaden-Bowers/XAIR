#include <string.h>

struct Options {
    unsigned width;
    unsigned *alternate;
};
void copy_samples(float *in, float *out, struct Options *options) {
    float scratch[4];
    if (options->alternate || options->width != 1 || in == out)
        return;
    size_t bytes = sizeof(*in) * options->width;
    memcpy(scratch, in, bytes);
    memmove(out, scratch, bytes);
}
void bad_samples(float *out, unsigned n) {
    float scratch[4];
    memmove(out, scratch, sizeof(float) * n);
}
struct Node {
    unsigned tag;
    struct Node *next;
};
struct Chain {
    struct Node *first;
    unsigned total;
};
void first_only(struct Chain *c) {
    if (c->first && !c->first->next && c->first->tag == 71)
        c->total = 5;
}
struct Format { unsigned source, dest, flags; };
static void transform(const struct Format *fmt, const unsigned char *src, unsigned char *dst) {
    if (!(fmt->flags & (1u << 13)))
        return;
    if (((fmt->source >> 5) & 7) == 1 && ((fmt->dest >> 5) & 7) == 1 && src != dst)
        *dst = *src;
}
void transfer(struct Format *fmt, unsigned char *src, unsigned char *dst, int count) {
    if (count == 1)
        transform(fmt, src, dst);
}
