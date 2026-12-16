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
