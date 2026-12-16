struct Row { unsigned count; };
struct Column { unsigned value; };
struct Table { void *cells[3]; };
struct Values { unsigned slots[2]; unsigned *cursor; };
static unsigned replace(struct Values *v) {
    v->cursor = 0;
    return 42;
}
unsigned fixed_slot(struct Values *v) {
    v->slots[1] = replace(v);
    return v->slots[1];
}
unsigned movable_slot(struct Values *v) {
    v->cursor[1] = replace(v);
    return v->slots[1];
}

void update_cells(struct Table *t) {
    struct Row *row = t->cells[0];
    struct Column *col = t->cells[2];
    if (row && !t->cells[1] && col)
        row->count = col->value + 7;
}

void choose_two(unsigned *left, unsigned *right, unsigned key) {
    if (key == 37 && left && right && left != right)
        *left = 5;
}

extern void free(void *);
void guarded_link(struct Row *row, unsigned flags) {
    if ((flags & 0x8000) && (flags & 0x100) && row)
        row->count = 7;
}
void release_optional(unsigned *result, unsigned *other, unsigned key) {
    if (key == 73) {
        free(other);
        *result = 7;
    }
}
extern int snprintf(char *, __SIZE_TYPE__, const char *, ...);
int direct_format(char *out) {
    __SIZE_TYPE__ capacity = 1;
    return snprintf(out, capacity, "%s:%d", "v", 17);
}
int pointer_callback(int *(*fn)(void), int *out) {
    if (fn && fn() == 0) {
        *out = 9;
        return 1;
    }
    return 0;
}
void callback_buffer(void (*fn)(const unsigned *, unsigned *), unsigned *out) {
    if (fn)
        fn(0, out);
}
void callback_const(void (*fn)(const unsigned *), unsigned *out) {
    if (fn)
        fn(out);
}
