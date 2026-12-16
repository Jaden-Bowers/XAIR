#include <ctype.h>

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
double positive_limit, negative_limit, invalid_number;
void install_limits(void) {
    positive_limit = __builtin_inff();
    negative_limit = -__builtin_inf();
    invalid_number = __builtin_nanf("");
}
int check_limits(void) {
    install_limits();
    return positive_limit > 1e300 && negative_limit < -1e300 && invalid_number != invalid_number;
}
static int identical(const char *s, const char *t) {
    if (s == t) return 1;
    do {
        if (*s++ != *t) return 0;
    } while (*t++);
    return 1;
}
static int identity(const char *s, const char *t) { return s == t; }
int pooling_invariant(int n) { return n + identical("alpha", "alpha"); }
int pooling_dependent(int n) { return n + identity("alpha", "alpha"); }
struct LargeState { unsigned cells[128]; };
struct LargeState shared_cells;
void set_last_cell(unsigned *p) { if (p) shared_cells.cells[127] = 91; }
struct EmbeddedPtr { unsigned *member; unsigned char *bytes; };
void clear_embedded(struct EmbeddedPtr *p) {
    if (p->bytes != (unsigned char *)&p->member)
        p->member = 0;
}
unsigned read_pointer_byte(int *p) { return *(unsigned char *)&p; }
struct RegistryValue { unsigned x; };
struct Registry { void *slot[2]; };
static struct RegistryValue shared_record;
static struct Registry registry = {{&shared_record, &shared_record}};
int update_registry(void) {
    struct RegistryValue *a = registry.slot[0];
    struct RegistryValue *b = registry.slot[1];
    int value = 0;
    if (a && b) {
        a->x = 42;
        value = b->x;
    }
    return value;
}
struct Handler { int (*visit)(void); unsigned calls; };
struct Handler handler;
void use_handler(void) {
    if (handler.visit && handler.visit() == 0) handler.calls = 9;
}
unsigned classify_digit(int ch) { return isdigit(ch) != 0; }
int case_input(int ch) { return toupper(ch); }
struct Part { unsigned value; };
struct Parts { struct Part items[8]; };
static struct Part *pick_part(struct Parts *p, unsigned i) { return p->items + i; }
void set_part(struct Parts *p, unsigned i) {
    struct Part *selected = pick_part(p, i);
    selected->value = 99;
}
struct InlineText { char text[512]; unsigned n; };
unsigned load_char(struct InlineText *p, unsigned i) { return p->text[i]; }
