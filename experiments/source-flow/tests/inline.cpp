#include "inline.hpp"
int from_table(const Table *table, int key, int fallback) {
    int x = fallback;
    table->query(key, &x);
    return x;
}
void Item::read(int *out) const {
    *out = value;
}
const Item *Table::select(int key) const {
    if (key)
        return first;
    return nullptr;
}
const Item *Table::pass(const Item *input) const {
    return input;
}
int Table::selected(int key, int fallback) const {
    int x = fallback;
    query(key, &x);
    return x;
}
int Table::supplied(const Item *input, int fallback) const {
    int x = fallback;
    direct(input, &x);
    return x;
}
int via_header(int a, int b) {
    return pick(a, b);
}

void sum(int *out, int a, int b, int) {
    *out = a + b * 2;
}
void zero(int *out) {
    *out = 0;
}
void maybe(int *out, int a, int test) {
    if (test)
        *out = a;
}
int computed(int old, int a, int b, int ignored) {
    sum(&old, a, b, ignored);
    return old;
}
int cleared(int old) {
    zero(&old);
    return old;
}
int conditional(int old, int a, int test) {
    maybe(&old, a, test);
    return old;
}
int alias_read(const int *p, unsigned i) {
    const int *q = p;
    return q[i];
}
int alias_write(int *p, int value) {
    int *q = p;
    *q = value;
    return *p;
}
int alias_rebind(int *p, int *r, int test, int value) {
    int *q = p;
    if (test)
        q = r;
    *q = value;
    return *p;
}
extern int (*global_choice)(int, int);
int mutable_choice(int x, int y) {
    return global_choice(x, y);
}
struct Bundle {
    Item *item;
};
int nested(void *input) {
    Bundle *bundle = static_cast<Bundle *>(input);
    return bundle->item->value;
}
extern void change(Bundle *);
int nested_changed(Bundle *bundle) {
    change(bundle);
    return bundle->item->value;
}
