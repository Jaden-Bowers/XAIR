struct Item { unsigned value; };
struct Handle { void *payload; };
void update_handle(struct Handle *h) {
    struct Item *item = h->payload;
    item->value = 6;
}
struct Counters { unsigned a, b; };
static int accepted(struct Counters *p) { return p->a == 37 && p->b == 89; }
void mark_if(struct Counters *p) {
    if (p && accepted(p))
        p->a = 3;
}
struct Stack { struct Item **items; unsigned size; };
struct Pair { struct Item *slots[2]; };
static void assign(struct Item **table) { table[1] = table[0]; }
unsigned table_alias(struct Item **table) {
    assign(table);
    return table[1]->value;
}
unsigned peek(struct Stack *s) {
    return s->items[s->size - 1]->value;
}
void swap_pair(struct Pair *p) {
    struct Item *t = p->slots[0];
    p->slots[0] = p->slots[1];
    p->slots[1] = t;
}
void clear_top(struct Stack *s) {
    if (s && s->size && s->items && !s->items[s->size - 1])
        --s->size;
}
