extern unsigned state_value;
extern unsigned state_table[2];
static void set_global(unsigned value) { state_value = value; }
void restore_global(unsigned x) {
    unsigned old = state_value;
    set_global(x);
    set_global(old);
}
void restore_array(unsigned x) {
    unsigned old = state_table[x & 1u];
    state_table[x & 1u] = x;
    state_table[x & 1u] = old;
}
void restore_dynamic(unsigned **table, unsigned index) {
    if (table) {
        unsigned *old = table[index & 1u];
        table[index & 1u] = 0;
        table[index & 1u] = old;
    }
}
void restore_entry(unsigned **table, unsigned index) {
    if (!table || !index) return;
    unsigned *old = table[0];
    table[0] = table[1];
    table[0] = old;
}
void copy_entry(unsigned **table, unsigned index) {
    if (table && index) table[0] = table[1];
}
void untouched_table(unsigned **table, unsigned index) {
    if (table && index && table[0]) table[1] = table[1];
}
void invalid_table(unsigned **table) {
    if (table) table[2] = table[0];
}
