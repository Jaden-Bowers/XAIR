struct Item {
    int value;
    void read(int *out) const;
};

struct Table {
    const Item *first;
    const Item *select(int key) const;
    const Item *pass(const Item *input) const;

    int query(int key, int *out) const {
        const Item *item = select(key);
        if (!item)
            return 0;
        item->read(out);
        return 1;
    }
    int direct(const Item *input, int *out) const {
        const Item *item = pass(input);
        if (!item)
            return 0;
        item->read(out);
        return 1;
    }
    int selected(int key, int fallback) const;
    int supplied(const Item *input, int fallback) const;
};
static inline int pick(int, int b) {
    return b;
}
