struct Writer {
    unsigned position;
    void (*write)(struct Writer *, unsigned);
};

static void advance(struct Writer *w, unsigned n) {
    w->position += n;
}

void initialize(struct Writer *w) {
    w->write = advance;
}

void invoke(struct Writer *w) {
    w->write(w, 1);
}

void incompatible(unsigned *p, void (*other)(unsigned *, unsigned)) {
    other(p, 1);
}
