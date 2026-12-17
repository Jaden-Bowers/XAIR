struct Row { unsigned short tag; int value; };
struct Index { unsigned count; const struct Row *rows; };
static const struct Row data[] = {{2, -7}, {9, 33}, {6, 19}};
static const struct Index first = {3, data};
static const struct Index empty = {0, 0};
static struct Row changing[] = {{9, 33}};
static const struct Index unsafe = {1, changing};

static int read_row(const struct Index *index, unsigned i) {
    if (!index->rows) return 0;
    return index->rows[i].tag + index->rows[i].value;
}

int indexed(unsigned i) {
    int value = read_row(&first, i);
    int other = read_row(&empty, i);
    return value + other;
}
int unbound(unsigned i) {
    int value = 0;
    if (i == 0)
        value = read_row(&unsafe, i);
    return value;
}
