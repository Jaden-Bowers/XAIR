struct Pages {
    unsigned *a[64], *b[64], *c[64], *d[64];
};
unsigned page_values(struct Pages *pages) {
    unsigned total = 0;
    if (!pages->b[0] && !pages->c[0] && !pages->d[0])
        total = *pages->a[0] + *pages->a[6];
    return total;
}
struct MorePages {
    unsigned *a[64], *b[64], *c[64], *d[62];
};
unsigned page_base, page_limit;
unsigned page_state(struct MorePages *pages) {
    unsigned total = 0;
    if (!pages->b[0] && !pages->c[0] && !pages->d[0])
        total = *pages->a[0] + page_base + page_limit;
    return total;
}
