union Sample {
    unsigned word;
    unsigned char bytes[sizeof(unsigned)];
};
unsigned first_byte(unsigned x) {
    union Sample s;
    s.word = x;
    return s.bytes[0];
}
unsigned partial_word(unsigned x, unsigned char b) {
    union Sample s;
    s.word = x;
    s.bytes[0] = b;
    return s.word;
}
unsigned earlier_read(unsigned x, unsigned y) {
    union Sample s;
    s.word = x;
    unsigned first = s.bytes[0];
    s.word = y;
    return first;
}
unsigned distinct_objects(unsigned a, unsigned b) {
    union Sample x, y;
    x.word = a;
    y.word = b;
    return x.bytes[0];
}
