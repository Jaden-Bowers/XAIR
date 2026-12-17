extern "C" int scale(int);

static void adjust(int& total, int extra) {
    total += extra;
}

int score(int number, int extra, int unused) {
    int total = scale(number);
    adjust(total, extra);
    return total;
}
