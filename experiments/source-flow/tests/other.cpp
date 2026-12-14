extern "C" int other(int a, int b) { return a * 2; }
int nested(int a, int b, int f, int g) {
    int r = b;
    if (f) {
        if (g) r = a;
    }
    return r;
}
int overwrite_both(int a, int b, int f) {
    int t = a;
    if (f) t = b;
    else t = 1;
    return t;
}
