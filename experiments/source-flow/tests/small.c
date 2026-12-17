// Synthetic compiler inputs. Tests inspect the lifted graph only.
int copy(int a, int b) { return a; }
int replace(int a, int b) { int x = a; x = b; return x; }
int reassign(int a, int b) { a = b; return a; }
int select_arm(int flag, int a, int b) {
    int x = a;
    if (flag) x = b;
    return x;
}
int bytes(const unsigned char *b) {
    int x = 0;
    if (b[2] == 7) x = b[0] + b[1];
    return x;
}
int choice(int flag, int a, int b) { return flag ? a : b; }
int early(int flag, int a) { if (flag) return a; return 0; }
int control(int flag) { if (flag) return 1; return 0; }
int fold(int a, int count) {
    int x = 0;
    while (count > 0) { x += a; --count; }
    return x;
}
int even(int a, int b) {
    int v[10];
    for (int i = 0; i < 5; ++i) { v[2*i] = a; v[2*i+1] = b; }
    return v[6];
}
int odd(int a, int b) {
    int v[10];
    for (int i = 0; i < 5; ++i) { v[2*i] = a; v[2*i+1] = b; }
    return v[7];
}
int last(int a, int b) {
    int v[8];
    for (int i = 0; i < 7; ++i) { v[i] = a; v[i+1] = b; }
    return v[3];
}
int indexed(int a, int b, unsigned j) {
    int v[2]; v[0] = a; v[1] = b; return v[j & 1];
}
int paired(int a, int b) {
    int p = copy(a, b), q = copy(b, a);
    return q;
}
int recur(int a, int dead, int n) {
    if (n <= 0) return a;
    return recur(a, dead, n-1);
}
int through(int a, int b) { return paired(b, a); }
extern int other(int, int);
int cross_file(int a, int b) { return other(b, a); }
extern int opaque(int);
int unknown_call(int a) { return opaque(a); }
int cancellation(int a) { return a ^ a; }
int fixed(int a, int b) {
    int v[2];
    v[0] = a;
    v[1] = b;
    return v[1];
}
int repeated(int a, int b) {
    int v[1];
    v[0] = a;
    v[0] = b;
    return v[0];
}
int invariant(int a, int n) {
    while (n > 0) --n;
    return a;
}
