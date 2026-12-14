int choose(int x) {
    int y = 2;
    if (x < 0) y = 3;
    if (x >= 0 && y == 3) return 8;
    return y;
}
