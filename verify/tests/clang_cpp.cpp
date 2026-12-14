namespace test {
unsigned char narrow(unsigned x) {
    return static_cast<unsigned char>(x);
}
struct Cleanup {
    ~Cleanup();
};
int effect() {
    Cleanup c;
    return 1;
}
} // namespace test
