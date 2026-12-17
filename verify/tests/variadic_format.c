#include <stdarg.h>
#include <stdio.h>
static int render(char *dst, unsigned n, const char *format, ...) {
    va_list args;
    va_start(args, format);
    int count = vsnprintf(dst, n, format, args);
    va_end(args);
    return count;
}
int truncated(void) {
    char dst[3];
    int n = render(dst, 3, "A%%B%s", "hello");
    return (dst[0] == 'A' && dst[1] == '%' && dst[2] == 0) ? 34 + n : 0;
}
int zero_capacity(void) { return 40 + render(NULL, 0, "ab"); }
int exact_fit(void) {
    char dst[3];
    int n = render(dst, 3, "%s", "ab");
    return (dst[0] == 'a' && dst[1] == 'b' && dst[2] == 0) ? 40 + n : 0;
}
int unsupported_conversion(void) { return render(NULL, 0, "%a", 42.0); }
int fixed_precision(void) {
    char dst[8];
    int n = render(dst, sizeof dst, "%.2f", -1.25);
    return n == 5 && dst[0] == '-' && dst[1] == '1' && dst[2] == '.' &&
           dst[3] == '2' && dst[4] == '5' && dst[5] == 0 ? 42 : 0;
}
int fixed_length(void) { return render(NULL, 0, "%f", 42.0) + 33; }
int wrong_float_type(void) { return render(NULL, 0, "%f", 42); }
int unknown_format(const char *p) { return render(NULL, 0, p); }
int dynamic_format(int n) {
    char fmt[] = {'%', '0', '3', 'd', ':', '%', '.', '*', 's', 0};
    char word[] = {'o', 'k', '!', 0};
    char dst[7];
    int count = render(dst, sizeof(dst), fmt, n, 2, word);
    return count == 6 && dst[0] == '-' && dst[1] == '0' && dst[2] == '7' &&
           dst[3] == ':' && dst[4] == 'o' && dst[5] == 'k' && dst[6] == 0 ? 42 : 1;
}
int wrong_format_type(void) { return render(NULL, 0, "%d", "oops"); }
int overlap(void) {
    char s[3] = {'a', 'b', 0};
    return render(s, 3, "%s", s);
}
int short_buffer(void) {
    char dst[1];
    return render(dst, 2, "abc");
}
int numeric(void) {
    int n = render(NULL, 0, "%d %u %X %lld", (-2147483647 - 1), 12u, 255u, -42LL);
    return n == 21 ? 42 : 0;
}
int clear_output(char *out) { return render(out, 1, "text"); }
