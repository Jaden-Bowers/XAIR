#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>

int print_number(int x) {
    char buf[40];
    snprintf(buf, sizeof buf, "%d", x);
    return buf[0];
}
int print_escape(int x) {
    char buf[40];
    snprintf(buf, sizeof buf, "%%n%d", x);
    return buf[2];
}
int print_width(int width, int digits, double number) {
    char buf[40];
    snprintf(buf, sizeof buf, "%*.*f", width, digits, number);
    return buf[0];
}
int print_dynamic(const char *fmt, int x) {
    char buf[40];
    snprintf(buf, sizeof buf, fmt, x);
    return buf[0];
}
int print_count(int x) {
    char buf[40];
    int n;
    snprintf(buf, sizeof buf, "%d%n", x, &n);
    return n;
}
int print_positional(int x) {
    char buf[40];
    snprintf(buf, sizeof buf, "%1$d", x);
    return buf[0];
}
int print_list(int fixed, ...) {
    char buf[40];
    va_list args, copy;
    va_start(args, fixed);
    va_copy(copy, args);
    vsnprintf(buf, sizeof buf, "%d", copy);
    va_end(copy);
    va_end(args);
    return buf[0];
}
int print_argument(int value) {
    return print_list(0, value);
}
int print_unknown_list(const char *format, va_list args) {
    char buf[40];
    vsnprintf(buf, sizeof buf, format, args);
    return buf[0];
}
int print_separate(int value, int other) {
    char out[40], keep[1];
    keep[0] = other;
    snprintf(out, sizeof out, "%d", value);
    return keep[0];
}
int read_byte(int fd) {
    char buf[1] = {0};
    read(fd, buf, 1);
    return buf[0];
}
long position(int fd, long offset) {
    lseek(fd, offset, SEEK_SET);
    return lseek(fd, 0, SEEK_CUR);
}
int read_file(FILE *stream) {
    char buf[1] = {0};
    fread(buf, 1, 1, stream);
    return buf[0];
}
double modulo(double x, double y) {
    return fmod(x, y);
}
int read_number(const char *data, unsigned fallback) {
    unsigned value = fallback;
    sscanf(data, "item-%3u.", &value);
    return (int)value;
}
void *read_pointer(const char *data) {
    void *p = NULL;
    sscanf(data, "%p", &p);
    return p;
}
int read_count(const char *data) {
    int count = 0;
    sscanf(data, "%n", &count);
    return count;
}
