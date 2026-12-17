typedef void (*writer)(unsigned *);

static void bump(unsigned *out) { ++*out; }
static void invoke(writer fn, unsigned *out) { fn(out); }
static void write_value(unsigned *out) { bump(out); }

void pass_writer(unsigned *out) { invoke(write_value, out); }
void forward_writer(writer fn, unsigned *out) { invoke(fn, out); }

typedef void (*other_writer)(int *);
void different_signature(other_writer fn, int *out) { fn(out); }
