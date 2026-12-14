#include "lifetime.h"
void free(void *);
void dispose(char *p) {
    if (p) free(p);
}
