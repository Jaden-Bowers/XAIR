/* Compile independently of XAIR. No XAIR headers, flags or libraries. */
#include <libxml/chvalid.h>
#include <stdio.h>
#include "xml_cases.h"

#define ENTRY(name) {#name, name},
static const struct {
    const char *name;
    int (*run)(unsigned);
} classifiers[] = { XML_CLASSIFIERS(ENTRY) };

int main(void) {
    for (unsigned f = 0; f < sizeof classifiers / sizeof *classifiers; ++f)
        for (unsigned i = 0; i < total_windows; ++i)
            for (unsigned j = 0; j < window_size; ++j) {
                unsigned x = window_start(i) + j;
                int result = classifiers[f].run(x);
                if (result != 0 && result != 1) return 1;
                printf("%s\t%u\t%d\n", classifiers[f].name, x, result);
            }
    return fflush(stdout) != 0;
}
