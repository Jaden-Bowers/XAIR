#include "xair_cfg_internal.h"

#include <stdlib.h>

static size_t xair_cfg_test_allocation_ordinal;
static size_t xair_cfg_test_failed_ordinal = SIZE_MAX;
static uint64_t xair_cfg_test_clock_value;
static uint64_t xair_cfg_test_clock_increment;
static int xair_cfg_test_clock_enabled;

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *allocation, size_t size);
uint64_t __real_xair_monotonic_milliseconds(void);

static int xair_cfg_test_should_fail_allocation(void) {
  size_t ordinal = xair_cfg_test_allocation_ordinal++;
  return ordinal == xair_cfg_test_failed_ordinal;
}

void xair_cfg_test_fail_allocation(size_t ordinal) {
  xair_cfg_test_allocation_ordinal = 0;
  xair_cfg_test_failed_ordinal = ordinal;
}

void xair_cfg_test_disable_allocation_failure(void) {
  xair_cfg_test_allocation_ordinal = 0;
  xair_cfg_test_failed_ordinal = SIZE_MAX;
}

void *__wrap_malloc(size_t size) {
  return xair_cfg_test_should_fail_allocation() ? NULL : __real_malloc(size);
}

void *__wrap_calloc(size_t count, size_t size) {
  return xair_cfg_test_should_fail_allocation() ? NULL
                                                : __real_calloc(count, size);
}

void *__wrap_realloc(void *allocation, size_t size) {
  return xair_cfg_test_should_fail_allocation() ? NULL
                                                : __real_realloc(allocation,
                                                                 size);
}

void xair_cfg_test_set_clock(uint64_t initial, uint64_t increment) {
  xair_cfg_test_clock_value = initial;
  xair_cfg_test_clock_increment = increment;
  xair_cfg_test_clock_enabled = 1;
}

void xair_cfg_test_disable_clock(void) {
  xair_cfg_test_clock_enabled = 0;
  xair_cfg_test_clock_value = 0;
  xair_cfg_test_clock_increment = 0;
}

uint64_t __wrap_xair_monotonic_milliseconds(void) {
  uint64_t value;
  if (!xair_cfg_test_clock_enabled)
    return __real_xair_monotonic_milliseconds();
  value = xair_cfg_test_clock_value;
  xair_cfg_test_clock_value += xair_cfg_test_clock_increment;
  return value;
}
