#ifndef XAIR_TOOL_INDIRECT_COVERAGE_H
#define XAIR_TOOL_INDIRECT_COVERAGE_H
#include <stdio.h>
#include "xair_cfg/xair_cfg.h"

typedef struct {
  unsigned long long external;
  unsigned long long unknown;
  unsigned long long with_candidates;
  unsigned long long partial;
  unsigned long long truncated;
} indirect_counts;

static int is_truncated(const xair_indirect_resolution *resolution) {
  return resolution != NULL &&
         (resolution->flags & XAIR_INDIRECT_RESOLUTION_TRUNCATED) != 0;
}

static void count_transfer(indirect_counts *counts,
                           const xair_indirect_resolution *resolution,
                           size_t candidates) {
  if (candidates != 0)
    ++counts->with_candidates;
  else if (resolution != NULL &&
           resolution->abstract_target.kind == XAIR_ABS_EXTERNAL)
    ++counts->external;
  else
    ++counts->unknown;
  /* Truncation describes evidence quality and overlaps the categories. */
  if (is_truncated(resolution))
    ++counts->truncated;
  if (resolution != NULL &&
      (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0)
    ++counts->partial;
}

static void print_indirect_counts(const char *name, const indirect_counts *counts,
                                  int json) {
  if (json) {
    printf("    \"%s\": {\"external\": %llu, \"unknown\": %llu, "
           "\"with_candidates\": %llu, \"partial\": %llu, \"truncated\": %llu}",
           name, counts->external, counts->unknown, counts->with_candidates,
           counts->partial, counts->truncated);
  } else {
    printf("cfg.indirect_coverage.%s.external=%llu\n", name, counts->external);
    printf("cfg.indirect_coverage.%s.unknown=%llu\n", name, counts->unknown);
    printf("cfg.indirect_coverage.%s.with_candidates=%llu\n", name,
           counts->with_candidates);
    printf("cfg.indirect_coverage.%s.partial=%llu\n", name, counts->partial);
    printf("cfg.indirect_coverage.%s.truncated=%llu\n", name, counts->truncated);
  }
}

static void print_indirect_coverage(const xair_cfg *cfg, int json, int legacy) {
  indirect_counts calls = {0}, jumps = {0}, total = {0};
  unsigned long long candidates = 0;
  size_t i;

  for (i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const xair_indirect_resolution *resolution = xair_cfg_get_indirect(cfg, i);
    size_t count = 0;

    (void)xair_cfg_indirect_candidates(cfg, i, &count);
    candidates += count;
    count_transfer(&total, resolution, count);
    if (resolution != NULL) {
      const xair_cfg_edge *edge = xair_cfg_get_edge(cfg, resolution->edge);
      if (edge != NULL && edge->kind == XAIR_EDGE_INDIRECT_CALL)
        count_transfer(&calls, resolution, count);
      else if (edge != NULL && edge->kind == XAIR_EDGE_INDIRECT_JUMP)
        count_transfer(&jumps, resolution, count);
    }
  }
  if (json) {
    if (legacy) printf("  \"resolved_indirects\": %llu,\n", total.with_candidates + total.external);
    if (legacy) printf("  \"indirect_candidates\": %llu,\n", candidates);
    printf("  \"indirect_coverage\": {\n");
  } else {
    printf("cfg.resolved_indirects=%llu\n", total.with_candidates + total.external);
    printf("cfg.indirect_candidates=%llu\n", candidates);
  }
  print_indirect_counts("calls", &calls, json);
  if (json) printf(",\n");
  print_indirect_counts("jumps", &jumps, json);
  if (json) printf(",\n");
  print_indirect_counts("total", &total, json);
  if (json) printf("\n  },\n");
}

#endif
