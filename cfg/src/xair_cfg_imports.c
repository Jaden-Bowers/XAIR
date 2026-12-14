#include "xair_cfg_internal.h"

#include <stdlib.h>
#include <string.h>

static size_t pointer_width(xair_arch arch) {
    return arch == XAIR_ARCH_X86_64 ? 8u : 4u;
}

static int compare_import_slots(const void *lhs, const void *rhs) {
    const xair_cfg_import_slot *a = (const xair_cfg_import_slot *)lhs;
    const xair_cfg_import_slot *b = (const xair_cfg_import_slot *)rhs;

    if (a->start < b->start) {
        return -1;
    }
    if (a->start > b->start) {
        return 1;
    }
    if (a->end < b->end) {
        return -1;
    }
    if (a->end > b->end) {
        return 1;
    }
    return 0;
}

xair_status xair_cfg_import_index_init(
    const xair_binary_view *binary,
    xair_cfg_import_index *index) {
    xair_cfg_import_slot *slots = NULL;
    size_t count = 0;
    size_t i;
    size_t out = 0;

    if (binary == NULL || index == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(index, 0, sizeof(*index));
    if (binary->symbol_count == 0) {
        return XAIR_OK;
    }
    slots = (xair_cfg_import_slot *)calloc(binary->symbol_count, sizeof(*slots));
    if (slots == NULL) {
        return XAIR_ERR_OOM;
    }
    for (i = 0; i < binary->symbol_count; ++i) {
        const xair_binary_symbol *symbol = &binary->symbols[i];
        uint64_t size = symbol->size == 0 ? pointer_width(binary->arch) : symbol->size;

        if ((symbol->flags & (XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL)) !=
                (XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL) ||
            size == 0 ||
            symbol->va > UINT64_MAX - size) {
            continue;
        }
        slots[count].start = symbol->va;
        slots[count].end = symbol->va + size;
        slots[count].flags = symbol->flags;
        ++count;
    }
    if (count == 0) {
        free(slots);
        return XAIR_OK;
    }
    qsort(slots, count, sizeof(*slots), compare_import_slots);
    for (i = 0; i < count; ++i) {
        if (out != 0 &&
            slots[out - 1u].start == slots[i].start &&
            slots[out - 1u].end == slots[i].end) {
            slots[out - 1u].flags |= slots[i].flags;
            continue;
        }
        slots[out++] = slots[i];
    }
    index->slots = slots;
    index->count = out;
    return XAIR_OK;
}

void xair_cfg_import_index_destroy(xair_cfg_import_index *index) {
    if (index == NULL) {
        return;
    }
    free(index->slots);
    memset(index, 0, sizeof(*index));
}

uint32_t xair_cfg_import_flags_at(const xair_cfg_import_index *index, uint64_t va) {
    size_t lo;
    size_t hi;

    if (index == NULL || index->count == 0) {
        return 0;
    }
    lo = 0;
    hi = index->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;

        if (index->slots[mid].start <= va) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) {
        return 0;
    }
    --lo;
    if (va >= index->slots[lo].start && va < index->slots[lo].end) {
        return index->slots[lo].flags;
    }
    return 0;
}
