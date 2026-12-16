#ifndef XAIR_BITS_H
#define XAIR_BITS_H
#include <stdint.h>

/* Shared scalar contract. Bit zero is the least significant bit.
 * A mask saturates at the storage width. A byte permutation maps
 * destination lanes to source lanes, independent of host endianness. */
static inline uint64_t xair_low_mask(unsigned bits) {
    return bits >= 64 ? UINT64_MAX : (UINT64_C(1) << bits) - UINT64_C(1);
}
/* Precondition: bits is 16, 32 or 64 and lane < bits / 8. */
static inline unsigned xair_reverse_byte_shift(unsigned bits, unsigned lane) {
    return bits - 8u * (lane + 1u);
}
#endif
