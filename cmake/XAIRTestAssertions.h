#ifndef XAIR_TEST_ASSERTIONS_H
#define XAIR_TEST_ASSERTIONS_H

/* Test targets keep standard C assertions enabled in every configuration. */
#ifdef NDEBUG
#undef NDEBUG
#endif

#endif
