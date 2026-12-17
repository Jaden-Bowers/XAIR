/* Fixed before measurement. The first 40 windows reproduce the original pilot. */
#pragma once
#define XML_CLASSIFIERS(F) \
    F(xmlIsBaseChar) F(xmlIsBlank) F(xmlIsChar) F(xmlIsCombining) \
    F(xmlIsDigit) F(xmlIsExtender) F(xmlIsIdeographic) F(xmlIsPubidChar)

enum { pilot_windows = 40, window_size = 16, total_windows = 56 };

static unsigned window_start(unsigned i) {
    static const unsigned unicode[] = {
        0x300, 0x660, 0x3000, 0x4e00, 0xd7f8, 0xdff8, 0xfff8, 0x10fff8,
        /* Additional fixed-input probes, outside the pilot. */
        0x2f0, 0x368, 0x5b0, 0x6f0, 0x960, 0xe50, 0x1100, 0x2000,
        0x3020, 0x3040, 0x9fa0, 0xac00, 0xf900, 0x10010, 0x1f600, 0x10ffe0
    };
    return i < 32 ? i * window_size : unicode[i - 32];
}
