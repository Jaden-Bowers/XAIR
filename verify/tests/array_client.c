extern const unsigned char symbols[];
extern const unsigned int wrong_width[];
extern const unsigned char *symbol_address(void);
unsigned linked_symbol(unsigned n) {
    return symbols == symbol_address() ? symbols[n] : 0;
}
void wrong_symbol(unsigned *out) { *out = wrong_width[0]; }
