#include <xair_verify.hpp>
#include <array>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>

using Scalar = unsigned(unsigned);
static_assert(std::numeric_limits<unsigned>::digits == 32);
#define DECLARE(tag) extern "C" Scalar tag##_round_scale, tag##_pack_color, tag##_fold_bytes, tag##_classify_band
DECLARE(gcc_O0);
DECLARE(gcc_O2);
DECLARE(gcc_O3);
DECLARE(clang_O0);
DECLARE(clang_O2);
DECLARE(clang_O3);
#undef DECLARE

struct Variant {
    const char *name;
    Scalar *fn[4];
};
#define VARIANT(tag) {#tag, {tag##_round_scale, tag##_pack_color, tag##_fold_bytes, tag##_classify_band}}
static const Variant variants[] = {
    VARIANT(gcc_O0), VARIANT(gcc_O2), VARIANT(gcc_O3),
    VARIANT(clang_O0), VARIANT(clang_O2), VARIANT(clang_O3)
};
#undef VARIANT

static std::string readSource(const char *path) {
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error(std::string("cannot read ") + path);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

int main(int argc, char **argv) try {
    const char *source = XAIR_CROSS_SOURCE;
    if (argc > 2 || (argc == 2 && readSource(argv[1]) != readSource(source)))
        throw std::runtime_error("expected matching scalars.c, rebuild if the fixture changed");
    const char *entries[] = {"round_scale", "pack_color", "fold_bytes", "classify_band"};
    std::array<unsigned, 64> inputs = {
        0u, 1u, 7u, 8u, 254u, 255u, 256u, 257u, 65535u, 65536u, 0x00ffffffu,
        0x7fffffffu, 0x80000000u, 0x80000001u, 0xfffffffeu, 0xffffffffu
    };
    unsigned seed = 0x524742u;
    for (size_t i = 16; i < inputs.size(); ++i)
        inputs[i] = seed = seed * 1664525u + 1013904223u;

    std::cout << "benchmark\tcase_id\ttruth\tverdict\twitness\n";
    for (size_t k = 0; k < std::size(entries); ++k) {
        xv_config cfg{};
        cfg.entry = entries[k];
        cfg.file_count = 1;
        cfg.files = &source;
        std::unique_ptr<xair::verify::Session> session;
        try {
            session = std::make_unique<xair::verify::Session>(cfg);
        } catch (const std::runtime_error &e) {
            std::cerr << cfg.entry << ": " << e.what() << '\n';
        }
        for (unsigned x : inputs) {
            const unsigned expected = variants[0].fn[k](x);
            for (const auto &v : variants) {
                const unsigned native = v.fn[k](x);
                if (native != expected)
                    throw std::runtime_error(std::string("native disagreement for ") + v.name +
                                             " " + cfg.entry + " " + std::to_string(x));
                for (unsigned flip : {0u, 1u}) {
                    const unsigned target = native ^ flip;
                    xv_range range{"x", x, x};
                    xv_request q{};
                    q.target = {"$return", "$result", XV_EQ, target};
                    q.ranges = &range;
                    q.range_count = 1;
                    q.max_cases = 1;
                    q.timeout_ms = 1000;
                    const char *verdict = "unknown", *witness = "-";
                    if (session) {
                        auto r = session->check(q);
                        if (r.verdict == XV_REACHABLE) {
                            verdict = "yes";
                            witness = r.witness.size() == 1 && r.witness[0] == x &&
                                      v.fn[k](static_cast<unsigned>(r.witness[0])) == target
                                          ? "valid" : "invalid";
                        } else if (r.verdict == XV_UNREACHABLE) {
                            verdict = "no";
                        }
                    }
                    std::cout << "cross\t" << v.name << '/' << cfg.entry << '/' << x << '/'
                              << target << '\t' << (1u - flip) << '\t' << verdict << '\t' << witness << '\n';
                }
            }
        }
    }
    return std::cout.flush() ? 0 : 1;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
