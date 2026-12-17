#include "xair_verify.hpp"
#include "xml_cases.h"
#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

#define ENTRY(name) #name,
static const char *const classifiers[] = { XML_CLASSIFIERS(ENTRY) };

int main(int argc, char **argv) try {
    if (argc != 4) throw std::runtime_error("expected native|bounded snapshot.xvi oracle.tsv");
    std::string mode = argv[1];
    bool bounded = mode == "bounded";
    if (!bounded && mode != "native") throw std::runtime_error("invalid mode");
    const char *file = argv[2];
    std::ifstream oracle(argv[3]);
    if (!oracle) throw std::runtime_error("missing oracle");
    // Keep diagnostics on a separate buffered stream for large unknown sets.
    std::cerr.tie(nullptr);
    std::cerr << std::nounitbuf;
    std::cout << "benchmark\tcase_id\ttruth\tverdict\twitness\n";
    for (const char *name : classifiers) {
        xv_config cfg{};
        cfg.entry = name;
        cfg.files = &file;
        cfg.file_count = 1;
        cfg.graph_json = 1;
        std::unique_ptr<xair::verify::Session> session;
        try {
            session = std::make_unique<xair::verify::Session>(cfg);
        } catch (const std::runtime_error &e) {
            std::cerr << name << "\timport\t" << e.what() << '\n';
        }
        for (unsigned i = 0; i < total_windows; ++i) {
            const unsigned start = window_start(i);
            std::array<unsigned, window_size> values{};
            for (unsigned j = 0; j < window_size; ++j) {
                std::string fn;
                unsigned x;
                if (!(oracle >> fn >> x >> values[j]) || fn != name || x != start+j || values[j] > 1)
                    throw std::runtime_error("native oracle missing, reordered or invalid");
            }
            if (bounded && i >= pilot_windows) continue;
            const unsigned width = bounded ? window_size : 1;
            for (unsigned j = 0; j < window_size; j += width) {
                xv_range range{"ch", start+j, start+j+width-1};
                for (unsigned target : {0u, 1u}) {
                    auto end = values.begin() + j + width;
                    bool truth = std::find(values.begin()+j, end, target) != end;
                    std::string id = std::string(name) + "/" + std::to_string(range.lo) + "/" +
                                     std::to_string(range.hi) + "/" + std::to_string(target);
                    xv_request request{};
                    request.ranges = &range;
                    request.range_count = 1;
                    request.max_cases = 256;
                    request.timeout_ms = 1000;
                    request.target = {"$return", "$result", XV_EQ, target};
                    const char *verdict = "unknown", *witness = "-";
                    if (session) {
                        auto answer = session->check(request);
                        if (answer.verdict == XV_REACHABLE) {
                            verdict = "yes";
                            auto &w = answer.witness;
                            witness = w.size() == 1 && w[0] >= range.lo && w[0] <= range.hi &&
                                      values[w[0]-start] == target ? "valid" : "invalid";
                        } else if (answer.verdict == XV_UNREACHABLE) {
                            verdict = "no";
                        } else {
                            std::cerr << id << '\t' << answer.reason << '\n';
                        }
                    }
                    std::cout << mode << '\t' << id << '\t' << truth << '\t' << verdict << '\t'
                              << witness << '\n';
                }
            }
        }
    }
    std::string trailing;
    if (oracle >> trailing || !oracle.eof() || !std::cout.flush())
        throw std::runtime_error("unexpected oracle data or output error");
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
