#include <xair_verify.hpp>

extern "C" void test_c_client(const char *);
extern "C" void test_v1_client(const char *);

int main(int argc, char **argv) {
    if (argc != 2)
        return 1;
    test_c_client(argv[1]);
    test_v1_client(argv[1]);
    const char *file = argv[1];
    xv_config config{};
    config.files = &file;
    config.file_count = 1;
    config.entry = "swap32";
    xair::verify::Session session(config);
    xv_request request{};
    request.target = {"$return", "$result", XV_EQ, 0x01000000};
    auto result = session.check(request);
    return result.verdict == XV_REACHABLE && result.witness.size() == 1 &&
           result.witness[0] == 1 ? 0 : 2;
}
