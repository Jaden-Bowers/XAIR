#include <fstream>
#include <iomanip>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>

struct Counts {
    unsigned tp=0, tn=0, fp=0, fn=0, up=0, un=0, invalid=0;
    unsigned decisions() const { return tp + tn + fp + fn; }
    unsigned size() const { return decisions() + up + un; }
    bool pass() const {
        return tp && tn && !invalid && 100ull * fp < tn + fp && 100ull * fn < tp + fn &&
               100ull * decisions() >= 95ull * size();
    }
};

static std::string percent(unsigned n, unsigned d) {
    if (!d) return "NA";
    std::ostringstream out;
    out << std::fixed << std::setprecision(4) << (100.0 * n / d);
    return out.str();
}

static Counts score(std::istream &in, const std::string &suite, unsigned expected) {
    std::string line;
    if (!std::getline(in, line) || line != "benchmark\tcase_id\ttruth\tverdict\twitness")
        throw std::runtime_error(suite + ": missing or invalid header");
    std::set<std::string> ids;
    Counts c;
    while (std::getline(in, line)) {
        std::istringstream fields(line);
        std::string name, id, truth, answer, witness;
        if (!std::getline(fields,name,'\t') || !std::getline(fields,id,'\t') ||
            !std::getline(fields,truth,'\t') || !std::getline(fields,answer,'\t') ||
            !std::getline(fields,witness) || name != suite || id.empty() ||
            !ids.insert(id).second || (truth != "0" && truth != "1") ||
            (answer != "yes" && answer != "no" && answer != "unknown") ||
            (answer == "yes" ? witness != "valid" && witness != "invalid" : witness != "-"))
            throw std::runtime_error(suite + ": invalid or repeated row " + line);
        bool yes = truth == "1";
        if (answer == "unknown") ++(yes ? c.up : c.un);
        if (answer == "no") ++(yes ? c.fn : c.tn);
        if (answer == "yes") {
            ++(yes ? c.tp : c.fp);
            if (witness != "valid" || !yes) ++c.invalid;
        }
    }
    if (!in.eof() || c.size() != expected) throw std::runtime_error(suite + ": incomplete dataset");
    return c;
}

static void test() {
    auto require = [](bool ok) { if (!ok) throw std::runtime_error("score self-test failed"); };
    require(Counts{95,95,0,0,5,5}.pass());
    require(!Counts{94,95,0,0,6,5}.pass());
    require(!Counts{99,99,0,1}.pass());
    require(!Counts{99,99,1,0}.pass());
    require(Counts{100,100,0,1}.pass());
    require(!Counts{10,10,0,0,0,0,1}.pass());
    require(!Counts{10,0}.pass());
    std::string header = "benchmark\tcase_id\ttruth\tverdict\twitness\n";
    std::string row = "test\ta\t1\tyes\tvalid\n";
    std::istringstream data(header+row+"test\tb\t0\tunknown\t-\ntest\tc\t1\tno\t-\n"
                            "test\td\t0\tyes\tinvalid\ntest\te\t1\tunknown\t-\n");
    auto c = score(data, "test", 5);
    require(c.tp==1 && c.un==1 && c.fn==1 && c.fp==1 && c.invalid==1 && c.up==1 && !c.pass());
    for (auto bad : {header+row, header+row+row, header+row+"test\tb\t0\tbad\t-\n"}) {
        std::istringstream input(bad);
        try { score(input, "test", 2); }
        catch (const std::runtime_error &) { continue; }
        require(false);
    }
}

int main(int argc, char **argv) try {
    if (argc==2 && std::string(argv[1])=="--self-test") { test(); return 0; }
    if (argc!=2) throw std::runtime_error("expected directory containing four TSV files");
    std::cout << "benchmark\ttotal\tTP\tTN\tFP\tFN\tunknown_pos\tunknown_neg\tinvalid"
                 "\tFPR_pct\tFNR_pct\tprecision_pct\trecall_pct\twitness_pct\tcoverage_pct"
                 "\tunknown_pct\tgate\n";
    bool passed = true;
    struct Suite {const char *name; unsigned expected;};
    for (auto s : {Suite{"native",14336}, Suite{"bounded",640}, Suite{"upstream",34}, Suite{"cross",3072}}) {
        std::ifstream in(std::string(argv[1]) + "/" + s.name + ".tsv");
        auto c = score(in,s.name,s.expected);
        passed &= c.pass();
        std::cout << s.name << '\t' << c.size() << '\t' << c.tp << '\t' << c.tn << '\t'
                  << c.fp << '\t' << c.fn << '\t' << c.up << '\t' << c.un << '\t' << c.invalid
                  << '\t' << percent(c.fp,c.fp+c.tn) << '\t' << percent(c.fn,c.tp+c.fn)
                  << '\t' << percent(c.tp,c.tp+c.fp) << '\t' << percent(c.tp,c.tp+c.fn)
                  << '\t' << percent(c.tp+c.fp-c.invalid,c.tp+c.fp)
                  << '\t' << percent(c.decisions(),c.size()) << '\t' << percent(c.up+c.un,c.size())
                  << '\t' << (c.pass() ? "PASS" : "FAIL") << '\n';
    }
    return passed && std::cout.flush() ? 0 : 1;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 2;
}
