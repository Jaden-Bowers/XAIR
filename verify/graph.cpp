#include "engine.hpp"
#include "store.hpp"
#include "xair_verify.h"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
using namespace std;
int main(int argc, char **argv) try {
    if (argc >= 4 && string(argv[1]) == "refresh") {
        filesystem::path target = argv[3];
        if (target.extension() != ".xvi" || !filesystem::is_regular_file(target))
            throw runtime_error("choose an existing typed snapshot");
        xv::Store db(argv[3], true);
        auto delta = db.refresh(argv[2], vector<string>(argv + 4, argv + argc));
        for (auto &s : delta.added) cout << "added\t" << s << '\n';
        for (auto &s : delta.modified) cout << "modified\t" << s << '\n';
        for (auto &s : delta.removed) cout << "removed\t" << s << '\n';
        cerr << delta.unchanged << " unchanged\t"
             << (delta.reused_parse ? "reused parse" : "reparsed") << '\n';
        return 0;
    }
    if (argc >= 4 && string(argv[1]) == "lift") {
        filesystem::path target = argv[3];
        if (target.extension() != ".xvi" || filesystem::exists(target))
            throw runtime_error("choose a new .xvi snapshot");
        xv::Store::createSnapshot(argv[3], argv[2], vector<string>(argv + 4, argv + argc));
        return 0;
    }
    if (argc == 4 && string(argv[1]) == "pack") {
        filesystem::path target = argv[3];
        if (target.extension() != ".xvg" || filesystem::exists(target))
            throw runtime_error("choose a new .xvg snapshot");
        xv::Store::createSnapshot(argv[3], argv[2]);
        return 0;
    }
    if (argc < 3)
        throw runtime_error(
            "usage: xair_graph pack source.json snapshot.xvg | lift|refresh file out.xvi [flags...] | "
            "bench "
            "snapshot | bench-heap snapshot | bench-delta snapshot | bench-buffer snapshot | "
            "bench-changed|bench-written|bench-released "
            "snapshot baseline.tsv | "
            "source file [flags...] | source-objects file [flags...] | source-heap file "
            "[--partial] "
            "[--unit=helper.c] [--global-inputs] [--allocators|--allocator-contracts] [flags...] | "
            "source-buffer file [--partial] [flags...] "
            "| source-nonnull file [flags...]");
    const char *path = argv[2];
    const bool nonnull = string(argv[1]) == "source-nonnull";
    const bool effects = string(argv[1]) == "bench-changed" || string(argv[1]) == "bench-written" ||
                         string(argv[1]) == "bench-released";
    auto measure = [&](const string &id, const xv::LoadEntry &load) {
        auto start = chrono::steady_clock::now();
        xv_config cfg{};
        cfg.entry = id.c_str();
        cfg.distinct_objects = string(argv[1]) == "source-objects";
        if (string(argv[1]) == "source-heap" || string(argv[1]) == "bench-heap" ||
            string(argv[1]) == "bench-delta" ||
            string(argv[1]) == "source-buffer" || string(argv[1]) == "bench-buffer")
            cfg.heap_objects = 2;
        if (effects)
            cfg.heap_objects = 2;
        if (nonnull) {
            cfg.heap_objects = 2;
            cfg.buffer_elements = 8;
        }
        if (effects || string(argv[1]) == "source-buffer" || string(argv[1]) == "bench-buffer")
            cfg.buffer_elements = 4;
        unique_ptr<xair_verify_session> session;
        string status = "import", why, pc = "-";
        try {
            session = make_unique<xair_verify_session>(load(id), cfg);
        } catch (const exception &e) {
            why = e.what();
        }
        xv_result r{};
        if (session) {
            status = "skip";
            why = "no scalar return";
            auto &fn = session->session.fn;
            for (size_t pos = 0; pos < fn.code.size(); ++pos) {
                auto &i = fn.code[pos];
                if (!effects && (i.op != xv::Op::ret || i.a == xv::none))
                    continue;
                pc = "#" + to_string(pos);
                xv_request q{};
                vector<xv_range> ranges;
                if (nonnull) {
                    for (auto &op : fn.code)
                        if (op.op == xv::Op::choose && fn.slots.at(op.a).name.find('[') == string::npos)
                            ranges.push_back({fn.slots.at(op.a).name.c_str(), 1, op.args.size()});
                    q.ranges = ranges.data();
                    q.range_count = ranges.size();
                }
                q.target = {pc.c_str(), "$result", XV_EQ, 0};
                if (effects) {
                    pc = string(argv[1]) == "bench-changed"    ? "$changed"
                         : string(argv[1]) == "bench-released" ? "$released"
                                                               : "$written";
                    q.target = {"$exit", pc.c_str(), XV_EQ, 1};
                }
                q.timeout_ms = 1000;
                q.max_cases = 256;
                r = xair_verify_check(session.get(), &q);
                status = r.verdict == XV_REACHABLE     ? "reachable"
                         : r.verdict == XV_UNREACHABLE ? "unreachable"
                                                       : "unknown";
                why = r.reason;
                if (effects && r.verdict == XV_REACHABLE) {
                    vector<uint64_t> values(r.witness, r.witness + r.witness_count);
                    vector<uint32_t> trace(r.trace, r.trace + r.trace_count);
                    q.witness = values.data();
                    q.witness_count = values.size();
                    q.trace = trace.data();
                    q.trace_count = trace.size();
                    q.replay_only = 1;
                    auto checked = xair_verify_check(session.get(), &q);
                    if (checked.verdict != XV_REACHABLE || checked.proposal != XV_ACCEPTED)
                        throw runtime_error("effect replay mismatch for " + id);
                    why += "; replayed";
                }
                break;
            }
        }
        for (auto &c : why)
            if (c == '\t' || c == '\n' || c == '\r')
                c = ' ';
        auto elapsed =
            chrono::duration_cast<chrono::microseconds>(chrono::steady_clock::now() - start).count();
        cout << filesystem::path(path).stem().string() << '\t' << id << '\t' << pc << '\t' << status
             << '\t' << elapsed << '\t' << r.solver_us << '\t' << r.replay_us << '\t' << r.ir_bytes
             << '\t' << why << '\n';
    };
    if (effects && argc == 4) {
        ifstream previous(argv[3]);
        if (!previous)
            throw runtime_error("missing baseline");
        string line;
        while (getline(previous, line)) {
            istringstream row(line);
            string unit, id, pc, status;
            if (line.find('\t') != string::npos) {
                if (!getline(row, unit, '\t') || !getline(row, id, '\t') ||
                    !getline(row, pc, '\t') || !(row >> status) || unit.empty() || id.empty())
                    throw runtime_error("bad baseline");
            } else if (!(row >> unit >> id >> pc >> status))
                throw runtime_error("bad baseline");
            if (unit == filesystem::path(path).stem().string() && status == "skip")
                measure(id, [&](const string &entry) { return xv::from_json(path, entry); });
        }
        if (previous.bad())
            throw runtime_error("cannot read baseline");
    } else if (nonnull || string(argv[1]) == "source" || string(argv[1]) == "source-objects" ||
               string(argv[1]) == "source-heap" || string(argv[1]) == "source-buffer")
        xv::each_source(path, vector<string>(argv + 3, argv + argc), measure);
    else if (string(argv[1]) == "bench-delta" && argc == 3) {
        xv::Store db(path, false);
        for (auto &id : db.rows("SELECT id FROM last_delta WHERE kind != 'removed' ORDER BY id"))
            measure(id, [&](const string &entry) { return db.load(entry); });
    } else if ((string(argv[1]) == "bench" || string(argv[1]) == "bench-heap" ||
              string(argv[1]) == "bench-buffer") &&
             argc == 3) {
        xv::Store db(path, false);
        for (auto &id : db.rows("SELECT id FROM f ORDER BY id"))
            measure(id, [&](const string &entry) { return xv::from_json(path, entry); });
    } else
        throw runtime_error("invalid benchmark arguments");
} catch (const exception &e) {
    cerr << e.what() << '\n';
    return 1;
}
