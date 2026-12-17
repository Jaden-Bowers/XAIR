#include "store.hpp"
#include <filesystem>
#include <iostream>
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
    throw runtime_error(
        "usage: xair_graph pack source.json snapshot.xvg | lift|refresh file out.xvi [flags...]");
} catch (const exception &e) {
    cerr << e.what() << '\n';
    return 1;
}
