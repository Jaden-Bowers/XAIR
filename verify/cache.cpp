#include "engine.hpp"
#include <atomic>
#include <filesystem>
#include <fstream>
#include <llvm/ADT/StringRef.h>
#include <llvm/Support/SHA256.h>
#include <sstream>
namespace fs = std::filesystem;
namespace xv {
static std::string hex(llvm::SHA256 &hash) {
    const char *alphabet = "0123456789abcdef";
    std::string r;
    for (auto byte : hash.final()) {
        r += alphabet[byte >> 4];
        r += alphabet[byte & 15];
    }
    return r;
}
std::string digest(const std::string &s) {
    llvm::SHA256 h;
    h.update(llvm::StringRef(s));
    return hex(h);
}
Cache::Cache(const Program &p, const char *directory) : dir(directory ? directory : "") {
    // Include the entire materialized dependency closure, including mutually
    // recursive calls. A changed member invalidates all affected records.
    llvm::SHA256 hash;
    auto put = [&](const std::string &s) {
        hash.update(llvm::StringRef(std::to_string(s.size()) + ":"));
        hash.update(llvm::StringRef(s));
    };
    put("xair-verify-14:sequential:twos-complement:signed-overflow-unknown:ieee-rne:byte-contract-"
        "2");
    put(p.abi);
    put(p.releaseProof);
    put(p.writeProof);
    for (auto &[owner, fields] : p.stateFields) {
        put("state-layout");
        put(owner);
        put(std::to_string(fields.size()));
        for (auto &[key, v] : fields) {
            put(key);
            put(v.name);
            put(v.type);
            put(std::to_string(v.bits));
            put(std::to_string(v.count));
            put(v.pointer ? "ptr" : "val");
            put(v.fp ? "ieee" : "bits");
            put(v.sign ? "signed" : "unsigned");
        }
    }
    std::map<std::string, std::vector<std::string>> callers;
    std::deque<std::string> impure;
    for (const auto &[key, f] : p.functions) {
        put(key);
        put(std::to_string(f.entry));
        put(std::to_string(f.params));
        bool safe = true;
        for (auto &v : f.slots) {
            put("slot");
            put(v.name);
            put(std::to_string(v.bits));
            put(std::to_string(v.count));
            put(v.sign ? "signed" : "unsigned");
            put(v.pointer ? "ptr" : "val");
            put(v.fp ? "ieee" : "bits");
            put(v.type);
            if (v.pointer)
                safe = false;
        }
        for (auto &[type, fields] : f.heap_types) {
            put("layout");
            put(type);
            for (auto &[field, v] : fields) {
                put("field");
                put(field);
                put(v.type);
                put(std::to_string(v.bits));
                put(std::to_string(v.count));
                put(v.pointer ? "ptr" : "val");
                put(v.fp ? "ieee" : "bits");
                put(v.sign ? "signed" : "unsigned");
            }
        }
        for (auto &[base, fields] : f.records) {
            put("record");
            put(std::to_string(base));
            for (auto &[name, id] : fields) {
                put(name);
                put(std::to_string(id));
            }
        }
        for (auto &i : f.code) {
            put("op");
            put(std::to_string(int(i.op)));
            put(i.name);
            put(i.label);
            for (auto x : {i.dst, i.a, i.b, i.next, i.alt})
                put(std::to_string(x));
            put(std::to_string(i.imm));
            put(std::to_string(i.args.size()));
            for (auto x : i.args)
                put(std::to_string(x));
            if (i.op == Op::call) {
                callers[i.name].push_back(key);
                if (!p.functions.count(i.name))
                    safe = false;
            }
            if (i.op == Op::indirect || i.op == Op::unsupported || i.op == Op::address ||
                i.op == Op::load || i.op == Op::store || i.op == Op::function)
                safe = false;
        }
        put("end");
        if (safe)
            pure.insert(key);
        else
            impure.push_back(key);
    }
    while (!impure.empty()) {
        auto name = impure.front();
        impure.pop_front();
        for (auto &caller : callers[name])
            if (pure.erase(caller))
                impure.push_back(caller);
    }
    scope = hex(hash);
    if (!dir.empty()) {
        std::error_code ec;
        fs::create_directories(dir, ec);
        require(!ec, "cannot create proof directory");
    }
}
void Cache::remember(const std::string &key, Word result) {
    if (known.count(key))
        return;
    if (fifo.size() >= 4096) {
        known.erase(fifo.front());
        fifo.pop_front();
    }
    fifo.push_back(key);
    known.emplace(key, result);
}
std::string Cache::read(const std::string &key) const {
    if (dir.empty())
        return {};
    std::ifstream file(fs::path(dir) / (digest(scope + key) + ".xvp"), std::ios::binary | std::ios::ate);
    if (!file || file.tellg() <= 0 || file.tellg() > 262144)
        return {};
    std::string buf(size_t(file.tellg()), '\0');
    file.seekg(0);
    if (!file.read(buf.data(), std::streamsize(buf.size())))
        return {};
    return buf;
}
void Cache::write(const std::string &key, const std::string &value) const {
    if (dir.empty() || value.size() > 262144)
        return;
    static std::atomic<uint64_t> serial{0};
    auto file = fs::path(dir) / (digest(scope + key) + ".xvp");
    auto tmp = file;
    tmp += "." + std::to_string(Clock::now().time_since_epoch().count()) + "." +
           std::to_string(serial++) + ".tmp";
    std::ofstream out(tmp, std::ios::binary);
    out << value;
    out.close();
    std::error_code ec;
    if (out)
        fs::rename(tmp, file, ec);
    if (!out || ec)
        fs::remove(tmp, ec);
}
} // namespace xv
