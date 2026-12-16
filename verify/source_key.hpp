#pragma once
#include <clang/Basic/SourceManager.h>
#include <clang/Basic/Version.h>
#include <clang/Frontend/CompilerInstance.h>
#include <clang/Frontend/FrontendActions.h>
#include <clang/Lex/Preprocessor.h>
#include <clang/Tooling/Tooling.h>
#include <filesystem>
#include <fstream>
#include <llvm/ADT/StringExtras.h>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/SHA256.h>

namespace xv {
std::vector<std::string> preprocessFlags(const std::vector<std::string> &paths,
                                         const std::vector<std::string> &flags);
namespace incremental {
struct Fingerprint {
    llvm::SHA256 hash;
    bool reusable = true;
    void add(llvm::StringRef bytes) {
        hash.update(llvm::StringRef(std::to_string(bytes.size()) + ":"));
        hash.update(bytes);
    }
    std::string finish() { return reusable ? llvm::toHex(hash.final()) : std::string{}; }
};

// A header manifest alone misses a newly created include earlier in the
// search order. Let the same embedded Clang driver resolve includes again.
class Inputs final : public clang::PPCallbacks {
    Fingerprint &key;
    clang::SourceManager &sm;
  public:
    Inputs(Fingerprint &key, clang::SourceManager &sm) : key(key), sm(sm) {}
    void LexedFileChanged(clang::FileID id, LexedFileChangeReason reason,
                          clang::SrcMgr::CharacteristicKind kind, clang::FileID,
                          clang::SourceLocation) override {
        if (reason != LexedFileChangeReason::EnterFile) {
            key.add("exit");
            return;
        }
        bool bad = false;
        auto data = sm.getBufferData(id, &bad);
        if (bad) {
            key.reusable = false;
            return;
        }
        key.add("enter");
        key.add(std::to_string(kind));
        key.add(sm.getBufferName(sm.getLocForStartOfFile(id)));
        key.add(data);
    }
    void HasInclude(clang::SourceLocation, llvm::StringRef name, bool,
                    clang::OptionalFileEntryRef file, clang::SrcMgr::CharacteristicKind) override {
        key.add("has-include");
        key.add(name);
        key.add(file ? file->getName() : llvm::StringRef{});
    }
    void MacroExpands(const clang::Token &tok, const clang::MacroDefinition &,
                      clang::SourceRange, const clang::MacroArgs *) override {
        if (auto *id = tok.getIdentifierInfo()) {
            auto name = id->getName();
            if (name == "__DATE__" || name == "__TIME__" || name == "__TIMESTAMP__")
                key.reusable = false;
        }
    }
    void EmbedDirective(clang::SourceLocation, llvm::StringRef, bool, clang::OptionalFileEntryRef,
                        const clang::LexEmbedParametersResult &) override { key.reusable = false; }
    void HasEmbed(clang::SourceLocation, llvm::StringRef, bool, clang::OptionalFileEntryRef) override {
        key.reusable = false;
    }
};

class Scan final : public clang::PreprocessOnlyAction {
    Fingerprint &key;
    bool &started;
  public:
    Scan(Fingerprint &key, bool &started) : key(key), started(started) {}
    bool BeginSourceFileAction(clang::CompilerInstance &ci) override {
        ci.getPreprocessor().addPPCallbacks(std::make_unique<Inputs>(key, ci.getSourceManager()));
        started = true;
        return true;
    }
};

// A verifier rebuild may change lowering even for identical source bytes.
inline std::string toolKey() {
    static int anchor;
    auto path = llvm::sys::fs::getMainExecutable("xair_graph", &anchor);
    if (path.empty())
        return {};
    std::ifstream input(path, std::ios::binary);
    llvm::SHA256 hash;
    char block[65536];
    while (input) {
        input.read(block, sizeof(block));
        hash.update(llvm::StringRef(block, input.gcount()));
    }
    return input.eof() && !input.bad() ? llvm::toHex(hash.final()) : std::string{};
}

inline std::string sourceKey(const std::string &main, const std::vector<std::string> &flags) {
    static const std::string tool = toolKey();
    if (tool.empty())
        return {};
    Fingerprint key;
    key.add(tool);
    key.add(clang::getClangFullVersion());
    key.add(std::filesystem::current_path().string());
    std::vector<std::string> paths{main}, options;
    key.add(std::to_string(flags.size()));
    for (auto &flag : flags) {
        key.add(flag);
        if (flag.rfind("--unit=", 0) == 0)
            paths.push_back(flag.substr(7));
        else
            options.push_back(flag);
    }
    auto args = preprocessFlags(paths, options);
    size_t left = 32u * 1024 * 1024;
    for (auto &path : paths) {
        if (path.empty() || path[0] == '-' || path[0] == '@' || path.find('\0') != std::string::npos)
            return {};
        std::ifstream in(path, std::ios::binary | std::ios::ate);
        auto size = in.tellg();
        if (!in || size < 0 || size_t(size) > left)
            return {};
        std::string data(size_t(size), '\0');
        left -= data.size();
        in.seekg(0);
        if (!in.read(data.data(), std::streamsize(data.size())))
            return {};
        key.add("unit");
        key.add(path);
        key.add(data);
        bool started = false;
        if (!clang::tooling::runToolOnCodeWithArgs(std::make_unique<Scan>(key, started), data, args,
                                                    path) || !started || !key.reusable)
            return {};
    }
    return key.finish();
}
} // namespace incremental
} // namespace xv
