// Standalone, syntax-only bridge. Clang ABI types never cross the JSON boundary.
#include <clang/AST/ASTConsumer.h>
#include <clang/AST/ASTContext.h>
#include <clang/AST/DynamicRecursiveASTVisitor.h>
#include <clang/AST/Mangle.h>
#include <clang/AST/RecordLayout.h>
#include <clang/Analysis/CFG.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Basic/TargetInfo.h>
#include <clang/Basic/Version.h>
#include <clang/Frontend/FrontendAction.h>
#include <clang/Lex/Lexer.h>
#include <clang/Tooling/CompilationDatabase.h>
#include <clang/Tooling/Tooling.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/raw_ostream.h>
#include <memory>
#include <string>
#include <vector>

#if CLANG_VERSION_MAJOR != 21 || CLANG_VERSION_MINOR != 1
#error "xair_clang_cfg requires Clang 21.1"
#endif

namespace {
using namespace clang;
using llvm::json::Array;
using llvm::json::Object;

const char *elementName(CFGElement::Kind kind) {
    switch (kind) {
#define XAIR_ELEMENT(K) case CFGElement::K: return #K
        XAIR_ELEMENT(Initializer);
        XAIR_ELEMENT(ScopeBegin);
        XAIR_ELEMENT(ScopeEnd);
        XAIR_ELEMENT(NewAllocator);
        XAIR_ELEMENT(LifetimeEnds);
        XAIR_ELEMENT(LoopExit);
        XAIR_ELEMENT(Statement);
        XAIR_ELEMENT(Constructor);
        XAIR_ELEMENT(CXXRecordTypedCall);
        XAIR_ELEMENT(AutomaticObjectDtor);
        XAIR_ELEMENT(DeleteDtor);
        XAIR_ELEMENT(BaseDtor);
        XAIR_ELEMENT(MemberDtor);
        XAIR_ELEMENT(TemporaryDtor);
        XAIR_ELEMENT(CleanupFunction);
#undef XAIR_ELEMENT
    }
    return "Unknown";
}

class Exporter final : public DynamicRecursiveASTVisitor {
    ASTContext &ctx;
    SourceManager &sm;
    ASTNameGenerator names;
    CFG::BuildOptions opts;
    Array functions, records, diagnostics, offsets;

    bool mainFile(SourceLocation loc) const {
        return loc.isValid() && sm.isWrittenInMainFile(sm.getExpansionLoc(loc));
    }

    int64_t offset(SourceLocation loc) const {
        return mainFile(loc) ? static_cast<int64_t>(sm.getFileOffset(sm.getExpansionLoc(loc))) : -1;
    }

    void range(Object &out, SourceRange span) const {
        out["offset"] = offset(span.getBegin());
        auto end = sm.getExpansionLoc(span.getEnd());
        out["end"] = mainFile(end)
            ? offset(Lexer::getLocForEndOfToken(end, 0, sm, ctx.getLangOpts())) : -1;
    }

    void variable(Object &out, const ValueDecl *decl) const {
        if (!decl) return;
        out["variable"] = decl->getNameAsString();
        out["variable_offset"] = offset(decl->getLocation());
        out["variable_type"] = decl->getType().getAsString();
    }

    void callee(Object &out, const FunctionDecl *fn, const CallExpr *call = nullptr) {
        if (!fn) {
            out["dispatch"] = "indirect";
            return;
        }
        out["callee_symbol"] = names.getName(fn);
        out["callee"] = fn->getQualifiedNameAsString();
        bool virt = false;
        if (const auto *method = dyn_cast<CXXMethodDecl>(fn)) {
            virt = call && method->isVirtual();
            if (virt) {
                if (const auto *member = dyn_cast<MemberExpr>(call->getCallee()->IgnoreParenImpCasts()))
                    virt = member->performsVirtualDispatch(ctx.getLangOpts());
            }
        }
        out["dispatch"] = virt ? "virtual" : "direct";
    }

    Object element(CFGElement elem) {
        Object out{{"kind", elementName(elem.getKind())}};
        const Stmt *stmt = nullptr;
        SourceRange span;
        if (auto s = elem.getAs<CFGStmt>()) {
            stmt = s->getStmt();
            if (auto *call = dyn_cast<CallExpr>(stmt))
                callee(out, call->getDirectCallee(), call);
            if (auto *ctor = dyn_cast<CXXConstructExpr>(stmt))
                callee(out, ctor->getConstructor());
            if (auto *decl = dyn_cast<DeclStmt>(stmt); decl && decl->isSingleDecl())
                variable(out, dyn_cast<ValueDecl>(decl->getSingleDecl()));
        } else if (auto init = elem.getAs<CFGInitializer>()) {
            stmt = init->getInitializer()->getInit();
            variable(out, init->getInitializer()->getMember());
        } else if (auto alloc = elem.getAs<CFGNewAllocator>()) {
            stmt = alloc->getAllocatorExpr();
        } else if (auto loop = elem.getAs<CFGLoopExit>()) {
            stmt = loop->getLoopStmt();
        } else if (auto cleanup = elem.getAs<CFGCleanupFunction>()) {
            variable(out, cleanup->getVarDecl());
            span = cleanup->getVarDecl()->getSourceRange();
            callee(out, cleanup->getFunctionDecl());
        } else if (auto dtor = elem.getAs<CFGImplicitDtor>()) {
            out["implicit"] = true;
            if (const auto *fn = dtor->getDestructorDecl(ctx))
                callee(out, fn);
            if (auto temp = elem.getAs<CFGTemporaryDtor>())
                stmt = temp->getBindTemporaryExpr();
            if (auto del = elem.getAs<CFGDeleteDtor>())
                stmt = del->getDeleteExpr();
            if (auto base = elem.getAs<CFGBaseDtor>())
                span = base->getBaseSpecifier()->getSourceRange();
            if (auto member = elem.getAs<CFGMemberDtor>()) {
                variable(out, member->getFieldDecl());
                span = member->getFieldDecl()->getSourceRange();
            }
        }
        auto triggered = [&](auto item) {
            if (item) {
                variable(out, item->getVarDecl());
                stmt = item->getTriggerStmt();
            }
        };
        triggered(elem.getAs<CFGScopeBegin>());
        triggered(elem.getAs<CFGScopeEnd>());
        triggered(elem.getAs<CFGLifetimeEnds>());
        triggered(elem.getAs<CFGAutomaticObjDtor>());
        if (stmt) {
            out["stmt"] = stmt->getStmtClassName();
            span = stmt->getSourceRange();
        }
        range(out, span);
        return out;
    }

    Object block(const CFGBlock &b, const CFG &cfg) {
        Object out{{"id", b.getBlockID()}, {"noreturn", b.hasNoReturnElement()}};
        auto *term = b.getTerminatorStmt();
        if (term) {
            out["terminator"] = term->getStmtClassName();
            out["terminator_offset"] = offset(term->getBeginLoc());
            out["temporary_branch"] = b.getTerminator().isTemporaryDtorsBranch();
        }
        if (auto *label = b.getLabel()) out["label"] = label->getStmtClassName();
        Array elements, successors;
        bool throws = false, calls = false;
        for (auto elem : b) {
            elements.push_back(element(elem));
            if (auto s = elem.getAs<CFGStmt>()) {
                throws |= isa<CXXThrowExpr>(s->getStmt());
                calls |= isa<CallExpr, CXXConstructExpr>(s->getStmt());
            }
        }
        unsigned index = 0;
        for (const auto &adj : b.succs()) {
            auto append = [&](const CFGBlock *dest, bool reachable) {
                Object edge{{"target", nullptr}, {"reachable", reachable}, {"index", index}};
                if (dest) edge["target"] = dest->getBlockID();
                // Clang exposes ordered adjacency, not edge labels. Retain the
                // original slot even when a trivially false edge was pruned.
                const char *kind = "next";
                if (throws || isa_and_nonnull<CXXTryStmt>(term) ||
                    (dest && isa_and_nonnull<CXXTryStmt>(dest->getTerminatorStmt())) ||
                    (!term && calls && b.succ_size() > 1 && index && dest == &cfg.getExit()))
                    kind = "exceptional";
                else if (isa_and_nonnull<SwitchStmt>(term))
                    kind = dest && isa_and_nonnull<CaseStmt>(dest->getLabel()) ? "case" : "default";
                else if (term && b.succ_size() == 2 && b.getTerminator().isStmtBranch() &&
                         !isa<IndirectGotoStmt, GCCAsmStmt>(term))
                    kind = index ? "false" : "true";
                edge["kind"] = kind;
                successors.push_back(std::move(edge));
            };
            auto *live = adj.getReachableBlock();
            auto *dead = adj.getPossiblyUnreachableBlock();
            if (live || !dead) append(live, live != nullptr);
            if (dead && dead != live) append(dead, false);
            ++index;
        }
        out["elements"] = std::move(elements);
        out["successors"] = std::move(successors);
        return out;
    }

public:
    explicit Exporter(ASTContext &context)
        : ctx(context), sm(context.getSourceManager()), names(context) {
        ShouldVisitTemplateInstantiations = true;
        opts.AddEHEdges = true;
        opts.AddInitializers = true;
        opts.AddImplicitDtors = true;
        opts.AddTemporaryDtors = true;
        opts.AddLifetime = true;
        opts.AddScopes = true;
        opts.AddLoopExit = true;
        opts.AddStaticInitBranches = true;
        opts.AddCXXNewAllocator = true;
        opts.AddRichCXXConstructors = true;
        opts.AddVirtualBaseBranches = true;
        opts.setAllAlwaysAdd();
    }

    bool VisitOffsetOfExpr(OffsetOfExpr *expr) override {
        if (!mainFile(expr->getBeginLoc()) || expr->isValueDependent()) return true;
        Expr::EvalResult result;
        Object item;
        range(item, expr->getSourceRange());
        if (expr->EvaluateAsInt(result, ctx) && !result.HasSideEffects &&
            result.Val.getInt().getActiveBits() < 64)
            item["value"] = result.Val.getInt().getZExtValue();
        offsets.push_back(std::move(item));
        return true;
    }

    bool VisitRecordDecl(RecordDecl *decl) override {
        if (!decl->isCompleteDefinition() || decl->isDependentContext() || decl->isInvalidDecl() ||
            !mainFile(decl->getLocation())) return true;
        auto &layout = ctx.getASTRecordLayout(decl);
        auto bits = ctx.getCharWidth();
        Array fields;
        for (auto *field : decl->fields()) {
            Object f{{"name", field->getNameAsString()}, {"type", field->getType().getAsString()},
                     {"offset", offset(field->getLocation())},
                     {"bit_offset", layout.getFieldOffset(field->getFieldIndex())}};
            if (field->isBitField()) f["bit_width"] = field->getBitWidthValue();
            else if (!field->getType()->isIncompleteType() && field->getType()->isConstantSizeType())
                f["bit_width"] = ctx.getTypeSize(field->getType());
            fields.push_back(std::move(f));
        }
        records.push_back(Object{{"name", decl->getQualifiedNameAsString()},
                                 {"offset", offset(decl->getLocation())},
                                 {"size_bits", layout.getSize().getQuantity() * bits},
                                 {"align_bits", layout.getAlignment().getQuantity() * bits},
                                 {"fields", std::move(fields)}});
        return true;
    }

    bool VisitFunctionDecl(FunctionDecl *fn) override {
        if (!fn->doesThisDeclarationHaveABody() || fn->isInvalidDecl() ||
            fn->isDependentContext() || !mainFile(fn->getLocation())) return true;
        auto graph = CFG::buildCFG(fn, fn->getBody(), &ctx, opts);
        if (!graph) {
            diagnostics.push_back(Object{{"message", "Clang could not build CFG"},
                                         {"offset", offset(fn->getLocation())}});
            return true;
        }
        auto *method = dyn_cast<CXXMethodDecl>(fn);
        Object result{{"symbol", names.getName(fn)}, {"name", fn->getNameAsString()},
                      {"qualified", fn->getQualifiedNameAsString()},
                      {"signature", fn->getType().getAsString()},
                      {"offset", offset(fn->getLocation())},
                      {"template_instantiation", fn->isTemplateInstantiation()},
                      {"method", method != nullptr}, {"virtual", method && method->isVirtual()},
                      {"entry", graph->getEntry().getBlockID()}, {"exit", graph->getExit().getBlockID()}};
        Array overrides;
        if (method) {
            for (const auto *base : method->overridden_methods())
                overrides.push_back(names.getName(base));
        }
        result["overrides"] = std::move(overrides);
        Array blocks;
        for (const CFGBlock *b : *graph) blocks.push_back(block(*b, *graph));
        result["blocks"] = std::move(blocks);
        functions.push_back(std::move(result));
        return true;
    }

    void write() {
        Object unit{{"version", 1}, {"clang_version", CLANG_VERSION_STRING},
                    {"target", ctx.getTargetInfo().getTriple().str()},
                    {"pointer_bits", ctx.getTypeSize(ctx.VoidPtrTy)},
                    {"functions", std::move(functions)}, {"records", std::move(records)},
                    {"offsets", std::move(offsets)}, {"diagnostics", std::move(diagnostics)}};
        llvm::outs() << llvm::json::Value(std::move(unit)) << '\n';
    }
};

class Consumer final : public ASTConsumer {
    void HandleTranslationUnit(ASTContext &ctx) override {
        if (ctx.getDiagnostics().hasErrorOccurred()) return;
        Exporter exporter(ctx);
        exporter.TraverseAST(ctx);
        exporter.write();
    }
};

class Action final : public ASTFrontendAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &, llvm::StringRef) override {
        return std::make_unique<Consumer>();
    }
};
}  // namespace

int main(int argc, const char **argv) {
    if (argc < 3 || llvm::StringRef(argv[2]) != "--") {
        llvm::errs() << "usage: xair_clang_cfg source -- [compile flags...]\n";
        return 2;
    }
    std::vector<std::string> flags(argv + 3, argv + argc);
#ifdef XAIR_CLANG_RESOURCE_DIR
    flags.emplace_back("-resource-dir=" XAIR_CLANG_RESOURCE_DIR);
#endif
    clang::tooling::FixedCompilationDatabase database(".", flags);
    clang::tooling::ClangTool tool(database, {argv[1]});
    return tool.run(clang::tooling::newFrontendActionFactory<Action>().get());
}
