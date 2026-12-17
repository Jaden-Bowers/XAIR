// Lower the supported sequential source subset directly from Clang's typed
// AST. Do not infer an operation from its spelling or silently skip effects.
#include "ir.hpp"
#include "xair/xair_bits.h"
#include "contracts.hpp"
#include <charconv>
#include <clang/AST/ASTContext.h>
#include <clang/AST/Attr.h>
#include <clang/AST/DeclCXX.h>
#include <clang/AST/DeclTemplate.h>
#include <clang/AST/ExprCXX.h>
#include <clang/AST/StmtCXX.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Basic/TargetInfo.h>
#include <clang/Basic/Version.h>
#include <clang/Frontend/ASTUnit.h>
#include <clang/Tooling/Tooling.h>
#include <fstream>
#include <optional>
#include <set>
#include <utility>

namespace xv {
namespace {
using namespace clang;

[[noreturn]] void reject(const std::string &reason) {
    throw std::runtime_error("source: " + reason);
}

std::string signature(const FunctionDecl *fd) {
    return fd->getType().getCanonicalType().getAsString();
}

// Retain AST ownership until all demand-reachable definitions are lowered.
// Never pair a private or overloaded name with an arbitrary body.
struct Units {
    bool partial = false;
    bool allocators = false;
    bool allocatorContracts = false;
    bool globals = false;
    bool globalInputs = false;
    bool typedBuffers = false;
    bool callbackOutputs = false;
    std::map<std::string, Word> states;
    std::map<std::string, std::string> callbacks;
    std::set<std::string> observers;
    std::vector<std::unique_ptr<ASTUnit>> trees;
    std::string unitId(const ASTContext &ctx) const {
        for (size_t i = 0; i < trees.size(); ++i)
            if (&trees[i]->getASTContext() == &ctx)
                return "tu" + std::to_string(i);
        reject("missing translation unit");
    }
    std::map<std::string, std::vector<const FunctionDecl *>> definitions;
    std::map<std::string, std::vector<const FunctionDecl *>> callbackLeaves;
    std::map<std::string, std::string> unionCallbacks;
    std::set<const FunctionDecl *> initialCallbacks;
    std::map<std::string, std::vector<const FunctionDecl *>> callbackTargets;
    std::map<std::string, std::vector<const VarDecl *>> externalArrays;
    std::map<std::string, const FunctionDecl *> pending;
    struct Tail {
        std::vector<std::pair<std::string, Slot>> arguments;
    };
    std::map<std::string, Tail> tails;
    std::string abi;
    void collect(const DeclContext *dc) {
        for (auto *d : dc->decls()) {
            if (auto *fd = dyn_cast<FunctionDecl>(d)) {
                if (fd->doesThisDeclarationHaveABody() && !fd->isDependentContext())
                    definitions[fd->getQualifiedNameAsString()].push_back(fd);
            } else if (auto *v = dyn_cast<VarDecl>(d)) {
                if (partial && globalInputs && !callbackOutputs && v->isFileVarDecl() &&
                    v->hasInit() && v->getType()->isRecordType())
                    if (auto *init = dyn_cast<InitListExpr>(v->getInit()))
                        for (auto *value : init->inits()) {
                            if (!value || !value->getType()->isFunctionPointerType())
                                continue;
                            auto *rhs = value->IgnoreParenImpCasts();
                            if (auto *addr = dyn_cast<UnaryOperator>(rhs);
                                addr && addr->getOpcode() == UO_AddrOf)
                                rhs = addr->getSubExpr()->IgnoreParenImpCasts();
                            auto *ref = dyn_cast<DeclRefExpr>(rhs);
                            auto *target = ref ? dyn_cast<FunctionDecl>(ref->getDecl()) : nullptr;
                            if (target && target->getDefinition() &&
                                v->getASTContext().hasSameType(target->getType(),
                                    value->getType()->getPointeeType()))
                                initialCallbacks.insert(target->getDefinition());
                        }
                if (!v->getASTContext().getLangOpts().CPlusPlus && v->isFileVarDecl() &&
                    v->hasExternalFormalLinkage() && v->getType()->isArrayType() &&
                    v->isThisDeclarationADefinition() != VarDecl::DeclarationOnly)
                    externalArrays[v->getNameAsString()].push_back(v);
            } else if (auto *templ = dyn_cast<FunctionTemplateDecl>(d)) {
                for (auto *fd : templ->specializations())
                    if (fd->doesThisDeclarationHaveABody() && !fd->isDependentContext())
                        definitions[fd->getQualifiedNameAsString()].push_back(fd);
            } else if (auto *record = dyn_cast<CXXRecordDecl>(d)) {
                if (record->isThisDeclarationADefinition() && !record->isDependentContext())
                    collect(record);
            } else if (isa<NamespaceDecl>(d) || isa<LinkageSpecDecl>(d)) {
                collect(cast<DeclContext>(d));
            }
        }
    }
    const FunctionDecl *unique(const std::string &name) const {
        auto it = definitions.find(name);
        if (it != definitions.end() && it->second.size() > 1 && trees.size() > 1) {
            const FunctionDecl *local = nullptr;
            for (auto *candidate : it->second)
                if (&candidate->getASTContext() == &trees.front()->getASTContext() &&
                    !candidate->isExternallyVisible()) {
                    if (local)
                        reject("ambiguous local definition " + name);
                    local = candidate;
                }
            if (local)
                return local;
        }
        if (it == definitions.end() || it->second.size() != 1)
            reject("missing or ambiguous definition " + name);
        return it->second.front();
    }
    static void checkCallable(const FunctionDecl *fd, bool directPrefix) {
        auto *method = dyn_cast<CXXMethodDecl>(fd);
        if ((method && !method->isStatic()) || (fd->isVariadic() && !directPrefix) ||
            fd->isNoReturn() || fd->isWeak() ||
            (fd->isTemplated() && !fd->isFunctionTemplateSpecialization()) || fd->isDependentContext() ||
            fd->isInvalidDecl() || fd->hasAttr<NonNullAttr>() || fd->hasAttr<ReturnsNonNullAttr>() ||
            fd->hasAttr<NakedAttr>() || fd->hasAttr<TargetClonesAttr>() || fd->hasAttr<AsmLabelAttr>() ||
            fd->hasAttr<IFuncAttr>() || fd->hasAttr<AliasAttr>() || fd->hasAttr<ReturnsTwiceAttr>() ||
            fd->hasAttr<AssumeAlignedAttr>() || fd->hasAttr<PureAttr>() || fd->hasAttr<ConstAttr>())
            reject("unsupported call " + fd->getQualifiedNameAsString());
    }
    std::string request(const FunctionDecl *decl, const Tail *tail = nullptr) {
        bool directPrefix = tail != nullptr;
        auto name = decl->getQualifiedNameAsString();
        checkCallable(decl, directPrefix);
        auto *fd = decl->getDefinition();
        if (!fd) {
            fd = unique(name);
            if (!decl->isExternallyVisible() || !fd->isExternallyVisible() ||
                decl->isExternC() != fd->isExternC() || signature(fd) != signature(decl))
                reject("incompatible declaration " + name);
        }
        if (decl != fd)
            checkCallable(fd, directPrefix);
        if (!fd->isExternallyVisible() && trees.size() > 1 &&
            &fd->getASTContext() != &trees.front()->getASTContext()) {
            name += "#" + unitId(fd->getASTContext());
        }
        if (tail) {
            // Specialize on the actual promoted C types. The ordinary
            // function IR and snapshot format then preserve every argument.
            name += "#va";
            for (auto &[type, slot] : tail->arguments)
                name += ":" + std::to_string(type.size()) + ":" + type;
            tails.emplace(name, *tail);
        }
        auto ins = pending.emplace(name, fd);
        if (!ins.second && ins.first->second != fd)
            reject("ambiguous reachable function " + name);
        return name;
    }
};

static bool privatePlace(const Expr *e) {
    e = e->IgnoreParens();
    if (auto *r = dyn_cast<DeclRefExpr>(e)) {
        auto *v = dyn_cast<VarDecl>(r->getDecl());
        return v && v->hasLocalStorage();
    }
    if (auto *field = dyn_cast<MemberExpr>(e))
        return !field->isArrow() && privatePlace(field->getBase());
    if (auto *sub = dyn_cast<ArraySubscriptExpr>(e)) {
        auto *array = sub->getBase()->IgnoreParenImpCasts();
        return array->getType()->isArrayType() && privatePlace(array);
    }
    return false;
}

// Only specialize a leading check on unmodified integer parameters.
static const IfStmt *excludedGuard(const FunctionDecl *fd, const CallExpr *site) {
    auto *block = dyn_cast_or_null<CompoundStmt>(fd->getBody());
    if (!block || fd->getNumParams() != site->getNumArgs())
        return nullptr;
    const IfStmt *guard = nullptr;
    for (auto *s : block->body()) {
        if (auto *decl = dyn_cast<DeclStmt>(s)) {
            for (auto *d : decl->decls()) {
                auto *v = dyn_cast<VarDecl>(d);
                if (!v || v->hasInit() || v->getType()->isVariablyModifiedType())
                    return nullptr;
            }
            continue;
        }
        guard = dyn_cast<IfStmt>(s);
        break;
    }
    if (!guard || guard->getInit() || guard->getConditionVariable())
        return nullptr;
    auto &ctx = fd->getASTContext();
    auto &caller = site->getDirectCallee()->getASTContext();
    auto value = [&](auto &self, const Expr *e) -> std::optional<llvm::APSInt> {
        auto t = e->getType();
        if (!t->isIntegralOrEnumerationType() || ctx.getTypeSize(t) > 64 ||
            t.isVolatileQualified() || t->isAtomicType() || t->isBitIntType())
            return {};
        if (auto v = e->getIntegerConstantExpr(ctx))
            return *v;
        e = e->IgnoreParens();
        if (auto *cast = dyn_cast<CastExpr>(e)) {
            if (cast->getCastKind() != CK_IntegralCast && cast->getCastKind() != CK_NoOp &&
                cast->getCastKind() != CK_LValueToRValue)
                return {};
            if (auto v = self(self, cast->getSubExpr())) {
                auto result = v->extOrTrunc(ctx.getTypeSize(t));
                result.setIsUnsigned(t->isUnsignedIntegerOrEnumerationType());
                return result;
            }
        } else if (auto *ref = dyn_cast<DeclRefExpr>(e)) {
            for (unsigned i = 0; i < fd->getNumParams(); ++i)
                if (ref->getDecl() == fd->getParamDecl(i)) {
                    auto *arg = site->getArg(i);
                    auto a = arg->getType();
                    if (a->isIntegralOrEnumerationType() &&
                        caller.getTypeSize(a) == ctx.getTypeSize(t) &&
                        a->isUnsignedIntegerOrEnumerationType() == t->isUnsignedIntegerOrEnumerationType())
                        return arg->getIntegerConstantExpr(caller);
                }
        }
        return {};
    };
    std::vector<const Expr *> tests{guard->getCond()};
    while (!tests.empty()) {
        auto *b = dyn_cast<BinaryOperator>(tests.back()->IgnoreParens());
        tests.pop_back();
        if (!b)
            return nullptr;
        if (b->getOpcode() == BO_LOr) {
            tests.push_back(b->getLHS());
            tests.push_back(b->getRHS());
            continue;
        }
        if (!b->isComparisonOp())
            return nullptr;
        auto a = value(value, b->getLHS()), c = value(value, b->getRHS());
        if (!a || !c || a->isUnsigned() != c->isUnsigned() || a->getBitWidth() != c->getBitWidth())
            return nullptr;
        switch (b->getOpcode()) {
        case BO_LT: if (*a < *c) return nullptr; break;
        case BO_LE: if (*a <= *c) return nullptr; break;
        case BO_GT: if (*a > *c) return nullptr; break;
        case BO_GE: if (*a >= *c) return nullptr; break;
        case BO_EQ: if (*a == *c) return nullptr; break;
        case BO_NE: if (*a != *c) return nullptr; break;
        default: return nullptr;
        }
    }
    // Do not skip blocks another jump can enter.
    std::vector<const Stmt *> pending{guard->getThen()};
    while (!pending.empty()) {
        auto *s = pending.back();
        pending.pop_back();
        if (isa<LabelStmt, SwitchCase>(s))
            return nullptr;
        for (auto *child : s->children())
            if (child)
                pending.push_back(child);
    }
    return guard;
}

// Project the original AST onto one effect flag independently of partial
// lowering. Inspect every feasible arm and close recursive edges by induction.
static std::string effectProof(const Units &units, const FunctionDecl *entry, bool writes) {
    using Context = std::pair<const FunctionDecl *, const IfStmt *>;
    std::vector<Context> work{{entry, nullptr}};
    std::set<Context> seen;
    size_t inspected = 0, calls = 0;
    while (!work.empty()) {
        auto [fd, guard] = work.back();
        work.pop_back();
        if (!seen.emplace(fd, guard).second)
            continue;
        const auto &lang = fd->getASTContext().getLangOpts();
        if (lang.CPlusPlus || lang.ObjC || lang.OpenMP || lang.Blocks)
            return {};
        for (auto *param : fd->parameters())
            if (param->getOriginalType()->isVariablyModifiedType())
                return {};
        if (seen.size() > 1024 || !fd->getBody() || fd->isWeak() || fd->isInvalidDecl() ||
            fd->hasAttr<AliasAttr>() || fd->hasAttr<IFuncAttr>() || fd->hasAttr<NakedAttr>() ||
            fd->hasAttr<AsmLabelAttr>() || fd->hasAttr<TargetClonesAttr>())
            return {};
        std::vector<const Stmt *> pending{fd->getBody()};
        while (!pending.empty()) {
            auto *s = pending.back();
            pending.pop_back();
            if (++inspected > 100000 || isa<AsmStmt, IndirectGotoStmt, BlockExpr, AtomicExpr>(s))
                return {};
            if (s == guard) {
                pending.push_back(guard->getCond());
                if (guard->getElse())
                    pending.push_back(guard->getElse());
                continue;
            }
            if (auto *trait = dyn_cast<UnaryExprOrTypeTraitExpr>(s);
                trait && trait->getTypeOfArgument()->isVariablyModifiedType())
                return {};
            if (writes) {
                if (auto *b = dyn_cast<BinaryOperator>(s);
                    b && b->isAssignmentOp() && !privatePlace(b->getLHS()))
                    return {};
                if (auto *u = dyn_cast<UnaryOperator>(s);
                    u && u->isIncrementDecrementOp() && !privatePlace(u->getSubExpr()))
                    return {};
                if (isa<VAArgExpr>(s))
                    return {};
            }
            if (auto *e = dyn_cast<Expr>(s); e && (e->containsErrors() ||
                    e->getType()->isVariablyModifiedType()))
                return {};
            if (auto *decls = dyn_cast<DeclStmt>(s))
                for (auto *d : decls->decls()) {
                    if (isa<TagDecl, StaticAssertDecl>(d))
                        continue;
                    if (auto *td = dyn_cast<TypedefNameDecl>(d);
                        td && !td->getUnderlyingType()->isVariablyModifiedType())
                        continue;
                    auto *v = dyn_cast<VarDecl>(d);
                    if (!v || v->getType()->isVariablyModifiedType() || v->hasAttr<CleanupAttr>())
                        return {};
                }
            if (auto *call = dyn_cast<CallExpr>(s)) {
                ++calls;
                auto *decl = call->getDirectCallee();
                if (!decl && units.allocators) {
                    auto *r = dyn_cast<DeclRefExpr>(call->getCallee()->IgnoreParenImpCasts());
                    auto *v = r ? dyn_cast<VarDecl>(r->getDecl()) : nullptr;
                    if (v && v->hasExternalStorage() && v->getDeclContext()->isTranslationUnit() &&
                        (v->getName() == "xmlMalloc" || v->getName() == "xmlMallocAtomic" ||
                         (writes && (v->getName() == "xmlFree" || v->getName() == "xmlRealloc")))) {
                        for (auto *arg : call->arguments())
                            pending.push_back(arg);
                        continue;
                    }
                }
                if (!decl || decl->isWeak() || decl->hasAttr<AliasAttr>() ||
                    decl->hasAttr<AsmLabelAttr>() || decl->hasAttr<IFuncAttr>())
                    return {};
                auto name = decl->getNameAsString();
                if (!writes && (name == "free" || name == "realloc" || name == "__builtin_free" ||
                    name == "__builtin_realloc" ||
                    (units.allocators && (name == "_cmsFree" || name == "_cmsRealloc"))))
                    return {};
                // Explicit allocator contracts replace even a linked body
                // for calls, never for analysis of the definition as entry.
                bool allocator = units.allocators && decl->hasExternalFormalLinkage() &&
                                 decl->getDeclContext()->isTranslationUnit() &&
                                 !decl->isVariadic() && decl->getNumParams() == call->getNumArgs() &&
                                 decl->getNumParams() && decl->getParamDecl(0)->getType()->isPointerType() &&
                                 (name == "_cmsMalloc" || name == "_cmsMallocZero" ||
                                  name == "_cmsCalloc" || name == "_cmsDupMem" ||
                                  (writes && (name == "_cmsFree" || name == "_cmsRealloc")));
                const auto *body = decl->getDefinition();
                auto found = units.definitions.find(name);
                if (units.allocatorContracts && allocator) {
                    body = nullptr;
                } else if (!body && found != units.definitions.end()) {
                    if (found->second.size() != 1 || !decl->isExternallyVisible())
                        return {};
                    body = found->second.front();
                    if (!body->isExternallyVisible() || signature(body) != signature(decl))
                        return {};
                }
                if (body) {
                    work.emplace_back(body, excludedGuard(body, call));
                } else {
                    static const std::set<std::string> safe{
                        "memcpy", "memmove", "memset", "memcmp", "memchr", "strlen", "strcpy",
                        "strcat", "strncpy", "strcmp", "strncmp", "strchr", "strrchr", "malloc",
                        "calloc", "abs", "labs", "floor", "floorf", "ceil", "ceilf", "fabs",
                        "fabsf", "sqrt", "sqrtf", "pow", "powf", "exp", "log", "sin", "cos",
                        "atan2", "atan", "acos", "asin", "fmod", "log10", "cbrt", "tan", "hypot",
                        "__builtin_isnan", "__builtin_isinf_sign", "__builtin_expect",
                        "__builtin_bswap16", "__builtin_bswap32", "__builtin_bswap64",
                        "__builtin_inf", "__builtin_inff", "__builtin_nan", "__builtin_nanf",
                        "__builtin_huge_val", "__builtin_huge_valf", "__builtin_clz",
                        "__builtin_clzl", "__builtin_clzll", "__builtin_ctz", "__builtin_ctzl",
                        "__builtin_ctzll", "__builtin_popcount", "__builtin_popcountl",
                        "__builtin_popcountll"};
                    if (writes && (transferContract("@" + name) || name == "strcpy" ||
                                   name == "strcat" || name == "strncpy"))
                        return {};
                    // Bounded formatting and byte transfers can mutate caller
                    // storage. Their standard contracts never release it.
                    static const std::set<std::string> noRelease{
                        "snprintf", "vsnprintf", "__builtin_snprintf", "__builtin_vsnprintf",
                        "__builtin_memmove", "__builtin_memset", "__builtin_memcpy"};
                    bool builtin = decl->getBuiltinID() &&
                                   ((!writes && noRelease.count(name)) ||
                                    safe.count(name) || (writes && (name == "free" || name == "realloc")) ||
                                    (!writes && (name == "__builtin_va_start" || name == "__builtin_va_end" ||
                                                 name == "__builtin_va_copy")));
                    // POSIX mutex operations can mutate a mutex but do not
                    // free its enclosing storage. Do not simulate success.
                    bool mutex = !writes && decl->hasExternalFormalLinkage() &&
                                 decl->getASTContext().getSourceManager().isInSystemHeader(decl->getLocation()) &&
                                 !decl->isVariadic() && decl->getNumParams() == 1 &&
                                 decl->getParamDecl(0)->getType()->isPointerType() &&
                                 (name == "pthread_mutex_lock" || name == "pthread_mutex_unlock" ||
                                  name == "pthread_mutex_destroy");
                    if (!builtin && !allocator && !mutex &&
                        !(decl->isNoReturn() && (name == "__assert_fail" || name == "abort")))
                        return {};
                }
            }
            for (auto *child : s->children())
                if (child)
                    pending.push_back(child);
        }
    }
    return std::string(writes ? "C caller-write" : "C release") +
           " flag starts false and is preserved across " + std::to_string(inspected) +
           " AST nodes and " + std::to_string(calls) + " calls in " +
           std::to_string(seen.size()) + " functions rooted at " + entry->getNameAsString();
}

class Lower {
    const FunctionDecl *sourceFunction = nullptr;
    bool preserveFirstReturn = true;
    const Units::Tail *tail = nullptr;
    std::map<const VarDecl *, Id> cursors;
    Units &units;
    ASTContext &ctx;
    Function f;
    std::map<const ValueDecl *, Id> locals;
    std::map<const ValueDecl *, std::vector<Id>> matrices;
    // A local C union with one full-width scalar and an integer array
    // overlay shares one backing slot. Array access is read-only.
    std::map<const ValueDecl *, Id> overlays;
    std::set<Id> objects;
    std::set<std::string> names;
    std::vector<Id> live;
    // For C, a non-VLA local retains its lifetime across a jump that
    // stays in its block, even if it jumps back over its declaration.
    using Block = std::pair<const Stmt *, size_t>;
    std::vector<Block> blocks;
    struct JumpSite {
        const LabelDecl *label;
        Id at;
        std::vector<Id> active;
        std::vector<Block> blocks;
    };
    std::vector<JumpSite> labels, gotos;
    struct Loop {
        size_t mark;
        std::vector<Id> breaks, continues;
        bool selection = false;
    };
    std::vector<Loop> loops;
    unsigned depth = 0;
    struct Depth {
        unsigned &n;
        explicit Depth(unsigned &counter) : n(counter) {
            if (n >= 256)
                reject("source nesting limit");
            ++n;
        }
        ~Depth() { --n; }
    };

    static std::string storageType(QualType t) {
        return t.getCanonicalType().getUnqualifiedType().getAsString();
    }
    // One optional, concrete C callback implementation. Its final
    // writable buffer receives a zero byte if the argument is non-null.
    unsigned outputArgument(QualType pointer) const {
        if (!units.callbackOutputs || !pointer->isPointerType())
            return 0;
        auto *proto = pointer->getPointeeType()->getAs<FunctionProtoType>();
        if (!proto)
            return 0;
        for (unsigned n = proto->getNumParams(); n; --n) {
            auto arg = proto->getParamType(n - 1);
            if (!arg->isPointerType())
                continue;
            auto t = arg->getPointeeType();
            if (!t.hasQualifiers() && (t->isVoidType() || t->isCharType() ||
                (t->isUnsignedIntegerType() && !t->isBooleanType() && !t->isBitIntType())))
                return n;
        }
        return 0;
    }
    Slot scalar(QualType t) const {
        if (t.isVolatileQualified() || t.isRestrictQualified() || t.hasAddressSpace() ||
            t->isAtomicType())
            reject("unsupported qualifier");
        if (t->isPointerType()) {
            if (ctx.getTypeSize(t) != 64 || t->getPointeeType().isVolatileQualified())
                reject("unsupported pointer type");
            // For a caller-supplied callback a concrete, typed function
            // returning zero is one possible witness. Never substitute for
            // a named external function or an unresolved non-input.
            if (units.partial && !ctx.getLangOpts().CPlusPlus)
                if (auto *proto = t->getPointeeType()->getAs<FunctionProtoType>()) {
                    auto result = proto->getReturnType();
                    if (!proto->isVariadic() && !proto->getNoReturnAttr() &&
                        proto->getCallConv() == CC_C &&
                        (result->isVoidType() || result->isPointerType() || (result->isIntegerType() &&
                         !result->isBitIntType() && ctx.getTypeSize(result) <= 64)))
                        return {"",
                                64,
                                false,
                                1,
                                true,
                                false,
                                "@callback-zero:" + storageType(t->getPointeeType())};
                }
            return {"", 64, false, 1, true, false, storageType(t->getPointeeType())};
        }
        auto name = storageType(t);
        if (t->isEnumeralType()) {
            auto *decl = t->castAs<EnumType>()->getDecl();
            if ((ctx.getLangOpts().CPlusPlus && !decl->isFixed()) || decl->getIntegerType().isNull())
                reject("enum without supported underlying domain");
            t = decl->getIntegerType();
        }
        if (t->isSpecificBuiltinType(BuiltinType::Float) ||
            t->isSpecificBuiltinType(BuiltinType::Double))
            return {"", unsigned(ctx.getTypeSize(t)), false, 1, false, true, name};
        if (!t->isIntegerType() || t->isBitIntType() || ctx.getTypeSize(t) > 64)
            reject("unsupported scalar " + t.getAsString());
        return {"",
                t->isBooleanType() ? 1u : unsigned(ctx.getTypeSize(t)),
                t->isSignedIntegerType(),
                1,
                false,
                false,
                name};
    }
    Id add(Slot s) {
        if (f.slots.size() >= 65536)
            reject("slot limit");
        if (s.name.empty())
            s.name = "$" + std::to_string(f.slots.size());
        if (!names.insert(s.name).second)
            reject("ambiguous variable " + s.name);
        f.slots.push_back(std::move(s));
        return Id(f.slots.size() - 1);
    }
    Id pc() const { return Id(f.code.size()); }
    Id emit(Op op, Id dst = none, Id a = none, Id b = none, Word imm = 0) {
        if (pc() >= 131072)
            reject("instruction limit");
        Inst i;
        i.op = op;
        i.dst = dst;
        i.a = a;
        i.b = b;
        i.imm = imm;
        f.code.push_back(std::move(i));
        return pc() - 1;
    }
    Id result(Slot s, Op op, Id a = none, Id b = none, Word imm = 0) {
        Id id = add(std::move(s));
        emit(op, id, a, b, imm);
        return id;
    }
    Id convert(Id src, Slot to) {
        if (src == none || f.slots[src].pointer != to.pointer)
            reject("invalid conversion");
        if (f.slots[src].bits == to.bits && f.slots[src].sign == to.sign && f.slots[src].fp == to.fp)
            return src;
        return result(to, Op::cast, src);
    }
    Id local(const DeclRefExpr *r) const {
        auto it = locals.find(r->getDecl());
        if (it == locals.end())
            reject("unbound object " + r->getNameInfo().getAsString());
        return it->second;
    }
    Id stride(QualType t) const {
        if (units.partial && recordOf(t)) {
            auto bytes = ctx.getTypeSizeInChars(t).getQuantity();
            if (bytes <= 0 || bytes > UINT32_MAX)
                reject("unsupported record stride");
            return Id(bytes);
        }
        Slot s = scalar(t);
        if (s.bits == 1)
            reject("addressed bool");
        return s.bits / 8;
    }
    Id reference(Id obj) {
        if (f.slots[obj].bits == 1)
            reject("addressed bool");
        return result({"", 64, false, 1, true}, Op::address, obj);
    }
    // An initializer supplies a concrete non-null alternative, never a
    // claim about the current value of mutable storage. Record only direct
    // object addresses, not pointer arithmetic or computed initializers.
    void recordLinks(const VarDecl *v) {
        if (!units.partial || !v->hasInit() || !v->hasConstantInitialization())
            return;
        auto *record = recordOf(v->getType());
        auto *list = dyn_cast<InitListExpr>(v->getInit());
        if (!record || !list)
            return;
        for (auto *field : record->fields()) {
            auto *a = ctx.getAsConstantArrayType(field->getType());
            if (!a || !a->getElementType()->isPointerType() || field->getName().empty() ||
                a->getElementType().hasQualifiers() || field->getFieldIndex() >= list->getNumInits())
                continue;
            auto *values = dyn_cast<InitListExpr>(list->getInit(field->getFieldIndex()));
            auto count = a->getSize().getLimitedValue(129);
            if (!values || count > 128)
                continue;
            for (unsigned j = 0; j < values->getNumInits() && j < count; ++j) {
                auto *address = dyn_cast<UnaryOperator>(values->getInit(j)->IgnoreParenImpCasts());
                if (!address || address->getOpcode() != UO_AddrOf)
                    continue;
                auto *ref = dyn_cast<DeclRefExpr>(address->getSubExpr()->IgnoreParens());
                auto *target = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
                if (!target || !target->hasGlobalStorage() || target->isWeak() ||
                    target->hasAttr<AliasAttr>() || target->hasAttr<AsmLabelAttr>() ||
                    target->getTLSKind() != VarDecl::TLS_None || target->getType().hasQualifiers() ||
                    !recordOf(target->getType()))
                    continue;
                auto key = "@pointer-state:@opaque:" + globalName(v) + "." + field->getNameAsString();
                if (count != 1)
                    key += "[" + std::to_string(j) + "]";
                f.code[emit(Op::nop)].name = "@record-link:" + key + "|@opaque:" +
                                             globalName(target) + "|" + storageType(target->getType());
            }
        }
    }
    struct Place {
        Id object = none, ptr = none;
    };
    Place locate(const Expr *e) {
        e = e->IgnoreParens();
        if (!e->getType()->isRecordType() && !e->getType()->isArrayType())
            scalar(e->getType());
        if (auto *r = dyn_cast<DeclRefExpr>(e)) {
            auto *v = dyn_cast<VarDecl>(r->getDecl());
            if (v && units.partial && !ctx.getLangOpts().CPlusPlus && v->hasGlobalStorage() &&
                v->getType().isConstQualified() && v->getType()->isRecordType())
                return {none, immutableRecords(v, v->getType(), 1)};
            if (v && v->hasGlobalStorage() && units.globalInputs && v->getType()->isRecordType() &&
                !v->getType().isVolatileQualified() && !v->getType().isConstQualified() &&
                !v->isWeak() && !v->hasAttr<AliasAttr>() && !v->hasAttr<AsmLabelAttr>() &&
                v->getTLSKind() == VarDecl::TLS_None) {
                recordLinks(v);
                // Taking &global exposes the entire object to the callee.
                // Keep small, flat numeric layouts even if the only use
                // is forwarding the address through an untyped interface.
                if (auto *record = recordOf(v->getType()); units.partial && record &&
                    !v->hasExternalStorage() && !ctx.getLangOpts().CPlusPlus) {
                    std::map<std::string, Slot> fields;
                    for (auto *field : record->fields()) {
                        auto type = field->getType();
                        if (fields.size() >= 16 || !type->isIntegerType() ||
                            type.isConstQualified() || type.isVolatileQualified() ||
                            type->isBooleanType() || type->isBitIntType() || type->isAtomicType() ||
                            field->getName().empty() || field->isBitField() ||
                            field->hasAttr<PackedAttr>() || field->hasAttr<NoUniqueAddressAttr>() ||
                            ctx.getTypeSize(type) > 64) {
                            fields.clear();
                            break;
                        }
                        auto value = scalar(type);
                        value.name = "." + field->getNameAsString();
                        fields.emplace(fieldKey(field), value);
                    }
                    if (!fields.empty()) {
                        auto &layout = f.heap_types[storageType(v->getType())];
                        layout.insert(fields.begin(), fields.end());
                    }
                }
                auto id = result(scalar(ctx.getPointerType(v->getType())), Op::call);
                f.code.back().name = "@opaque:" + globalName(v);
                return {none, id};
            }
            if (v && units.globalInputs && units.partial && v->hasGlobalStorage() &&
                v->getType()->isPointerType() && !v->getType().isConstQualified() &&
                !v->isWeak() && v->getTLSKind() == VarDecl::TLS_None &&
                !v->hasAttr<AliasAttr>() && !v->hasAttr<AsmLabelAttr>() &&
                !units.callbacks.count(v->getNameAsString()) &&
                !units.states.count(v->getNameAsString()) &&
                !(units.allocators && (v->getName() == "xmlMalloc" || v->getName() == "xmlFree" ||
                  v->getName() == "xmlMallocAtomic" || v->getName() == "xmlRealloc"))) {
                // Model null as one possible global input. Non-null initial
                // addresses require a binding and cannot justify an exclusion.
                auto id = result(scalar(ctx.getPointerType(v->getType())), Op::call, none, none, 1);
                f.code.back().name = "@pointer-state:" + globalName(v);
                return {none, id};
            }
            if (v && v->hasGlobalStorage() && (v->getType()->isIntegerType() ||
                (units.globalInputs && v->getType()->isRealFloatingType() &&
                 !v->getType().isConstQualified() && !units.states.count(v->getNameAsString()))) &&
                (units.globals || units.globalInputs || units.states.count(v->getNameAsString())))
                return {none, scalarAddress(v)};
            return {local(r), none};
        }
        if (auto *m = dyn_cast<MemberExpr>(e)) {
            if (auto *ref = dyn_cast<DeclRefExpr>(m->getBase()->IgnoreParens());
                !m->isArrow() && ref && overlays.count(ref->getDecl()) &&
                !m->getType()->isArrayType())
                return {overlays.at(ref->getDecl()), none};
            std::string key, path;
            while (true) {
                auto *field = dyn_cast<FieldDecl>(m->getMemberDecl());
                if (!field)
                    reject("non-field member");
                key = fieldKey(field) + key;
                path = "." + field->getNameAsString() + path;
                auto *base = m->getBase()->IgnoreParens();
                const Expr *index = nullptr;
                if (!m->isArrow()) {
                    if (auto *parent = dyn_cast<MemberExpr>(base)) {
                        m = parent;
                        continue;
                    }
                    auto *ref = dyn_cast<DeclRefExpr>(base);
                    auto *global = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
                    if (global && global->hasGlobalStorage() && units.globalInputs) {
                        // Use the same owner as a helper receiving &global.
                    } else if (ref) {
                        auto root = local(ref);
                        if (e->getType()->isRecordType() && units.partial) {
                            auto addr = result(scalar(ctx.getPointerType(e->getType())), Op::field,
                                               reference(root));
                            f.code.back().name = "@sub:" + key;
                            return {none, addr};
                        }
                        auto &members = f.records.at(root);
                        if (!members.count(key))
                            reject("unknown field layout");
                        return {members.at(key), none};
                    } else if (auto *sub = dyn_cast<ArraySubscriptExpr>(base)) {
                        if (sub->HasSideEffects(ctx) || !recordOf(sub->getType()))
                            reject("effectful or unsupported record subscript");
                        index = sub->getIdx();
                        base = sub->getBase();
                    } else if (auto *u = dyn_cast<UnaryOperator>(base); u && u->getOpcode() == UO_Deref)
                        base = u->getSubExpr();
                    else
                        reject("unmodeled record owner");
                }
                auto t = e->getType();
                auto *array = ctx.getAsConstantArrayType(t);
                // A missing field remains a checked access failure. Do not
                // discard an entire helper when its early paths skip it.
                auto supportedArray = [&] {
                    unsigned limit = units.partial ? (array && array->getElementType()->isCharType()
                                                     ? 4096 : 128) : 64;
                    if (!array || array->getSize().isZero() || array->getSize().getLimitedValue(limit + 1) > limit)
                        return false;
                    auto elem = array->getElementType();
                    return (elem->isIntegerType() || elem->isRealFloatingType() || elem->isPointerType() ||
                            elem->isEnumeralType()) &&
                           !elem->isBooleanType() && !elem->isBitIntType() &&
                           ctx.getTypeSize(elem) <= 64;
                };
                if (!t->isRecordType() && (!t->isArrayType() || supportedArray())) {
                    auto member = scalar(array ? array->getElementType() : t);
                    if (array)
                        member.count = Id(array->getSize().getZExtValue());
                    member.name = path;
                    auto owner = storageType(base->getType()->isRecordType() ? base->getType()
                                                                             : base->getType()->getPointeeType());
                    f.heap_types[owner][key] = member;
                    if (member.pointer) {
                        auto target = (array ? array->getElementType() : t)->getPointeeType();
                        if (target->isIntegerType() || target->isRealFloatingType() ||
                            target->isEnumeralType() || target->isPointerType()) {
                            try {
                                auto cell = scalar(target);
                                f.heap_types[member.type][""] = cell;
                                if (cell.pointer && target->getPointeeType()->isIntegerType())
                                    f.heap_types[cell.type][""] = scalar(target->getPointeeType());
                            } catch (const std::runtime_error &) {
                            }
                        }
                    }
                }
                bool direct = base->getType()->isRecordType();
                Id owner = direct ? locate(base).ptr : eval(base);
                if (owner == none)
                    reject("unmodeled field base");
                auto size = ctx.getTypeSizeInChars(direct ? base->getType()
                                                         : base->getType()->getPointeeType()).getQuantity();
                if (index)
                    owner = result({"", 64, false, 1, true}, Op::offset, owner, eval(index, true), size);
                bool first = units.partial && !ctx.getLangOpts().CPlusPlus && array &&
                             !array->getSize().isZero() && recordOf(array->getElementType());
                bool subrecord = (t->isRecordType() && units.partial) || first;
                auto object = first ? array->getElementType() : t;
                Id addr = result(subrecord ? scalar(ctx.getPointerType(object)) : Slot{"", 64, false, 1, true},
                                 Op::field, owner);
                f.code.back().name = subrecord ? "@sub:" + key : key;
                f.code.back().imm = size;
                return {none, addr};
            }
        }
        if (auto *u = dyn_cast<UnaryOperator>(e); u && u->getOpcode() == UO_Deref)
            return {none, eval(u->getSubExpr())};
        if (auto *sub = dyn_cast<ArraySubscriptExpr>(e)) {
            if (sub->HasSideEffects(ctx) &&
                !(stable(sub->getBase()) && isa<UnaryOperator>(sub->getIdx()->IgnoreParenImpCasts()) &&
                  cast<UnaryOperator>(sub->getIdx()->IgnoreParenImpCasts())->isIncrementDecrementOp() &&
                  stable(cast<UnaryOperator>(sub->getIdx()->IgnoreParenImpCasts())->getSubExpr())))
                reject("effectful subscript");
            Id base = eval(sub->getBase()), index = eval(sub->getIdx(), true);
            return {none,
                    result({"", 64, false, 1, true}, Op::offset, base, index, stride(e->getType()))};
        }
        reject("unmodeled lvalue");
    }
    Id read(Place p, QualType t) {
        return p.ptr == none ? p.object : result(scalar(t), Op::load, p.ptr);
    }
    void assign(Place p, Id value) {
        if (p.ptr == none)
            emit(Op::copy, p.object, value);
        else
            emit(Op::store, none, p.ptr, value);
    }
    static Op binary(BinaryOperatorKind k) {
        switch (k) {
        case BO_Add:
            return Op::add;
        case BO_Sub:
            return Op::sub;
        case BO_Mul:
            return Op::mul;
        case BO_Div:
            return Op::div;
        case BO_Rem:
            return Op::rem;
        case BO_And:
            return Op::band;
        case BO_Or:
            return Op::bor;
        case BO_Xor:
            return Op::bxor;
        case BO_Shl:
            return Op::shl;
        case BO_Shr:
            return Op::shr;
        case BO_LT:
            return Op::lt;
        case BO_LE:
            return Op::le;
        case BO_GT:
            return Op::gt;
        case BO_GE:
            return Op::ge;
        case BO_EQ:
            return Op::eq;
        case BO_NE:
            return Op::ne;
        default:
            reject("unsupported binary expression");
        }
    }
    // A C callee cannot change a caller's automatic scalar whose address
    // never escapes. Inspect the entire body, including later loop iterations.
    std::set<const ValueDecl *> addressed;
    void collectAddresses(const Stmt *s) {
        if (!s)
            return;
        Depth guard(depth);
        if (auto *u = dyn_cast<UnaryOperator>(s); u && u->getOpcode() == UO_AddrOf)
            if (auto *r = dyn_cast<DeclRefExpr>(u->getSubExpr()->IgnoreParenImpCasts()))
                addressed.insert(r->getDecl());
        for (auto *child : s->children())
            collectAddresses(child);
    }
    bool stable(const Expr *e) const {
        if (e->HasSideEffects(ctx))
            return false;
        e = e->IgnoreParenImpCasts();
        if (isa<IntegerLiteral, FloatingLiteral, CharacterLiteral, clang::StringLiteral>(e))
            return true;
        if (auto *r = dyn_cast<DeclRefExpr>(e)) {
            auto *v = dyn_cast<VarDecl>(r->getDecl());
            return isa<EnumConstantDecl>(r->getDecl()) ||
                   (v && v->hasLocalStorage() && v->getType()->isScalarType() &&
                    !ctx.getLangOpts().CPlusPlus && !addressed.count(v));
        }
        return false;
    }
    bool stableArithmetic(const Expr *e) const {
        if (stable(e))
            return true;
        if (e->HasSideEffects(ctx) || !e->getType()->isArithmeticType())
            return false;
        e = e->IgnoreParenImpCasts();
        if (auto *b = dyn_cast<BinaryOperator>(e))
            return !b->isAssignmentOp() && b->getLHS()->getType()->isArithmeticType() &&
                   b->getRHS()->getType()->isArithmeticType() && stableArithmetic(b->getLHS()) &&
                   stableArithmetic(b->getRHS());
        if (auto *u = dyn_cast<UnaryOperator>(e))
            return (u->getOpcode() == UO_Minus || u->getOpcode() == UO_Plus ||
                    u->getOpcode() == UO_Not || u->getOpcode() == UO_LNot) &&
                   stableArithmetic(u->getSubExpr());
        return false;
    }
    const VarDecl *readCursor(const Expr *expr, bool requireIncrement) const {
        auto *load = dyn_cast<UnaryOperator>(expr->IgnoreParenImpCasts());
        if (!load || load->getOpcode() != UO_Deref || !load->getType()->isIntegerType())
            return nullptr;
        auto *base = load->getSubExpr()->IgnoreParenImpCasts();
        if (auto *inc = dyn_cast<UnaryOperator>(base); inc && inc->getOpcode() == UO_PostInc)
            base = inc->getSubExpr()->IgnoreParens();
        else if (requireIncrement)
            return nullptr;
        auto *ref = dyn_cast<DeclRefExpr>(base);
        return ref && stable(ref) ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
    }
    // Only calls (and their return conversions) may carry effects here.
    // In particular do not authorize sibling reads around ++, assignment
    // or a call whose argument expression changes an automatic variable.
    bool callEffects(const Expr *e) const {
        e = e->IgnoreParenCasts();
        if (auto *call = dyn_cast<CallExpr>(e)) {
            if (call->getCallee()->HasSideEffects(ctx))
                return false;
            for (auto *arg : call->arguments())
                if (arg->HasSideEffects(ctx))
                    return false;
            return true;
        }
        if (auto *b = dyn_cast<BinaryOperator>(e))
            return !b->isAssignmentOp() &&
                   ((callEffects(b->getLHS()) && stableArithmetic(b->getRHS())) ||
                    (callEffects(b->getRHS()) && stableArithmetic(b->getLHS())));
        return false;
    }
    bool stablePlace(const Expr *lhs) const {
        lhs = lhs->IgnoreParens();
        if (auto *u = dyn_cast<UnaryOperator>(lhs))
            return u->getOpcode() == UO_Deref && stable(u->getSubExpr());
        if (auto *m = dyn_cast<MemberExpr>(lhs))
            return m->isArrow() ? stable(m->getBase()) : stablePlace(m->getBase());
        if (auto *s = dyn_cast<ArraySubscriptExpr>(lhs)) {
            if (!stable(s->getIdx()))
                return false;
            auto *base = s->getBase()->IgnoreParenImpCasts();
            // Decay of a fixed array field computes an address without
            // reading the field. A pointer field can be rebound by a call.
            if (auto *member = dyn_cast<MemberExpr>(base))
                return ctx.getAsConstantArrayType(member->getType()) && member->isArrow() &&
                       stable(member->getBase());
            return stable(s->getBase());
        }
        return false;
    }
    // In a chained assignment, accept distinct private variables or
    // disjoint members/elements reached via one unmodified base. Do not
    // infer that two independent pointer parameters cannot alias.
    bool disjointChain(const BinaryOperator *outer) const {
        if (ctx.getLangOpts().CPlusPlus || outer->getOpcode() != BO_Assign)
            return false;
        std::set<const ValueDecl *> variables, members;
        std::set<uint64_t> indices;
        const ValueDecl *base = nullptr;
        unsigned count = 0;
        auto *op = outer;
        while (op && op->getOpcode() == BO_Assign) {
            if (++count > 64)
                return false;
            auto *dest = op->getLHS()->IgnoreParens();
            if (auto *r = dyn_cast<DeclRefExpr>(dest)) {
                if (!stable(r) || !variables.insert(r->getDecl()).second)
                    return false;
            } else {
                const Expr *object = nullptr;
                if (auto *m = dyn_cast<MemberExpr>(dest); m && m->isArrow()) {
                    if (!indices.empty() || !members.insert(m->getMemberDecl()).second)
                        return false;
                    object = m->getBase();
                } else if (auto *sub = dyn_cast<ArraySubscriptExpr>(dest)) {
                    if (!members.empty() || !sub->getIdx()->isIntegerConstantExpr(ctx))
                        return false;
                    auto index = sub->getIdx()->EvaluateKnownConstInt(ctx);
                    if (index.isNegative() || index.getBitWidth() > 64 ||
                        !indices.insert(index.getZExtValue()).second)
                        return false;
                    object = sub->getBase();
                } else
                    return false;
                auto *root = dyn_cast<DeclRefExpr>(object->IgnoreParenImpCasts());
                if (!root || !stable(root) || (base && base != root->getDecl()))
                    return false;
                base = root->getDecl();
            }
            auto *rhs = op->getRHS();
            op = dyn_cast<BinaryOperator>(rhs->IgnoreParenImpCasts());
            if (!op || op->getOpcode() != BO_Assign)
                return count > 1 && !variables.count(base) &&
                       (!rhs->HasSideEffects(ctx) || callEffects(rhs));
        }
        return false;
    }
    Id mutate(const BinaryOperator *e) {
        auto *lhs = e->getLHS();
        auto *rhs = e->getRHS();
        // Post-increment advances a private cursor. Keep the old pointer
        // for the memory access, even if both cursors point at the same data.
        auto cursor = [&](const Expr *expr) -> const UnaryOperator * {
            auto *load = dyn_cast<UnaryOperator>(expr->IgnoreParenImpCasts());
            if (!load || load->getOpcode() != UO_Deref)
                return nullptr;
            auto *inc = dyn_cast<UnaryOperator>(load->getSubExpr()->IgnoreParens());
            if (!inc || inc->getOpcode() != UO_PostInc ||
                !isa<DeclRefExpr>(inc->getSubExpr()->IgnoreParens()) || !stable(inc->getSubExpr()))
                return nullptr;
            return inc;
        };
        if (auto *out = cursor(lhs); out && e->getOpcode() == BO_Assign &&
                                     !lhs->getType().isConstQualified() &&
                                     lhs->getType()->isIntegerType()) {
            auto *in = cursor(rhs);
            auto *dest = cast<DeclRefExpr>(out->getSubExpr()->IgnoreParens())->getDecl();
            if (in && cast<DeclRefExpr>(in->getSubExpr()->IgnoreParens())->getDecl() == dest)
                reject("unsequenced cursor changes");
            if ((in && rhs->IgnoreParenImpCasts()->getType()->isIntegerType()) ||
                (stable(rhs) && rhs->IgnoreParenImpCasts()->getType()->isIntegerType())) {
                auto ptr = adjust(out);
                auto v = in ? result(scalar(rhs->IgnoreParenImpCasts()->getType()), Op::load, adjust(in))
                            : eval(rhs);
                v = convert(v, scalar(lhs->getType()));
                assign({none, ptr}, v);
                return v;
            }
        }
        if (auto *in = cursor(rhs);
            in && e->getOpcode() == BO_Assign && isa<DeclRefExpr>(lhs->IgnoreParens()) &&
            lhs->getType()->isIntegerType() && !lhs->getType().isConstQualified() &&
            rhs->IgnoreParenImpCasts()->getType()->isIntegerType()) {
            auto v = result(scalar(rhs->IgnoreParenImpCasts()->getType()), Op::load, adjust(in));
            v = convert(v, scalar(lhs->getType()));
            assign(locate(lhs), v);
            return v;
        }
        if (lhs->HasSideEffects(ctx) || lhs->getType().isConstQualified())
            reject("effectful or const destination");
        bool called = callEffects(rhs);
        bool rightFirst = ctx.getLangOpts().CPlusPlus17;
        // For p->link->member, the call may rebind link. Permit exactly
        // one such read and check that both evaluation orders compute the
        // same destination. Stop the path if either address is invalid.
        bool checkPlace = false;
        if (units.partial && !ctx.getLangOpts().CPlusPlus && called &&
            e->getOpcode() == BO_Assign && isa<CallExpr>(rhs->IgnoreParenCasts())) {
            auto *field = dyn_cast<MemberExpr>(lhs->IgnoreParens());
            while (field && !field->isArrow())
                field = dyn_cast<MemberExpr>(field->getBase()->IgnoreParens());
            if (field) {
                auto *link = dyn_cast<MemberExpr>(field->getBase()->IgnoreParenImpCasts());
                checkPlace = link && link->getType()->isPointerType() && stablePlace(link);
            }
        }
        bool chain = rhs->HasSideEffects(ctx) && disjointChain(e);
        // The address of a direct local member is independent of calls
        // on the right, even when that local's address escapes later.
        auto *member = dyn_cast<MemberExpr>(lhs->IgnoreParens());
        bool fixedMember = units.partial && !ctx.getLangOpts().CPlusPlus &&
                           e->getOpcode() == BO_Assign && member && !member->isArrow() &&
                           isa<DeclRefExpr>(member->getBase()->IgnoreParens()) &&
                           privatePlace(lhs) && called;
        if (!rightFirst && !chain && rhs->HasSideEffects(ctx) && !isa<DeclRefExpr>(lhs->IgnoreParens()) &&
            !(called && stablePlace(lhs)) && !checkPlace && !fixedMember)
            reject("unspecified assignment order");
        Id v = rightFirst ? eval(rhs) : none;
        Place p = locate(lhs);
        if (!rightFirst)
            v = eval(rhs, chain);
        if (checkPlace) {
            auto after = locate(lhs);
            if (after.ptr == none || p.ptr == none)
                reject("untracked assignment destination");
            auto equal = result({"", 1}, Op::eq, p.ptr, after.ptr);
            auto check = emit(Op::branch, none, equal);
            f.code[check].alt = pc();
            f.code[emit(Op::unsupported)].name = "assignment destination changed during call";
            f.code[check].next = pc();
        }
        if (auto *ca = dyn_cast<CompoundAssignOperator>(e)) {
            if (!rightFirst && rhs->HasSideEffects(ctx) &&
                !((called || (tail && isa<VAArgExpr>(rhs->IgnoreParenImpCasts()))) && stable(lhs)))
                reject("unsupported compound assignment");
            if (lhs->getType()->isPointerType()) {
                if (e->getOpcode() != BO_AddAssign)
                    reject("pointer compound assignment");
                auto t = lhs->getType();
                v = result(scalar(t), Op::offset, read(p, t), v, stride(t->getPointeeType()));
                assign(p, v);
                return v;
            }
            auto op = BinaryOperator::getOpForCompoundAssignment(e->getOpcode());
            Id a = convert(read(p, lhs->getType()), scalar(ca->getComputationLHSType()));
            v = result(scalar(ca->getComputationResultType()), binary(op), a, v);
        }
        v = convert(v, scalar(lhs->getType()));
        assign(p, v);
        return v;
    }
    Id adjust(const UnaryOperator *e) {
        const auto *lhs = e->getSubExpr();
        QualType t = lhs->getType();
        if ((!t->isIntegerType() && !t->isPointerType()) || t->isBooleanType() || t.isConstQualified() ||
            lhs->HasSideEffects(ctx))
            reject("unsupported increment");
        Place p = locate(lhs);
        Id old = read(p, t);
        if (e->isPostfix())
            old = result(scalar(t), Op::copy, old);
        if (t->isPointerType()) {
            auto step =
                result({"", 64, true}, Op::constant, none, none, e->isIncrementOp() ? 1 : ~Word(0));
            auto updated = result(scalar(t), Op::offset, old, step, stride(t->getPointeeType()));
            assign(p, updated);
            return e->isPostfix() ? old : updated;
        }
        Slot calc = scalar(ctx.isPromotableIntegerType(t) ? ctx.getPromotedIntegerType(t) : t);
        Id promoted = convert(old, calc);
        Id one = result(calc, Op::constant, none, none, 1);
        Id updated =
            convert(result(calc, e->isIncrementOp() ? Op::add : Op::sub, promoted, one), scalar(t));
        assign(p, updated);
        return e->isPostfix() ? old : updated;
    }
    std::string globalName(const VarDecl *v) const {
        if (v->hasExternalFormalLinkage())
            return v->getNameAsString();
        return v->getNameAsString() + "#" + units.unitId(ctx) + "#" +
               std::to_string(v->getCanonicalDecl()->getLocation().getRawEncoding());
    }
    Id scalarAddress(const VarDecl *v) {
        auto type = v->getType();
        auto elem = scalar(type);
        if (elem.bits < 8 || v->isWeak() || v->getTLSKind() != VarDecl::TLS_None ||
            v->hasAttr<AliasAttr>() || v->hasAttr<AsmLabelAttr>())
            reject("unsupported global scalar");
        Word value = 0;
        const VarDecl *owner = nullptr;
        auto *init = v->getAnyInitializer(owner);
        if (!init) {
            owner = v->getActingDefinition();
            if (!owner)
                owner = v->getDefinition();
        }
        auto name = v->getNameAsString();
        auto binding = units.states.find(name);
        if (units.globalInputs && !type.isConstQualified() && binding == units.states.end()) {
            auto id = result(scalar(ctx.getPointerType(type)), Op::call, none, none, elem.bits);
            f.code.back().name = "@state:" + globalName(v);
            return id;
        }
        std::string key = type.isConstQualified() ? "@array:" : "@global:";
        if (v->hasExternalFormalLinkage() && v->getDeclContext()->isTranslationUnit() &&
            !ctx.getLangOpts().CPlusPlus)
            key += "symbol#" + name;
        else
            key += units.unitId(ctx) + "#scalar#" +
                   std::to_string(v->getCanonicalDecl()->getLocation().getRawEncoding());
        if (binding != units.states.end()) {
            if (owner || !v->hasExternalStorage() || !v->getDeclContext()->isTranslationUnit() ||
                ctx.getLangOpts().CPlusPlus ||
                (elem.bits < 64 && binding->second >= (Word(1) << elem.bits)))
                reject("invalid external state " + name);
            value = binding->second;
        } else {
            if (!units.globals || !owner || owner->isWeak() ||
                (init && !owner->hasConstantInitialization()))
                reject("missing global scalar definition " + name);
            if (init) {
                auto *val = owner->evaluateValue();
                if (!val || !val->isInt())
                    reject("nonconstant scalar initializer");
                value = val->getInt().extOrTrunc(elem.bits).getZExtValue();
            }
        }
        key += ':';
        for (unsigned k = 0; k < elem.bits; k += 4)
            key += "0123456789abcdef"[(value >> k) & 15];
        auto id = result(scalar(ctx.getPointerType(type)), Op::call, none, none, elem.bits);
        f.code.back().name = std::move(key);
        return id;
    }
    // Store immutable C records as typed columns. Preserve the original row
    // stride and object identity, without inventing values for padding bytes.
    Id immutableRecords(const VarDecl *v, QualType row, unsigned n) {
        auto *record = recordOf(row);
        const VarDecl *owner = nullptr;
        auto *init = v->getAnyInitializer(owner);
        if (!record || !row.isConstQualified() || !n || n > 4096 ||
            !init || !owner->hasConstantInitialization() || !owner->hasGlobalStorage() ||
            owner->isWeak() || owner->getTLSKind() != VarDecl::TLS_None ||
            owner->hasAttr<AliasAttr>() || owner->hasAttr<AsmLabelAttr>())
            reject("unsupported constant record");
        auto bytes = ctx.getTypeSizeInChars(row).getQuantity();
        auto *val = owner->evaluateValue();
        bool array = owner->getType()->isArrayType();
        if (!val || bytes <= 0 || bytes > 4096 / n ||
            (array && (!val->isArray() || val->getArrayInitializedElts() != n)))
            reject("unsupported constant record extent");
        auto key = "@immutable:" + globalName(owner);
        auto root = result(scalar(ctx.getPointerType(row)), Op::call, none, none, n * bytes);
        f.code.back().name = key;
        unsigned i = 0;
        for (auto *field : record->fields()) {
            auto type = field->getType();
            auto layout = fieldKey(field);
            auto column = key + ":" + layout;
            Id data;
            if (type->isIntegerType() && !type->isBooleanType() && !type->isBitIntType()) {
                auto bits = scalar(type).bits;
                column += ':';
                for (unsigned j = 0; j < n; ++j) {
                    auto &item = array ? val->getArrayInitializedElt(j) : *val;
                    if (!item.isStruct() || i >= item.getStructNumFields() ||
                        !item.getStructField(i).isInt())
                        reject("unsupported constant record field");
                    auto x = item.getStructField(i).getInt().extOrTrunc(bits).getZExtValue();
                    for (unsigned k = 0; k < bits; k += 4)
                        column += "0123456789abcdef"[(x >> k) & 15];
                }
                data = result(scalar(ctx.getPointerType(type)), Op::call, none, none, bits);
                f.code.back().name = "@array:" + column;
            } else if (!array && type->isPointerType() && type->getPointeeType().isConstQualified() &&
                       recordOf(type->getPointeeType())) {
                auto *list = dyn_cast<InitListExpr>(init->IgnoreParens());
                if (!list || i >= list->getNumInits())
                    reject("missing record table");
                auto *expr = list->getInit(i);
                Id value;
                if (expr->isNullPointerConstant(ctx, Expr::NPC_NeverValueDependent) ||
                    (val->isStruct() && i < val->getStructNumFields() &&
                     val->getStructField(i).isLValue() && val->getStructField(i).isNullPointer()))
                    value = result(scalar(type), Op::constant);
                else {
                    auto *cast = dyn_cast<ImplicitCastExpr>(expr->IgnoreParens());
                    if (!cast || cast->getCastKind() != CK_ArrayToPointerDecay ||
                        !ctx.hasSameType(cast->getType(), type))
                        reject("unsupported record table pointer");
                    value = dataAddress(cast->getSubExpr()->IgnoreParens(), type);
                }
                data = result(scalar(ctx.getPointerType(type)), Op::call);
                f.code.back().name = "@table:" + column;
                f.code.back().args = {value};
            } else
                reject("unsupported immutable field");
            auto &op = f.code[emit(Op::call, none, none, none, bytes)];
            op.name = "@column:" + layout;
            op.args = {root, data};
            ++i;
        }
        return root;
    }
    Id dataAddress(const Expr *expr, QualType pointer) {
        if (auto *predefined = dyn_cast<PredefinedExpr>(expr);
            predefined && predefined->getFunctionName() && !ctx.getLangOpts().CPlusPlus)
            expr = predefined->getFunctionName();
        auto *a = ctx.getAsConstantArrayType(expr->getType());
        const VarDecl *linked = nullptr;
        // An extern declaration can omit the bound. Use only a unique
        // initialized definition of the same immutable C integer array.
        // All source locations and APValues belong to the defining AST.
        auto *ref = dyn_cast<DeclRefExpr>(expr);
        auto *decl = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
        auto *array = ctx.getAsArrayType(expr->getType());
        if (units.partial && !ctx.getLangOpts().CPlusPlus && decl && array &&
            decl->hasExternalFormalLinkage() && !decl->hasInit() &&
            (a || expr->getType()->isIncompleteArrayType()) &&
            array->getElementType().isConstQualified() &&
            array->getElementType()->isIntegerType() &&
            !array->getElementType()->isEnumeralType()) {
            auto found = units.externalArrays.find(decl->getNameAsString());
            if (found != units.externalArrays.end()) {
                if (found->second.size() != 1 || decl->hasAttr<AsmLabelAttr>())
                    reject("ambiguous external array");
                linked = found->second.front();
                auto &ownerCtx = linked->getASTContext();
                auto *definition = ownerCtx.getAsConstantArrayType(linked->getType());
                if (!definition || !linked->hasInit() || linked->isWeak() ||
                    linked->hasAttr<AliasAttr>() || linked->hasAttr<AsmLabelAttr>() ||
                    linked->getTLSKind() != VarDecl::TLS_None ||
                    definition->getElementType().getCanonicalType().getAsString() !=
                        array->getElementType().getCanonicalType().getAsString() ||
                    (a && a->getSize() != definition->getSize()))
                    reject("incompatible external array");
                a = definition;
            }
        }
        if (!a)
            reject("nonconstant array extent");
        auto n = a->getSize().getLimitedValue(4097);
        if (units.partial && !ctx.getLangOpts().CPlusPlus && decl && !linked &&
            array->getElementType().isConstQualified() && recordOf(array->getElementType()))
            return immutableRecords(decl, array->getElementType(), unsigned(n));
        auto elem = scalar(array->getElementType());
        if (!n || n > 4096 || elem.bits < 8)
            reject("unsupported constant array");
        auto slot = scalar(pointer);
        std::string key;
        std::vector<Word> values(n);
        auto identity = [&](SourceLocation loc) {
            auto &sm = (linked ? linked->getASTContext() : ctx).getSourceManager();
            return sm.getFilename(sm.getExpansionLoc(loc)).str() + "#" +
                   std::to_string(loc.getRawEncoding());
        };
        if (auto *lit = dyn_cast<clang::StringLiteral>(expr)) {
            if (lit->getCharByteWidth() != 1 || lit->getLength() >= n)
                reject("unsupported string");
            key = "@literal:" + units.unitId(ctx) + "#" + identity(lit->getBeginLoc());
            for (unsigned j = 0; j < lit->getLength(); ++j)
                values[j] = lit->getCodeUnit(j);
        } else {
            auto *v = decl;
            bool writable = !a->getElementType().isConstQualified();
            if (v && units.globalInputs && writable && v->hasGlobalStorage() &&
                !v->isWeak() && !v->hasAttr<AliasAttr>() && !v->hasAttr<AsmLabelAttr>() &&
                v->getTLSKind() == VarDecl::TLS_None && n <= 64 && !elem.pointer &&
                !units.states.count(v->getNameAsString())) {
                auto id = result(slot, Op::call, none, none, (n << 8) | elem.bits);
                f.code.back().name = "@array-state:" + globalName(v);
                return id;
            }
            if (!v || !v->hasGlobalStorage() || (writable && !units.globals) || v->isWeak() ||
                a->getElementType().isVolatileQualified() || v->hasAttr<AliasAttr>() ||
                v->getTLSKind() != VarDecl::TLS_None)
                reject("mutable or external array");
            const VarDecl *owner = nullptr;
            auto *init = (linked ? linked : v)->getAnyInitializer(owner);
            if (!init && writable) {
                owner = v->getActingDefinition();
                if (!owner)
                    owner = v->getDefinition();
            }
            if (!owner || owner->isWeak() || (init && !owner->hasConstantInitialization()))
                reject("missing constant array definition");
            auto *val = init ? owner->evaluateValue() : nullptr;
            if (init && (!val || !val->isArray() || val->getArraySize() != n))
                reject("nonconstant array");
            key = std::string(writable ? "@global:" : "@array:") + units.unitId(owner->getASTContext()) + "#" +
                  identity(owner->getLocation());
            if (elem.pointer) {
                auto *list = init ? dyn_cast<InitListExpr>(init->IgnoreParens()) : nullptr;
                if (writable || !list || n > 256 ||
                    !a->getElementType()->getPointeeType()->isCharType())
                    reject("unsupported pointer table");
                std::vector<Id> entries;
                for (unsigned j = 0; j < n; ++j) {
                    auto *v = j < list->getNumInits() ? list->getInit(j) : nullptr;
                    if (!v || isa<ImplicitValueInitExpr>(v) ||
                        v->isNullPointerConstant(ctx, Expr::NPC_NeverValueDependent))
                        entries.push_back(result(elem, Op::constant));
                    else if (auto *text = dyn_cast<clang::StringLiteral>(v->IgnoreParenImpCasts()))
                        entries.push_back(dataAddress(text, a->getElementType()));
                    else
                        reject("nonliteral pointer table entry");
                }
                auto id = result(slot, Op::call);
                f.code.back().name = "@table:" + key;
                f.code.back().args = std::move(entries);
                return id;
            }
            for (unsigned j = 0; init && j < n; ++j) {
                auto &item = j < val->getArrayInitializedElts() ? val->getArrayInitializedElt(j)
                                                                : val->getArrayFiller();
                if (elem.fp && item.isFloat()) {
                    values[j] = item.getFloat().bitcastToAPInt().getZExtValue();
                    continue;
                }
                if (!item.isInt() || elem.fp)
                    reject("noninteger array element");
                values[j] = item.getInt().extOrTrunc(elem.bits).getZExtValue();
            }
        }
        static constexpr char digits[] = "0123456789abcdef";
        key += ':';
        for (auto v : values)
            for (unsigned k = 0; k < elem.bits; k += 4)
                key += digits[(v >> k) & 15];
        auto id = result(slot, Op::call, none, none, elem.bits);
        f.code.back().name = std::move(key);
        return id;
    }
    Id cursor(const Expr *arg) {
        auto *r = dyn_cast<DeclRefExpr>(arg->IgnoreParenImpCasts());
        auto *v = r ? dyn_cast<VarDecl>(r->getDecl()) : nullptr;
        auto it = cursors.find(v);
        if (it == cursors.end())
            reject("unsupported va_list alias");
        return it->second;
    }
    void checkCursor(Id id, bool active) {
        Id zero = result({"", 32}, Op::constant);
        Id ok = result({"", 1}, active ? Op::ne : Op::eq, id, zero);
        Id branch = emit(Op::branch, none, ok);
        f.code[branch].alt = pc();
        f.code[emit(Op::unsupported)].name = "invalid va_list lifetime";
        f.code[branch].next = pc();
    }
    void endCursors(size_t mark) {
        if (cursors.empty())
            return;
        for (auto &[decl, id] : cursors)
            if (std::find(live.begin() + mark, live.end(), id) != live.end())
                checkCursor(id, false);
    }
    Id consume(const VAArgExpr *arg) {
        if (!tail)
            reject("unsupported variadic input");
        Id pos = cursor(arg->getSubExpr());
        auto type = storageType(arg->getType());
        Id value = add(scalar(arg->getType()));
        std::vector<Id> done;
        for (Id k = 0; k < tail->arguments.size(); ++k) {
            if (tail->arguments.at(k).first != type)
                continue;
            Id index = result({"", 32}, Op::constant, none, none, k + 1);
            Id branch = emit(Op::branch, none, result({"", 1}, Op::eq, pos, index));
            emit(Op::copy, value, sourceFunction->getNumParams() + k);
            emit(Op::constant, pos, none, none, k + 2);
            done.push_back(emit(Op::nop));
            f.code[branch].alt = pc();
        }
        f.code[emit(Op::unsupported)].name = "inactive, exhausted or incompatible va_arg";
        for (Id j : done)
            f.code[j].next = pc();
        return value;
    }
    void requireFormat(Id ok) {
        auto branch = emit(Op::branch, none, ok);
        f.code[branch].alt = pc();
        f.code[emit(Op::unsupported)].name = "unsupported vsnprintf input";
        f.code[branch].next = pc();
    }
    Id formatCall(const CallExpr *e, bool viaList) {
        for (auto *arg : e->arguments())
            if (arg->HasSideEffects(ctx))
                reject("effectful vsnprintf argument");
        Id pos = viaList ? cursor(e->getArg(3)) : result({"", 32}, Op::constant, none, none, 1);
        std::vector<Id> args;
        for (unsigned k = 0; k < 3; ++k)
            args.push_back(eval(e->getArg(k)));
        args.push_back(pos);
        // Preserve promoted argument types. A runtime format must never
        // reinterpret an arbitrary scalar as a pointer or vice versa.
        std::string name = "@format:";
        auto appendType = [&](const std::string &type) {
            name += type == "char *" || type == "const char *" ? 's'
                  : type == "double" ? 'd' : type == "int" ? 'i' : type == "unsigned int" ? 'u'
                  : type == "long" ? 'l' : type == "unsigned long" ? 'L'
                  : type == "long long" ? 'q' : type == "unsigned long long" ? 'Q' : '?';
        };
        if (viaList) {
            for (auto &arg : tail->arguments) {
                appendType(arg.first);
                args.push_back(sourceFunction->getNumParams() + args.size() - 4);
            }
        } else {
            for (unsigned k = 3; k < e->getNumArgs(); ++k) {
                appendType(storageType(e->getArg(k)->getType()));
                args.push_back(eval(e->getArg(k)));
            }
        }
        Id value = add(scalar(e->getType()));
        Id call = emit(Op::call, value);
        f.code[call].args = std::move(args);
        f.code[call].name = std::move(name);
        // After vsnprintf only va_end is valid on this cursor.
        if (viaList)
            emit(Op::constant, pos, none, none, UINT32_MAX);
        return value;
    }
    // A side-effect-free sibling may load a field before or after this call
    // only if neither the value nor its lifetime can change in the call.
    bool readOnlyArgument(const Expr *arg) {
        if (!units.partial || ctx.getLangOpts().CPlusPlus)
            return false;
        auto *call = dyn_cast<CallExpr>(arg->IgnoreParenImpCasts());
        if (!call)
            if (auto *m = dyn_cast<MemberExpr>(arg->IgnoreParenImpCasts());
                m && m->isArrow() && !m->getType().isVolatileQualified())
                call = dyn_cast<CallExpr>(m->getBase()->IgnoreParenImpCasts());
        auto *decl = call ? call->getDirectCallee() : nullptr;
        // Builtins and allocator contracts can override linked source.
        if (!decl || decl->getBuiltinID() ||
            (units.allocators && decl->getNameAsString().rfind("_cms", 0) == 0) ||
            call->getCallee()->HasSideEffects(ctx) ||
            !isa<DeclRefExpr>(call->getCallee()->IgnoreParenImpCasts()) ||
            std::any_of(call->arg_begin(), call->arg_end(),
                        [&](const Expr *e) { return e->HasSideEffects(ctx); }))
            return false;
        auto *body = decl->getDefinition();
        if (!body) {
            auto found = units.definitions.find(decl->getQualifiedNameAsString());
            if (found == units.definitions.end() || found->second.size() != 1)
                return false;
            body = found->second.front();
            if (!decl->isExternallyVisible() || !body->isExternallyVisible() ||
                signature(body) != signature(decl))
                return false;
        }
        return !effectProof(units, body, true).empty() &&
               !effectProof(units, body, false).empty();
    }
    // For memcpy(&local, &owner->part, sizeof(local)), preserve the bytes
    // of each numeric array. Independent member copies require a layout
    // with no padding, unions or pointers, and a distinct local destination.
    bool copyArrayRecord(const CallExpr *e, Id dst, const std::vector<Id> &args) {
        auto address = [&](unsigned i) -> const Expr * {
            auto *a = dyn_cast<UnaryOperator>(e->getArg(i)->IgnoreParenImpCasts());
            return a && a->getOpcode() == UO_AddrOf ? a->getSubExpr()->IgnoreParens() : nullptr;
        };
        auto *localRef = dyn_cast_or_null<DeclRefExpr>(address(0));
        auto *part = dyn_cast_or_null<MemberExpr>(address(1));
        if (!localRef || !part || !part->isArrow() || localRef->getType().hasQualifiers() ||
            part->getType().isVolatileQualified() ||
            !ctx.hasSameUnqualifiedType(localRef->getType(), part->getType()) ||
            !e->getArg(2)->isIntegerConstantExpr(ctx))
            return false;
        auto *record = recordOf(localRef->getType());
        auto *sub = dyn_cast<FieldDecl>(part->getMemberDecl());
        if (!record || !sub || !locals.count(localRef->getDecl()))
            return false;
        auto total = ctx.getTypeSize(localRef->getType());
        if (!total || total > 32768 || e->getArg(2)->EvaluateKnownConstInt(ctx).getLimitedValue() != total / 8)
            return false;
        uint64_t offset = 0;
        for (auto *field : record->fields()) {
            auto *a = ctx.getAsConstantArrayType(field->getType());
            if (!a || ctx.getFieldOffset(field) != offset || a->getSize().getLimitedValue(129) > 128 ||
                !a->getElementType()->isIntegerType() || a->getElementType().hasQualifiers())
                return false;
            offset += ctx.getTypeSize(field->getType());
        }
        if (offset != total)
            return false;
        auto root = local(localRef);
        auto owner = storageType(part->getBase()->getType()->getPointeeType());
        for (auto *field : record->fields()) {
            auto key = fieldKey(field);
            auto &members = f.records.at(root);
            if (!members.count(key))
                reject("unknown local member");
            auto id = members.at(key);
            auto layout = f.slots.at(id);
            layout.name = "." + sub->getNameAsString() + "." + field->getNameAsString();
            f.heap_types[owner][fieldKey(sub) + key] = layout;
            auto from = result({"", 64, false, 1, true}, Op::field, args[1]);
            f.code.back().name = key;
            f.code.back().imm = total / 8;
            auto to = reference(id);
            auto n = result({"", 64}, Op::constant, none, none, ctx.getTypeSize(field->getType()) / 8);
            result({"", 64, false, 1, true}, Op::call);
            f.code.back().name = "@memcpy";
            f.code.back().args = {to, from, n};
        }
        emit(Op::copy, dst, args[0]);
        return true;
    }
    // Match the system header expansion of isdigit, including its actual
    // mask. Do not model arbitrary table reads or locale-sensitive classes.
    Id digitMask(const BinaryOperator *expr) {
        if (!units.partial || ctx.getLangOpts().CPlusPlus || expr->getOpcode() != BO_And ||
            !expr->getType()->isSpecificBuiltinType(BuiltinType::Int))
            return none;
        auto *lhs = dyn_cast<ArraySubscriptExpr>(expr->getLHS()->IgnoreParenImpCasts());
        auto *rhs = dyn_cast<DeclRefExpr>(expr->getRHS()->IgnoreParenCasts());
        if (!lhs || !rhs || !isa<EnumConstantDecl>(rhs->getDecl()) ||
            rhs->getDecl()->getName() != "_ISdigit" ||
            !ctx.getSourceManager().isInSystemHeader(rhs->getDecl()->getLocation()) ||
            !ctx.getSourceManager().isInSystemHeader(ctx.getSourceManager().getSpellingLoc(expr->getOperatorLoc())) ||
            !lhs->getIdx()->getType()->isSpecificBuiltinType(BuiltinType::Int) ||
            !lhs->getType()->isSpecificBuiltinType(BuiltinType::UShort))
            return none;
        auto *base = dyn_cast<UnaryOperator>(lhs->getBase()->IgnoreParenImpCasts());
        if (!base || base->getOpcode() != UO_Deref)
            return none;
        auto *call = dyn_cast<CallExpr>(base->getSubExpr()->IgnoreParenImpCasts());
        auto *decl = call ? call->getDirectCallee() : nullptr;
        if (!decl || call->getNumArgs() || decl->getName() != "__ctype_b_loc" ||
            !ctx.getSourceManager().isInSystemHeader(decl->getLocation()) ||
            decl->getDefinition() || units.definitions.count("__ctype_b_loc") ||
            decl->isWeak() || decl->hasAttr<AsmLabelAttr>() || lhs->getIdx()->HasSideEffects(ctx))
            return none;
        auto type = scalar(expr->getType());
        auto ch = eval(lhs->getIdx());
        auto test = [&](Op op, int n) {
            return result({"", 1}, op, ch, result(type, Op::constant, none, none, Word(n)));
        };
        auto valid = result({"", 1}, Op::band, test(Op::ge, -1), test(Op::le, 255));
        auto branch = emit(Op::branch, none, valid);
        f.code[branch].alt = pc();
        f.code[emit(Op::unsupported)].name = "invalid character classification input";
        f.code[branch].next = pc();
        auto digit = result({"", 1}, Op::band, test(Op::ge, '0'), test(Op::le, '9'));
        return result(type, Op::mul, convert(digit, type), eval(expr->getRHS()));
    }
    Id invoke(const CallExpr *e, bool signOnly = false) {
        auto *direct = e->getDirectCallee();
        if (units.partial && units.globalInputs && direct && !direct->getDefinition() &&
            !direct->isWeak() && direct->hasExternalFormalLinkage() &&
            ctx.getSourceManager().isInSystemHeader(direct->getLocation()) &&
            !units.definitions.count(direct->getNameAsString()) &&
            isa<DeclRefExpr>(e->getCallee()->IgnoreParenImpCasts())) {
            if (direct->getNameAsString() == "pthread_mutex_destroy" &&
                !direct->hasAttr<AsmLabelAttr>() && e->getNumArgs() == 1 &&
                !e->getArg(0)->HasSideEffects(ctx) && e->getArg(0)->getType()->isPointerType() &&
                storageType(e->getArg(0)->getType()->getPointeeType()) == "pthread_mutex_t" &&
                e->getType()->isSpecificBuiltinType(BuiltinType::Int)) {
                auto arg = eval(e->getArg(0));
                auto id = result(scalar(e->getType()), Op::call);
                f.code.back().name = "@mutex-destroy";
                f.code.back().args = {arg};
                return id;
            }
            auto literal = [&](unsigned k) {
                auto *s = dyn_cast<clang::StringLiteral>(e->getArg(k)->IgnoreParenImpCasts());
                return s && s->isOrdinary() && s->getLength() <= 128 ? s->getString().str() : std::string{};
            };
            if (direct->getNameAsString() == "getenv" && e->getNumArgs() == 1 &&
                !direct->hasAttr<AsmLabelAttr>() && !e->getArg(0)->HasSideEffects(ctx) &&
                storageType(e->getType()) == "char *") {
                auto key = literal(0);
                if (!key.empty() && key.find_first_not_of(
                        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") == std::string::npos) {
                    auto id = result(scalar(e->getType()), Op::call);
                    f.code.back().name = "@environment:" + key;
                    return id;
                }
            }
            if (direct->getNameAsString() == "sscanf" && e->getNumArgs() == 3 &&
                storageType(e->getArg(2)->getType()) == "unsigned int *" &&
                !e->getArg(0)->HasSideEffects(ctx) && !e->getArg(1)->HasSideEffects(ctx) &&
                !e->getArg(2)->HasSideEffects(ctx)) {
                auto fmt = literal(1);
                // Literal text after the only assignment cannot affect
                // the conversion count, even if matching it fails.
                if (fmt.rfind("%u", 0) == 0 && fmt.find('%', 2) == std::string::npos &&
                    fmt.find(char(0)) == std::string::npos) {
                    auto src = eval(e->getArg(0)), dst = eval(e->getArg(2));
                    auto id = result(scalar(e->getType()), Op::call);
                    f.code.back().name = "@scan-unsigned";
                    f.code.back().args = {src, dst};
                    return id;
                }
            }
        }
        if (units.partial && direct && direct->getBuiltinID() && !direct->getDefinition() &&
            !direct->isWeak() && !direct->hasAttr<AsmLabelAttr>() &&
            (direct->getNameAsString() == "toupper" || direct->getNameAsString() == "tolower") &&
            !units.definitions.count(direct->getNameAsString()) && e->getNumArgs() == 1 &&
            isa<DeclRefExpr>(e->getCallee()->IgnoreParenImpCasts()) &&
            e->getType()->isSpecificBuiltinType(BuiltinType::Int) &&
            e->getArg(0)->getType()->isSpecificBuiltinType(BuiltinType::Int)) {
            // EOF and NUL have no case mapping. Leave other values open.
            auto ch = eval(e->getArg(0));
            auto type = scalar(e->getType());
            auto eof = result(type, Op::constant, none, none, Word(-1));
            auto valid = result({"", 1}, Op::bor, result({"", 1}, Op::eq, ch, eof),
                                result({"", 1}, Op::lnot, ch));
            auto branch = emit(Op::branch, none, valid);
            f.code[branch].alt = pc();
            f.code[emit(Op::unsupported)].name = "unmodeled locale case mapping";
            f.code[branch].next = pc();
            return ch;
        }
        // Keep the compiler's target bit pattern, including a literal NaN
        // payload. Never evaluate a user function or a dynamic payload here.
        if (direct && direct->getBuiltinID() && !direct->getDefinition() &&
            !direct->isWeak() && !direct->hasAttr<AsmLabelAttr>() &&
            e->getType()->isRealFloatingType() &&
            isa<DeclRefExpr>(e->getCallee()->IgnoreParenImpCasts())) {
            auto name = direct->getNameAsString();
            if ((!e->getNumArgs() && (name == "__builtin_inf" || name == "__builtin_inff" ||
                                      name == "__builtin_huge_val" || name == "__builtin_huge_valf")) ||
                (e->getNumArgs() == 1 && (name == "__builtin_nan" || name == "__builtin_nanf") &&
                 isa<clang::StringLiteral>(e->getArg(0)->IgnoreParenImpCasts()))) {
                Expr::EvalResult folded;
                if (e->EvaluateAsRValue(folded, ctx) && !folded.HasSideEffects &&
                    !folded.HasUndefinedBehavior && folded.Val.isFloat()) {
                    auto type = scalar(e->getType());
                    auto bits = folded.Val.getFloat().bitcastToAPInt();
                    if (type.fp && bits.getBitWidth() == type.bits)
                        return result(type, Op::constant, none, none, bits.getZExtValue());
                }
            }
        }
        if (direct && direct->getBuiltinID() && e->getNumArgs()) {
            auto name = direct->getNameAsString();
            if (((tail && name == "vsnprintf" && e->getNumArgs() == 4) ||
                 (units.partial && !ctx.getLangOpts().CPlusPlus && name == "snprintf" &&
                  e->getNumArgs() >= 3 && direct->isVariadic() && direct->getNumParams() == 3)) &&
                !direct->getDefinition() && !units.definitions.count(name) &&
                direct->getDeclContext()->isTranslationUnit() && direct->hasExternalFormalLinkage() &&
                !direct->hasAttr<AsmLabelAttr>() && !direct->isWeak() &&
                isa<DeclRefExpr>(e->getCallee()->IgnoreParenImpCasts()))
                return formatCall(e, name == "vsnprintf");
            if (tail && (name == "__builtin_va_start" || name == "__builtin_va_copy" ||
                         name == "__builtin_va_end")) {
                Id dst = cursor(e->getArg(0));
                checkCursor(dst, name == "__builtin_va_end");
                if (name == "__builtin_va_copy") {
                    Id src = cursor(e->getArg(1));
                    checkCursor(src, true);
                    auto consumed = result({"", 32}, Op::constant, none, none, UINT32_MAX);
                    requireFormat(result({"", 1}, Op::ne, src, consumed));
                    emit(Op::copy, dst, src);
                } else {
                    if (name == "__builtin_va_start" && e->getNumArgs() == 2) {
                        auto *last = dyn_cast<DeclRefExpr>(e->getArg(1)->IgnoreParenImpCasts());
                        if (!last || !sourceFunction->getNumParams())
                            reject("invalid va_start parameter");
                        auto *param = sourceFunction->getParamDecl(sourceFunction->getNumParams() - 1);
                        auto original = param->getOriginalType();
                        if (last->getDecl() != param || param->getStorageClass() == SC_Register ||
                            original->isArrayType() || original->isFunctionType() ||
                            (original->isIntegerType() && ctx.getTypeSize(original) < ctx.getTypeSize(ctx.IntTy)) ||
                            original->isSpecificBuiltinType(BuiltinType::Float))
                            reject("invalid va_start parameter");
                    }
                    emit(Op::constant, dst, none, none, name == "__builtin_va_start");
                }
                return none;
            }
        }
        if (isa<CXXMemberCallExpr>(e) || isa<CXXOperatorCallExpr>(e) ||
            e->getCallee()->HasSideEffects(ctx) || e->isLValue() || e->isXValue())
            reject("unsupported call expression");
        if (direct) {
            auto *ref = dyn_cast<DeclRefExpr>(e->getCallee()->IgnoreParenImpCasts());
            if (!ref || ref->getDecl() != direct)
                reject("unsupported callee conversion");
        }
        std::vector<Id> args;
        std::string model;
        if (units.allocators && !direct) {
            auto *r = dyn_cast<DeclRefExpr>(e->getCallee()->IgnoreParenImpCasts());
            auto *v = r ? dyn_cast<VarDecl>(r->getDecl()) : nullptr;
            if (v && v->hasExternalStorage() && v->getDeclContext()->isTranslationUnit()) {
                auto name = v->getNameAsString();
                if (name == "xmlMalloc" || name == "xmlMallocAtomic")
                    model = "@malloc";
                if (name == "xmlRealloc")
                    model = "@realloc";
                if (name == "xmlFree")
                    model = "@free";
            }
        }
        Id target = direct || !model.empty() ? none : eval(e->getCallee());
        auto independentArgument = [&](const Expr *other) {
            if (stable(other))
                return true;
            if (!units.partial || ctx.getLangOpts().CPlusPlus || other->HasSideEffects(ctx))
                return false;
            if (other->isNullPointerConstant(ctx, Expr::NPC_NeverValueDependent))
                return true;
            // Taking the address of an automatic variable does not
            // inspect its value, even if the nested call changes it.
            auto *addr = dyn_cast<UnaryOperator>(other->IgnoreParenImpCasts());
            if (!addr || addr->getOpcode() != UO_AddrOf)
                return false;
            auto *ref = dyn_cast<DeclRefExpr>(addr->getSubExpr()->IgnoreParens());
            auto *var = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
            return var && var->hasLocalStorage();
        };
        for (auto *arg : e->arguments()) {
            // In C the callee expression and even a single argument
            // may be evaluated in either order. The argument can replace
            // a callback in its slot before the indirect call consumes it.
            if ((!direct || e->getNumArgs() > 1) && arg->HasSideEffects(ctx) &&
                !(direct && (isa<CallExpr>(arg->IgnoreParenImpCasts()) ||
                             (units.partial && !ctx.getLangOpts().CPlusPlus &&
                              isa<MemberExpr>(arg->IgnoreParenImpCasts()))) &&
                  std::all_of(e->arg_begin(), e->arg_end(),
                              [&](const Expr *other) { return other == arg || independentArgument(other); })) &&
                !(direct && readOnlyArgument(arg) &&
                  std::all_of(e->arg_begin(), e->arg_end(), [&](const Expr *other) {
                      return other == arg || !other->HasSideEffects(ctx) || readOnlyArgument(other);
                  })))
                reject("unspecified argument order");
            args.push_back(eval(arg));
        }
        Id dst = e->getType()->isVoidType() ? none : add(scalar(e->getType()));
        if (units.partial && !ctx.getLangOpts().CPlusPlus && direct && direct->getBuiltinID() &&
            direct->getNameAsString() == "memcpy" && !direct->getDefinition() &&
            direct->getDeclContext()->isTranslationUnit() && args.size() == 3 &&
            copyArrayRecord(e, dst, args))
            return dst;
        if (direct && direct->getBuiltinID() && args.size() == 1 && dst != none) {
            auto type = f.slots.at(dst);
            type.name.clear();
            if (!type.sign && !type.fp && !type.pointer &&
                (type.bits == 16 || type.bits == 32 || type.bits == 64) &&
                direct->getNameAsString() == "__builtin_bswap" + std::to_string(type.bits)) {
                auto literal = [&](Word n) { return result(type, Op::constant, none, none, n); };
                Id out = literal(0), byteMask = literal(255);
                for (unsigned lane = 0; lane < type.bits / 8; ++lane) {
                    Id shift = literal(xair_reverse_byte_shift(type.bits, lane));
                    Id byte = result(type, Op::shr, args[0], shift);
                    byte = result(type, Op::band, byte, byteMask);
                    byte = result(type, Op::shl, byte, literal(lane * 8));
                    out = result(type, Op::bor, out, byte);
                }
                emit(Op::copy, dst, out);
                return dst;
            }
        }
        if (direct && units.observers.count(direct->getQualifiedNameAsString())) {
            if (dst != none || direct->isNoReturn() || direct->getDefinition() ||
                units.definitions.count(direct->getQualifiedNameAsString()) ||
                !direct->hasExternalFormalLinkage() || direct->hasAttr<ReturnsTwiceAttr>())
                reject("observer requires unresolved returning void declaration");
            auto &op = f.code.at(emit(Op::call));
            op.name = "@observer:" + direct->getQualifiedNameAsString();
            op.args = std::move(args);
            return none;
        }
        // Expand short fixed-size byte operations for the solver. Loading
        // every source byte before the first store preserves memmove overlap.
        if (direct && direct->getBuiltinID() && !direct->getDefinition() &&
            direct->getDeclContext()->isTranslationUnit() && args.size() == 3 &&
            (direct->getNameAsString() == "memmove" || direct->getNameAsString() == "memset" ||
             direct->getNameAsString() == "__builtin_memset")) {
            bool fill = direct->getNameAsString() != "memmove";
            Expr::EvalResult length;
            if (!e->getArg(2)->HasSideEffects(ctx) && e->getArg(2)->EvaluateAsInt(length, ctx)) {
                auto dest = e->getArg(0)->IgnoreParenImpCasts()->getType();
                if (fill && dest->isPointerType()) {
                    auto type = dest->getPointeeType();
                    if (!type.isConstQualified() && recordOf(type) &&
                        length.Val.getInt().getLimitedValue() ==
                            uint64_t(ctx.getTypeSizeInChars(type).getQuantity())) {
                        auto &op = f.code.at(emit(Op::call, dst));
                        op.name = "@record-fill:" + storageType(type);
                        op.args = std::move(args);
                        return dst;
                    }
                }
                auto n = length.Val.getInt().getLimitedValue(65);
                if (n && n <= 64) {
                    auto ptrAt = [&](Id base, unsigned j) {
                        return result({"", 64, false, 1, true}, Op::offset, base,
                                      result({"", 32}, Op::constant, none, none, j), 1);
                    };
                    Slot byte{"", 8};
                    std::vector<Id> data;
                    if (fill)
                        data.assign(n, convert(args[1], byte));
                    else
                        for (unsigned j = 0; j < n; ++j)
                            data.push_back(result(byte, Op::load, ptrAt(args[1], j)));
                    for (unsigned j = 0; j < n; ++j)
                        emit(Op::store, none, ptrAt(args[0], j), data[j]);
                    emit(Op::copy, dst, args[0]);
                    return dst;
                }
            }
        }
        if (direct &&
            (!direct->getDefinition() ||
             (units.allocatorContracts && direct->hasExternalFormalLinkage() &&
              direct->getNameAsString().rfind("_cms", 0) == 0)) &&
            direct->getDeclContext()->isTranslationUnit()) {
            auto name = direct->getNameAsString();
            if (direct->getBuiltinID() &&
                (name == "floor" || name == "floorf" || name == "ceil" || name == "ceilf" ||
                 name == "fabs" || name == "fabsf" || name == "__builtin_isnan" ||
                 name == "__builtin_isinf_sign") &&
                args.size() == 1 && f.slots.at(args[0]).fp)
                model = "@fp:" + name;
            if (direct->getBuiltinID() &&
                (name == "malloc" || name == "free" || name == "realloc" || name == "calloc" ||
                 (signOnly && (name == "memcmp" || name == "strcmp" || name == "strncmp")) ||
                 name == "strcpy" || name == "memchr" || name == "strchr" ||
                 name == "strrchr" || name == "strcat" || name == "strncpy"))
                model = "@" + name;
            if (units.allocators && (!units.definitions.count(name) || units.allocatorContracts) &&
                (name == "_cmsMalloc" || name == "_cmsMallocZero" || name == "_cmsFree" ||
                 name == "_cmsRealloc" || name == "_cmsDupMem" || name == "_cmsCalloc")) {
                if (args.empty() || !f.slots.at(args[0]).pointer ||
                    !direct->hasExternalFormalLinkage() || direct->isVariadic() ||
                    direct->getNumParams() != args.size())
                    reject("invalid allocator context");
                args.erase(args.begin());
                model = name == "_cmsFree"         ? "@free"
                        : name == "_cmsRealloc"    ? "@realloc"
                        : name == "_cmsMallocZero" ? "@zero"
                        : name == "_cmsDupMem"     ? "@dup"
                        : name == "_cmsCalloc"     ? "@calloc"
                                                   : "@malloc";
            }
        }
        Units::Tail actualTail;
        const bool prefix = direct && direct->isVariadic() && units.partial &&
            !ctx.getLangOpts().CPlusPlus && model.empty() &&
            (direct->getDefinition() || units.definitions.count(direct->getQualifiedNameAsString()));
        if (prefix) {
            if (args.size() < direct->getNumParams())
                reject("missing named variadic argument");
            for (size_t k = direct->getNumParams(); k < args.size(); ++k) {
                auto type = e->getArg(k)->getType();
                actualTail.arguments.emplace_back(storageType(type), scalar(type));
            }
        }
        Id i = emit(direct || !model.empty() ? Op::call : Op::indirect, dst, target);
        if (!direct && model.empty()) {
            f.code[i].name = scalar(e->getCallee()->getType()).type;
            if (f.code[i].name.rfind("@callback-zero:", 0) == 0)
                f.code[i].imm = outputArgument(e->getCallee()->getType());
        }
        f.code[i].args = std::move(args);
        if (!model.empty()) {
            auto &actual = f.code[i].args;
            bool freeing = model == "@free", resizing = model == "@realloc", dup = model == "@dup";
            if (freeing || resizing || dup || model == "@malloc" || model == "@zero" ||
                model == "@calloc") {
                if (actual.size() != size_t(resizing || dup || model == "@calloc" ? 2 : 1) ||
                    (freeing ? !e->getType()->isVoidType() : !e->getType()->isPointerType()))
                    reject("allocator signature");
                for (size_t k = 0; k < actual.size(); ++k) {
                    auto &arg = f.slots.at(actual[k]);
                    if (arg.fp || arg.pointer != (k == 0 && (freeing || resizing || dup)) ||
                        (!arg.pointer && (arg.sign || (arg.bits != 32 && arg.bits != 64))))
                        reject("allocator argument type");
                }
            }
            f.code[i].name = model;
            return dst;
        }
        if (direct) {
            auto name = direct->getNameAsString();
            if (direct->getBuiltinID() && !direct->getDefinition() &&
                direct->getDeclContext()->isTranslationUnit() &&
                (transferContract("@" + name) || name == "strlen")) {
                if (e->getNumArgs() != (name == "strlen" ? 1 : 3) ||
                    !e->getArg(0)->getType()->isPointerType())
                    reject("invalid memory builtin");
                f.code[i].name = "@" + name;
            } else
                f.code[i].name = units.request(direct, prefix ? &actualTail : nullptr);
        }
        return dst;
    }
    // A non-const local dispatch table retains its initial contents if
    // this subscript read is its only use and its address cannot escape.
    Id dispatchRead(const ArraySubscriptExpr *cell) {
        auto *row = dyn_cast<ArraySubscriptExpr>(cell->getBase()->IgnoreParenImpCasts());
        auto *ref = row ? dyn_cast<DeclRefExpr>(row->getBase()->IgnoreParenImpCasts()) : nullptr;
        auto *v = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
        if (!v || !sourceFunction || !v->isStaticLocal() || v->hasAttrs() ||
            v->getTLSKind() != VarDecl::TLS_None || !v->hasInit() ||
            !v->hasConstantInitialization() || cell->HasSideEffects(ctx))
            return none;
        auto *outer = ctx.getAsConstantArrayType(v->getType());
        auto *inner = outer ? ctx.getAsConstantArrayType(outer->getElementType()) : nullptr;
        if (!inner || !inner->getElementType()->isFunctionPointerType() ||
            inner->getElementType().isVolatileQualified() ||
            !ctx.hasSameType(inner->getElementType(), cell->getType()))
            return none;
        auto rows = outer->getSize().getLimitedValue(257);
        auto cols = inner->getSize().getLimitedValue(257);
        auto *list = dyn_cast<InitListExpr>(v->getInit());
        if (!list || !rows || !cols || rows * cols > 256 || list->getNumInits() != rows)
            return none;
        std::vector<const Stmt *> todo{sourceFunction->getBody()};
        unsigned work = 0, uses = 0;
        while (!todo.empty()) {
            auto *s = todo.back();
            todo.pop_back();
            if (++work > 100000 || isa<AsmStmt, BlockExpr>(s))
                return none;
            if (auto *r = dyn_cast<DeclRefExpr>(s); r && r->getDecl() == v)
                ++uses;
            for (auto *child : s->children())
                if (child)
                    todo.push_back(child);
        }
        if (uses != 1)
            return none;
        auto x = convert(eval(row->getIdx()), {"", 64});
        auto y = convert(eval(cell->getIdx()), {"", 64});
        auto dst = add(scalar(cell->getType()));
        auto test = [&](Id value, Word index) {
            auto expected = result({"", 64}, Op::constant, none, none, index);
            return emit(Op::branch, none, result({"", 1}, Op::eq, value, expected));
        };
        std::vector<Id> exits;
        for (unsigned i = 0; i < rows; ++i) {
            auto *entries = dyn_cast<InitListExpr>(list->getInit(i));
            if (!entries || entries->getNumInits() != cols)
                reject("unsupported dispatch initializer");
            auto rowTest = test(x, i);
            for (unsigned j = 0; j < cols; ++j) {
                auto *entry = entries->getInit(j)->IgnoreParenImpCasts();
                if (auto *addr = dyn_cast<UnaryOperator>(entry); addr && addr->getOpcode() == UO_AddrOf)
                    entry = addr->getSubExpr()->IgnoreParens();
                auto *fn = dyn_cast<DeclRefExpr>(entry);
                auto *fd = fn ? dyn_cast<FunctionDecl>(fn->getDecl()) : nullptr;
                if (!fd || !ctx.hasSameType(fd->getType(), cell->getType()->getPointeeType()))
                    reject("unsupported dispatch function");
                auto colTest = test(y, j);
                f.code[emit(Op::function, dst)].name = units.request(fd);
                exits.push_back(emit(Op::nop));
                f.code[colTest].alt = pc();
            }
            f.code[emit(Op::unsupported)].name = "dispatch column outside array";
            f.code[rowTest].alt = pc();
        }
        f.code[emit(Op::unsupported)].name = "dispatch row outside array";
        for (auto id : exits)
            f.code[id].next = pc();
        return dst;
    }
    Id overlayRead(const ArraySubscriptExpr *sub) {
        auto *field = dyn_cast<MemberExpr>(sub->getBase()->IgnoreParenImpCasts());
        if (!field || field->isArrow())
            return none;
        auto *ref = dyn_cast<DeclRefExpr>(field->getBase()->IgnoreParens());
        if (!ref || !overlays.count(ref->getDecl()))
            return none;
        auto *array = ctx.getAsConstantArrayType(field->getType());
        if (!array || !sub->getIdx()->isIntegerConstantExpr(ctx))
            reject("unsupported union subscript");
        auto index = sub->getIdx()->EvaluateKnownConstInt(ctx);
        if (index.isNegative() || index.getLimitedValue() >= array->getSize().getZExtValue())
            reject("invalid union subscript");
        // Assemble bytes in the little-endian order required by this importer.
        auto base = reference(overlays.at(ref->getDecl()));
        auto elem = scalar(sub->getType());
        Slot word{"", 64};
        auto literal = [&](Word n) { return result(word, Op::constant, none, none, n); };
        Id out = literal(0);
        for (unsigned lane = 0; lane < elem.bits / 8; ++lane) {
            auto offset = index.getZExtValue() * (elem.bits / 8) + lane;
            auto ptr = result({"", 64, false, 1, true}, Op::offset, base, literal(offset), 1);
            auto byte = convert(result({"", 8}, Op::load, ptr), word);
            out = result(word, Op::bor, out, result(word, Op::shl, byte, literal(lane * 8)));
        }
        return convert(out, elem);
    }
    Id castValue(const CastExpr *c, bool effects, bool readView = false) {
        const Expr *e = c->getSubExpr();
        if (c->getType()->isVariablyModifiedType())
            reject("evaluated cast bound");
        bool restrictedView = false;
        if (c->getType()->isPointerType() && e->getType()->isPointerType() &&
            !c->getType()->getPointeeType().isAtLeastAsQualifiedAs(e->getType()->getPointeeType(),
                                                                   ctx) &&
            !(readView && e->getType()->getPointeeType().isConstQualified() &&
              !e->getType()->getPointeeType().isVolatileQualified())) {
            auto src = e->getType()->getPointeeType();
            auto dst = c->getType()->getPointeeType();
            bool compatible = c->getCastKind() == CK_NoOp && ctx.hasSameUnqualifiedType(src, dst);
            bool byteView = src->isCharType() && dst->isCharType();
            if (!units.partial || !(compatible || (c->getCastKind() == CK_BitCast &&
                                                     (src->isVoidType() || byteView))) ||
                !src.isConstQualified() || src.isVolatileQualified() || src.hasAddressSpace() ||
                !dst->isObjectType() || dst->isPointerType() || dst->isArrayType())
                reject("discarded pointer qualifier");
            restrictedView = true;
        }
        switch (c->getCastKind()) {
        case CK_BitCast: {
            if (!c->getType()->isPointerType() || !e->getType()->isPointerType())
                reject("non-pointer bitcast");
            QualType target = c->getType()->getPointeeType(), source = e->getType()->getPointeeType();
            if (units.partial && source->isVoidType() && target->isVoidType() &&
                target.isAtLeastAsQualifiedAs(source, ctx)) {
                scalar(e->getType());
                scalar(c->getType());
                return eval(e, effects);
            }
            if (restrictedView && source->isCharType() && target->isCharType()) {
                Id id = result(scalar(c->getType()), Op::view, eval(e, effects));
                f.code.back().imm = 1;
                f.code.back().name = storageType(target);
                return id;
            }
            // C headers commonly spell NULL as ((void *)0). It carries no
            // object type. Keep non-null void* conversions conservative.
            if (source->isVoidType() && !e->HasSideEffects(ctx) &&
                e->isNullPointerConstant(ctx, Expr::NPC_NeverValueDependent))
                return result(scalar(c->getType()), Op::constant);
            if (target->isVoidType() && source->isObjectType()) {
                scalar(c->getType());
                scalar(e->getType());
                return eval(e, effects);
            }
            if (units.partial && !ctx.getLangOpts().CPlusPlus && source->isVoidType() &&
                target->isPointerType() && !target->isFunctionPointerType()) {
                // Preserve null and freshly allocated pointer-table addresses.
                // Op::view still checks the storage type on recovery. Never
                // reinterpret arbitrary bytes as a populated pointer table.
                scalar(e->getType());
                scalar(target);
                auto id = result(scalar(c->getType()), Op::view, eval(e, effects));
                f.code.back().name = storageType(target);
                return id;
            }
            if ((source->isVoidType() ||
                 (units.partial && source->isCharType() && !target->isCharType())) &&
                target->isObjectType() && !target->isPointerType() && !target->isArrayType()) {
                scalar(e->getType());
                auto id = result(scalar(c->getType()), Op::view, eval(e, effects));
                f.code.back().imm = restrictedView;
                f.code.back().name = storageType(target);
                if (units.partial && (target->isIntegerType() || target->isEnumeralType() ||
                                      target->isRealFloatingType())) {
                    auto cell = scalar(target);
                    f.heap_types[storageType(target)][""] = cell;
                }
                return id;
            }
            if (!source->isEnumeralType() && !target->isEnumeralType() && !source->isBooleanType() &&
                !target->isBooleanType() && !source->isBitIntType() && !target->isBitIntType() &&
                ((source->isSignedIntegerType() && target->isUnsignedIntegerType() &&
                  ctx.hasSameUnqualifiedType(ctx.getCorrespondingUnsignedType(source), target)) ||
                 (target->isSignedIntegerType() && source->isUnsignedIntegerType() &&
                  ctx.hasSameUnqualifiedType(ctx.getCorrespondingUnsignedType(target), source))))
                return eval(e, effects);
            // Object-to-character conversions also occur in address
            // comparisons against a pointer member. Keep its original
            // storage identity. Byte access to pointer tokens remains
            // unsupported in both replay and memory specialization.
            if (units.partial && target->isCharType() &&
                (source->isRecordType() || (!ctx.getLangOpts().CPlusPlus &&
                 (source->isPointerType() || source->isRealFloatingType())))) {
                scalar(e->getType());
                scalar(c->getType());
                return eval(e, effects);
            }
            if (units.partial && target->isRecordType() && source->isRecordType()) {
                // An unrelated record view is only valid here for a null
                // pointer. Never infer layout compatibility from its size.
                Id value = eval(e, effects);
                Id test = emit(Op::branch, none, value);
                f.code[emit(Op::unsupported)].name = "incompatible record pointer view";
                f.code[test].alt = pc();
                return result(scalar(c->getType()), Op::constant);
            }
            if (!target->isCharType() || !source->isIntegerType() || source->isBooleanType())
                reject("unsupported pointer view");
            scalar(source);
            scalar(c->getType());
            return eval(e, effects);
        }
        case CK_PointerToIntegral: {
            if (!units.partial || ctx.getLangOpts().CPlusPlus ||
                !e->getType()->isVoidPointerType() || ctx.getTypeSize(c->getType()) != 64)
                reject("unsupported pointer integer conversion");
            Id src = eval(e, effects);
            Id id = result(scalar(c->getType()), Op::call);
            f.code.back().name = "@pointer-tag";
            f.code.back().args = {src};
            return id;
        }
        case CK_ToVoid:
            discard(e, effects);
            return none;
        case CK_NoOp:
            if (c->getType()->isPointerType() &&
                !ctx.hasSameUnqualifiedType(c->getType()->getPointeeType(),
                                            e->getType()->getPointeeType()))
                reject("pointer reinterpretation");
            if (restrictedView) {
                auto id = result(scalar(c->getType()), Op::view, eval(e, effects));
                f.code.back().imm = 1;
                f.code.back().name = storageType(c->getType()->getPointeeType());
                return id;
            }
            return convert(eval(e, effects), scalar(c->getType()));
        case CK_LValueToRValue:
            // Clang marks move-eligible integer locals as xvalues on throw.
            // This conversion preserves both the storage and its qualifiers.
            if (auto *move = dyn_cast<ImplicitCastExpr>(e);
                move && move->isXValue() && move->getCastKind() == CK_NoOp &&
                move->getType()->isIntegerType() &&
                ctx.hasSameType(move->getType(), move->getSubExpr()->getType()))
                return read(locate(move->getSubExpr()), e->getType());
            if (!overlays.empty())
                if (auto *sub = dyn_cast<ArraySubscriptExpr>(e->IgnoreParens()))
                    if (auto id = overlayRead(sub); id != none)
                        return id;
            if (e->getType()->isFunctionPointerType()) {
                if (units.partial && !ctx.getLangOpts().CPlusPlus)
                    if (auto *sub = dyn_cast<ArraySubscriptExpr>(e->IgnoreParens()))
                        if (auto id = dispatchRead(sub); id != none)
                            return id;
                auto *ref = dyn_cast<DeclRefExpr>(e->IgnoreParens());
                auto *v = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
                if (v && v->hasExternalStorage() && v->getDeclContext()->isTranslationUnit() &&
                    !v->getType().isVolatileQualified() && !v->getDefinition() && !v->isWeak()) {
                    auto it = units.callbacks.find(v->getNameAsString());
                    if (it != units.callbacks.end()) {
                        auto *target = units.unique(it->second);
                        if (&target->getASTContext() != &ctx ||
                            !ctx.hasSameType(e->getType()->getPointeeType(), target->getType()))
                            reject("incompatible callback binding");
                        Id dst = add(scalar(c->getType()));
                        f.code[emit(Op::function, dst)].name = units.request(target);
                        return dst;
                    }
                }
            }
            // This cast is consumed immediately by the read. It cannot be
            // stored or used to make the source writable.
            if (units.partial)
                if (auto *u = dyn_cast<UnaryOperator>(e->IgnoreParens());
                    u && u->getOpcode() == UO_Deref)
                    if (auto *view = dyn_cast<CastExpr>(u->getSubExpr()->IgnoreParens());
                        view && view->getCastKind() == CK_BitCast &&
                        view->getSubExpr()->getType()->isPointerType() &&
                        view->getSubExpr()->getType()->getPointeeType().isConstQualified())
                        return result(scalar(e->getType()), Op::load, castValue(view, false, true));
            if (units.partial && effects && isa<UnaryOperator>(e->IgnoreParens()) && readCursor(e, true)) {
                auto *load = cast<UnaryOperator>(e->IgnoreParens());
                return result(scalar(e->getType()), Op::load, eval(load->getSubExpr(), true));
            }
            return read(locate(e), e->getType());
        case CK_IntegralCast:
        case CK_FloatingCast:
        case CK_FloatingToIntegral:
        case CK_IntegralToFloating:
        case CK_FloatingToBoolean:
        case CK_IntegralToBoolean:
            return convert(eval(e, effects), scalar(c->getType()));
        case CK_ArrayToPointerDecay:
            if (auto *row = dyn_cast<ArraySubscriptExpr>(e->IgnoreParens())) {
                auto *base = dyn_cast<DeclRefExpr>(row->getBase()->IgnoreParenImpCasts());
                if (base && matrices.count(base->getDecl())) {
                    const auto &cells = matrices.at(base->getDecl());
                    auto index = eval(row->getIdx(), effects);
                    Slot type = scalar(row->getIdx()->getType());
                    if (type.bits < 8)
                        reject("unsupported matrix index");
                    Id dst = add(scalar(c->getType()));
                    std::vector<Id> done;
                    for (Id i = 0; i < cells.size(); ++i) {
                        auto n = result(type, Op::constant, none, none, i);
                        auto test = emit(Op::branch, none, result({"", 1}, Op::eq, index, n));
                        emit(Op::address, dst, cells[i]);
                        done.push_back(emit(Op::nop));
                        f.code[test].alt = pc();
                    }
                    f.code[emit(Op::unsupported)].name = "matrix row outside array";
                    for (Id j : done)
                        f.code[j].next = pc();
                    return dst;
                }
            }
            if (isa<MemberExpr>(e->IgnoreParens())) {
                Place p = locate(e);
                return p.ptr == none ? reference(p.object) : p.ptr;
            }
            if (auto *ref = dyn_cast<DeclRefExpr>(e->IgnoreParens());
                ref && locals.count(ref->getDecl()))
                return reference(local(ref));
            return dataAddress(e->IgnoreParens(), c->getType());
        case CK_FunctionToPointerDecay:
            return eval(e);
        case CK_NullToPointer:
            if (e->HasSideEffects(ctx))
                reject("effectful null");
            return result(scalar(c->getType()), Op::constant);
        case CK_PointerToBoolean:
            return result(scalar(c->getType()), Op::lnot, result({"", 1}, Op::lnot, eval(e)));
        default:
            reject("unsupported cast " + std::string(c->getCastKindName()));
        }
    }
    // A direct call receiving only integer inputs has no route back to a
    // caller local in this subset. Mutable globals invalidate this shortcut.
    bool isolated(const Expr *e) const {
        if (!e->HasSideEffects(ctx))
            return true;
        if (units.globals || units.globalInputs || !units.states.empty())
            return false;
        auto *call = dyn_cast<CallExpr>(e->IgnoreParenImpCasts());
        if (!call || !call->getDirectCallee())
            return false;
        for (auto *a : call->arguments())
            if (!a->getType()->isIntegerType() || a->HasSideEffects(ctx))
                return false;
        return true;
    }
    void copyRecord(Id root, QualType target, const Expr *value) {
        // C struct snapshots into a local. Capture every scalar before the
        // first store so that exact self-aliasing is also well defined.
        auto *src = dyn_cast<UnaryOperator>(value->IgnoreParenImpCasts());
        auto *record = recordOf(target);
        if (!record || !src || src->getOpcode() != UO_Deref ||
            target.isVolatileQualified() || src->getType().isVolatileQualified() ||
            !ctx.hasSameUnqualifiedType(target, src->getType()))
            reject("unsupported record assignment");
        if (!f.records.count(root))
            reject("unsupported record assignment target");
        auto base = eval(src->getSubExpr());
        auto size = stride(src->getType());
        std::vector<std::pair<Id, Id>> values;
        for (auto *field : record->fields()) {
            auto key = fieldKey(field);
            auto member = scalar(field->getType());
            member.name = "." + field->getNameAsString();
            f.heap_types[storageType(src->getType())][key] = member;
            auto address = result({"", 64, false, 1, true}, Op::field, base);
            f.code.back().name = key;
            f.code.back().imm = size;
            if (!f.records.at(root).count(key))
                reject("missing record assignment member");
            member.name.clear();
            values.emplace_back(f.records.at(root).at(key), result(member, Op::load, address));
        }
        for (auto [id, value] : values)
            assign({id, none}, value);
    }
    void discard(const Expr *e, bool effects = true) {
        auto *copy = dyn_cast<BinaryOperator>(e->IgnoreParens());
        if (units.partial && effects && !ctx.getLangOpts().CPlusPlus && copy &&
            copy->getOpcode() == BO_Assign && copy->getType()->isRecordType()) {
            auto *dst = dyn_cast<DeclRefExpr>(copy->getLHS()->IgnoreParens());
            if (!dst)
                reject("unsupported record assignment");
            copyRecord(local(dst), dst->getType(), copy->getRHS());
            return;
        }
        Id value = eval(e, effects);
        // Even a discarded conversion to an rvalue may read an undefined
        // scalar. Explicitly keep that read if no consumer will do it.
        if (value != none && !e->isGLValue() && !e->getType()->isFunctionType() && objects.count(value))
            result(scalar(e->getType()), Op::copy, value);
    }
    Id eval(const Expr *e, bool effects = false) {
        Depth limit(depth);
        e = e->IgnoreParens();
        if (auto *arg = dyn_cast<VAArgExpr>(e))
            return consume(arg);
        if (auto *arg = dyn_cast<CXXDefaultArgExpr>(e))
            return eval(arg->getExpr(), effects);
        if (isa<CXXScalarValueInitExpr, ImplicitValueInitExpr>(e))
            return result(scalar(e->getType()), Op::constant);
        if (auto *list = dyn_cast<InitListExpr>(e); list && e->getType()->isScalarType()) {
            if (!list->getNumInits())
                return result(scalar(e->getType()), Op::constant);
            if (list->getNumInits() == 1)
                return convert(eval(list->getInit(0), effects), scalar(e->getType()));
        }
        if (auto *c = dyn_cast<CastExpr>(e))
            return castValue(c, effects);
        if (auto *literal = dyn_cast<FloatingLiteral>(e))
            return result(scalar(e->getType()), Op::constant, none, none,
                          literal->getValue().bitcastToAPInt().getZExtValue());
        if (auto *r = dyn_cast<DeclRefExpr>(e)) {
            if (auto *ec = dyn_cast<EnumConstantDecl>(r->getDecl())) {
                auto s = scalar(e->getType());
                return result(s, Op::constant, none, none,
                              ec->getInitVal().extOrTrunc(s.bits).getZExtValue());
            }
            if (auto *fd = dyn_cast<FunctionDecl>(r->getDecl())) {
                Id dst = add(scalar(ctx.getPointerType(fd->getType())));
                f.code[emit(Op::function, dst)].name = units.request(fd);
                return dst;
            }
            return local(r);
        }
        if (auto *call = dyn_cast<CallExpr>(e))
            return invoke(call);
        if (auto *c = dyn_cast<ConditionalOperator>(e)) {
            if (c->isGLValue())
                reject("conditional lvalue");
            Id cond = eval(c->getCond(), true);
            if (c->getType()->isVoidType()) {
                auto branch = emit(Op::branch, none, cond);
                statement(c->getTrueExpr());
                auto jump = emit(Op::nop);
                f.code[branch].alt = pc();
                statement(c->getFalseExpr());
                f.code[jump].next = pc();
                return none;
            }
            Id dst = add(scalar(c->getType()));
            Id branch = emit(Op::branch, none, cond);
            auto arm = [&](const Expr *value) {
                Id start = pc();
                try {
                    emit(Op::copy, dst, eval(value, effects));
                } catch (const std::runtime_error &error) {
                    if (!units.partial)
                        throw;
                    f.code.resize(start);
                    f.code[emit(Op::unsupported)].name = error.what();
                }
            };
            arm(c->getTrueExpr());
            Id jump = emit(Op::nop);
            f.code[branch].alt = pc();
            arm(c->getFalseExpr());
            f.code[jump].next = pc();
            return dst;
        }
        if (auto *u = dyn_cast<UnaryOperator>(e)) {
            if (u->isIncrementDecrementOp()) {
                if (!effects)
                    reject("nested increment");
                return adjust(u);
            }
            auto *arg = u->getSubExpr();
            if (u->getOpcode() == UO_AddrOf) {
                if (isa<MemberExpr>(arg->IgnoreParens()) && arg->getType()->isRecordType() &&
                    (!units.partial || !recordOf(arg->getType())))
                    reject("escaping nested aggregate");
                if (arg->getType()->isFunctionType())
                    return eval(arg);
                Place p = locate(arg);
                return p.ptr == none ? reference(p.object) : p.ptr;
            }
            if (u->getOpcode() == UO_Deref) {
                if (e->getType()->isFunctionType())
                    return eval(arg);
                return read(locate(u), u->getType());
            }
            if (u->getOpcode() == UO_Plus)
                return eval(arg);
            Op op;
            switch (u->getOpcode()) {
            case UO_LNot:
                op = Op::lnot;
                break;
            case UO_Minus:
                op = Op::neg;
                break;
            case UO_Not:
                op = Op::bnot;
                break;
            default:
                reject("unsupported unary operation");
            }
            return result(scalar(e->getType()), op, eval(arg));
        }
        if (auto *b = dyn_cast<BinaryOperator>(e)) {
            auto *lhs = b->getLHS(), *rhs = b->getRHS();
            if (auto value = digitMask(b); value != none)
                return value;
            if (b->isAssignmentOp()) {
                if (!effects)
                    reject("nested assignment");
                return mutate(b);
            }
            if (b->getOpcode() == BO_Comma) {
                discard(lhs);
                return eval(rhs, effects);
            }
            Slot s = scalar(e->getType());
            if (b->isLogicalOp()) {
                Id a = eval(lhs, true);
                Id dst = add(s);
                Id branch = emit(Op::branch, none, a);
                bool isOr = b->getOpcode() == BO_LOr;
                if (isOr)
                    f.code[branch].next = pc();
                else
                    f.code[branch].alt = pc();
                emit(Op::constant, dst, none, none, isOr ? 1 : 0);
                Id jump = emit(Op::nop);
                if (isOr)
                    f.code[branch].alt = pc();
                else
                    f.code[branch].next = pc();
                Id right = pc();
                try {
                    Id neg = result({"", 1}, Op::lnot, eval(rhs, true));
                    emit(Op::lnot, dst, neg);
                } catch (const std::runtime_error &error) {
                    if (!units.partial)
                        throw;
                    f.code.resize(right);
                    f.code[emit(Op::unsupported)].name = error.what();
                }
                f.code[jump].next = pc();
                return dst;
            }
            // Calls can mutate a referenced sibling subexpression.
            auto constant = [&](const Expr *arg) {
                return arg->isIntegerConstantExpr(ctx) ||
                       (!arg->HasSideEffects(ctx) && arg->getType()->isPointerType() &&
                        arg->IgnoreParenImpCasts()->isNullPointerConstant(
                            ctx, Expr::NPC_NeverValueDependent)) ||
                       isa<FloatingLiteral>(arg->IgnoreParenImpCasts());
            };
            auto independent = [&](const Expr *a, const Expr *b) {
                return isolated(a) || constant(b) ||
                       (callEffects(a) && stableArithmetic(b));
            };
            // Comparing bytes reached through two independent cursors is
            // well-defined even when the pointers address the same byte.
            auto *left = readCursor(lhs, false);
            auto *right = readCursor(rhs, false);
            bool cursors = units.partial && b->isComparisonOp() && left && right && left != right;
            auto advances = [&](const Expr *a, const Expr *bound) {
                auto *inc = dyn_cast<UnaryOperator>(a->IgnoreParenImpCasts());
                if (!inc || !inc->isIncrementDecrementOp() || !a->getType()->isPointerType() ||
                    !stable(inc->getSubExpr()) || !stable(bound))
                    return false;
                auto *p = dyn_cast<DeclRefExpr>(inc->getSubExpr()->IgnoreParens());
                auto *q = dyn_cast<DeclRefExpr>(bound->IgnoreParenImpCasts());
                return p && q && p->getDecl() != q->getDecl();
            };
            cursors |= units.partial && b->isComparisonOp() &&
                       (advances(lhs, rhs) || advances(rhs, lhs));
            if (!cursors && (!independent(lhs, rhs) || !independent(rhs, lhs)))
                reject("unspecified operand order");
            auto operand = [&](const Expr *arg, const Expr *other) {
                if (b->isComparisonOp() && other->isIntegerConstantExpr(ctx) &&
                    other->EvaluateKnownConstInt(ctx).isZero())
                    if (auto *call = dyn_cast<CallExpr>(arg->IgnoreParens());
                        call && call->getType()->isSignedIntegerType())
                        return invoke(call, true);
                return eval(arg, cursors || constant(other));
            };
            Id a = operand(lhs, rhs), v = operand(rhs, lhs);
            if (lhs->getType()->isPointerType() || rhs->getType()->isPointerType()) {
                if (units.partial && b->isRelationalOp() && lhs->getType()->isPointerType() &&
                    rhs->getType()->isPointerType() &&
                    ctx.hasSameUnqualifiedType(lhs->getType()->getPointeeType(),
                                               rhs->getType()->getPointeeType())) {
                    // Replay checks both provenance and stride before
                    // interpreting a relative position within one array.
                    Slot delta{"", 64, true};
                    auto id = result(delta, Op::call, none, none,
                                     stride(lhs->getType()->getPointeeType()));
                    f.code.back().name = "@distance";
                    f.code.back().args = {a, v};
                    return result(s, binary(b->getOpcode()), id, result(delta, Op::constant));
                }
                if (b->getOpcode() == BO_Sub && lhs->getType()->isPointerType()) {
                    auto step = stride(lhs->getType()->getPointeeType());
                    if (rhs->getType()->isPointerType()) {
                        auto id = result(s, Op::call, none, none, step);
                        f.code.back().name = "@distance";
                        f.code.back().args = {a, v};
                        return id;
                    }
                    if (f.slots.at(v).bits < 64 || f.slots.at(v).sign) {
                        Slot delta{"", 64, true};
                        auto index = result(delta, Op::neg, convert(v, delta));
                        return result(s, Op::offset, a, index, step);
                    }
                }
                if (b->getOpcode() == BO_Add && s.pointer) {
                    if (rhs->getType()->isPointerType())
                        std::swap(a, v);
                    return result(s, Op::offset, a, v, stride(e->getType()->getPointeeType()));
                }
                if (b->getOpcode() != BO_EQ && b->getOpcode() != BO_NE)
                    reject("unsupported pointer operator");
            }
            return result(s, binary(b->getOpcode()), a, v);
        }
        if (isa<ArraySubscriptExpr>(e))
            return read(locate(e), e->getType());
        if (auto *trait = dyn_cast<UnaryExprOrTypeTraitExpr>(e);
            trait && trait->getTypeOfArgument()->isVariablyModifiedType())
            reject("variably modified type trait");
        if (isa<IntegerLiteral>(e) || isa<CharacterLiteral>(e) || isa<CXXBoolLiteralExpr>(e) ||
            isa<UnaryExprOrTypeTraitExpr>(e) || isa<ConstantExpr>(e)) {
            Expr::EvalResult val;
            if (!e->EvaluateAsInt(val, ctx) || val.HasSideEffects || val.HasUndefinedBehavior ||
                val.Val.getInt().getBitWidth() > 64)
                reject("unsupported constant expression");
            return result(scalar(e->getType()), Op::constant, none, none,
                          val.Val.getInt().getZExtValue());
        }
        reject("unmodeled expression " + std::string(e->getStmtClassName()));
    }

    const RecordDecl *recordOf(QualType t) const {
        auto *rt = t->getAs<RecordType>();
        if (!rt || t.isVolatileQualified())
            return nullptr;
        auto *r = rt->getDecl()->getDefinition();
        if (!r || r->isUnion() || r->hasAttr<PackedAttr>() || r->hasFlexibleArrayMember())
            return nullptr;
        if (auto *c = dyn_cast<CXXRecordDecl>(r))
            if (!c->isAggregate() || !c->isTrivial() || !c->isStandardLayout() || c->getNumBases())
                return nullptr;
        return r;
    }
    std::string fieldKey(const FieldDecl *field) const {
        auto t = ctx.getRecordType(field->getParent());
        // Only one callback arm may be accessed per union in the closure.
        if (units.partial && !ctx.getLangOpts().CPlusPlus && field->getParent()->isUnion() &&
            !field->getParent()->hasAttr<PackedAttr>() && field->getType()->isFunctionPointerType() &&
            !field->getType().isVolatileQualified() && !field->hasAttr<PackedAttr>() &&
            !field->getName().empty() && ctx.getTypeSize(t) == 64) {
            const auto name = field->getNameAsString() + ":" + storageType(field->getType());
            auto [it, fresh] = units.unionCallbacks.emplace(storageType(t), name);
            if (!fresh && it->second != name)
                reject("conflicting callback union views");
            return storageType(t) + "@64:0." + name + "/";
        }
        if (!recordOf(t) || field->isBitField() || field->getName().empty() ||
            field->hasAttr<PackedAttr>() || field->hasAttr<NoUniqueAddressAttr>() ||
            field->getType().isVolatileQualified())
            reject("unsupported record layout");
        auto bits = ctx.getFieldOffset(field);
        if (bits % 8)
            reject("unaligned field");
        return t.getCanonicalType().getAsString() + "@" + std::to_string(ctx.getTypeSize(t)) + ":" +
               std::to_string(bits / 8) + "." + field->getNameAsString() + ":" +
               field->getType().getCanonicalType().getAsString() + "/";
    }
    void recordFields(const RecordDecl *r, Id root, const std::string &path, const std::string &prefix,
                      const InitListExpr *list, bool zero, bool external, unsigned depth = 0) {
        if (depth > 12)
            reject("nested record depth");
        unsigned n = 0;
        for (auto *field : r->fields()) {
            if (++recordWork > 4096)
                reject("record field budget");
            auto type = field->getType();
            auto key = prefix + fieldKey(field), name = path + "." + field->getNameAsString();
            auto *value = list && n < list->getNumInits() ? list->getInit(n) : nullptr;
            ++n;
            bool clear = zero || isa_and_nonnull<ImplicitValueInitExpr>(value);
            if (auto *sub = recordOf(type)) {
                auto *children = dyn_cast_or_null<InitListExpr>(value);
                if (!children && value && !clear)
                    reject("aggregate copy");
                recordFields(sub, root, name, key, children, clear, external, depth + 1);
                continue;
            }
            if (external && !type->isIntegerType() && !type->isEnumeralType() &&
                !type->isPointerType() && !type->isRealFloatingType())
                continue;
            if (auto *arr = ctx.getAsConstantArrayType(type)) {
                auto elem = arr->getElementType();
                auto s = scalar(elem);
                auto count = arr->getSize().getLimitedValue(4097);
                if (!count || count > 4096 || s.pointer || s.bits == 1)
                    reject("unsupported array field");
                s.name = name;
                s.count = Id(count);
                auto id = add(s);
                f.records[root].emplace(key, id);
                objects.insert(id);
                live.push_back(id);
                emit(Op::begin, none, id);
                auto *items = dyn_cast_or_null<InitListExpr>(value);
                if (value && !items && !clear)
                    reject("unsupported array field initializer");
                if (clear || items)
                    arrayInit(id, elem, s.count, items);
                continue;
            }
            auto s = scalar(type);
            s.name = name;
            if (external) {
                f.object_inputs[root].emplace(key, s);
                continue;
            }
            Id id = add(s);
            f.records[root].emplace(key, id);
            objects.insert(id);
            live.push_back(id);
            emit(Op::begin, none, id);
            if (clear)
                emit(Op::constant, id);
            else if (value) {
                if (!ctx.getLangOpts().CPlusPlus && value->HasSideEffects(ctx))
                    reject("unspecified field initializer order");
                emit(Op::copy, id, convert(eval(value), s));
            }
        }
        if (list && n < list->getNumInits())
            reject("aggregate shape");
    }
    unsigned recordWork = 0;
    void declare(const VarDecl *decl, bool parameter) {
        if (parameter) {
            // Adjusted array parameters are pointer types. Check the original
            // declarator for evaluated bounds and minimum-size contracts.
            auto original = cast<ParmVarDecl>(decl)->getOriginalType();
            auto *array = ctx.getAsArrayType(original);
            if (original->isVariablyModifiedType() ||
                (array && array->getSizeModifier() != ArraySizeModifier::Normal))
                reject("unsupported array parameter bounds");
        }
        QualType t = decl->getType();
        if (tail && !parameter && t->isArrayType() && ctx.hasSameType(t, ctx.getBuiltinVaListType()) &&
            decl->hasLocalStorage() && !decl->hasInit() && !decl->hasAttr<CleanupAttr>()) {
            Id id = add({"", 32});
            cursors.emplace(decl, id);
            live.push_back(id);
            emit(Op::begin, none, id);
            emit(Op::constant, id);
            return;
        }
        auto *arr = ctx.getAsConstantArrayType(t);
        QualType elem = arr ? arr->getElementType() : t;
        if ((!parameter && !decl->hasLocalStorage()) || decl->hasAttr<CleanupAttr>() ||
            decl->hasAttr<NonNullAttr>() || decl->hasAttr<PassObjectSizeAttr>() ||
            decl->isInvalidDecl() || t->isVariablyModifiedType())
            reject("unsupported storage");
        // A local reference directly bound to an existing integer object
        // shares its slot and never owns an independent lifetime.
        if (!parameter && t->isLValueReferenceType() && t->getPointeeType()->isScalarType() &&
            decl->hasInit()) {
            auto *ref = dyn_cast<DeclRefExpr>(decl->getInit()->IgnoreParens());
            if (!ref || !ctx.hasSameUnqualifiedType(ref->getType(), t->getPointeeType()))
                reject("unsupported reference binding");
            scalar(t->getPointeeType());
            locals.emplace(decl, local(ref));
            return;
        }
        if (t->isRecordType() && !parameter) {
            if (t->isUnionType() && units.partial && !ctx.getLangOpts().CPlusPlus &&
                !decl->hasInit() && !t.hasQualifiers()) {
                auto *record = t->getAsRecordDecl()->getDefinition();
                if (!record || record->hasAttr<PackedAttr>() || ctx.getTypeSize(t) > 64)
                    reject("unsupported local union");
                QualType scalarType;
                for (auto *field : record->fields()) {
                    auto ft = field->getType();
                    if (field->isBitField() || field->getName().empty() || ft.hasQualifiers() ||
                        field->hasAttr<PackedAttr>() || ctx.getTypeSize(ft) != ctx.getTypeSize(t))
                        reject("unsupported local union field");
                    if (auto *array = ctx.getAsConstantArrayType(ft)) {
                        auto element = array->getElementType();
                        if (!element->isIntegerType() || element->isBitIntType() ||
                            element->isBooleanType() || scalar(element).bits % 8)
                            reject("unsupported union array");
                    } else {
                        if (!scalarType.isNull() || !(ft->isIntegerType() || ft->isRealFloatingType()) ||
                            ft->isBooleanType() || ft->isBitIntType())
                            reject("unsupported union scalar");
                        scalarType = ft;
                    }
                }
                if (scalarType.isNull())
                    reject("missing union scalar");
                auto backing = scalar(scalarType);
                backing.name = decl->getNameAsString() + ".storage";
                auto slot = add(backing);
                overlays[decl] = slot;
                objects.insert(slot);
                live.push_back(slot);
                emit(Op::begin, none, slot);
                return;
            }
            auto *record = recordOf(t);
            auto *init = dyn_cast_or_null<InitListExpr>(decl->getInit());
            bool snapshot = !init && decl->hasInit();
            if (!record || (snapshot && (!units.partial || ctx.getLangOpts().CPlusPlus)) ||
                (init && init->hasArrayFiller()))
                reject("unsupported aggregate initialization");
            Id root = add({decl->getNameAsString(), 8});
            f.slots[root].type = storageType(t);
            locals.emplace(decl, root);
            live.push_back(root);
            emit(Op::begin, none, root);
            f.records[root];
            recordFields(record, root, decl->getNameAsString(), "", init, false, false);
            if (snapshot)
                copyRecord(root, t, decl->getInit());
            return;
        }
        // Keep a separate live object per row so a subscript cannot
        // accidentally walk into the next row of the local array.
        if (!parameter && arr && units.partial && !ctx.getLangOpts().CPlusPlus &&
            !decl->hasInit() && elem->isArrayType()) {
            auto *row = ctx.getAsConstantArrayType(elem);
            uint64_t rows = arr->getSize().getLimitedValue(65);
            uint64_t columns = row ? row->getSize().getLimitedValue(4097) : 0;
            if (!rows || !columns || rows > 64 || rows * columns > 4096)
                reject("unsupported matrix extent");
            Slot cell = scalar(row->getElementType());
            if (cell.pointer || cell.bits < 8)
                reject("unsupported matrix element");
            cell.count = Id(columns);
            for (Id i = 0; i < rows; ++i) {
                cell.name = decl->getNameAsString() + "[" + std::to_string(i) + "]";
                auto id = add(cell);
                matrices[decl].push_back(id);
                live.push_back(id);
                emit(Op::begin, none, id);
            }
            return;
        }
        Slot s = scalar(elem);
        s.name = decl->getNameAsString();
        if (!parameter && units.partial && names.count(s.name)) {
            auto old = std::find_if(f.slots.begin(), f.slots.end(),
                                    [&](const Slot &v) { return v.name == s.name; });
            Id id = Id(old - f.slots.begin());
            if (id >= f.params && std::find(live.begin(), live.end(), id) == live.end())
                s.name += "#" + std::to_string(f.slots.size());
        }
        if (arr) {
            auto count = arr->getSize().getLimitedValue(4097);
            if (count == 0 || count > 4096 || s.bits == 1)
                reject("array extent or type");
            s.count = Id(count);
        }
        Id dst = add(s);
        locals.emplace(decl, dst);
        objects.insert(dst);
        if (parameter)
            return;
        live.push_back(dst);
        emit(Op::begin, none, dst);
        const auto *init = decl->getInit();
        if (!init)
            return;
        if (!arr) {
            if (auto *list = dyn_cast<InitListExpr>(init)) {
                if (list->getNumInits() == 0) {
                    emit(Op::constant, dst);
                    return;
                }
                if (list->getNumInits() != 1)
                    reject("scalar initializer");
                init = list->getInit(0);
            }
            emit(Op::copy, dst, convert(eval(init), s));
            return;
        }
        auto *list = dyn_cast<InitListExpr>(init);
        if (!list)
            reject("array initializer");
        arrayInit(dst, elem, s.count, list);
    }
    void arrayInit(Id dst, QualType elem, Id count, const InitListExpr *list) {
        unsigned supplied = list ? list->getNumInits() : 0;
        if (supplied > count)
            reject("array initializer size");
        Id base = reference(dst);
        for (unsigned j = 0; j < count; ++j) {
            if (j < supplied && list->getInit(j)->HasSideEffects(ctx))
                reject("effectful array initializer");
            Id index = result({"", 32}, Op::constant, none, none, j);
            Id ptr = result({"", 64, false, 1, true}, Op::offset, base, index, stride(elem));
            Id value = j < supplied && !isa<ImplicitValueInitExpr>(list->getInit(j))
                           ? eval(list->getInit(j))
                           : result(scalar(elem), Op::constant);
            emit(Op::store, none, ptr, value);
        }
    }
    void close(size_t mark) {
        endCursors(mark);
        for (size_t i = live.size(); i > mark; --i)
            emit(Op::end, none, live[i - 1]);
    }
    void scope(const Stmt *s) {
        size_t mark = live.size();
        statement(s);
        close(mark);
        live.resize(mark);
    }
    void loop(const Expr *cond, const Stmt *body, const Expr *step, bool post,
              const VarDecl *binding = nullptr) {
        Id start = pc(), branch = none;
        size_t mark = live.size();
        if (binding)
            declare(binding, false);
        if (!post && cond)
            branch = emit(Op::branch, none, eval(cond, true));
        loops.push_back({live.size(), {}, {}});
        scope(body);
        Id again = pc();
        if (step)
            discard(step);
        // A C++ condition declaration lives through the iteration
        // expression, including on continue. Recreate it before retesting.
        close(mark);
        if (post) {
            branch = emit(Op::branch, none, eval(cond, true));
            f.code[branch].next = start;
        } else {
            Id j = emit(Op::nop);
            f.code[j].next = start;
        }
        Id exit = emit(Op::nop);
        if (branch != none)
            f.code[branch].alt = exit;
        for (auto i : loops.back().continues)
            f.code[i].next = again;
        for (auto i : loops.back().breaks)
            f.code[i].next = exit;
        loops.pop_back();
        // Break and a false condition both bypass the back edge.
        close(mark);
        live.resize(mark);
    }
    // In partial mode a failed statement terminates its path. Never erase
    // a failed first value-return and silently benchmark a later return.
    bool containsReturn(const Stmt *s) {
        if (!s)
            return false;
        if (isa<ReturnStmt>(s))
            return true;
        for (auto *c : s->children())
            if (containsReturn(c))
                return true;
        return false;
    }
    void statement(const Stmt *s) {
        if (!units.partial) {
            lowerStmt(s);
            return;
        }
        auto start = pc();
        size_t mark = live.size(), level = loops.size();
        size_t nlabels = labels.size(), ngotos = gotos.size();
        size_t blockDepth = blocks.size();
        std::vector<std::pair<size_t, size_t>> jumps;
        for (auto &l : loops)
            jumps.emplace_back(l.breaks.size(), l.continues.size());
        try {
            lowerStmt(s);
        } catch (const std::runtime_error &ex) {
            // Only the entry exposes a first-return benchmark site. Keep a
            // failed helper return as a trap on that path, preserving other
            // arms without manufacturing a result for the unsupported arm.
            if (preserveFirstReturn && containsReturn(s) &&
                std::none_of(f.code.begin(), f.code.begin() + start, [](auto &i) {
                    return i.op == Op::ret && i.a != none;
                }))
                throw;
            f.code.resize(start);
            live.resize(mark);
            labels.resize(nlabels);
            gotos.resize(ngotos);
            blocks.resize(blockDepth);
            loops.resize(level);
            for (size_t i = 0; i < level; ++i) {
                loops[i].breaks.resize(jumps[i].first);
                loops[i].continues.resize(jumps[i].second);
            }
            f.code[emit(Op::unsupported)].name = ex.what();
        }
    }
    void selection(const SwitchStmt *sw) {
        auto *body = dyn_cast<CompoundStmt>(sw->getBody());
        if (!body)
            reject("unsupported switch header");
        const auto mark = live.size();
        if (auto *init = sw->getInit())
            statement(init);
        if (auto *var = sw->getConditionVariable())
            declare(var, false);
        auto cond = eval(sw->getCond(), true);
        auto type = f.slots.at(cond);
        if (type.pointer || type.fp)
            reject("nonintegral switch");
        std::map<const SwitchCase *, Id> dispatch;
        const SwitchCase *fallback = nullptr;
        for (auto *label = sw->getSwitchCaseList(); label; label = label->getNextSwitchCase()) {
            if (auto *c = dyn_cast<CaseStmt>(label)) {
                Expr::EvalResult val;
                if (c->getRHS() || !c->getLHS()->EvaluateAsInt(val, ctx))
                    reject("unsupported case");
                auto literal = val.Val.getInt().extOrTrunc(type.bits).getZExtValue();
                type.name.clear();
                auto k = result(type, Op::constant, none, none, literal);
                auto test = result({"", 1}, Op::eq, cond, k);
                Id branch = emit(Op::branch, none, test);
                f.code[branch].alt = pc();
                dispatch[label] = branch;
            } else
                fallback = label;
        }
        auto miss = emit(Op::nop);
        if (fallback)
            dispatch[fallback] = miss;
        loops.push_back({live.size(), {}, {}, true});
        for (auto *child : body->body()) {
            while (auto *label = dyn_cast<SwitchCase>(child)) {
                f.code.at(dispatch.at(label)).next = pc();
                dispatch.erase(label);
                child = label->getSubStmt();
            }
            if (isa<DeclStmt>(child))
                reject("unscoped switch declaration");
            statement(child);
        }
        if (!dispatch.empty())
            reject("nested case label");
        Id exit = emit(Op::nop);
        if (!fallback)
            f.code[miss].next = exit;
        for (auto j : loops.back().breaks)
            f.code[j].next = exit;
        loops.pop_back();
        close(mark);
        live.resize(mark);
    }
    void lowerStmt(const Stmt *s) {
        Depth limit(depth);
        if (isa<NullStmt>(s)) {
            emit(Op::nop);
            return;
        }
        if (auto *body = dyn_cast<CompoundStmt>(s)) {
            size_t mark = live.size();
            blocks.emplace_back(body, 0);
            for (auto *child : body->body())
                statement(child);
            blocks.pop_back();
            close(mark);
            live.resize(mark);
            return;
        }
        if (auto *jump = dyn_cast<GotoStmt>(s); jump && units.partial &&
            !ctx.getLangOpts().CPlusPlus && !tail) {
            auto at = emit(Op::unsupported);
            f.code[at].name = "goto crosses unmodeled scope";
            gotos.push_back({jump->getLabel(), at, live, blocks});
            return;
        }
        if (auto *label = dyn_cast<LabelStmt>(s)) {
            Id at = pc();
            if (units.partial && !ctx.getLangOpts().CPlusPlus && !tail)
                labels.push_back({label->getDecl(), at, live, blocks});
            statement(label->getSubStmt());
            if (at == pc())
                emit(Op::nop);
            if (!f.code[at].label.empty())
                reject("overlapping labels");
            f.code[at].label = label->getName();
            return;
        }
        if (auto *d = dyn_cast<DeclStmt>(s)) {
            if (!blocks.empty())
                ++blocks.back().second;
            for (auto *decl : d->decls()) {
                if (auto *vd = dyn_cast<VarDecl>(decl)) {
                    if (!(vd->isStaticLocal() &&
                          (vd->getType()->isArrayType() ||
                           ((units.globals || units.globalInputs) && vd->getType()->isIntegerType()) ||
                           (units.globalInputs && (vd->getType()->isRealFloatingType() ||
                                                   vd->getType()->isRecordType() ||
                                                   vd->getType()->isPointerType()))) &&
                          (vd->getType().isConstQualified() || units.globals || units.globalInputs ||
                           (units.partial && !ctx.getLangOpts().CPlusPlus && vd->getType()->isArrayType() &&
                            ctx.getBaseElementType(vd->getType())->isFunctionPointerType())) &&
                          (!vd->hasInit() || vd->hasConstantInitialization())))
                        declare(vd, false);
                } else if (isa<TagDecl, StaticAssertDecl>(decl)) {
                    continue;
                } else if (auto *td = dyn_cast<TypedefNameDecl>(decl)) {
                    if (td->getUnderlyingType()->isVariablyModifiedType())
                        reject("evaluated typedef bound");
                } else
                    reject("unsupported declaration");
            }
            return;
        }
        if (auto *ret = dyn_cast<ReturnStmt>(s)) {
            Id value = ret->getRetValue() ? eval(ret->getRetValue(), true) : none;
            endCursors(0);
            auto id = emit(Op::ret, none, value);
            if (units.partial && value != none)
                annotateReturn(f.code[id], ret);
            return;
        }
        if (auto *attempt = dyn_cast<CXXTryStmt>(s)) {
            // Only automatic integer locals may need unwinding here. Reject
            // constructors, calls and cleanups rather than skipping effects.
            auto *body = attempt->getTryBlock();
            if (body->body_empty())
                reject("empty exception path");
            auto outer = live.size();
            const Stmt *last = body->body_back();
            for (auto *stmt : body->body()) {
                if (stmt == last)
                    break;
                auto *decls = dyn_cast<DeclStmt>(stmt);
                if (!decls)
                    reject("unsupported exception prefix");
                for (auto *decl : decls->decls()) {
                    auto *v = dyn_cast<VarDecl>(decl);
                    if (!v || !v->getType()->isIntegerType() || !v->hasLocalStorage() ||
                        v->hasAttrs() || !v->hasInit() || v->getInit()->HasSideEffects(ctx))
                        reject("unsupported exception local");
                    declare(v, false);
                }
            }
            Id branch = none;
            if (auto *guard = dyn_cast<IfStmt>(last)) {
                if (guard->getInit() || guard->getConditionVariable() || guard->getElse() ||
                    guard->isConsteval() || guard->isConstexpr() || guard->getCond()->HasSideEffects(ctx))
                    reject("unsupported exception guard");
                branch = emit(Op::branch, none, eval(guard->getCond()));
                last = guard->getThen();
                if (auto *block = dyn_cast<CompoundStmt>(last); block && block->size() == 1)
                    last = block->body_back();
            }
            auto *raised = dyn_cast<CXXThrowExpr>(last);
            auto *value = raised ? raised->getSubExpr() : nullptr;
            if (!value || !value->getType()->isIntegerType() || value->HasSideEffects(ctx))
                reject("unsupported exception path");
            for (unsigned i = 0; i < attempt->getNumHandlers(); ++i) {
                auto *handler = attempt->getHandler(i);
                auto *var = handler->getExceptionDecl();
                if (var && !ctx.hasSameUnqualifiedType(var->getType().getNonReferenceType(),
                                                       value->getType()))
                    continue;
                Id skip = none;
                if (branch != none) {
                    // The normal path ends the locals and skips the handler.
                    f.code[branch].alt = pc();
                    close(outer);
                    skip = emit(Op::nop);
                    f.code[branch].next = pc();
                }
                // The exception object outlives the variable it was copied from.
                auto saved = result(scalar(value->getType()), Op::copy, eval(value));
                close(outer);
                live.resize(outer);
                auto mark = live.size();
                if (var) {
                    if (var->getType()->isReferenceType() || var->hasInit())
                        reject("unsupported exception binding");
                    declare(var, false);
                    emit(Op::copy, locals.at(var), saved);
                }
                scope(handler->getHandlerBlock());
                close(mark);
                live.resize(mark);
                if (skip != none)
                    f.code[skip].next = pc();
                return;
            }
            reject("uncaught exception");
        }
        if (auto *test = dyn_cast<IfStmt>(s)) {
            if (test->isConsteval())
                reject("unsupported if statement");
            size_t mark = live.size();
            if (auto *init = test->getInit())
                statement(init);
            if (auto *v = test->getConditionVariable())
                declare(v, false);
            if (test->isConstexpr()) {
                auto chosen = test->getNondiscardedCase(ctx);
                if (!chosen)
                    reject("dependent constexpr selection");
                if (*chosen)
                    scope(*chosen);
                close(mark);
                live.resize(mark);
                return;
            }
            Id b = emit(Op::branch, none, eval(test->getCond(), true));
            scope(test->getThen());
            Id j = emit(Op::nop);
            f.code[b].alt = pc();
            if (test->getElse())
                scope(test->getElse());
            f.code[j].next = pc();
            close(mark);
            live.resize(mark);
            return;
        }
        if (auto *sw = dyn_cast<SwitchStmt>(s)) {
            selection(sw);
            return;
        }
        if (auto *w = dyn_cast<WhileStmt>(s)) {
            loop(w->getCond(), w->getBody(), nullptr, false, w->getConditionVariable());
            return;
        }
        if (auto *w = dyn_cast<DoStmt>(s)) {
            loop(w->getCond(), w->getBody(), nullptr, true);
            return;
        }
        if (auto *w = dyn_cast<ForStmt>(s)) {
            size_t mark = live.size();
            blocks.emplace_back(w, 0);
            if (w->getInit())
                statement(w->getInit());
            loop(w->getCond(), w->getBody(), w->getInc(), false, w->getConditionVariable());
            blocks.pop_back();
            close(mark);
            live.resize(mark);
            return;
        }
        if (isa<BreakStmt>(s) || isa<ContinueStmt>(s)) {
            if (loops.empty())
                reject("invalid loop jump");
            auto it = loops.rbegin();
            if (isa<ContinueStmt>(s))
                while (it != loops.rend() && it->selection)
                    ++it;
            if (it == loops.rend())
                reject("continue outside loop");
            auto &l = *it;
            close(l.mark);
            (isa<BreakStmt>(s) ? l.breaks : l.continues).push_back(emit(Op::nop));
            return;
        }
        if (auto *e = dyn_cast<Expr>(s)) {
            discard(e);
            return;
        }
        reject("unmodeled statement " + std::string(s->getStmtClassName()));
    }

  public:
    Lower(Units &u, ASTContext &context) : units(u), ctx(context) {}
    // A constant expression constrains the value even when the entire
    // incoming state is arbitrary. It cannot establish a path to the site.
    // In C an object pointer produced by array arithmetic designates
    // an element or the one-past position. No such value is null.
    // For a returned local also require a dominating update, no alternate
    // assignment and no escape of its address.
    bool cursorResult(const ReturnStmt *ret) {
        auto *expr = ret->getRetValue()->IgnoreParenImpCasts();
        if (auto *b = dyn_cast<BinaryOperator>(expr))
            return (b->getOpcode() == BO_Add || b->getOpcode() == BO_Sub) &&
                   b->getType()->isPointerType() && b->getType()->getPointeeType()->isObjectType();
        auto *ref = dyn_cast<DeclRefExpr>(expr);
        auto *v = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
        auto *body = dyn_cast<CompoundStmt>(sourceFunction->getBody());
        if (!v || !body || !v->hasLocalStorage() || !v->getType()->isPointerType() ||
            v->getType().isVolatileQualified())
            return false;
        auto same = [&](const Expr *e) {
            auto *r = dyn_cast<DeclRefExpr>(e->IgnoreParenImpCasts());
            return r && r->getDecl() == v;
        };
        bool updated = false;
        for (auto *stmt : body->body()) {
            if (stmt == ret)
                return updated;
            std::vector<const Stmt *> todo{stmt};
            while (!todo.empty()) {
                auto *s = todo.back();
                todo.pop_back();
                if (!s)
                    continue;
                if (isa<GotoStmt, IndirectGotoStmt, AsmStmt, StmtExpr, LabelStmt, BlockExpr, SwitchCase>(
                        s))
                    return false;
                if (auto *call = dyn_cast<CallExpr>(s);
                    call && call->getDirectCallee() &&
                    call->getDirectCallee()->getNameAsString() == "__builtin_addressof")
                    return false;
                if (auto *u = dyn_cast<UnaryOperator>(s);
                    u && u->getOpcode() == UO_AddrOf && same(u->getSubExpr()))
                    return false;
                if (auto *b = dyn_cast<BinaryOperator>(s);
                    b && b->isAssignmentOp() && same(b->getLHS()) && b->getOpcode() != BO_AddAssign &&
                    b->getOpcode() != BO_SubAssign)
                    return false;
                for (auto *child : s->children())
                    todo.push_back(child);
            }
            // Follow only operations that unconditionally evaluate this operand.
            auto *part = dyn_cast<Expr>(stmt);
            while (part) {
                part = part->IgnoreParenCasts();
                if (auto *u = dyn_cast<UnaryOperator>(part)) {
                    if (u->isIncrementDecrementOp() && same(u->getSubExpr()))
                        updated = true;
                    part = u->getSubExpr();
                } else if (auto *b = dyn_cast<BinaryOperator>(part)) {
                    if ((b->getOpcode() == BO_AddAssign || b->getOpcode() == BO_SubAssign) &&
                        same(b->getLHS()))
                        updated = true;
                    part = b->isAssignmentOp() && isa<DeclRefExpr>(b->getLHS()->IgnoreParens())
                               ? b->getRHS()
                               : b->getLHS();
                } else if (auto *sub = dyn_cast<ArraySubscriptExpr>(part))
                    part = sub->getBase();
                else
                    break;
            }
        }
        return false;
    }
    void annotateReturn(Inst &op, const ReturnStmt *ret) {
        auto *e = ret->getRetValue();
        if (e && !ctx.getLangOpts().CPlusPlus && e->getType()->isPointerType() &&
            isa<StringLiteral>(e->IgnoreParenImpCasts())) {
            op.name = "@string-result";
            return;
        }
        if (e && !ctx.getLangOpts().CPlusPlus && e->getType()->isPointerType() &&
            e->getType()->getPointeeType()->isObjectType() && cursorResult(ret)) {
            op.name = "@offset-result";
            return;
        }
        if (!e || !e->getType()->isIntegerType() || e->HasSideEffects(ctx) ||
            e->getType()->isBitIntType() || ctx.getTypeSize(e->getType()) > 64)
            return;
        auto c = e->getIntegerConstantExpr(ctx);
        if (c) {
            op.name = "@integer-result";
            op.imm = c->getZExtValue();
        }
    }
    Function returnSummary(const FunctionDecl *fd, const std::string &reason, bool &multiple) {
        // Keep the original C return site when its predecessor cannot be
        // lowered. The entry trap prevents any execution or inferred edge.
        sourceFunction = fd;
        if (ctx.getLangOpts().CPlusPlus ||
            !(fd->getReturnType()->isIntegerType() || fd->getReturnType()->isPointerType()))
            reject(reason);
        std::vector<const Stmt *> work{fd->getBody()};
        const ReturnStmt *first = nullptr;
        while (!work.empty()) {
            auto *s = work.back();
            work.pop_back();
            if (!s)
                continue;
            if (isa<StmtExpr>(s))
                reject(reason);
            if (isa<BlockExpr>(s))
                continue;
            if (auto *ret = dyn_cast<ReturnStmt>(s)) {
                if (first) {
                    multiple = true;
                    break;
                }
                first = ret;
                continue;
            }
            auto mark = work.size();
            for (auto *child : s->children())
                work.push_back(child);
            std::reverse(work.begin() + mark, work.end());
        }
        if (!first)
            reject(reason);
        f.name = fd->getQualifiedNameAsString();
        f.code[emit(Op::unsupported)].name = reason;
        auto dst = add(scalar(fd->getReturnType()));
        auto &op = f.code[emit(Op::ret, none, dst)];
        annotateReturn(op, first);
        if (op.name.empty())
            reject(reason);
        return std::move(f);
    }
    Function lower(const FunctionDecl *fd, bool entry, const Units::Tail *bindings) {
        tail = bindings;
        sourceFunction = fd;
        preserveFirstReturn = entry;
        f.name = fd->getQualifiedNameAsString();
        if (!fd->getReturnType()->isVoidType())
            scalar(fd->getReturnType());
        for (auto *p : fd->parameters())
            declare(p, true);
        f.params = fd->getNumParams();
        if (tail)
            for (auto &[type, slot] : tail->arguments) {
                add(slot);
                ++f.params;
            }
        collectAddresses(fd->getBody());
        statement(fd->getBody());
        for (auto *p : fd->parameters()) {
            auto type = p->getType();
            if (!type->isPointerType())
                continue;
            auto *r = recordOf(type->getPointeeType());
            if (!r) {
                auto target = type->getPointeeType();
                if (target->isIntegerType() || target->isRealFloatingType() ||
                    target->isEnumeralType() || target->isPointerType()) {
                    try {
                        auto cell = scalar(target);
                        f.pointees.emplace(locals.at(p), cell);
                        if (cell.pointer && target->getPointeeType()->isIntegerType())
                            f.heap_types[cell.type][""] = scalar(target->getPointeeType());
                    } catch (const std::runtime_error &) {
                    }
                }
                continue;
            }
            auto id = locals.at(p);
            try {
                recordFields(r, id, f.slots[id].name, "", nullptr, false, true);
            } catch (const std::runtime_error &) {
                f.object_inputs.erase(id);
            }
        }
        if (fd->getReturnType()->isVoidType())
            emit(Op::ret);
        else if (fd->isMain())
            emit(Op::ret, none, result(scalar(fd->getReturnType()), Op::constant));
        else
            f.code[emit(Op::unsupported)].name = "missing return";
        // Resolve named C jumps only if no local lifetime must be entered.
        // Exit nested locals in reverse order. A discarded target, such as
        // one inside an unsupported statement, retains its original trap.
        for (const auto &jump : gotos) {
            auto dst = std::find_if(labels.begin(), labels.end(),
                [&](const JumpSite &site) { return site.label == jump.label; });
            if (dst == labels.end() || dst->active.size() > jump.active.size() ||
                !std::equal(dst->active.begin(), dst->active.end(), jump.active.begin()))
                continue;
            // Only declarations in blocks we actually exit may be ended.
            // This also blocks jumping past a failed declaration whose
            // live slots were rolled back in partial mode.
            bool crossed = false;
            for (size_t i = 0; i < dst->blocks.size(); ++i) {
                auto [block, count] = dst->blocks[i];
                bool shared = i < jump.blocks.size() && jump.blocks[i].first == block;
                if (count != (shared ? jump.blocks[i].second : 0)) {
                    crossed = true;
                    break;
                }
            }
            if (crossed)
                continue;
            Id last = jump.at;
            f.code[last].op = Op::nop;
            f.code[last].name.clear();
            for (size_t i = jump.active.size(); i > dst->active.size(); --i) {
                auto next = emit(Op::end, none, jump.active[i - 1]);
                f.code[last].next = next;
                last = next;
            }
            f.code[last].next = dst->at;
        }
        // Drop lexical cleanup and implicit return sites that cannot be
        // reached after a return or unconditional break.
        std::vector<Id> map(pc(), none), todo{0};
        while (!todo.empty()) {
            Id i = todo.back();
            todo.pop_back();
            if (i >= pc())
                reject("incomplete control flow");
            if (map[i] != none)
                continue;
            map[i] = 0;
            const auto &op = f.code[i];
            if (op.op == Op::ret || op.op == Op::unsupported)
                continue;
            if (op.op == Op::branch)
                todo.push_back(op.alt);
            todo.push_back(op.next == none ? i + 1 : op.next);
        }
        if (units.partial && entry && !fd->getReturnType()->isVoidType()) {
            for (Id i = 0; i < pc(); ++i)
                if (f.code[i].op == Op::ret && f.code[i].a != none) {
                    if (map[i] == none) {
                        for (Id j = 0; j < i; ++j)
                            if (map[j] != none && f.code[j].op == Op::unsupported)
                                reject("first return blocked by " + f.code[j].name);
                    }
                    break;
                }
        }
        Id count = 0;
        for (Id i = 0; i < pc(); ++i) {
            if (map[i] == none)
                continue;
            if (i != count)
                f.code[count] = std::move(f.code[i]);
            map[i] = count++;
        }
        f.code.resize(count);
        for (auto &op : f.code) {
            if (op.alt != none)
                op.alt = map.at(op.alt);
            if (op.next != none)
                op.next = map.at(op.next);
        }
        return std::move(f);
    }
};

std::vector<std::string> checkedFlags(const std::vector<std::string> &flags) {
    std::vector<std::string> result;
    bool value = false;
    for (const auto &a : flags) {
        if (a.empty() || a[0] == '@' || a.find('\0') != std::string::npos)
            reject("invalid compile argument");
        if (value) {
            if (a[0] == '-')
                reject("missing argument value");
            if (result.back() == "-x" && a != "c" && a != "c++")
                reject("unsupported language");
            value = false;
        } else if (a == "-I" || a == "-D" || a == "-U" || a == "-isystem" || a == "-x") {
            value = true;
        } else if (!(a.rfind("-I", 0) == 0 || a.rfind("-D", 0) == 0 || a.rfind("-U", 0) == 0 ||
                     a.rfind("-std=", 0) == 0 || a == "-fsigned-char" || a == "-funsigned-char" ||
                     a == "-xc" || a == "-xc++"))
            reject("unsupported compile argument " + a);
        result.push_back(a);
    }
    if (value)
        reject("missing argument value");
#ifdef XAIR_CLANG_RESOURCE_DIR
    result.emplace_back("-resource-dir=" XAIR_CLANG_RESOURCE_DIR);
#endif
    result.emplace_back("-Werror=implicit-function-declaration");
    result.emplace_back("-Werror=incompatible-pointer-types");
    result.emplace_back("-Werror=unsequenced");
    result.emplace_back("-ffp-contract=off");
    return result;
}
} // namespace
static std::vector<std::string> parseOptions(Units &units, const std::vector<std::string> &paths,
                                             const std::vector<std::string> &flags) {
    if (paths.empty() || paths.size() > 128)
        reject("translation unit limit");
    auto options = flags;
    options.erase(std::remove(options.begin(), options.end(), "--partial"), options.end());
    units.partial = options.size() != flags.size();
    auto pos = std::remove(options.begin(), options.end(), "--allocators");
    units.allocators = pos != options.end();
    options.erase(pos, options.end());
    auto contracts = std::remove(options.begin(), options.end(), "--allocator-contracts");
    units.allocatorContracts = contracts != options.end();
    options.erase(contracts, options.end());
    units.allocators |= units.allocatorContracts;
    units.globals = std::find(options.begin(), options.end(), "--initial-globals") != options.end();
    auto inputs = std::remove(options.begin(), options.end(), "--global-inputs");
    units.globalInputs = inputs != options.end();
    options.erase(inputs, options.end());
    auto typed = std::remove(options.begin(), options.end(), "--typed-buffers");
    units.typedBuffers = typed != options.end();
    options.erase(typed, options.end());
    auto outputs = std::remove(options.begin(), options.end(), "--callback-outputs");
    units.callbackOutputs = outputs != options.end();
    options.erase(outputs, options.end());
    if (units.callbackOutputs && !units.partial)
        reject("callback outputs require partial lifting");
    if (units.typedBuffers && !units.partial)
        reject("typed buffers require partial lifting");
    options.erase(std::remove_if(options.begin(), options.end(),
                                 [&](const std::string &s) {
                                     if (s.rfind("--state=", 0) == 0) {
                                         auto sep = s.find('=', 8);
                                         if (sep == std::string::npos || sep == 8 || paths.size() != 1)
                                             reject("external state needs one source and NAME=VALUE");
                                         Word value = 0;
                                         auto end = s.data() + s.size();
                                         auto parsed = std::from_chars(s.data() + sep + 1, end, value);
                                         if (parsed.ec != std::errc{} || parsed.ptr != end ||
                                             !units.states.emplace(s.substr(8, sep - 8), value).second)
                                             reject("invalid external state");
                                         return true;
                                     }
                                     if (s.rfind("--observer=", 0) == 0) {
                                         if (s.size() == 11 || !units.observers.insert(s.substr(11)).second)
                                             reject("invalid observer binding");
                                         return true;
                                     }
                                     if (s.rfind("--callback=", 0) != 0)
                                         return s == "--initial-globals";
                                     auto sep = s.find('=', 11);
                                     auto symbol = s.substr(11, sep - 11);
                                     if (sep == std::string::npos || symbol.empty() ||
                                         sep + 1 == s.size() ||
                                         (units.allocators &&
                                          (symbol == "xmlMalloc" || symbol == "xmlMallocAtomic" ||
                                           symbol == "xmlFree" || symbol == "xmlRealloc")) ||
                                         !units.callbacks.emplace(symbol, s.substr(sep + 1)).second)
                                         reject("invalid callback binding");
                                     return true;
                                 }),
                  options.end());
    return checkedFlags(options);
}
std::vector<std::string> preprocessFlags(const std::vector<std::string> &paths,
                                         const std::vector<std::string> &flags) {
    Units units;
    return parseOptions(units, paths, flags);
}
static Units parse_units(const std::vector<std::string> &paths, const std::vector<std::string> &flags) {
    Units units;
    size_t remaining = 32 * 1024 * 1024;
    size_t astBudget = 512u * 1024u * 1024u;
    auto args = parseOptions(units, paths, flags);
    for (const auto &path : paths) {
        if (path.empty() || path[0] == '-' || path[0] == '@' || path.find('\0') != std::string::npos)
            reject("invalid source path");
        std::ifstream in(path, std::ios::binary | std::ios::ate);
        auto size = in.tellg();
        if (!in || size < 0 || size_t(size) > remaining)
            reject("cannot read or oversized input");
        std::string source(static_cast<size_t>(size), '\0');
        remaining -= source.size();
        in.seekg(0);
        if (!in.read(source.data(), std::streamsize(source.size())))
            reject("failed source read");
        auto tree = clang::tooling::buildASTFromCodeWithArgs(source, args, path);
        if (!tree || tree->getDiagnostics().hasErrorOccurred())
            reject("Clang diagnostics");
        auto &ctx = tree->getASTContext();
        if (units.globalInputs && ctx.getLangOpts().CPlusPlus)
            reject("global inputs require C");
        // Limit retained syntax trees. Clang's own transient parser
        // allocations are separate from this post-parse accounting.
        for (size_t bytes : {ctx.getASTAllocatedMemory(), ctx.getSideTableAllocatedMemory()}) {
            if (bytes > astBudget)
                reject("retained AST budget");
            astBudget -= bytes;
        }
        if (ctx.getCharWidth() != 8 || ctx.getTypeSize(ctx.VoidPtrTy) != 64 ||
            ctx.getTargetInfo().isBigEndian())
            reject("unsupported ABI");
        units.abi = "clang-" CLANG_VERSION_STRING "-" + ctx.getTargetInfo().getTriple().str();
        units.collect(ctx.getTranslationUnitDecl());
        units.trees.push_back(std::move(tree));
    }
    // Track concrete functions assigned to callback fields. A direct
    // invocation alone does not expose a private function as an input.
    auto assigned = units.initialCallbacks;
    std::set<const FunctionDecl *> supplied;
    if (units.partial && !units.callbackOutputs)
        for (auto &[name, defs] : units.definitions)
            for (auto *fd : defs) {
                auto &ctx = fd->getASTContext();
                if (ctx.getLangOpts().CPlusPlus || !fd->getBody())
                    continue;
                std::vector<const Stmt *> todo{fd->getBody()};
                while (!todo.empty()) {
                    auto *s = todo.back();
                    todo.pop_back();
                    for (auto *child : s->children())
                        if (child)
                            todo.push_back(child);
                    auto remember = [&](const Expr *e, QualType type, bool field = false) {
                        if (!type->isFunctionPointerType())
                            return;
                        auto *rhs = e->IgnoreParenImpCasts();
                        if (auto *u = dyn_cast<UnaryOperator>(rhs); u && u->getOpcode() == UO_AddrOf)
                            rhs = u->getSubExpr()->IgnoreParenImpCasts();
                        auto *ref = dyn_cast<DeclRefExpr>(rhs);
                        auto *fn = ref ? dyn_cast<FunctionDecl>(ref->getDecl()) : nullptr;
                        if (!fn || !ctx.hasSameType(fn->getType(), type->getPointeeType()))
                            return;
                        auto *def = fn->getDefinition();
                        if (!def && fn->isExternallyVisible()) {
                            auto it = units.definitions.find(fn->getQualifiedNameAsString());
                            if (it != units.definitions.end() && it->second.size() == 1 &&
                                it->second.front()->isExternallyVisible() && !fn->isWeak() &&
                                !fn->hasAttr<AsmLabelAttr>() && signature(it->second.front()) == signature(fn))
                                def = it->second.front();
                        }
                        if (def)
                            (field ? assigned : supplied).insert(def);
                    };
                    if (auto *call = dyn_cast<CallExpr>(s))
                        if (auto *target = call->getDirectCallee())
                            for (unsigned i = 0; i < std::min(target->getNumParams(), call->getNumArgs()); ++i)
                                remember(call->getArg(i), target->getParamDecl(i)->getType());
                    auto *b = dyn_cast<BinaryOperator>(s);
                    if (!b || b->getOpcode() != BO_Assign)
                        continue;
                    auto *lhs = b->getLHS()->IgnoreParens();
                    if (isa<ArraySubscriptExpr, MemberExpr>(lhs))
                        remember(b->getRHS(), lhs->getType(), isa<MemberExpr>(lhs));
                }
            }
    // Direct entry calls can replay complete callback bodies. Restrict
    // nested candidate expansion to small writing leaves to bound fanout.
    // Never bind a missing direct call.
    if (units.partial && !units.callbackOutputs)
        for (auto &[name, defs] : units.definitions)
            for (auto *fd : defs) {
                if (fd->getASTContext().getLangOpts().CPlusPlus || fd->isVariadic() ||
                    !fd->getType()->isFunctionProtoType() || !fd->hasBody() ||
                    (!assigned.count(fd) && !supplied.count(fd)) || !fd->getBody() || !fd->getNumParams())
                    continue;
                units.callbackTargets["@callback-zero:" + signature(fd)].push_back(fd);
                if (!assigned.count(fd))
                    continue;
                bool writes = false;
                std::vector<const Stmt *> todo{fd->getBody()};
                size_t cost = 0;
                while (!todo.empty() && ++cost <= 256) {
                    auto *s = todo.back();
                    todo.pop_back();
                    auto *call = dyn_cast<CallExpr>(s);
                    if (call && call->getDirectCallee() && call->getDirectCallee()->getBuiltinID() &&
                        call->getDirectCallee()->getNameAsString() == "free") {
                        writes = true;
                    } else if (call || isa<AsmStmt>(s)) {
                        writes = false;
                        break;
                    }
                    if (auto *b = dyn_cast<BinaryOperator>(s))
                        writes |= b->isAssignmentOp() && !privatePlace(b->getLHS());
                    if (auto *u = dyn_cast<UnaryOperator>(s))
                        writes |= u->isIncrementDecrementOp() && !privatePlace(u->getSubExpr());
                    for (auto *child : s->children())
                        if (child)
                            todo.push_back(child);
                }
                if (writes && cost <= 256)
                    units.callbackLeaves["@callback-zero:" + signature(fd)].push_back(fd);
            }
    return units;
}
static Program lower_entry(Units &units, const std::string &entry) {
    units.pending.clear();
    units.unionCallbacks.clear();
    units.tails.clear();
    Program p;
    p.abi = units.abi + (units.partial ? ":partial" : "");
    if (units.allocators)
        p.abi += ":default-library-allocators";
    if (units.allocatorContracts)
        p.abi += ":explicit-cms-allocator-contracts-v1";
    if (units.globals)
        p.abi += ":initial-globals";
    if (units.globalInputs)
        p.abi += ":global-inputs";
    if (units.typedBuffers)
        p.abi += ":typed-buffers";
    if (units.callbackOutputs)
        p.abi += ":callback-output-byte-v1";
    for (auto &[symbol, value] : units.states)
        p.abi += ":state(" + symbol + "=" + std::to_string(value) + ")";
    for (auto &[symbol, target] : units.callbacks)
        p.abi += ":callback(" + symbol + "=" + target + ")";
    for (auto &symbol : units.observers)
        p.abi += ":observer(" + symbol + ")";
    auto *root = units.unique(entry);
    units.request(root);
    p.releaseProof = effectProof(units, root, false);
    p.writeProof = effectProof(units, root, true);
    std::map<std::string, const FunctionDecl *> lowered;
    std::map<std::string, std::string> candidates;
    size_t inst = 0;
    while (!units.pending.empty()) {
        auto it = units.pending.begin();
        auto name = it->first;
        auto fd = it->second;
        units.pending.erase(it);
        if (p.functions.count(name)) {
            if (lowered.at(name) != fd)
                reject("ambiguous function " + name);
            continue;
        }
        Function f;
        lowered.emplace(name, fd);
        try {
            auto tail = units.tails.find(name);
            f = Lower(units, fd->getASTContext()).lower(fd, name == entry,
                tail == units.tails.end() ? nullptr : &tail->second);
            f.name = name;
        } catch (const std::runtime_error &ex) {
            if (!units.partial)
                throw;
            if (name == entry) {
                try {
                    bool multiple = false;
                    auto summary =
                        Lower(units, fd->getASTContext()).returnSummary(fd, ex.what(), multiple);
                    p.functions.clear();
                    p.functions.emplace(name, std::move(summary));
                    p.abi += ":return-summary";
                    if (!multiple)
                        p.abi += ":unique-return";
                    return p;
                } catch (const std::runtime_error &) {
                }
                throw;
            }
            f.name = name;
            f.code.emplace_back().op = Op::unsupported;
            f.code.back().name = ex.what();
        }
        auto bindCallbacks = [&](const std::string &type, const auto &targets) {
            auto found = targets.find(type);
            if (found == targets.end())
                return;
            for (auto *target : found->second) {
                if (target == root || candidates.size() >= 16)
                    continue;
                try {
                    auto symbol = units.request(target);
                    candidates.emplace(symbol, type);
                } catch (const std::runtime_error &) {
                    // Unsupported callback types add no input choice.
                }
            }
        };
        // A callback parameter may be forwarded through a wrapper before
        // being invoked. Match its prototype even without a local call.
        if (fd == root)
            for (Id i = 0; i < f.params; ++i)
                if (f.slots.at(i).pointer)
                    bindCallbacks(f.slots.at(i).type, units.callbackTargets);
        for (auto &op : f.code)
            if (op.op == Op::indirect)
                bindCallbacks(op.name, fd == root ? units.callbackTargets : units.callbackLeaves);
        inst += f.code.size();
        if (p.functions.size() >= 4096 || inst > 500000)
            reject("reachable IR limit");
        p.functions.emplace(name, std::move(f));
    }
    for (auto &[symbol, type] : candidates) {
        auto &body = p.functions.at(symbol);
        if (body.code.empty() || body.code.front().op == Op::unsupported)
            continue;
        Inst tag;
        tag.name = "@callback-body:" + type;
        tag.next = body.entry;
        body.entry = body.code.size();
        body.code.push_back(std::move(tag));
    }
    return p;
}

Program from_clang(const std::vector<std::string> &paths, const std::string &entry,
                   const std::vector<std::string> &flags) {
    auto units = parse_units(paths, flags);
    return lower_entry(units, entry);
}
void each_source(const std::string &path, const std::vector<std::string> &flags,
                 const std::function<void(const std::string &, const LoadEntry &)> &visit) {
    std::vector<std::string> paths{path}, options;
    for (auto &flag : flags) {
        if (flag.rfind("--unit=", 0) == 0)
            paths.push_back(flag.substr(7));
        else
            options.push_back(flag);
    }
    auto units = parse_units(paths, options);
    auto &sm = units.trees.front()->getSourceManager();
    for (auto &[name, defs] : units.definitions) {
        for (auto *fd : defs) {
            if (&fd->getASTContext() != &units.trees.front()->getASTContext() ||
                !sm.isWrittenInMainFile(sm.getExpansionLoc(fd->getLocation())))
                continue;
            visit(name, [&](const std::string &key) { return lower_entry(units, key); });
            break;
        }
    }
}
Program from_clang(const std::string &path, const std::string &entry,
                   const std::vector<std::string> &flags) {
    return from_clang(std::vector<std::string>{path}, entry, flags);
}
} // namespace xv
