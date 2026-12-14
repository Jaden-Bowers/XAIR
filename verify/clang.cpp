// Lower the supported sequential source subset directly from Clang's typed
// AST. Do not infer an operation from its spelling or silently skip effects.
#include "ir.hpp"
#include <clang/AST/ASTContext.h>
#include <clang/AST/Attr.h>
#include <clang/AST/DeclCXX.h>
#include <clang/AST/DeclTemplate.h>
#include <clang/AST/ExprCXX.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Basic/TargetInfo.h>
#include <clang/Basic/Version.h>
#include <clang/Frontend/ASTUnit.h>
#include <clang/Tooling/Tooling.h>
#include <fstream>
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
    std::vector<std::unique_ptr<ASTUnit>> trees;
    std::map<std::string, std::vector<const FunctionDecl *>> definitions;
    std::map<std::string, const FunctionDecl *> pending;
    std::string abi;
    void collect(const DeclContext *dc) {
        for (auto *d : dc->decls()) {
            if (auto *fd = dyn_cast<FunctionDecl>(d)) {
                if (fd->doesThisDeclarationHaveABody() && !fd->isDependentContext())
                    definitions[fd->getQualifiedNameAsString()].push_back(fd);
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
        if (it == definitions.end() || it->second.size() != 1)
            reject("missing or ambiguous definition " + name);
        return it->second.front();
    }
    static void checkCallable(const FunctionDecl *fd) {
        auto *method = dyn_cast<CXXMethodDecl>(fd);
        if ((method && !method->isStatic()) || fd->isVariadic() || fd->isNoReturn() || fd->isWeak() ||
            (fd->isTemplated() && !fd->isFunctionTemplateSpecialization()) || fd->isDependentContext() ||
            fd->isInvalidDecl() || fd->hasAttr<NonNullAttr>() || fd->hasAttr<ReturnsNonNullAttr>() ||
            fd->hasAttr<NakedAttr>() || fd->hasAttr<TargetClonesAttr>() || fd->hasAttr<AsmLabelAttr>() ||
            fd->hasAttr<IFuncAttr>() || fd->hasAttr<AliasAttr>() || fd->hasAttr<ReturnsTwiceAttr>() ||
            fd->hasAttr<AssumeAlignedAttr>() || fd->hasAttr<PureAttr>() || fd->hasAttr<ConstAttr>())
            reject("unsupported call " + fd->getQualifiedNameAsString());
    }
    std::string request(const FunctionDecl *decl) {
        auto name = decl->getQualifiedNameAsString();
        checkCallable(decl);
        auto *fd = decl->getDefinition();
        if (!fd) {
            fd = unique(name);
            if (!decl->isExternallyVisible() || !fd->isExternallyVisible() ||
                decl->isExternC() != fd->isExternC() || signature(fd) != signature(decl))
                reject("incompatible declaration " + name);
        }
        if (decl != fd)
            checkCallable(fd);
        auto ins = pending.emplace(name, fd);
        if (!ins.second && ins.first->second != fd)
            reject("ambiguous reachable function " + name);
        return name;
    }
};

class Lower {
    Units &units;
    ASTContext &ctx;
    Function f;
    std::map<const ValueDecl *, Id> locals;
    std::map<std::pair<const ValueDecl *, const ValueDecl *>, Id> fields;
    std::set<Id> objects;
    std::set<std::string> names;
    std::vector<Id> live;
    struct Loop {
        size_t mark;
        std::vector<Id> breaks, continues;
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

    Slot scalar(QualType t) const {
        if (t.isVolatileQualified() || t.isRestrictQualified() || t.hasAddressSpace() ||
            t->isAtomicType())
            reject("unsupported qualifier");
        if (t->isPointerType()) {
            if (ctx.getTypeSize(t) != 64 || t->getPointeeType().isVolatileQualified())
                reject("unsupported pointer type");
            return {"", 64, false, 1, true};
        }
        if (!t->isIntegerType() || t->isEnumeralType() || t->isBitIntType() || ctx.getTypeSize(t) > 64)
            reject("unsupported scalar " + t.getAsString());
        return {"", t->isBooleanType() ? 1u : unsigned(ctx.getTypeSize(t)), t->isSignedIntegerType()};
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
        if (f.slots[src].bits == to.bits && f.slots[src].sign == to.sign)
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
    struct Place {
        Id object = none, ptr = none;
    };
    Place locate(const Expr *e) {
        e = e->IgnoreParens();
        scalar(e->getType());
        if (auto *r = dyn_cast<DeclRefExpr>(e))
            return {local(r), none};
        if (auto *member = dyn_cast<MemberExpr>(e); member && !member->isArrow()) {
            auto *base = dyn_cast<DeclRefExpr>(member->getBase()->IgnoreParens());
            if (base) {
                auto it = fields.find({base->getDecl(), member->getMemberDecl()});
                if (it != fields.end())
                    return {it->second, none};
            }
            reject("unsupported aggregate access");
        }
        if (auto *u = dyn_cast<UnaryOperator>(e); u && u->getOpcode() == UO_Deref)
            return {none, eval(u->getSubExpr())};
        if (auto *sub = dyn_cast<ArraySubscriptExpr>(e)) {
            if (sub->HasSideEffects(ctx))
                reject("effectful subscript");
            Id base = eval(sub->getBase()), index = eval(sub->getIdx());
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
    Id mutate(const BinaryOperator *e) {
        auto *lhs = e->getLHS();
        if (lhs->HasSideEffects(ctx) || lhs->getType().isConstQualified())
            reject("effectful or const destination");
        if (e->getRHS()->HasSideEffects(ctx) && !isa<DeclRefExpr>(lhs->IgnoreParens()))
            reject("unspecified assignment order");
        Place p = locate(lhs);
        Id v = eval(e->getRHS());
        if (auto *ca = dyn_cast<CompoundAssignOperator>(e)) {
            if (e->getRHS()->HasSideEffects(ctx) || lhs->getType()->isPointerType())
                reject("unsupported compound assignment");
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
        if (!t->isIntegerType() || t->isBooleanType() || t.isConstQualified() ||
            lhs->HasSideEffects(ctx))
            reject("unsupported increment");
        Place p = locate(lhs);
        Id old = read(p, t);
        if (e->isPostfix())
            old = result(scalar(t), Op::copy, old);
        Slot calc = scalar(ctx.isPromotableIntegerType(t) ? ctx.getPromotedIntegerType(t) : t);
        Id promoted = convert(old, calc);
        Id one = result(calc, Op::constant, none, none, 1);
        Id updated =
            convert(result(calc, e->isIncrementOp() ? Op::add : Op::sub, promoted, one), scalar(t));
        assign(p, updated);
        return e->isPostfix() ? old : updated;
    }
    Id invoke(const CallExpr *e) {
        auto *direct = e->getDirectCallee();
        if (isa<CXXMemberCallExpr>(e) || isa<CXXOperatorCallExpr>(e) ||
            e->getCallee()->HasSideEffects(ctx) || e->isLValue() || e->isXValue())
            reject("unsupported call expression");
        if (direct) {
            auto *ref = dyn_cast<DeclRefExpr>(e->getCallee()->IgnoreParenImpCasts());
            if (!ref || ref->getDecl() != direct)
                reject("unsupported callee conversion");
        }
        std::vector<Id> args;
        Id target = direct ? none : eval(e->getCallee());
        for (auto *arg : e->arguments()) {
            // In C the callee expression and even a single argument
            // may be evaluated in either order. The argument can replace
            // a callback in its slot before the indirect call consumes it.
            if ((!direct || e->getNumArgs() > 1) && arg->HasSideEffects(ctx))
                reject("unspecified argument order");
            args.push_back(eval(arg));
        }
        Id dst = e->getType()->isVoidType() ? none : add(scalar(e->getType()));
        Id i = emit(direct ? Op::call : Op::indirect, dst, target);
        f.code[i].args = std::move(args);
        if (direct)
            f.code[i].name = units.request(direct);
        return dst;
    }
    Id castValue(const CastExpr *c, bool effects) {
        const Expr *e = c->getSubExpr();
        if (c->getType()->isVariablyModifiedType())
            reject("evaluated cast bound");
        if (c->getType()->isPointerType() && e->getType()->isPointerType() &&
            !c->getType()->getPointeeType().isAtLeastAsQualifiedAs(e->getType()->getPointeeType(), ctx))
            reject("discarded pointer qualifier");
        switch (c->getCastKind()) {
        case CK_BitCast: {
            if (!c->getType()->isPointerType() || !e->getType()->isPointerType())
                reject("non-pointer bitcast");
            QualType target = c->getType()->getPointeeType(), source = e->getType()->getPointeeType();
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
            if (!target->isCharType() || !source->isIntegerType() || source->isBooleanType())
                reject("unsupported pointer view");
            scalar(source);
            scalar(c->getType());
            return eval(e, effects);
        }
        case CK_ToVoid:
            discard(e, effects);
            return none;
        case CK_NoOp:
            if (c->getType()->isPointerType() &&
                !ctx.hasSameUnqualifiedType(c->getType()->getPointeeType(),
                                            e->getType()->getPointeeType()))
                reject("pointer reinterpretation");
            return convert(eval(e, effects), scalar(c->getType()));
        case CK_LValueToRValue:
            return read(locate(e), e->getType());
        case CK_IntegralCast:
        case CK_IntegralToBoolean:
            return convert(eval(e, effects), scalar(c->getType()));
        case CK_ArrayToPointerDecay:
            if (auto *ref = dyn_cast<DeclRefExpr>(e->IgnoreParens()))
                return reference(local(ref));
            reject("nonlocal array decay");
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
    // caller local in this subset. Global access and external functions
    // are rejected when lowering all reachable callees.
    bool isolated(const Expr *e) const {
        if (!e->HasSideEffects(ctx))
            return true;
        auto *call = dyn_cast<CallExpr>(e->IgnoreParenImpCasts());
        if (!call || !call->getDirectCallee())
            return false;
        for (auto *a : call->arguments())
            if (!a->getType()->isIntegerType() || a->HasSideEffects(ctx))
                return false;
        return true;
    }
    void discard(const Expr *e, bool effects = true) {
        Id value = eval(e, effects);
        // Even a discarded conversion to an rvalue may read an undefined
        // scalar. Explicitly keep that read if no consumer will do it.
        if (value != none && !e->isGLValue() && !e->getType()->isFunctionType() && objects.count(value))
            result(scalar(e->getType()), Op::copy, value);
    }
    Id eval(const Expr *e, bool effects = false) {
        Depth limit(depth);
        e = e->IgnoreParens();
        if (auto *c = dyn_cast<CastExpr>(e))
            return castValue(c, effects);
        if (auto *r = dyn_cast<DeclRefExpr>(e)) {
            if (auto *fd = dyn_cast<FunctionDecl>(r->getDecl())) {
                Id dst = add({"", 64, false, 1, true});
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
            Id dst = add(scalar(c->getType()));
            Id branch = emit(Op::branch, none, cond);
            emit(Op::copy, dst, eval(c->getTrueExpr(), effects));
            Id jump = emit(Op::nop);
            f.code[branch].alt = pc();
            emit(Op::copy, dst, eval(c->getFalseExpr(), effects));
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
                if (isa<MemberExpr>(arg->IgnoreParens()))
                    reject("escaping aggregate field");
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
                Id neg = result({"", 1}, Op::lnot, eval(rhs, true));
                emit(Op::lnot, dst, neg);
                f.code[jump].next = pc();
                return dst;
            }
            // Calls can mutate a referenced sibling subexpression.
            if ((!isolated(lhs) && !rhs->isIntegerConstantExpr(ctx)) ||
                (!isolated(rhs) && !lhs->isIntegerConstantExpr(ctx)))
                reject("unspecified operand order");
            Id a = eval(lhs), v = eval(rhs);
            if (lhs->getType()->isPointerType() || rhs->getType()->isPointerType()) {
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
        auto *arr = ctx.getAsConstantArrayType(t);
        QualType elem = arr ? arr->getElementType() : t;
        if ((!parameter && !decl->hasLocalStorage()) || decl->hasAttr<CleanupAttr>() ||
            decl->hasAttr<NonNullAttr>() || decl->hasAttr<PassObjectSizeAttr>() ||
            decl->isInvalidDecl() || t->isVariablyModifiedType())
            reject("unsupported storage");
        // A local reference directly bound to an existing integer object
        // shares its slot and never owns an independent lifetime.
        if (!parameter && t->isLValueReferenceType() && t->getPointeeType()->isIntegerType() &&
            decl->hasInit()) {
            auto *ref = dyn_cast<DeclRefExpr>(decl->getInit()->IgnoreParens());
            if (!ref || !ctx.hasSameUnqualifiedType(ref->getType(), t->getPointeeType()))
                reject("unsupported reference binding");
            scalar(t->getPointeeType());
            locals.emplace(decl, local(ref));
            return;
        }
        // Scalar replacement is exact only for nonescaping local records.
        // No layout, padding, user code or overlapping lifetimes are inferred.
        if (auto *record = t->getAsCXXRecordDecl(); record && !parameter) {
            auto *init = dyn_cast_or_null<InitListExpr>(decl->getInit());
            if (!record->isAggregate() || !record->isTrivial() || record->isUnion() ||
                record->getNumBases() || t.isVolatileQualified() || !init || init->hasArrayFiller())
                reject("unsupported aggregate initialization");
            unsigned index = 0;
            for (auto *field : record->fields()) {
                if (field->isBitField() || field->hasAttr<NoUniqueAddressAttr>() ||
                    field->getName().empty() || !field->getType()->isIntegerType() ||
                    index >= init->getNumInits())
                    reject("unsupported aggregate field");
                Slot s = scalar(field->getType());
                s.name = decl->getNameAsString() + "." + field->getNameAsString();
                Id id = add(s);
                fields.emplace(std::make_pair(decl, field), id);
                objects.insert(id);
                live.push_back(id);
                emit(Op::begin, none, id);
                auto *value = init->getInit(index++);
                if (isa<ImplicitValueInitExpr>(value))
                    emit(Op::constant, id);
                else
                    emit(Op::copy, id, convert(eval(value), s));
            }
            if (index != init->getNumInits())
                reject("unsupported aggregate shape");
            return;
        }
        Slot s = scalar(elem);
        s.name = decl->getNameAsString();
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
        if (!list || list->getNumInits() > s.count)
            reject("array initializer");
        Id base = reference(dst);
        for (unsigned j = 0; j < s.count; ++j) {
            if (j < list->getNumInits() && list->getInit(j)->HasSideEffects(ctx))
                reject("effectful array initializer");
            Id index = result({"", 32}, Op::constant, none, none, j);
            Id ptr = result({"", 64, false, 1, true}, Op::offset, base, index, stride(elem));
            Id value = j < list->getNumInits() && !isa<ImplicitValueInitExpr>(list->getInit(j))
                           ? eval(list->getInit(j))
                           : result(scalar(elem), Op::constant);
            emit(Op::store, none, ptr, value);
        }
    }
    void close(size_t mark) {
        for (size_t i = live.size(); i > mark; --i)
            emit(Op::end, none, live[i - 1]);
    }
    void scope(const Stmt *s) {
        size_t mark = live.size();
        statement(s);
        close(mark);
        live.resize(mark);
    }
    void loop(const Expr *cond, const Stmt *body, const Expr *step, bool post) {
        Id start = pc(), branch = none;
        if (!post && cond)
            branch = emit(Op::branch, none, eval(cond, true));
        loops.push_back({live.size(), {}, {}});
        scope(body);
        Id again = pc();
        if (step)
            discard(step);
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
    }
    void statement(const Stmt *s) {
        Depth limit(depth);
        if (isa<NullStmt>(s)) {
            emit(Op::nop);
            return;
        }
        if (auto *body = dyn_cast<CompoundStmt>(s)) {
            size_t mark = live.size();
            for (auto *child : body->body())
                statement(child);
            close(mark);
            live.resize(mark);
            return;
        }
        if (auto *label = dyn_cast<LabelStmt>(s)) {
            Id at = pc();
            statement(label->getSubStmt());
            if (at == pc())
                emit(Op::nop);
            if (!f.code[at].label.empty())
                reject("overlapping labels");
            f.code[at].label = label->getName();
            return;
        }
        if (auto *d = dyn_cast<DeclStmt>(s)) {
            for (auto *decl : d->decls()) {
                if (auto *vd = dyn_cast<VarDecl>(decl))
                    declare(vd, false);
                else if (auto *td = dyn_cast<TypedefNameDecl>(decl)) {
                    if (td->getUnderlyingType()->isVariablyModifiedType())
                        reject("evaluated typedef bound");
                } else
                    reject("unsupported declaration");
            }
            return;
        }
        if (auto *ret = dyn_cast<ReturnStmt>(s)) {
            Id value = ret->getRetValue() ? eval(ret->getRetValue(), true) : none;
            emit(Op::ret, none, value);
            return;
        }
        if (auto *test = dyn_cast<IfStmt>(s)) {
            if (test->getInit() || test->getConditionVariable() || test->isConsteval() ||
                test->isConstexpr())
                reject("unsupported if statement");
            Id b = emit(Op::branch, none, eval(test->getCond(), true));
            scope(test->getThen());
            Id j = emit(Op::nop);
            f.code[b].alt = pc();
            if (test->getElse())
                scope(test->getElse());
            f.code[j].next = pc();
            return;
        }
        if (auto *w = dyn_cast<WhileStmt>(s)) {
            if (w->getConditionVariable())
                reject("condition declaration");
            loop(w->getCond(), w->getBody(), nullptr, false);
            return;
        }
        if (auto *w = dyn_cast<DoStmt>(s)) {
            loop(w->getCond(), w->getBody(), nullptr, true);
            return;
        }
        if (auto *w = dyn_cast<ForStmt>(s)) {
            if (w->getConditionVariable())
                reject("condition declaration");
            size_t mark = live.size();
            if (w->getInit())
                statement(w->getInit());
            loop(w->getCond(), w->getBody(), w->getInc(), false);
            close(mark);
            live.resize(mark);
            return;
        }
        if (isa<BreakStmt>(s) || isa<ContinueStmt>(s)) {
            if (loops.empty())
                reject("invalid loop jump");
            auto &l = loops.back();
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
    Function lower(const FunctionDecl *fd) {
        f.name = fd->getQualifiedNameAsString();
        if (!fd->getReturnType()->isVoidType())
            scalar(fd->getReturnType());
        for (auto *p : fd->parameters())
            declare(p, true);
        f.params = fd->getNumParams();
        statement(fd->getBody());
        if (fd->getReturnType()->isVoidType())
            emit(Op::ret);
        else if (fd->isMain())
            emit(Op::ret, none, result(scalar(fd->getReturnType()), Op::constant));
        else
            f.code[emit(Op::unsupported)].name = "missing return";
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
    return result;
}
} // namespace

static Units parse_units(const std::vector<std::string> &paths, const std::vector<std::string> &flags) {
    if (paths.empty() || paths.size() > 128)
        reject("translation unit limit");
    Units units;
    size_t remaining = 32 * 1024 * 1024;
    size_t astBudget = 512u * 1024u * 1024u;
    auto args = checkedFlags(flags);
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
    return units;
}
static Program lower_entry(Units &units, const std::string &entry) {
    units.pending.clear();
    Program p;
    p.abi = units.abi;
    units.request(units.unique(entry));
    size_t inst = 0;
    while (!units.pending.empty()) {
        auto it = units.pending.begin();
        auto name = it->first;
        auto fd = it->second;
        units.pending.erase(it);
        if (p.functions.count(name)) {
            if (units.unique(name) != fd)
                reject("ambiguous function " + name);
            continue;
        }
        Function f = Lower(units, fd->getASTContext()).lower(fd);
        inst += f.code.size();
        if (p.functions.size() >= 4096 || inst > 500000)
            reject("reachable IR limit");
        p.functions.emplace(name, std::move(f));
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
    auto units = parse_units({path}, flags);
    auto &sm = units.trees.front()->getSourceManager();
    for (auto &[name, defs] : units.definitions) {
        for (auto *fd : defs) {
            if (!sm.isWrittenInMainFile(sm.getExpansionLoc(fd->getLocation())))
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
