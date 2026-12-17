#pragma once
#include "store.hpp"
#include <map>

namespace flow {
struct Input {
    Id src, argument = none, pred = none;
    Id role = data;
};
struct Node {
    std::string kind, op, name, storage, type, callee;
    Id block = none, param = none, line = 0, index = none, extent = none;
    Id base = none, update = none, guard = none;
    Id callback = none;
    std::string reference, globalCallback;
    std::string typedefName;
    std::vector<std::string> table;
    std::string globalKey;
    bool readsOnly = false;
    bool tracked = false, modeled = false;
    bool unionMember = false;
    // Compact keeps ordered memory events independent of ordinary returns.
    bool member = false, bound = false, outgoing = false;
    bool resident = false, arrow = false, externalStorage = false;
    std::string range;
    std::string writeField, writeType;
    bool fresh = false;
    bool writesAnyGlobal = true, writesAnyArg = true;
    Mask writtenArgs = 0;
    std::vector<std::string> writtenGlobals;
    Id destination = none;
    Id streamBase = none, elementOffset = 0, width = 0;
    // Destination and sources for writes performed by a call, separate
    // from the call's return dependencies.
    std::map<Id, std::vector<Id>> effects;
    std::map<Id, Id> effectGuards;
    Id receiver = none;
    Id effectAddress = none;
    Id projectionBase = none;
    bool indirect = false, partial = false, hasConstant = false, postfix = false;
    int64_t constant = 0;
    std::vector<Input> inputs;
    std::vector<Id> body, pred, succ;
    std::vector<Id> referenceArgs;
    std::vector<std::pair<Id, Id>> initializers;
    bool variable() const { return kind == "object" || kind == "parameter"; }
    bool array() const { return type.find('[') != std::string::npos; }
};
struct Source {
    Id heap = none;
    bool missingOperand = false;
    bool state = false;
    bool standardWidths = false;
    std::string id, name, symbol;
    Id issues = 0, params = 0;
    std::vector<Node> nodes;
    std::vector<Id> blocks;
};
Plan lower(const Source &, Mode);
void modelState(Source &);
std::vector<Id> reachingTargets(const Source &, Id);
bool versionMemory(Source &, const Source &);
void trimAssertions(Source &);
Id scalarWidth(const std::string &);
} // namespace flow
