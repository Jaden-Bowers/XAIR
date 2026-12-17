struct Leaf;
struct Base {
    virtual Leaf *asLeaf() { return nullptr; }
};
struct Leaf : Base {
    Leaf *asLeaf() override { return this; }
};
struct Other : Base {
    Leaf *unrelated() { return nullptr; }
};
Leaf *virtual_result(Base *node) {
    return node->asLeaf();
}
int virtual_branch(Base *node, int left, int right) {
    return node->asLeaf() ? left : right;
}
Leaf *virtual_unlisted(Leaf *node) {
    return node->asLeaf();
}
Leaf *other_method(Other *node) {
    return node->unrelated();
}
