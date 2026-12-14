// Ordinary value-flow examples. Lifted as source only.
struct Pair { int left, right; };
int overwrite_field(int a,int b) { Pair v; v.left=a; v.left=b; return v.left; }
int separate_fields(int a,int b) { Pair v; v.left=a; v.right=b; return v.left; }
int update_member(Pair *v,int x) { v->right=x; return v->right; }
int read_member(Pair *v) { return v->left; }
int pointer_local(int a,int b) { int x=a; int *p=&x; *p=b; return x; }
int pointer_read(int a,int b) { int x=a; int *p=&x; x=b; return *p; }
int pointer_chain(int a,int b) { int x=a; int *p=&x; int *q=p; *q=b; return x; }
int conditional_update(int a,int b,int flag) {
    int x=a; int *p=&x;
    if (flag) *p=b;
    return x;
}
int reference_local(int a,int b) { int x=a; int& alias=x; alias=b; return x; }
int pointer_param(int *p,int x) { *p=x; return *p; }
int array_index(const int *p, unsigned i) { return p[i]; }
int keep_first(int x,int) { return x; }
int callback(int a,int b) { auto op=keep_first; return op(b,a); }
int callback_chain(int a,int b) { auto op=keep_first; auto f=op; return f(a,b); }
extern "C" void put(int*,int);
int setter(int a,int b) { int x=a; put(&x,b); return x; }
int setter_alias(int a,int b) { int x=a; int *p=&x; put(p,b); return *p; }
void replace_ref(int& dst,int src) { dst=src; }
int ref_call(int a,int b) { replace_ref(a,b); return a; }
void plus_ref(int& dst,int src) { dst+=src; }
int ref_add(int a,int b) { plus_ref(a,b); return a; }
int get(const int *p) { return *p; }
int via_get(int a,int b) { int x=a; int *p=&x; x=b; return get(p); }
int via_call(int a,int b) { put(&a,b); return get(&a); }
extern "C" unsigned long strlen(const char*);
int length(const char* s) { return strlen(s); }
extern "C" void* memcpy(void*, const void*, unsigned long);
int byte_copy(char* p,const char *q) { memcpy(p,q,1); return *p; }
extern int mystery(int);
int missing(int a) { return mystery(a); }
int second(int,int y) {return y;}
int uncertain(int a,int b,int flag) {auto f=keep_first; if(flag) f=second; return f(a,b);}
int variadic(int a,...) { return a; }
int var_call(int a,int b) {return variadic(a,b);}
int maybe_alias(int* p,int* q,int x) { *p=x; return *q; }
int rebound(int a,int b,int flag,int x) {
    int *p=&a;
    if(flag) p=&b;
    *p=x;
    return a;
}
