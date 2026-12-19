#include <iostream>
#include <string>
#include <thread>
#include <chrono>
#include <cstdint>

int g_counter = 0;
const char* g_msg = "hello cpp";
static int s_internal = 123;

namespace ns1 {
struct Point { int x; int y; };

struct Outer {
    struct Nested {
        int shadow;
        int payload;
    };

    int tag;
    Nested nested;
    int tail;
};

class Foo {
public:
    static int s_val;
    __attribute__((noinline)) int bar(int v) { return v + 1; }
    __attribute__((noinline)) int bar(double d) { return (int)d + 2; }
};

int Foo::s_val = 7;

__attribute__((noinline)) int add(int a, int b) { return a + b; }
__attribute__((noinline)) int add(double a, double b) { return (int)(a + b); }

__attribute__((noinline)) int nested_member_probe(int v) {
    volatile Outer outer = {
        101,
        {202 + v, 303},
        404,
    };
    Outer* o = (Outer*)&outer;
    volatile std::uintptr_t sink = (std::uintptr_t)o + (std::uintptr_t)o->nested.shadow;
    return (int)sink;
}

struct BlockPathBox { int m; };
volatile int block_path_sink;

__attribute__((noinline)) int sibling_block_member_probe(int x) {
    { int v0  = x; block_path_sink = v0;  }
    { int v1  = x; block_path_sink = v1;  }
    { int v2  = x; block_path_sink = v2;  }
    { int v3  = x; block_path_sink = v3;  }
    { int v4  = x; block_path_sink = v4;  }
    { int v5  = x; block_path_sink = v5;  }
    { int v6  = x; block_path_sink = v6;  }
    { int v7  = x; block_path_sink = v7;  }
    { int v8  = x; block_path_sink = v8;  }
    { int v9  = x; block_path_sink = v9;  }
    { int v10 = x; block_path_sink = v10; }
    { int v11 = x; block_path_sink = v11; }
    { int v12 = x; block_path_sink = v12; }
    { int v13 = x; block_path_sink = v13; }
    { int v14 = x; block_path_sink = v14; }
    { int v15 = x; block_path_sink = v15; }
    { int v16 = x; block_path_sink = v16; }
    { int v17 = x; block_path_sink = v17; }
    {
        BlockPathBox b{x};
        block_path_sink = b.m;
    }
    return block_path_sink;
}

struct Base { int inherited; };
struct Derived : Base { int own; };

__attribute__((noinline)) int inherited_member_probe(Derived* d) {
    volatile int sink = d->inherited + d->own;
    return sink;
}

struct LeftBase { int conflict; };
struct RightBase { int conflict; unsigned pad : 3; unsigned code : 5; };
struct AmbiguousDerived : LeftBase, RightBase {};

__attribute__((noinline)) int ambiguous_inherited_member_probe(AmbiguousDerived* d) {
    volatile int sink = d->LeftBase::conflict + d->RightBase::conflict;
    return sink;
}

// Variables purposely ending with ::h and ::h264 to validate demangled leaf handling
int h = 5;
int h264 = 7;
}

int shared_value = 42;
namespace ns1 {
int shared_value = 64;
enum class State : unsigned { Idle, Ready = 12 };
enum class Other : unsigned { Ready = 12 };
Other other = Other::Ready;
struct Worker {
    int value;
    State state;
    static constexpr int limit = 19;
    __attribute__((noinline)) int handle(const Point& ref, int&& number,
                                          Point*& ptr, const Point* original) const {
        int shared_value = 99;
        volatile int result = value + ref.x + number + ptr->y + original->x + shared_value;
        return result;
    }
    __attribute__((noinline)) static int no_receiver(int v) { return v + 3; }
};
}

#include <string_view>
#include <vector>

namespace ns1 {
std::string short_text = "tiny";
std::string heap_text = "a string that uses heap storage";
std::string_view bytes("a\0\xff", 3);
std::string_view empty_text;
std::vector<int> ids{10, -20, 30};
std::vector<int> empty_ids;
std::vector<Point> rows{{12, 22}, {32, 42}};
std::vector<bool> flags{true};
int* second_id = &ids[1];
template<class T> struct Box { static int count; };
template<class T> int Box<T>::count = 37;
template struct Box<Box<int>>;
}

#if __cplusplus >= 202002L
#include "standard.h"
#endif

#ifdef WITH_SPLIT_VIEWS
extern "C" void split_views(std::string_view text, std::string_view empty,
                            std::string_view longer);
#endif

static void touch_globals() {
    g_counter += 1;
    s_internal += 2;
    if (g_msg[0] == '\0') std::cout << "";
}

int main() {
#if __cplusplus >= 202002L
    api::make_valueless();
    api::Server server;
#endif
    ns1::Worker worker{123, ns1::State::Ready};
    ns1::Point point{37, 41};
    ns1::Point* ptr = &point;
    ns1::Foo f;
    ns1::Derived derived;
    derived.inherited = 222;
    derived.own = 333;
    ns1::AmbiguousDerived ambiguous;
    ambiguous.LeftBase::conflict = 444;
    ambiguous.RightBase::conflict = 555;
    ambiguous.RightBase::pad = 1;
    ambiguous.RightBase::code = 23;
    int acc = 0;
    for (int i = 0; i < 50000; ++i) {
        acc += worker.handle(point, 17, ptr, &point);
        acc += ns1::Worker::no_receiver(i);
        acc += f.bar(i);
        acc += ns1::add(i, i+1);
        acc += ns1::add(1.5, 2.5);
        acc += ns1::nested_member_probe(i);
        acc += ns1::sibling_block_member_probe(i);
        acc += ns1::inherited_member_probe(&derived);
        acc += ns1::ambiguous_inherited_member_probe(&ambiguous);
#if __cplusplus >= 202002L
        server.handle(api::request);
#endif
#ifdef WITH_SPLIT_VIEWS
        split_views(ns1::bytes, ns1::empty_text, ns1::heap_text);
#endif
        touch_globals();
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
    }
    std::cout << "acc=" << acc << std::endl;
    return 0;
}
