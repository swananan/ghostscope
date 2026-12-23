#include <array>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <unistd.h>

namespace demo {
std::string small("a\0b", 3);
std::string large("a long string that needs heap storage");
std::string empty;
std::string limit(22, 's');
std::string beyond(23, 'h');
std::string_view view(small);
std::vector<int> values{11, -22, 33, 44};
std::vector<int> vacant;
std::vector<std::string> names{small, large};
std::array<int, 3> fixed{2, 4, 6};
std::array<int, 0> zero{};
std::span<int> dynamic(values);
std::span<const int, 3> span(fixed);
std::span<int> none;
std::vector<bool> flags{true, false};
std::wstring wide(L"not bytes");
template <typename T> struct vector { T *__begin_, *__end_, *__cap_; };
vector<int> fake{};
struct Base { int val, other; };
struct Derived : Base { struct { int val; }; };
Derived hidden{{17, 44}, {23}};
}

extern "C" __attribute__((noinline)) void libcxx_probe(std::string_view arg) {
    asm volatile("" : : "r"(arg.data()), "r"(arg.size()) : "memory");
}

extern "C" __attribute__((noinline)) void split_probe(std::span<int> window,
                                                      std::array<long, 2> pair) {
    asm volatile("" : : "r"(window.data()), "r"(window.size()),
                        "r"(pair[0]), "r"(pair[1]) : "memory");
}

__attribute__((noinline)) void barrier() {
    asm volatile("" : : : "memory");
}

// Keep only the length live across a call so optimized DWARF can describe
// the string_view as an unavailable pointer followed by a register.
extern "C" __attribute__((noinline)) void partial_probe(const char *data, size_t size) {
    std::string_view partial(data, size);
    barrier();
#line 100 "partial_view.cpp"
    asm volatile("" : : "r"(partial.size()) : "memory");
}

int main() {
    for (;;) {
        libcxx_probe(demo::view);
        split_probe(demo::dynamic, {37, 53});
        partial_probe(demo::view.data(), demo::view.size());
        usleep(10000);
    }
}
