// Emit the oracle from the same objects that the uprobes will observe.
#include <cstdint>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>
#ifdef WITH_LLVM
#include "llvm/Demangle/Demangle.h"
#endif

namespace sample {
std::string empty, sso = "123456789abcdef", heap = sso + "Z", bytes("a\0b", 3);
std::vector<int> none, numbers{109, -203, 407}, bulk;
std::map<std::string, int> counts{{"zx", 19}, {"ab", -47}}, blank;
std::optional<int> absent, negative{-12345};
std::optional<std::vector<std::string>> deep{{"r", "bl"}};
std::vector<std::optional<int>> mixed{std::nullopt, -67, 501};
std::vector<short> small{-32768, -7, 32767};
std::vector<unsigned long long> wide{0, 18446744073709551613ULL};
std::string_view null_view, tail(heap.data() + 12, 4);
std::string other("a\0c", 3);
std::map<int, int> tree{{9, -9}, {3, -3}, {11, -11}, {2, -2}, {4, -4},
                        {8, -8}, {7, -7}, {6, -6}, {1, -1}, {5, -5}};
std::variant<int, std::string> text{heap}, number{-710};
std::variant<int, int> repeated{std::in_place_index<1>, -23};

struct Item {
    int id;
};
std::unique_ptr<Item> unique(new Item{201});
std::shared_ptr<Item> owner(new Item{-92});
std::shared_ptr<Item> alias(owner, nullptr);
std::weak_ptr<Item> weak = owner, expired = std::make_shared<Item>();
struct Batch {
    int marker;
    std::vector<int> values;
};
Batch batch{703, {15, -18, 101}};

std::string quoted(const std::string &value) {
    std::string result = "\"";
    for (char c : value)
        result += c ? std::string(1, c) : "\\0";
    return result + "\"";
}

template <typename T, typename Render>
std::string sequence(const T &values, Render render, size_t cap = SIZE_MAX,
                     const char *limit = "capture") {
    std::string out = "[";
    size_t i = 0;
    for (auto &item : values) {
        if (i == cap)
            return out + "] <truncated: " + limit + " limit>";
        if (i++)
            out += ", ";
        out += render(item);
    }
    return out + "]";
}

template <typename T>
void check(const char *probe, const char *expression, const T &value) {
    std::cout << probe << '\t' << expression << '\t' << value << '\n';
}

// Distinct symbols let a layout rejection leave unrelated probes usable.
#define PROBE(name) extern "C" __attribute__((noinline)) void name() { asm volatile("nop" ::: "memory"); }
PROBE(probe_strings)
PROBE(probe_vector)
PROBE(probe_map)
PROBE(probe_optional)
PROBE(probe_variant)
PROBE(probe_handles)
PROBE(probe_nested)
PROBE(probe_limit)
PROBE(probe_mixed)
PROBE(probe_tree)
PROBE(probe_width)
PROBE(probe_compound)
PROBE(probe_views)
extern "C" __attribute__((noinline)) void probe_batch(const Batch &arg) {
    asm volatile("" : : "r"(&arg) : "memory");
}

void oracle() {
    auto decimal = [](int v) { return std::to_string(v); };
    auto pair = [](const auto &p) {
        return "pair { first: " + quoted(p.first) + ", second: " + std::to_string(p.second) + " }";
    };
#define VALUE(group, expr, expected) check("probe_" #group, "sample::" #expr, expected)
#define BOOLEAN(group, expr) VALUE(group, expr, (expr) ? "true" : "false")
#define SCALAR(group, expr) VALUE(group, expr, expr)
    VALUE(strings, empty, quoted(empty));
    VALUE(strings, sso, quoted(sso));
    VALUE(strings, heap, quoted(heap));
    VALUE(strings, bytes, quoted(bytes));
    SCALAR(strings, bytes.length());
    BOOLEAN(strings, bytes == "a");
    BOOLEAN(strings, sso == sample::heap);
    BOOLEAN(strings, bytes != sample::other);
    VALUE(views, null_view, quoted(std::string(null_view)));
    VALUE(views, tail, quoted(std::string(tail)));
    BOOLEAN(views, null_view == "");
    BOOLEAN(views, tail == "defZ");
    SCALAR(views, tail.size());
    VALUE(vector, none, sequence(none, decimal));
    SCALAR(vector, none.empty());
    VALUE(vector, numbers, sequence(numbers, decimal));
    SCALAR(vector, numbers[1]);
    SCALAR(vector, numbers.capacity());
    VALUE(map, counts, sequence(counts, pair));
    VALUE(map, blank, sequence(blank, pair));
    SCALAR(map, counts.size());
    SCALAR(map, blank.empty());
    SCALAR(optional, absent.has_value());
    SCALAR(optional, negative.value());
    auto optional = [&](const auto &v) {
        return v ? "optional::value(" + decimal(*v) + ")" : "optional::empty";
    };
    VALUE(optional, absent, optional(absent));
    VALUE(optional, negative, optional(negative));
    SCALAR(variant, text.index());
    VALUE(variant, text, "variant::alternative_1(" + quoted(std::get<1>(text)) + ")");
    VALUE(variant, number, "variant::alternative_0(" + decimal(std::get<0>(number)) + ")");
    VALUE(variant, repeated, "variant::alternative_1(" + decimal(std::get<1>(repeated)) + ")");
    SCALAR(handles, unique->id);
    SCALAR(handles, owner->id);
    BOOLEAN(handles, alias == nullptr);
    SCALAR(handles, alias.use_count());
    SCALAR(handles, weak.use_count());
    SCALAR(handles, expired.expired());
    VALUE(nested, deep, "optional::value(" + sequence(*deep, quoted) + ")");
    SCALAR(nested, deep->size());
    VALUE(nested, deep.value()[1], quoted(deep.value()[1]));
    VALUE(mixed, mixed, sequence(mixed, optional));
    SCALAR(mixed, mixed[1].value());
    SCALAR(mixed, mixed[0].has_value());
    VALUE(tree, tree, sequence(tree, [&](const auto &p) {
        return "pair { first: " + decimal(p.first) + ", second: " + decimal(p.second) + " }";
    }, 4, "element"));
    SCALAR(tree, tree.size());
    SCALAR(width, small[0]);
    SCALAR(width, small.back());
    BOOLEAN(width, small[1] < 0);
    SCALAR(width, wide[1]);
    BOOLEAN(width, wide[1] > 99);
    SCALAR(width, wide[1] / 3);
    SCALAR(width, wide[1] >> 63);
    BOOLEAN(width, wide.back() > 99);
    check("probe_width", "99 < sample::wide[1]", 99 < wide[1] ? "true" : "false");
    // Keep the parentheses in the trace script and evaluate the same expression in C++.
#define COMPOUND(expr) check("probe_compound", #expr, (expr))
    std::cout << std::boolalpha;
    COMPOUND((sample::wide[1] + 0) > 99);
    COMPOUND((sample::wide[1] / 1) > 99);
    COMPOUND((sample::wide[1] + 0) >> 63);
    COMPOUND((sample::wide[1] + 0) / 3);
    COMPOUND(sample::wide[1] / 1);
    COMPOUND((sample::wide[1] >> 0) > 99);
    COMPOUND((sample::wide[1] | 0) >> 63);
    COMPOUND((sample::small[1] + 0) < 0);
    std::cout << std::noboolalpha;
#undef COMPOUND
    VALUE(limit, bulk, sequence(bulk, decimal, 256 / sizeof(int)));
    SCALAR(limit, bulk.size());
    SCALAR(limit, bulk.back());
    check("probe_batch", "arg.marker", batch.marker);
    check("probe_batch", "arg.values[1]", batch.values[1]);
    check("probe_batch", "arg.values", sequence(batch.values, decimal));
}
} // namespace sample

int main() {
    using namespace sample;
    for (int i = 0; i < 67; ++i)
        bulk.push_back(1001 - i * 37);
    oracle();
#ifdef WITH_LLVM
    const std::string symbol = "_ZN4demo7processEi";
    std::string result = llvm::demangle(symbol);
    check("llvm::nonMicrosoftDemangle", "Result", quoted(result));
    check("llvm::nonMicrosoftDemangle", "MangledName", quoted(symbol));
#endif
    std::cout << "READY" << std::endl;
    while (std::cin.get() == 'x') {
        probe_strings();
        probe_vector();
        probe_map();
        probe_optional();
        probe_variant();
        probe_handles();
        probe_nested();
        probe_limit();
        probe_mixed();
        probe_tree();
        probe_width();
        probe_compound();
        probe_views();
        probe_batch(batch);
#ifdef WITH_LLVM
        auto copy = result;
        if (!llvm::nonMicrosoftDemangle(symbol, copy))
            return 2;
#endif
        std::cout << "DONE" << std::endl;
    }
}
