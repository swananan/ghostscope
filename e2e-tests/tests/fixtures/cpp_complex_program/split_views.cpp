#include <string_view>

// Keep the incoming register pairs live at the entry probe.
extern "C" __attribute__((noinline)) void split_views(
    std::string_view text, std::string_view empty, std::string_view longer) {
    asm volatile("" : : "r"(text.data()), "r"(text.size()), "r"(empty.data()),
                        "r"(empty.size()), "r"(longer.data()), "r"(longer.size())
                 : "memory");
}
