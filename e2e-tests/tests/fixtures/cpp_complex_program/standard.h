#pragma once
#include <array>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

namespace api {
struct User {
    int id;
};
struct Request {
    std::string method, url;
    std::vector<int> headers;
    std::optional<User> user;
};
std::shared_ptr<Request> request(new Request{"POST", "/find", {10, 20, 30}, User{42}}), none;
std::weak_ptr<Request> weak = request, expired = std::make_shared<Request>();
std::unique_ptr<User> ptr(new User{51});
std::reference_wrapper<User> ref = *ptr;
struct Holder {
    int &number;
};
int number = 73;
std::shared_ptr<Holder> shared_holder(new Holder{number});
std::optional<Holder> optional_holder{Holder{number}};
std::optional<int> missing;
std::optional<std::vector<User>> no_group;
std::unique_ptr<std::string> label = std::make_unique<std::string>("ready");
std::shared_ptr<std::string> no_label;
std::pair<int, std::string> pair{7, "hello"};
std::tuple<int, long, int> triple{8, 9, 10};
std::variant<int, std::string> choice = std::string("chosen");
struct Throwing {
    explicit Throwing(int) { throw 1; }
    Throwing(Throwing &&) noexcept(false) {}
};
std::variant<int, Throwing> no_value;
inline void make_valueless() {
    try {
        no_value.emplace<1>(0);
    } catch (int) {
        // A failed construction leaves this libstdc++ variant valueless.
    }
}
struct WideBits {
    unsigned long long u33 : 33;
    unsigned long long u40 : 40;
    unsigned long long u48 : 48;
    unsigned long long u56 : 56;
};
WideBits bits{(1ULL << 33) - 1, 2, 3, 4};
unsigned int shift = 9;
unsigned long long shifted = bits.u33 << shift;
std::vector<unsigned long long> wide{18446744073709551613ULL};
std::vector<std::string> names{"alpha", "omega"};
std::vector<std::shared_ptr<Request>> items{request, none};
std::optional<std::vector<User>> group = std::vector<User>{{101}, {102}};
std::array<int, 3> a{21, 22, 23};
std::array<int, 0> zero_array{};
std::span<int, 0> zero_span(a.data(), 0);
std::span<int> s(a);
std::span<int, 3> ss(a);
std::map<std::string, int> counts{{"a", 1}, {"b", 2}, {"c", 3}};
std::set<int> ordered{7, 6, 5};
std::list<int> chain{41, 42, 43};
std::unordered_map<int, int> index{{1, 11}, {2, 22}};
std::unordered_set<int> hash{12, 13};
std::deque<int> queue = [] {
    std::deque<int> q;
    for (int i = 0; i < 132; ++i)
        q.push_back(i);
    for (int i = 0; i < 126; ++i)
        q.pop_front();
    return q;
}();
std::list<int> empty_list;
std::list<int> long_list{1, 2, 3, 4, 5, 6, 7, 8, 9};
std::string zeros("a\0b", 3);
std::string_view same("a\0b", 3), different("a\0c", 3);
std::string oversized(1024, 'x');
struct Server {
    __attribute__((noinline)) void handle(const std::shared_ptr<Request> &request) {
        asm volatile("" ::"r"(request.get()) : "memory");
    }
};
} // namespace api
