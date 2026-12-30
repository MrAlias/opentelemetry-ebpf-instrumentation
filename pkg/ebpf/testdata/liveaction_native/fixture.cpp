// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <iostream>
#include <string>
#include <string_view>

#define EXPORTED __attribute__((noinline))

namespace shop {

class Cart {
  public:
    explicit Cart(long total) : total_(total) {}
    long discount(const std::string &coupon, long minimum);
    bool allowed(std::string by_value, int level);
    std::string describe(int id);

  private:
    long total_;
};

EXPORTED long Cart::discount(const std::string &coupon, long minimum) {
    asm volatile("" : "+r"(minimum));
    return coupon == "FROG20" && total_ > minimum ? total_ * 8 / 10 : total_;
}

EXPORTED bool Cart::allowed(std::string by_value, int level) {
    asm volatile("" : "+r"(level));
    return by_value.size() > 3 && level > 2;
}

EXPORTED std::string Cart::describe(int id) {
    asm volatile("" : "+r"(id));
    return "cart " + std::to_string(id);
}

EXPORTED std::string_view prefix(std::string_view text, long size) {
    asm volatile("" : "+r"(size));
    return text.substr(0, size);
}

} // namespace shop

int main() {
    std::cout << "READY" << std::endl;
    std::string code;
    while (std::getline(std::cin, code)) {
        shop::Cart cart(1000);
        if (shop::prefix(code, 3).size() > 3) {
            return 1;
        }
        std::cout << "RESULT discount=" << cart.discount(code, 10) << " allowed=" << cart.allowed(code, 3)
                  << " describe=" << cart.describe(7) << std::endl;
    }
}
