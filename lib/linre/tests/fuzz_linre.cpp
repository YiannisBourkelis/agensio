// libFuzzer target for linre: tests/check.hpp says what an input is and what is held. The run's
// timeout catches a pattern and text whose matching is not linear.
#include <cstddef>
#include <cstdint>

#include "check.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    linre_check::any(data, size);
    return 0;
}
