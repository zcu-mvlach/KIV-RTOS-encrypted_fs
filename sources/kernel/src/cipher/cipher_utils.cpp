#include <cipher/cipher_utils.h>

namespace {
    constexpr uint32_t U32_Bytes = sizeof(uint32_t);
}

void Secure_Zero(void *ptr, uint32_t length) {
    if (ptr == nullptr) {
        return;
    }

    volatile uint8_t *p = static_cast<uint8_t *>(ptr);

    for (uint32_t i = 0; i < length; i++) {
        p[i] = 0;
    }
}

bool Const_Time_Equal(const uint8_t* block_a, const uint8_t* block_b, uint32_t length) {
    uint8_t diff = 0;

    for (uint32_t i = 0; i < length; i++) {
        diff |= static_cast<uint8_t>(block_a[i] ^ block_b[i]);
    }

    return diff == 0;
}

void Store_U32_LE(uint8_t* distance, uint32_t value) {
    for (uint32_t i = 0; i < U32_Bytes; i++) {
        distance[i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

uint32_t Load_U32_LE(const uint8_t* source) {
    uint32_t result = 0;

    for (uint32_t i = 0; i < U32_Bytes; i++) {
        result |= static_cast<uint32_t>(source[i]) << (8 * i);
    }

    return result;
}