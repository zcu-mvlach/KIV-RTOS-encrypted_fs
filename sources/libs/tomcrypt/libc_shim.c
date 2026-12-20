#include <stddef.h>

/*
 * Standardni memcpy a memset, ktere vola LibTomCrypt
 *
 * Pozn: memcpy z stdstring.h ma opacne poradi argumentu (src, dst). Je to C++ funkce s jinym jmenem symbolu,
 * takze se s touto nepletou a kod jadra dal pouziva svou
 */

void* memcpy(void* dst, const void* src, size_t length) {
    unsigned char* mem_dst = (unsigned char*)dst;
    const unsigned char* mem_src = (const unsigned char*)src;

    for (size_t i = 0; i < length; i++) {
        mem_dst[i] = mem_src[i];
    }

    return dst;
}

void* memset(void* dst, int value, size_t length) {
    unsigned char* mem_dst = (unsigned char*)dst;

    for (size_t i = 0; i < length; i++) {
        mem_dst[i] = (unsigned char)value;
    }

    return dst;
}
