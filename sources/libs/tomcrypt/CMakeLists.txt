# LibTomCrypt (https://github.com/libtom/libtomcrypt): z knihovny prekladame jen ChaCha20-Poly1305


INCLUDE(FetchContent)

# rozbalene soubory dostanou aktualni cas, aby se po zmene verze knihovny vse znovu prelozilo
# (pravidlo existuje az od CMake 3.24, bez nastaveni by CMake vypisoval varovani)
IF (POLICY CMP0135)
    CMAKE_POLICY(SET CMP0135 NEW)
ENDIF()

FETCHCONTENT_DECLARE(libtomcrypt
    URL https://github.com/libtom/libtomcrypt/releases/download/v1.18.2/crypt-1.18.2.tar.xz
    URL_HASH SHA256=96ad4c3b8336050993c5bc2cf6c057484f2b0f9f763448151567fbab5e767b84)

# knihovna nema vlastni CMakeLists.txt, takze se jen stahne a rozbali
FETCHCONTENT_MAKEAVAILABLE(libtomcrypt)

SET(LTC_SRC "${libtomcrypt_SOURCE_DIR}/src")

ADD_LIBRARY(kivrtos_tomcrypt STATIC
    chachapoly_bridge.c
    libc_shim.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_add_aad.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_decrypt.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_done.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_encrypt.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_init.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_setiv.c
    ${LTC_SRC}/stream/chacha/chacha_crypt.c
    ${LTC_SRC}/stream/chacha/chacha_done.c
    ${LTC_SRC}/stream/chacha/chacha_ivctr32.c
    ${LTC_SRC}/stream/chacha/chacha_ivctr64.c
    ${LTC_SRC}/stream/chacha/chacha_keystream.c
    ${LTC_SRC}/stream/chacha/chacha_setup.c
    ${LTC_SRC}/mac/poly1305/poly1305.c
    ${LTC_SRC}/misc/zeromem.c)

# hlavicky knihovny jsou PRIVATE: tomcrypt.h koliduje s intdef.h a stdstring.h
# kernel smi videt jen chachapoly_bridge.h
TARGET_INCLUDE_DIRECTORIES(kivrtos_tomcrypt
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE "${LTC_SRC}/headers")

# LTC_NOTHING vypne vsechny algoritmy, zapneme jen potrebne
# ARGTYPE=4: pri spatnem argumentu vrati funkce chybu
# LTC_CLEAN_STACK: knihovna po sobe maze klice ze zasobniku
TARGET_COMPILE_DEFINITIONS(kivrtos_tomcrypt PRIVATE
    LTC_SOURCE LTC_NOTHING LTC_NO_TEST LTC_NO_FILE
    LTC_CHACHA LTC_POLY1305 LTC_CHACHA20POLY1305_MODE
    ARGTYPE=4 LTC_CLEAN_STACK)

# prekladac nesmi smycku v memcpy/memset nahradit volanim teze funkce
SET_SOURCE_FILES_PROPERTIES(libc_shim.c PROPERTIES COMPILE_OPTIONS "-fno-builtin;-fno-tree-loop-distribute-patterns")

# emulator ZeroMate neumi instrukce LDRD/STRD a preskoci je (tag by vysel spatne); armv5t je nema,
# takze je prekladac v teto knihovne nepouzije. Na skutecnem RPi0 funguji obe varianty
TARGET_COMPILE_OPTIONS(kivrtos_tomcrypt PRIVATE -march=armv5t)
