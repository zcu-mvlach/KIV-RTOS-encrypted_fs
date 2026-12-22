# Knihovna kivrtos_tomcrypt: sifra ChaCha20-Poly1305 z LibTomCrypt (https://github.com/libtom/libtomcrypt)
#
# Postup:
#   1) stazeni knihovny (pri prvnim konfigurovani do build/_deps)
#   2) vyber souboru, ktere se prelozi (jen ChaCha20-Poly1305, zbytek knihovny se nepouzije)
#   3) kdo vidi jake hlavicky
#   4) nastaveni knihovny (ktere jeji casti se zapnou)
#   5) volby prekladace (jak se kod prelozi)
#
# Kernel pouziva jen funkce z include/chachapoly_bridge.h, s knihovnou samotnou nepracuje


# --- 1) Stazeni knihovny ---

INCLUDE(FetchContent)

# rozbalene soubory dostanou aktualni cas, aby se po zmene verze knihovny vse znovu prelozilo
# (pravidlo existuje az od CMake 3.24, bez nastaveni by CMake vypisoval varovani)
IF (POLICY CMP0135)
    CMAKE_POLICY(SET CMP0135 NEW)
ENDIF()

# verze je pevna: pri prechodu na novou je nutne zmenit adresu i kontrolni soucet a znovu otestovat
FETCHCONTENT_DECLARE(libtomcrypt
    URL https://github.com/libtom/libtomcrypt/releases/download/v1.18.2/crypt-1.18.2.tar.xz
    URL_HASH SHA256=96ad4c3b8336050993c5bc2cf6c057484f2b0f9f763448151567fbab5e767b84)

# knihovna nema vlastni CMakeLists.txt, takze se jen stahne a rozbali
FETCHCONTENT_MAKEAVAILABLE(libtomcrypt)

SET(LTC_SRC "${libtomcrypt_SOURCE_DIR}/src")


# --- 2) Prekladane soubory ---

ADD_LIBRARY(kivrtos_tomcrypt STATIC
    # nase soubory
    chachapoly_bridge.c
    libc_shim.c

    # spojeni obou algoritmu podle RFC 8439
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_add_aad.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_decrypt.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_done.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_encrypt.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_init.c
    ${LTC_SRC}/encauth/chachapoly/chacha20poly1305_setiv.c

    # ChaCha20: sifrovani dat
    ${LTC_SRC}/stream/chacha/chacha_crypt.c
    ${LTC_SRC}/stream/chacha/chacha_done.c
    ${LTC_SRC}/stream/chacha/chacha_ivctr32.c
    ${LTC_SRC}/stream/chacha/chacha_ivctr64.c
    ${LTC_SRC}/stream/chacha/chacha_keystream.c
    ${LTC_SRC}/stream/chacha/chacha_setup.c

    # Poly1305: vypocet tagu
    ${LTC_SRC}/mac/poly1305/poly1305.c

    # pomocna funkce knihovny pro mazani pameti
    ${LTC_SRC}/misc/zeromem.c)


# --- 3) Hlavicky ---

# PUBLIC vidi i kernel (chachapoly_bridge.h), PRIVATE jen tato knihovna
TARGET_INCLUDE_DIRECTORIES(kivrtos_tomcrypt
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE "${LTC_SRC}/headers")


# --- 4) Nastaveni knihovny ---

# kazda polozka je jako #define na zacatku kazdeho souboru knihovny; knihovna podle nich zapina a vypina casti kodu
#   LTC_SOURCE                  prekladame samotnou knihovnu (zpristupni jeji interni casti)
#   LTC_NOTHING                 vypne vsechny algoritmy
#   LTC_CHACHA                  zapne zpatky jen ChaCha20,
#   LTC_POLY1305                    Poly1305
#   LTC_CHACHA20POLY1305_MODE       a jejich spojeni
#   LTC_NO_TEST                 bez vestavenych testu knihovny
#   LTC_NO_FILE                 bez funkci pracujicich se soubory
#   ARGTYPE=4                   pri spatnem argumentu vrati funkce chybu; vychozi jinak chovani vola abort
TARGET_COMPILE_DEFINITIONS(kivrtos_tomcrypt PRIVATE
    LTC_SOURCE LTC_NOTHING LTC_NO_TEST LTC_NO_FILE
    LTC_CHACHA LTC_POLY1305 LTC_CHACHA20POLY1305_MODE
    ARGTYPE=4)


# --- 5) Volby prekladace ---

# prekladac nesmi smycku v memcpy/memset nahradit volanim teze funkce
SET_SOURCE_FILES_PROPERTIES(libc_shim.c PROPERTIES COMPILE_OPTIONS "-fno-builtin;-fno-tree-loop-distribute-patterns")

# cela knihovna se prekladi pro starsi architekturu ARMv5T misto ARMv6:
# - RPi0 (ARMv6) umi vse, co ARMv5T, takze na desce funguji obe varianty
TARGET_COMPILE_OPTIONS(kivrtos_tomcrypt PRIVATE -march=armv5t)
