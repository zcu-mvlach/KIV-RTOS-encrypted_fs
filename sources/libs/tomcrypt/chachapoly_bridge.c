#include <chachapoly_bridge.h>

#include <tomcrypt.h>

typedef int (*crypt_fn)(chacha20poly1305_state* st, const unsigned char* in, unsigned long length, unsigned char* out);

/*
 * Spolecny postup pro oba smery, lisi se jen funkci crypt 
 */
static int process(crypt_fn crypt, const unsigned char* key, const unsigned char* nonce,
                   const unsigned char* aad, unsigned int aad_len,
                   const unsigned char* header, unsigned int header_len,
                   const unsigned char* in, unsigned char* out, unsigned int length,
                   unsigned char* tag) {
    chacha20poly1305_state st;
    unsigned long tag_len = CHACHAPOLY_TAG_LEN;

    /* kazdy krok probehne jen tehdy, kdyz vsechny predchozi uspely */

    /* nastaveni klice */
    int err = chacha20poly1305_init(&st, key, CHACHAPOLY_KEY_LEN);

    /* nastaveni nonce, knihovna si z klice a nonce odvodi i jednorazovy klic pro tag */
    if (err == CRYPT_OK) {
        err = chacha20poly1305_setiv(&st, nonce, CHACHAPOLY_NONCE_LEN);
    }

    /* identifikator kanalu: nesifruje se, ale pridava se do tagu */
    if (err == CRYPT_OK) {
        err = chacha20poly1305_add_aad(&st, aad, aad_len);
    }

    /* hlavicka zaznamu: take jen chranena tagem */
    if (err == CRYPT_OK) {
        err = chacha20poly1305_add_aad(&st, header, header_len);
    }

    /* zasifrovani nebo desifrovani dat, podle predane funkce */
    if (err == CRYPT_OK) {
        err = crypt(&st, in, length, out);
    }

    /* vypocet tagu ze vsech chranenych a zasifrovanych dat */
    if (err == CRYPT_OK) {
        err = chacha20poly1305_done(&st, tag, &tag_len);
    }

    /* stav obsahuje klic, proto se maze vzdy, i po chybe */
    zeromem(&st, sizeof(st));

    /* uspech jen tehdy, kdyz prosly vsechny kroky a tag ma spravnou delku */
    return err == CRYPT_OK && tag_len == CHACHAPOLY_TAG_LEN;
}

int ChaChaPoly_Encrypt(const unsigned char* key, const unsigned char* nonce,
                       const unsigned char* aad, unsigned int aad_len,
                       const unsigned char* header, unsigned int header_len,
                       const unsigned char* in, unsigned char* out, unsigned int length,
                       unsigned char* tag) {
    return process(chacha20poly1305_encrypt, key, nonce, aad, aad_len, header, header_len, in, out, length, tag);
}

int ChaChaPoly_Decrypt_Unverified(const unsigned char* key, const unsigned char* nonce,
                                  const unsigned char* aad, unsigned int aad_len,
                                  const unsigned char* header, unsigned int header_len,
                                  const unsigned char* in, unsigned char* out, unsigned int length,
                                  unsigned char* tag) {
    return process(chacha20poly1305_decrypt, key, nonce, aad, aad_len, header, header_len, in, out, length, tag);
}
