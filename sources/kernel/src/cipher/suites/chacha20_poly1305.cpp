#include <cipher/suites/chacha20_poly1305.h>

#include <chachapoly_bridge.h>

// delky z knihovny musi odpovidat spolecnemu obalu
static_assert(CHACHAPOLY_KEY_LEN <= Cipher_Max_Key_Len, "klic se nevejde do spolecneho kontextu");
static_assert(CHACHAPOLY_TAG_LEN <= Cipher_Max_Tag_Len, "tag se nevejde do spolecneho bufferu");
static_assert(CHACHAPOLY_NONCE_LEN == Cipher_Nonce_Len, "nonce musi mit delku podle RFC 8439");

CChaCha20_Poly1305::CChaCha20_Poly1305()
    : CAead_Cipher_Base(NCipher_Suite::ChaCha20_Poly1305, CHACHAPOLY_KEY_LEN, CHACHAPOLY_TAG_LEN) {}

bool CChaCha20_Poly1305::Seal(const TCipher_Input& input, uint8_t* out, uint8_t* tag) const {
    return ChaChaPoly_Encrypt(input.key, input.nonce, input.aad, input.aad_len,
                              input.header, Record_Header_Len,
                              input.data, out, input.data_len, tag) != 0;
}

bool CChaCha20_Poly1305::Open_Unverified(const TCipher_Input& input, uint8_t* out, uint8_t* expected_tag) const {
    return ChaChaPoly_Decrypt_Unverified(input.key, input.nonce, input.aad, input.aad_len,
                                         input.header, Record_Header_Len,
                                         input.data, out, input.data_len, expected_tag) != 0;
}
