#include <cipher/suites/chacha20_poly1305.h>

#include <chachapoly_bridge.h>
#include <cipher/cipher_utils.h>
#include <cipher/replay_guard.h>

namespace {
    // --- Metadata sifry ---
    constexpr uint32_t Key_Len      = CHACHAPOLY_KEY_LEN;           // 32
    constexpr uint32_t Prefix_Len   = Replay_Guard_Prefix_Len;      // delka prefixu nonce (8)
    constexpr uint32_t Counter_Len  = 4;                            // delka citace v nonce
    constexpr uint32_t Nonce_Len    = Prefix_Len + Counter_Len;     // 12
    constexpr uint32_t Tag_Len      = CHACHAPOLY_TAG_LEN;           // 16
    constexpr uint32_t Record_Overhead = Record_Header_Len + Nonce_Len + Tag_Len;   // 32

    static_assert(Nonce_Len == CHACHAPOLY_NONCE_LEN, "prefix a citac musi dat presne nonce podle RFC 8439");

    constexpr uint32_t Max_Counter  = 0xFFFFFFFF;

    // Pozice dat v hlavicce
    constexpr uint32_t Suite_Id_Pos = 0;
    constexpr uint32_t Flags_Pos    = 1;
    constexpr uint32_t Len_Low_Pos  = 2;
    constexpr uint32_t Len_High_Pos = 3;

    // --- Stav jednoho kanalu ---
    struct TChaCha_Context {
        uint8_t key[Key_Len];
        uint8_t nonce_prefix[Prefix_Len];
        uint32_t send_counter;      // citac pro dalsi odeslany zaznam
        TReplay_Guard replay_guard; // posledni prijate citace jednotlivych zapisovatelu
    };
}

CChaCha20_Poly1305::CChaCha20_Poly1305()
    : IRecord_Cipher({
        NCipher_Suite::ChaCha20_Poly1305,
        Key_Len, Nonce_Len, Tag_Len, Record_Header_Len,
        Record_Max_Plain,
        static_cast<uint32_t>(sizeof(TChaCha_Context))
    }) {}

NCipher_Result CChaCha20_Poly1305::Init_Context(void* ctx, const uint8_t* key, const uint32_t key_len,
                                                const uint8_t* nonce_prefix) const {
    if (ctx == nullptr || key == nullptr || nonce_prefix == nullptr || key_len != Key_Len) {
        return NCipher_Result::Bad_Argument;
    }

    TChaCha_Context* c = static_cast<TChaCha_Context*>(ctx);

    for (uint32_t i = 0; i < Key_Len; i++) {
        c->key[i] = key[i];
    }

    for (uint32_t i = 0; i < Prefix_Len; i++) {
        c->nonce_prefix[i] = nonce_prefix[i];
    }

    c->send_counter = 0;
    Replay_Guard_Init(c->replay_guard);

    return NCipher_Result::Ok;
}

NCipher_Result CChaCha20_Poly1305::Encrypt(void* ctx, const uint8_t* aad, uint32_t aad_len,
                                           const uint8_t* plain, uint32_t plain_len,
                                           uint8_t* out, uint32_t& out_len) const {
    out_len = 0;

    // validace argumentu
    if (ctx == nullptr || out == nullptr ||
        (aad == nullptr && aad_len != 0) ||
        (plain == nullptr && plain_len != 0) ||
        plain_len > Record_Max_Plain) {
        return NCipher_Result::Bad_Argument;
    }

    TChaCha_Context* c = static_cast<TChaCha_Context*>(ctx);

    // po vycerpani citace by se nonce opakovala, coz by u teto sifry prozradilo data i klic pro tag
    if (c->send_counter == Max_Counter) {
        return NCipher_Result::Nonce_Exhausted;
    }

    // hlavicka
    out[Suite_Id_Pos] = static_cast<uint8_t>(Info().suite_id);
    out[Flags_Pos] = 0;
    out[Len_Low_Pos] = static_cast<uint8_t>(plain_len & 0xFF);
    out[Len_High_Pos] = static_cast<uint8_t>(plain_len >> 8);

    // nonce = prefix + citac
    uint8_t* nonce_out = out + Record_Header_Len;
    for (uint32_t i = 0; i < Prefix_Len; i++) {
        nonce_out[i] = c->nonce_prefix[i];
    }

    Store_U32_LE(nonce_out + Prefix_Len, c->send_counter);

    // data a tag; tag chrani i aad a hlavicku (nonce chrani samotny algoritmus)
    uint8_t* data_out = nonce_out + Nonce_Len;
    uint8_t* tag_out = data_out + plain_len;
    if (!ChaChaPoly_Encrypt(c->key, nonce_out, aad, aad_len, out, Record_Header_Len, plain, data_out, plain_len, tag_out)) {
        return NCipher_Result::Bad_Argument;
    }

    c->send_counter++;
    out_len = Record_Overhead + plain_len;

    return NCipher_Result::Ok;
}

NCipher_Result CChaCha20_Poly1305::Decrypt(void* ctx, const uint8_t* aad, uint32_t aad_len,
                                           const uint8_t* rec, uint32_t rec_len,
                                           uint8_t* plain, uint32_t& plain_len) const {
    plain_len = 0;

    // validace argumentu
    if (ctx == nullptr || rec == nullptr || plain == nullptr ||
        (aad == nullptr && aad_len != 0)) {
        return NCipher_Result::Bad_Argument;
    }

    if (rec_len < Record_Overhead) {
        return NCipher_Result::Bad_Format;
    }

    // kontrola formatu hlavicky, omezi i delku dat na Record_Max_Plain
    uint32_t total_len = 0;
    const NCipher_Result header_result = Parse_Header(rec, rec_len, total_len);
    if (header_result != NCipher_Result::Ok) {
        return header_result;
    }

    if (total_len != rec_len) {
        return NCipher_Result::Bad_Format;
    }

    TChaCha_Context* c = static_cast<TChaCha_Context*>(ctx);

    const uint32_t data_len = rec_len - Record_Overhead;
    const uint8_t* nonce = rec + Record_Header_Len;
    const uint8_t* data = nonce + Nonce_Len;
    const uint8_t* received_tag = data + data_len;

    // knihovna tag jen spocita, overit ho musime sami; do te doby jsou data v plain neoverena
    uint8_t expected_tag[Tag_Len];
    NCipher_Result result = NCipher_Result::Ok;

    if (!ChaChaPoly_Decrypt_Unverified(c->key, nonce, aad, aad_len, rec, Record_Header_Len, data, plain, data_len, expected_tag)) {
        result = NCipher_Result::Bad_Argument;
    } else if (!Const_Time_Equal(expected_tag, received_tag, Tag_Len)) {
        result = NCipher_Result::Auth_Failed;
    } else if (!Replay_Guard_Accept(c->replay_guard, nonce, Load_U32_LE(nonce + Prefix_Len))) {
        result = NCipher_Result::Replay;
    }

    // spravny tag k podvrzenemu zaznamu nesmi zustat na zasobniku
    Secure_Zero(expected_tag, Tag_Len);

    if (result != NCipher_Result::Ok) {
        // volajici nesmi dostat neoverena ani opakovana data
        Secure_Zero(plain, data_len);
        return result;
    }

    plain_len = data_len;
    return NCipher_Result::Ok;
}

NCipher_Result CChaCha20_Poly1305::Parse_Header(const uint8_t* hdr, uint32_t hdr_len, uint32_t& total_len) const {
    return Parse_Common_Header(hdr, hdr_len, total_len);
}

void CChaCha20_Poly1305::Destroy_Context(void* ctx) const {
    Secure_Zero(ctx, static_cast<uint32_t>(sizeof(TChaCha_Context)));
}
