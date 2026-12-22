#include <cipher/aead_cipher_base.h>

#include <cipher/cipher_utils.h>
#include <cipher/replay_guard.h>

namespace {
    constexpr uint32_t Prefix_Len   = Replay_Guard_Prefix_Len;      // delka prefixu nonce (8)
    constexpr uint32_t Counter_Len  = 4;                            // delka citace v nonce
    constexpr uint32_t Max_Counter  = 0xFFFFFFFF;

    static_assert(Prefix_Len + Counter_Len == Cipher_Nonce_Len, "prefix a citac musi dat presne celou nonce");

    // Pozice dat v hlavicce
    constexpr uint32_t Suite_Id_Pos = 0;
    constexpr uint32_t Flags_Pos    = 1;
    constexpr uint32_t Len_Low_Pos  = 2;
    constexpr uint32_t Len_High_Pos = 3;

    // --- Stav jednoho kanalu, spolecny pro vsechny sifry ---
    struct TRecord_Context {
        uint8_t key[Cipher_Max_Key_Len];
        uint8_t nonce_prefix[Prefix_Len];
        uint32_t send_counter;      // citac pro dalsi odeslany zaznam
        TReplay_Guard replay_guard; // posledni prijate citace jednotlivych zapisovatelu
    };

    // pamet kontextu vlastni volajici, tady se jen vraci pohled na jeji obsah
    TRecord_Context* Get_Context(void* ctx) {
        return static_cast<TRecord_Context*>(ctx);
    }

    // delka zaznamu bez dat: hlavicka + nonce + tag
    uint32_t Overhead_Len(const TCipher_Info& info) {
        return info.header_len + info.nonce_len + info.tag_len;
    }
}

CAead_Cipher_Base::CAead_Cipher_Base(NCipher_Suite suite, uint32_t key_len, uint32_t tag_len)
    : IRecord_Cipher({
        suite,
        key_len, Cipher_Nonce_Len, tag_len, Record_Header_Len,
        Record_Max_Plain,
        static_cast<uint32_t>(sizeof(TRecord_Context))
    }) {}

NCipher_Result CAead_Cipher_Base::Init_Context(void* ctx, const uint8_t* key, const uint32_t key_len,
                                               const uint8_t* nonce_prefix) const {
    if (ctx == nullptr || key == nullptr || 
         nonce_prefix == nullptr || key_len != Info().key_len) {
        return NCipher_Result::Bad_Argument;
    }

    // sifra s delsim klicem nebo tagem by zapisovala za konec spolecnych bufferu
    if (Info().key_len > Cipher_Max_Key_Len || 
         Info().tag_len > Cipher_Max_Tag_Len) {
        return NCipher_Result::Bad_Argument;
    }

    TRecord_Context* context = Get_Context(ctx);

    // kratsi klic nezaplni cele pole, zbytek musi byt nulovy
    Secure_Zero(context->key, Cipher_Max_Key_Len);
    for (uint32_t i = 0; i < key_len; i++) {
        context->key[i] = key[i];
    }

    for (uint32_t i = 0; i < Prefix_Len; i++) {
        context->nonce_prefix[i] = nonce_prefix[i];
    }

    context->send_counter = 0;
    Replay_Guard_Init(context->replay_guard);

    return NCipher_Result::Ok;
}

NCipher_Result CAead_Cipher_Base::Encrypt(void* ctx, const uint8_t* aad, uint32_t aad_len,
                                          const uint8_t* plain, uint32_t plain_len,
                                          uint8_t* out, uint32_t& out_len) const {
    out_len = 0;

    // validace argumentu
    if (ctx == nullptr || out == nullptr ||
        (aad == nullptr && aad_len != 0) ||
        (plain == nullptr && plain_len != 0) ||
        plain_len > Info().max_plain) {
        return NCipher_Result::Bad_Argument;
    }

    TRecord_Context* context = Get_Context(ctx);

    // po vycerpani citace by se nonce opakovala, coz by prozradilo sifrovana data
    if (context->send_counter == Max_Counter) {
        return NCipher_Result::Nonce_Exhausted;
    }

    // rozlozeni zaznamu: hlavicka, nonce, data, tag
    uint8_t* nonce_out = out + Record_Header_Len;
    uint8_t* data_out = nonce_out + Cipher_Nonce_Len;
    uint8_t* tag_out = data_out + plain_len;

    // hlavicka, delka je little-endian
    out[Suite_Id_Pos] = static_cast<uint8_t>(Info().suite_id);
    out[Flags_Pos] = 0;
    out[Len_Low_Pos] = static_cast<uint8_t>(plain_len & 0xFF);
    out[Len_High_Pos] = static_cast<uint8_t>(plain_len >> 8);

    // nonce = prefix + citac
    for (uint32_t i = 0; i < Prefix_Len; i++) {
        nonce_out[i] = context->nonce_prefix[i];
    }

    Store_U32_LE(nonce_out + Prefix_Len, context->send_counter);

    // data a tag spocita konkretni sifra
    const TCipher_Input input = { context->key, nonce_out, aad, aad_len, out, plain, plain_len };
    if (!Seal(input, data_out, tag_out)) {
        return NCipher_Result::Bad_Argument;
    }

    context->send_counter++;
    out_len = Overhead_Len(Info()) + plain_len;

    return NCipher_Result::Ok;
}

NCipher_Result CAead_Cipher_Base::Decrypt(void* ctx, const uint8_t* aad, uint32_t aad_len,
                                          const uint8_t* rec, uint32_t rec_len,
                                          uint8_t* plain, uint32_t& plain_len) const {
    plain_len = 0;

    // validace argumentu
    if (ctx == nullptr || rec == nullptr || plain == nullptr ||
        (aad == nullptr && aad_len != 0)) {
        return NCipher_Result::Bad_Argument;
    }

    const uint32_t overhead = Overhead_Len(Info());
    if (rec_len < overhead) {
        return NCipher_Result::Bad_Format;
    }

    // kontrola formatu hlavicky, omezi i delku dat na max_plain
    uint32_t total_len = 0;
    const NCipher_Result header_result = Parse_Header(rec, rec_len, total_len);
    if (header_result != NCipher_Result::Ok) {
        return header_result;
    }

    if (total_len != rec_len) {
        return NCipher_Result::Bad_Format;
    }

    TRecord_Context* context = Get_Context(ctx);

    // rozlozeni zaznamu: hlavicka, nonce, data, tag
    const uint32_t data_len = rec_len - overhead;
    const uint8_t* nonce = rec + Record_Header_Len;
    const uint8_t* data = nonce + Cipher_Nonce_Len;
    const uint8_t* received_tag = data + data_len;

    const TCipher_Input input = { context->key, nonce, aad, aad_len, rec, data, data_len };
    uint8_t expected_tag[Cipher_Max_Tag_Len];
    NCipher_Result result = NCipher_Result::Ok;

    // poradi je dulezite: ochrana proti opakovani smi menit svuj stav az po overeni tagu
    if (!Open_Unverified(input, plain, expected_tag)) {
        result = NCipher_Result::Bad_Argument;
    } else if (!Const_Time_Equal(expected_tag, received_tag, Info().tag_len)) {
        result = NCipher_Result::Auth_Failed;
    } else if (!Replay_Guard_Accept(context->replay_guard, nonce, Load_U32_LE(nonce + Prefix_Len))) {
        result = NCipher_Result::Replay;
    }

    // spravny tag k podvrzenemu zaznamu nesmi zustat na zasobniku
    Secure_Zero(expected_tag, Cipher_Max_Tag_Len);

    if (result != NCipher_Result::Ok) {
        // volajici nesmi dostat neoverena ani opakovana data
        Secure_Zero(plain, data_len);
        return result;
    }

    plain_len = data_len;
    return NCipher_Result::Ok;
}

NCipher_Result CAead_Cipher_Base::Parse_Header(const uint8_t* hdr, uint32_t hdr_len, uint32_t& total_len) const {
    return Parse_Common_Header(hdr, hdr_len, total_len);
}

void CAead_Cipher_Base::Destroy_Context(void* ctx) const {
    Secure_Zero(ctx, static_cast<uint32_t>(sizeof(TRecord_Context)));
}
