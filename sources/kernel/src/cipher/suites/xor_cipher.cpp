#include <cipher/suites/xor_cipher.h>

#include <cipher/cipher_utils.h>
#include <cipher/replay_guard.h>

namespace {
    // --- Metadata XOR sifry ---
    constexpr uint32_t Key_Len      = 32;   // delka klice
    constexpr uint32_t Prefix_Len   = 8;    // delka prefixu nonce
    constexpr uint32_t Counter_Len  = 4;    // delka citace v nonce
    constexpr uint32_t Nonce_Len    = Prefix_Len + Counter_Len;   // 12
    constexpr uint32_t Tag_Len      = 4;    // delka tagu
    constexpr uint32_t Record_Overhead = Record_Header_Len + Nonce_Len + Tag_Len;   // 20

    // --- Stav jednoho kanalu ---
    struct TXor_Context {
        uint8_t key[Key_Len];
        uint8_t nonce_prefix[Prefix_Len];
        uint32_t send_counter;      // citac pro dalsi odeslany zaznam
        TReplay_Guard replay_guard; // posledni prijate citace jednotlivych zapisovatelu
    };

    static_assert(Prefix_Len == Replay_Guard_Prefix_Len, "ochrana proti opakovani musi porovnavat cely prefix nonce");

    // --- Konstanty pro funkce ---
    
    // pocatecni hodnota hashe
    constexpr uint32_t Fnv_Offset_Basis = 0x811C9DC5;

    // nasobitel, kterym se hash mici po kazdem bajtu
    constexpr uint32_t Fnv_Prime        = 0x01000193;

    // nahradni seed pro pripad, ze hash vyjde 0
    constexpr uint32_t Seed_Fallback    = 0x6D2B79F5;

    constexpr uint32_t Max_Counter      = 0xFFFFFFFF;

    // Pozice dat v hlavicce
    constexpr uint32_t SUITE_ID_POS     = 0;
    constexpr uint32_t FLAG_POS         = 1;
    constexpr uint32_t LEN_POS_ST       = 2;
    constexpr uint32_t LEN_POS_ND       = 3;


    // --- Pomocne funkce ---

    /**
     * @brief Pridava bajty do rozpracovaneho hashe FNV-1a
     *
     * @param hash Aktualni hash
     * @param data Ukazatel na bajty, ktere se pridaji do hashe
     * @param data_length Pocet bajtu v data (pro 0 se hash nezmeni)
     * @return Novy hash
     */
    uint32_t Fnv1a_Update(uint32_t hash, const uint8_t* data, uint32_t data_length) {
        for (uint32_t i = 0; i < data_length; i++) {
            hash = (hash ^ data[i]) * Fnv_Prime;
        }
        return hash;
    }

    /**
     * @brief Vygeneruje dalsi cislo posloupnosti generatoru xorshift32
     *
     * @param state Aktualni stav generatoru, funkce ho prepise novou hodnotou
     * @return Nova hodnota stavu
     */
    uint32_t XorShift32_Next(uint32_t& state) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        return state;
    }

    /**
     * @brief Vyrobi pocatecni stav generatoru z klice a nonce
     *
     * Seed zavisi na klici i na nonce, takze kazdy zaznam ma jiny keystream
     *
     * @param key Klic o delce Key_Len bajtu
     * @param nonce Nonce o delce Nonce_Len bajtu (prefix i citac)
     * @return Seed, nikdy 0
     */
    uint32_t Make_Seed(const uint8_t* key, const uint8_t* nonce) {
        uint32_t seed = Fnv_Offset_Basis;
        seed = Fnv1a_Update(seed, key, Key_Len);
        seed = Fnv1a_Update(seed, nonce, Nonce_Len);

        return seed != 0 ? seed : Seed_Fallback;
    }

    /**
     * @brief Xoruje data keystreamem vygenerovanym ze seedu
     *
     * Sifrovani i desifrovani je stejna operace
     *
     * @param seed Pocatecni stav generatoru
     * @param in Vstupni data
     * @param out Vystupni data
     * @param length Pocet bajtu ke zpracovani
     */
    void Apply_Keystream(uint32_t seed, const uint8_t* in, uint8_t* out, uint32_t length) {
        uint32_t state = seed;

        for (uint32_t i = 0; i < length; i++) {
            // jedno cislo genratoru je pro 4 bajty
            if (i % 4 == 0) {
                XorShift32_Next(state);
            }

            // oriznuti keystreamu na 8 bitu
            uint8_t keystream_byte = static_cast<uint8_t>(state >> (8 * (i % 4)));
            out[i] = static_cast<uint8_t>(in[i] ^ keystream_byte);
        }
    }

    /**
     * @brief Spocita 4bajtovy autentizacni tag zaznamu
     *
     * Hashuje se klic, pridavna data, hlavicka, nonce a zasifrovana data
     * (v tomto poradi). Encrypt i Decrypt musi funkci volat se stejnymi vstupy
     *
     * @param key Klic o delce Key_Len bajtu
     * @param aad Pridavna data, muze byt nullptr pokud je aad_len 0
     * @param aad_len Delka pridavnych dat v bajtech
     * @param header Hlavicka zaznamu o delce Record_Header_Len bajtu
     * @param nonce Nonce o delce Nonce_Len bajtu
     * @param ciphertext Zasifrovana data
     * @param ciphertext_len Delka zasifrovanych dat v bajtech
     * @return 32bitovy tag
     */
    uint32_t Compute_Tag(const uint8_t* key, const uint8_t* aad, uint32_t aad_len,
                         const uint8_t* header, const uint8_t* nonce,
                         const uint8_t* ciphertext, uint32_t ciphertext_len) {
        uint32_t hash = Fnv_Offset_Basis;
        // klic
        hash = Fnv1a_Update(hash, key, Key_Len);
        // pridavna data
        hash = Fnv1a_Update(hash, aad, aad_len);
        // hlavicka
        hash = Fnv1a_Update(hash, header, Record_Header_Len);
        // nonce
        hash = Fnv1a_Update(hash, nonce, Nonce_Len);
        // zasifrovana data
        hash = Fnv1a_Update(hash, ciphertext, ciphertext_len);

        return hash;
    }
}

CXor_Cipher::CXor_Cipher()
    : IRecord_Cipher({
        NCipher_Suite::Xor,
        Key_Len, Nonce_Len, Tag_Len, Record_Header_Len,
        Record_Max_Plain,
        static_cast<uint32_t>(sizeof(TXor_Context))
    }) {}

NCipher_Result CXor_Cipher::Init_Context(void* ctx, const uint8_t* key, const uint32_t key_len,
                                         const uint8_t* nonce_prefix) const {
    // validace parametru
    if (ctx == nullptr || key == nullptr || nonce_prefix == nullptr) {
        return NCipher_Result::Bad_Argument;
    }

    // validace delky klice
    if (key_len != Key_Len) {
        return NCipher_Result::Bad_Argument;
    }

    // vytvor kontext
    TXor_Context* c = static_cast<TXor_Context *>(ctx);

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

NCipher_Result CXor_Cipher::Encrypt(void* ctx, const uint8_t* aad, uint32_t aad_len,
                                       const uint8_t* plain, uint32_t plain_len,
                                       uint8_t* out, uint32_t& out_len) const {
    // nastaveni out_len na 0
    out_len = 0;

    // validace argumentu
    if (ctx == nullptr || out == nullptr ||
        (aad == nullptr && aad_len != 0) || 
        (plain == nullptr && plain_len != 0) ||
        plain_len > Record_Max_Plain) {
        return NCipher_Result::Bad_Argument;
    } 

    // nacteni kontextu 
    TXor_Context* xor_ctx = static_cast<TXor_Context*>(ctx);

    // validace nonce
    if (xor_ctx->send_counter == Max_Counter) {
        return NCipher_Result::Nonce_Exhausted;
    }

    // zapis hlavicky do out - pomoci Little Endian
    out[SUITE_ID_POS] = static_cast<uint8_t>(Info().suite_id); // zapis suite_id
    out[FLAG_POS] = 0; // xor nema zadne flags
    out[LEN_POS_ST] = static_cast<uint8_t>(plain_len & 0xFF);
    out[LEN_POS_ND] = static_cast<uint8_t>(plain_len >> 8);

    // zkopirovani dat nonce
    for (uint32_t i = 0; i < Prefix_Len; i++) {
        out[Record_Header_Len + i] = xor_ctx->nonce_prefix[i];
    }

    Store_U32_LE(out + Record_Header_Len + Prefix_Len, xor_ctx->send_counter);

    // vytvorit seed
    uint8_t* nonce_out = out + Record_Header_Len;
    uint32_t seed = Make_Seed(xor_ctx->key, nonce_out);

    // zapis dat
    uint8_t* data_out  = out + Record_Header_Len + Nonce_Len;
    Apply_Keystream(seed, plain, data_out, plain_len);

    // vypocet a zapis tagu
    uint32_t tag = Compute_Tag(xor_ctx->key, aad, aad_len, out, nonce_out, data_out, plain_len);
    Store_U32_LE(data_out + plain_len, tag);

    // zaznam hotov - nuntost updatu inforamci
    xor_ctx->send_counter++;
    out_len = Record_Header_Len + Nonce_Len + plain_len + Tag_Len;

    return NCipher_Result::Ok;
}

NCipher_Result CXor_Cipher::Decrypt(void* ctx, const uint8_t* aad, uint32_t aad_len,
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

    // nacteni kontextu 
    TXor_Context* xor_ctx = static_cast<TXor_Context*>(ctx);

    // kontrola formatu hlavicky
    uint32_t total_len = 0;
    NCipher_Result result = Parse_Header(rec, rec_len, total_len);

    if (result != NCipher_Result::Ok) {
        return result;
    }

    if (total_len != rec_len) {
        return NCipher_Result::Bad_Format;
    }

    uint32_t data_len = rec_len - Record_Overhead;

    // validace tagu
    const uint8_t* nonce_pos = rec + Record_Header_Len;
    const uint8_t* cipher_txt = rec + Record_Header_Len + Nonce_Len;
    uint32_t tag = Compute_Tag(xor_ctx->key, aad, aad_len, rec, nonce_pos, cipher_txt, data_len);

    uint8_t expected_tag[Tag_Len];
    Store_U32_LE(expected_tag, tag);

    const uint8_t* received_tag = cipher_txt + data_len;

    if (!Const_Time_Equal(expected_tag, received_tag, Tag_Len)) {
        return NCipher_Result::Auth_Failed;
    }

    // validace counteru - porovnava se s poslednim prijatym od stejneho zapisovatele (prefixu)
    uint32_t curr_counter = Load_U32_LE(rec + Record_Header_Len + Prefix_Len);

    if (!Replay_Guard_Accept(xor_ctx->replay_guard, nonce_pos, curr_counter)) {
        return NCipher_Result::Replay;
    }

    // desifrovani
    uint32_t seed = Make_Seed(xor_ctx->key, nonce_pos);
    Apply_Keystream(seed, cipher_txt, plain, data_len);

    // aktualizace metadat
    plain_len = data_len;

    return NCipher_Result::Ok;
}

NCipher_Result CXor_Cipher::Parse_Header(const uint8_t* hdr, uint32_t hdr_len, uint32_t& total_len) const {
    return Parse_Common_Header(hdr, hdr_len, total_len);
}

void CXor_Cipher::Destroy_Context(void* ctx) const {
    Secure_Zero(ctx, static_cast<uint32_t>(sizeof(TXor_Context)));
}