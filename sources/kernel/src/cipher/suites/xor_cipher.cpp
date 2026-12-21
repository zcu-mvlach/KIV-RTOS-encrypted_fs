#include <cipher/suites/xor_cipher.h>

#include <cipher/cipher_utils.h>

namespace {
    // --- Metadata XOR sifry ---
    constexpr uint32_t Key_Len      = 32;   // delka klice
    constexpr uint32_t Nonce_Len    = Cipher_Nonce_Len;   // 12
    constexpr uint32_t Tag_Len      = 4;    // delka tagu

    static_assert(Key_Len <= Cipher_Max_Key_Len, "klic se nevejde do spolecneho kontextu");
    static_assert(Tag_Len <= Cipher_Max_Tag_Len, "tag se nevejde do spolecneho bufferu");

    // --- Konstanty pro funkce ---
    
    // pocatecni hodnota hashe
    constexpr uint32_t Fnv_Offset_Basis = 0x811C9DC5;

    // nasobitel, kterym se hash mici po kazdem bajtu
    constexpr uint32_t Fnv_Prime        = 0x01000193;

    // nahradni seed pro pripad, ze hash vyjde 0
    constexpr uint32_t Seed_Fallback    = 0x6D2B79F5;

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
    : CAead_Cipher_Base(NCipher_Suite::Xor, Key_Len, Tag_Len) {}

bool CXor_Cipher::Seal(const TCipher_Input& input, uint8_t* out, uint8_t* tag) const {
    Apply_Keystream(Make_Seed(input.key, input.nonce), input.data, out, input.data_len);

    // tag se pocita ze zasifrovanych dat, tedy z vystupu
    Store_U32_LE(tag, 
         Compute_Tag(input.key, input.aad, input.aad_len, input.header, input.nonce, out, input.data_len));

    return true;
}

bool CXor_Cipher::Open_Unverified(const TCipher_Input& input, uint8_t* out, uint8_t* expected_tag) const {
    // tag se pocita ze zasifrovanych dat, tedy ze vstupu
    Store_U32_LE(expected_tag, 
         Compute_Tag(input.key, input.aad, input.aad_len, input.header, input.nonce, input.data, input.data_len));

    Apply_Keystream(Make_Seed(input.key, input.nonce), input.data, out, input.data_len);

    return true;
}
