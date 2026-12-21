#pragma once

#include <cipher/record_cipher.h>

constexpr uint32_t Cipher_Max_Key_Len = 32;     // nejdelsi klic, ktery se vejde do spolecneho kontextu
constexpr uint32_t Cipher_Max_Tag_Len = 16;     // nejdelsi podporovany tag
constexpr uint32_t Cipher_Nonce_Len   = 12;     // nonce = prefix zapisovatele (8 B) + citac (4 B)

// Vstup pro vypocet jednoho zaznamu, ktery spolecny obal predava konkretni sifre
struct TCipher_Input {
    const uint8_t* key;         // klic o delce Info().key_len bajtu
    const uint8_t* nonce;       // nonce o delce Cipher_Nonce_Len bajtu
    const uint8_t* aad;         // dalsi chranena data, muze byt nullptr pokud je aad_len 0
    uint32_t aad_len;           // delka aad v bajtech
    const uint8_t* header;      // hlavicka zaznamu (Record_Header_Len bajtu), tag ji musi chranit
    const uint8_t* data;        // plaintext (Seal) nebo zasifrovana data (Open_Unverified)
    uint32_t data_len;          // delka dat v bajtech
};

/**
 * @brief Spolecny zaklad AEAD sifer (sifrovani s overenim pravosti dat i pripojenych udaju) s nonce = prefix + citac
 *
 * - Obal drzi kontext kanalu (klic, prefix, citac, ochrana proti opakovani), format zaznamu, validaci argumentu
 *   a poradi kroku. Konkretni sifra dodava jen delku klice, delku tagu a samotny vypocet (Seal, Open_Unverified).
 *
 * - Verejne metody jsou final: sifra tak nemuze vynechat overeni tagu ani kontrolu opakovani
 *
 * - Sifra s jinym formatem nonce nebo zaznamu dedi primo z IRecord_Cipher
 */
class CAead_Cipher_Base : public IRecord_Cipher {
    private:
        /**
         * @brief Zasifruje data a spocita tag
         *
         * Tag musi chranit aad, hlavicku, nonce i zasifrovana data
         *
         * @param input Klic, nonce, chranena data a plaintext
         * @param out Vystup: zasifrovana data, stejne dlouha jako plaintext
         * @param tag Vystup: tag o delce Info().tag_len bajtu
         * @return true pri uspechu
         */
        virtual bool Seal(const TCipher_Input& input, uint8_t* out, uint8_t* tag) const = 0;

        /**
         * @brief Desifruje data a spocita tag, ktery by mel zaznam mit
         *
         * Tag se tady neoveruje, porovna ho az obal (Decrypt), ktery pri neshode vystup vynuluje
         *
         * @param input Klic, nonce, chranena data a zasifrovana data
         * @param out Vystup: plaintext, stejne dlouhy jako zasifrovana data
         * @param expected_tag Vystup: ocekavany tag o delce Info().tag_len bajtu
         * @return true pri uspechu
         */
        virtual bool Open_Unverified(const TCipher_Input& input, uint8_t* out, uint8_t* expected_tag) const = 0;

    protected:
        /**
         * @brief Konstruktor, konkretni sifra v nem preda jen to, cim se lisi
         * @param suite Identifikator sifry
         * @param key_len Delka klice, nejvyse Cipher_Max_Key_Len
         * @param tag_len Delka tagu, nejvyse Cipher_Max_Tag_Len
         */
        CAead_Cipher_Base(NCipher_Suite suite, uint32_t key_len, uint32_t tag_len);

    public:
        virtual NCipher_Result Init_Context(void* ctx, const uint8_t* key, const uint32_t key_len, const uint8_t* nonce_prefix) const override final;

        virtual NCipher_Result Encrypt(void* ctx, const uint8_t* aad, uint32_t aad_len,
                                       const uint8_t* plain, uint32_t plain_len,
                                       uint8_t* out, uint32_t& out_len) const override final;

        virtual NCipher_Result Decrypt(void* ctx, const uint8_t* aad, uint32_t aad_len,
                                       const uint8_t* rec, uint32_t rec_len,
                                       uint8_t* plain, uint32_t& plain_len) const override final;

        virtual NCipher_Result Parse_Header(const uint8_t* hdr, uint32_t hdr_len, uint32_t& total_len) const override final;

        virtual void Destroy_Context(void* ctx) const override final;
};
