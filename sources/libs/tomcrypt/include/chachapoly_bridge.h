#pragma once

/*
 * Most mezi jadrem (C++) a knihovnou LibTomCrypt (C)
 *
 * Pouziva jen zakladni typy, protoze tomcrypt.h nelze vlozit spolu s hlavickami jadra
 */

#ifdef __cplusplus
extern "C" {
#endif

#define CHACHAPOLY_KEY_LEN   32
#define CHACHAPOLY_NONCE_LEN 12
#define CHACHAPOLY_TAG_LEN   16

/**
 * @brief Zasifruje data pomoci ChaCha20-Poly1305 (RFC 8439) a spocita tag
 *
 * Chranena data jsou aad a za nim header, jako by slo o jeden blok
 *
 * @param key Klic (CHACHAPOLY_KEY_LEN bajtu)
 * @param nonce Nonce (CHACHAPOLY_NONCE_LEN bajtu), se stejnym klicem se nesmi nikdy opakovat
 * @param aad Chranena data, muze byt NULL pokud je aad_len 0
 * @param aad_len Delka aad v bajtech
 * @param header Hlavicka zaznamu, muze byt NULL pokud je header_len 0
 * @param header_len Delka hlavicky v bajtech
 * @param in Vstupni data
 * @param out Vystupni data, stejne dlouha jako vstup
 * @param length Delka dat v bajtech
 * @param tag Vystup: tag (CHACHAPOLY_TAG_LEN bajtu)
 * @return 1 pri uspechu, 0 pri chybe knihovny
 */
int ChaChaPoly_Encrypt(const unsigned char* key, const unsigned char* nonce,
                       const unsigned char* aad, unsigned int aad_len,
                       const unsigned char* header, unsigned int header_len,
                       const unsigned char* in, unsigned char* out, unsigned int length,
                       unsigned char* tag);

/**
 * @brief Desifruje data a spocita tag, ktery by mel zaznam mit
 *
 * - tag se tady NEOVERUJE, uspech neznamena pravy zaznam. Volajici musi tag porovnat s prijatym
 * (Const_Time_Equal) a pri neshode vystup vynulovat
 * 
 * @param key Klic (CHACHAPOLY_KEY_LEN bajtu)
 * @param nonce Nonce (CHACHAPOLY_NONCE_LEN bajtu), se stejnym klicem se nesmi nikdy opakovat
 * @param aad Chranena data, muze byt NULL pokud je aad_len 0
 * @param aad_len Delka aad v bajtech
 * @param header Hlavicka zaznamu, muze byt NULL pokud je header_len 0
 * @param header_len Delka hlavicky v bajtech
 * @param in Vstupni data
 * @param out Vystupni data, stejne dlouha jako vstup
 * @param length Delka dat v bajtech
 * @param tag Vystup: tag (CHACHAPOLY_TAG_LEN bajtu)
 *
 * @return 1 pri uspechu, 0 pri chybe knihovny
 */
int ChaChaPoly_Decrypt_Unverified(const unsigned char* key, const unsigned char* nonce,
                                  const unsigned char* aad, unsigned int aad_len,
                                  const unsigned char* header, unsigned int header_len,
                                  const unsigned char* in, unsigned char* out, unsigned int length,
                                  unsigned char* tag);

#ifdef __cplusplus
}
#endif
