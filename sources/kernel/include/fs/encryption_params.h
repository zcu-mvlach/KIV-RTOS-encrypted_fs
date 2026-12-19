#pragma once

#include <hal/intdef.h>
#include <cipher/record_cipher.h>

/**
 * @brief Rezim sifrovani pri otevirani souboru
 */
enum class NEncryption_Mode : uint32_t {
    None = 0,       // bezne otevreni, bez sifrovani
    Encrypted = 1,  // sifrovane otevreni (dekorator CEncrypted_File)
};

// maximalni delka klice, ktera se da predat v TEncryption_Params
constexpr uint32_t Encryption_Max_Key_Len = 32;

/**
 * @brief Parametry sifrovaneho otevreni, predavaji se z uzivatelskeho prostoru v r2 syscallu open
 *
 * @note
 * Ukazatel key ukazuje do pameti volajiciho: jadro ho overi a zkopiruje, nikdy ho nepouziva primo
 */
struct TEncryption_Params {
    NEncryption_Mode mode;      // None = bezne otevreni, Encrypted = sifrovane
    NCipher_Suite suite;        // zvolena sifra (napr. Xor)
    const uint8_t* key;         // klic v pameti volajiciho
    uint32_t key_len;           // delka klice v bajtech (1 az Encryption_Max_Key_Len)
};

/**
 * @brief Chyby sifrovaneho souboru, dotazuji se pres ioctl(NIOCtl_Operation::Get_Last_Error)
 * @note
 * Hodnoty Ok az Nonce_Exhausted jsou ve stejnem poradi jako NCipher_Result, ale mapuji se
 * explicitne (switch), aby zmena NCipher_Result nerozbila rozhrani pro aplikace
 */
enum class NEncrypted_File_Error : uint32_t {
    Ok = 0,                 // posledni operace uspela
    Bad_Argument = 1,       // spatny klic, buffer nebo delka zpravy
    Bad_Format = 2,         // kratky zaznam, jine suite_id, spatne len
    Auth_Failed = 3,        // tag nesedi (spatny klic nebo zmenena data)
    Replay = 4,             // nonce uz byla videna nebo je starsi nez posledni od stejneho zapisovatele, nebo prilis mnoho zapisovatelu
    Nonce_Exhausted = 5,    // citac nonce vycerpan, kanal je nutne otevrit znovu
    Too_Long = 16,          // zapis je delsi nez max_plain zaznamu
    Io_Error = 17,          // podkladovy soubor nezapsal cely zaznam
    Wrong_Mode = 18,        // operace neni povolena rezimem otevreni (read/write)
};

/**
 * @brief Kopie parametru sifrovaneho otevreni v jadre (pouziva jen jadro)
 * @note
 * Klic je v teto strukture jen po dobu SWI open; volajici ho po pouziti vynuluje
 */
struct TEncryption_Request {
    NCipher_Suite suite;                            // zvolena sifra
    uint32_t key_len;                               // delka klice v bajtech
    uint8_t key[Encryption_Max_Key_Len];            // zkopirovany klic
};
