#pragma once

#include <hal/intdef.h>

constexpr uint32_t Replay_Guard_Prefix_Len  = 8;    // delka prefixu nonce, podle ktereho se rozlisuji zapisovatele
constexpr uint32_t Replay_Guard_Max_Writers = 8;    // kolik ruznych prefixu si ctenar pamatuje - pocet zapisovatelu je tedy omezen!!!

// Posledni prijaty citac jednoho zapisovatele
struct TReplay_Guard_Entry {
    uint8_t prefix[Replay_Guard_Prefix_Len];    // prefix nonce zapisovatele
    uint32_t last_counter;                      // posledni prijaty citac s timto prefixem
    bool used;                                  // zaznam je obsazeny
};

/**
 * @brief Ochrana proti opakovani zaznamu, spolecna pro sifry s nonce = prefix (8 B) + citac (4 B)
 *
 * Kazdy zapisovatel ma vlastni nahodny prefix a cisluje od 0, proto se citac hlida zvlast pro kazdy prefix
 */
struct TReplay_Guard {
    TReplay_Guard_Entry entries[Replay_Guard_Max_Writers];
};

/**
 * @brief Vyprazdni tabulku, vola se z Init_Context sifry
 *
 * @param guard Tabulka k inicializaci
 */
void Replay_Guard_Init(TReplay_Guard& guard);

/**
 * @brief Rozhodne, zda je nonce nova, a pokud ano, zapamatuje si ji
 *
 * Smi se volat az po overeni tagu, jinak by podvrzeny zaznam mohl posunout citac nebo zaplnit tabulku
 * Obsazena polozka se nikdy neuvolnuje: zaznamy zapomenuteho zapisovatele by slo prehrat znovu
 * Kazde znovuotevreni zapisovatele tak zabere jednu polozku, dokud ctenar kanal znovu neotevre
 *
 * @param guard Inicializovana tabulka
 * @param prefix Prefix nonce o delce Replay_Guard_Prefix_Len bajtu
 * @param counter Citac z nonce
 * @return true pokud se ma zaznam prijmout; false pokud citac neni vetsi nez posledni prijaty
 *         se stejnym prefixem, nebo je prefix novy a tabulka je plna
 */
bool Replay_Guard_Accept(TReplay_Guard& guard, const uint8_t* prefix, uint32_t counter);
