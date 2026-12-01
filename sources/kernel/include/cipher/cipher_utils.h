#pragma once

#include <hal/intdef.h>

/**
 * @brief Vynuluje pamet tak, aby zapis kompilator pri optimalizaci neodstranil
 *
 * Pouziva se pro mazani citlivych dat (klic, stav sifry) pred uvolnenim pameti
 *
 * @param ptr Ukazatel na zacatek pameti, kterou je treba vynulovat. Pokud je
 *            nullptr, funkce nic nedela
 * @param length Pocet bajtu k vynulovani
 */
void Secure_Zero(void* ptr, uint32_t length);

/**
 * @brief Porovna dva bloky pameti se stejnou dobou behu bez ohledu na obsah
 *
 * Na rozdil od bezneho porovnani se nezastavi na prvnim rozdilnem bajtu, takze
 * z doby behu nelze zjistit, kolik bajtu se shodovalo. Pouziva se pro kontrolu
 * autentizacniho tagu
 *
 * @param block_a Prvni blok pameti
 * @param block_b Druhy blok pameti
 * @param length Pocet bajtu k porovnani, oba bloky musi mit alespon tolik bajtu
 * @return true pokud jsou oba bloky shodne, jinak false
 */
bool Const_Time_Equal(const uint8_t* block_a, const uint8_t* block_b, uint32_t length);

/**
 * @brief Zapise 32bitove cislo do pameti po bajtech v poradi little-endian
 *
 * @param dst Ukazatel na misto, kam se zapisou ctyri bajty
 * @param value Hodnota, ktera se zapise
 */
void Store_U32_LE(uint8_t* distance, uint32_t value);

/**
 * @brief Precte 32bitove cislo z pameti ulozene po bajtech v poradi little-endian
 *
 * Nejnizsi bajt cisla je v pameti prvni. Funguje nezavisle na zarovnani
 * adresy i na endianite procesoru
 *
 * @param source Ukazatel na prvni ze ctyr bajtu cteneho cisla
 * @return Slozena 32bitova hodnota
 */
uint32_t Load_U32_LE(const uint8_t* source);