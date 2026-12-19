#pragma once

#include <hal/peripherals.h>

// True Random Number Generator driver
// Registry (hal/peripherals.h, TRNG_Reg): Control (0) bit 0 = zapnuti, Status (1) bity 31:24 = pocet pripravenych slov, Data (2) = slovo
class CTRNG {
    private:
        // baze pro registry
        volatile unsigned int* const mTrng_Regs;

        // citac otevreni - 0 = zavreny, nenulove cislo = pocet otevreni; citac je to proto, ze muze byt pozadovan jak sdileny, tak exkluzivni pristup
        uint32_t mOpened;

        // generator je zapnuty a bezi warm-up (prvni otevreni vyprsel na limitu, generator se nevypina); UNVERIFIED: delka warm-up na hardwaru neni znama
        bool mWarming = false;

        // posledni slovo vracene Get_Checked_Random_Number (kontinualni test); platne jen pri mHas_Last_Word
        uint32_t mLast_Word = 0;
        bool mHas_Last_Word = false;

        /**
         * @brief Ceka, dokud TRNG nema pripravene slovo, nejvys attempt_limit cteni stavoveho registru
         * @param attempt_limit Horni mez poctu cteni (warm-up nebo jedno slovo, viz konstanty v trng.cpp)
         * @return true pokud je slovo pripraveno, false pri vyprseni limitu
         */
        bool Wait_For_Ready(uint32_t attempt_limit);

        // vypne generator a zahodi stav kontinualniho testu (dalsi slovo po zapnuti se s nicim nesrovnava)
        void Power_Off();

    public:
        CTRNG(uint32_t trng_reg_base);

        /**
         * @brief Otevre TRNG; prvni otevreni (citac 0 -> 1) ho zapne a ceka na warm-up, dalsi jen zvysi citac
         * @param exclusive true pro exkluzivni pristup (selze, kdyz je TRNG uz otevreny)
         * @return true pokud je TRNG pripraven; false pri exkluzivnim konfliktu nebo pri vyprseni warm-up limitu
         *         (citac se vrati, generator zustane zapnuty a dalsi prvni otevreni pokracuje ve warm-upu)
         */
        bool Open(bool exclusive);
        // uzavre TRNG, pokud citac klesne na 0, vypne generovani uplne
        void Close();
        // je TRNG otevreny a spusteny?
        bool Is_Opened() const;

        // precte nahodne cislo bez kontroly (pouziva DEV:trng)
        uint32_t Get_Random_Number();

        /**
         * @brief Precte nahodne slovo s kontrolou: TRNG musi byt otevreny, slovo musi byt pripravene (omezene cekani)
         *        a nesmi se shodovat s predchozim slovem z teto funkce (kontinualni test)
         * @param out Vystup; pri chybe se nastavi na 0 a neni pouzitelny
         * @return true pokud je slovo v out platne; false pri chybe
         * @note Pouziva jen sifrovana vrstva; zalozeno na neoverenem chovani TRNG (viz trng.cpp)
         */
        bool Get_Checked_Random_Number(uint32_t& out);
};

extern CTRNG sTRNG;
