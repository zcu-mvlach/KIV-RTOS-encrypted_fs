#pragma once

#include <hal/intdef.h>
#include <hal/peripherals.h>

namespace mem {
    // velikost jedne stranky (1MB)
    constexpr uint32_t PageSize = 0x100000;

    // adresa od ktere zacneme alokovat - pro ted hardcoded, do budoucna je treba zjistit velikost kernelu a zarovnat
    // na nejblizsi vyssi nasobek velikosti stranky (1MB, popr. co si zvolime dle dostupnych moznosti)
    // adresa je v adresnim prostoru kernelu
    constexpr uint32_t LowMemory = 0xC1000000;

    // adresa do ktere je mozne alokovat - opet stanovene jen pocitove (256 MB), melo by byt vyziskane z HW a korektne oriznuto
    constexpr uint32_t HighMemory = LowMemory + 256 * PageSize;

    // baze alokovane pameti - pri praci s pameti v jadre plati to, ze po odectu teto hodnoty od adresy virtualni ziskame fyzickou adresu
    // u procesu jako takovych to pochopitelne neplati, ty sice maji v tabulce stranek namapovane adresy 0xC0000000 a vyse, ale nemohou je cist
    constexpr uint32_t MemoryVirtualBase = 0xC0000000;

    // fyzicka adresa dolni boundary strankovatelne pameti
    constexpr uint32_t LowMemoryPhys = mem::LowMemory - mem::MemoryVirtualBase;

    // kolik pameti muzeme vubec strankovat?
    constexpr uint32_t PagingMemorySize = HighMemory - LowMemory;

    // kolik stranek vlastne muzeme pridelit?
    constexpr uint32_t PageCount = PagingMemorySize / PageSize;

    // uzivatelska stranka s kodem procesu (namapovana na 0x00000000, viz CProcess_Manager::Create_Process)
    constexpr uint32_t User_Code_Base = 0x00000000;

    // uzivatelska stranka se zasobnikem procesu (namapovana na 0x90000000, viz CProcess_Manager::Create_Process)
    constexpr uint32_t User_Stack_Base = 0x90000000;

    /**
     * @brief Overi, ze cely rozsah [addr, addr + len) lezi uvnitr jedne uzivatelske stranky
     *
     * Delka se porovnava s velikosti stranky a adresa s bazi, takze se nic nesmi pretect.
     * Adresa 0 se odmita, protoze jde o nullptr.
     *
     * @param addr Zacatek rozsahu v adresnim prostoru procesu
     * @param len Delka rozsahu v bajtech (musi byt > 0)
     * @return true pokud je cely rozsah uvnitr uzivatelske stranky, jinak false
     */
    inline bool Is_User_Range(uint32_t addr, uint32_t len) {
        if (addr == 0 || len == 0) {
            return false;
        }

        // rozsah se musi vejit do jedne stranky; len > PageSize by jinak pretekl pri odecteni
        const bool fits_in_page_size = (len <= PageSize);
        if (!fits_in_page_size) {
            return false;
        }

        const bool in_code_page = (addr >= User_Code_Base) && (addr - User_Code_Base <= PageSize - len);
        const bool in_stack_page = (addr >= User_Stack_Base) && (addr - User_Stack_Base <= PageSize - len);

        return in_code_page || in_stack_page;
    }
}
