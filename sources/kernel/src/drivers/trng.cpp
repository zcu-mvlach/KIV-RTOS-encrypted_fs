#include <drivers/trng.h>

CTRNG sTRNG(hal::TRNG_Base);

// tolik cisel ze zacatku generovani bude zahozeno - jsou "mene nahodna"
// UNVERIFIED: zapis do Status jako pocet zahazovanych slov podle existujiciho ovladace, BCM2835 manual TRNG nepopisuje
constexpr uint32_t TRNG_Warmup_Count = 0x40000;

// horni mez poctu cteni stavoveho registru pri cekani na warm-up po PRVNIM otevreni (zapnuti generatoru)
// UNVERIFIED: odhad, neni z manualu; realny warm-up na hardwaru nemusi byt znam (emulator je pripraven hned)
constexpr uint32_t TRNG_Warmup_Wait_Attempts = 0x4000000;

// horni mez poctu cteni stavoveho registru pri cekani na JEDNO pripravene slovo (bez ni by cekani mohlo viset)
// UNVERIFIED: hodnota neni z manualu, je to rozumna mez pro emulator i hardware
constexpr uint32_t TRNG_Word_Wait_Attempts = 0x100000;

// Status[31:24] = pocet pripravenych slov (hal/peripherals.h, TRNG_Reg::Status)
// UNVERIFIED: BCM2835 manual TRNG nepopisuje; cteni podle existujiciho ovladace a modelu v ZeroMate
// (src/core/peripherals/trng.cpp vzdy nastavi Status = 1 << 24 pri cteni, takze emulator je pripraven vzdy)
constexpr uint32_t TRNG_Ready_Shift = 24;

CTRNG::CTRNG(uint32_t trng_reg_base)
    : mTrng_Regs(reinterpret_cast<volatile unsigned int* const>(trng_reg_base)), mOpened(0) {
    //
}

bool CTRNG::Open(bool exclusive) {
    // TODO: zamek

    if (mOpened && exclusive) {
        return false;
    }

    // dalsi otevreni jen zvysi citac: generator uz bezi, takze se registry nemeni a nic se nepocka
    if (mOpened > 0) {
        mOpened++;
        return true;
    }

    // prvni otevreni (citac 0 -> 1): pokud warm-up uz bezi z predchoziho neuspesneho pokusu, registry nemenime
    mOpened++;

    if (!mWarming) {
        mTrng_Regs[static_cast<uint32_t>(hal::TRNG_Reg::Status)] = TRNG_Warmup_Count;
        mTrng_Regs[static_cast<uint32_t>(hal::TRNG_Reg::Int_Mask)] |= 1;    // vypneme preruseni pro TRNG (zatim ho pouzivat nechceme)
        mTrng_Regs[static_cast<uint32_t>(hal::TRNG_Reg::Control)] |= 1;     // zapneme TRNG
        mWarming = true;
    }

    // pockame, dokud TRNG nenageneruje warmup cisla (ty co zahazujeme)
    if (!Wait_For_Ready(TRNG_Warmup_Wait_Attempts)) {
        // pri vyprseni limitu vratime citac na 0, ale generator nevypiname: dalsi pokus pokracuje v warm-upu,
        // jinak by se warm-up pokazde zacinal od nuly a nikdy by neskoncil
        mOpened--;
        return false;
    }

    mWarming = false;
    return true;
}

void CTRNG::Close() {
    if (!mOpened) {
        return;
    }

    mOpened--;

    if (mOpened == 0) {
        Power_Off();
    }
}

bool CTRNG::Is_Opened() const {
    return (mOpened > 0);
}

bool CTRNG::Wait_For_Ready(uint32_t attempt_limit) {
    for (uint32_t attempt = 0; attempt < attempt_limit; attempt++) {
        const uint32_t ready_words = mTrng_Regs[static_cast<uint32_t>(hal::TRNG_Reg::Status)] >> TRNG_Ready_Shift;

        if (ready_words > 0) {
            return true;
        }
    }

    return false;
}

void CTRNG::Power_Off() {
    mTrng_Regs[static_cast<uint32_t>(hal::TRNG_Reg::Control)] = 0;

    // po vypnuti se dalsi slovo po zapnuti srovnava s nicim a warm-up zacina znovu
    mHas_Last_Word = false;
    mWarming = false;
}

uint32_t CTRNG::Get_Random_Number() {
    if (mOpened == 0) {
        return 4; // https://xkcd.com/221/
    }

    // TODO: tady by melo byt opet cekani na entropii + procesy by se mely blokovat, dokud TRNG nevygeneruje preruseni
    //while (!(mTrng_Regs[static_cast<uint32_t>(hal::TRNG_Reg::Status)] >> 24))
    //    ;

    return mTrng_Regs[static_cast<uint32_t>(hal::TRNG_Reg::Data)];
}

bool CTRNG::Get_Checked_Random_Number(uint32_t& out) {
    // pri jakekoli chybe nesmi out zustat pouzitelna hodnota
    out = 0;

    if (mOpened == 0) {
        return false;
    }

    // slovo se cte jen z pripraveneho TRNG, cekani je omezene
    if (!Wait_For_Ready(TRNG_Word_Wait_Attempts)) {
        return false;
    }

    const uint32_t word = mTrng_Regs[static_cast<uint32_t>(hal::TRNG_Reg::Data)];

    // kontinualni test: dve po sobe jdouci slova nesmi byt stejna (zaseknuty generator vraci stale stejne slovo)
    const bool repeated = mHas_Last_Word && (word == mLast_Word);
    if (repeated) {
        return false;
    }

    mLast_Word = word;
    mHas_Last_Word = true;
    out = word;

    return true;
}
