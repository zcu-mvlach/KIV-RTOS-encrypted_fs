#include <drivers/uart.h>
#include <drivers/bcm_aux.h>
#include <drivers/gpio.h>

#include <stdstring.h>

#include "interrupt_controller.h"

CUART sUART0(sAUX);

namespace {
    // bit 6 registru LSR: vysilac je necinny (FIFO prazdna a posledni bit odeslan)
    constexpr uint32_t Lsr_Tx_Idle = 1U << 6;

    // horni mez cekani na odeslani TX pri Close. Pri 9600 Bd je 9 B x 10 bitu ~9.4 ms; jedno cteni LSR
    // (neukesovana periferie na 1 GHz ARM11) stoji zhruba 0.1 az 0.3 mikro s, takze 10 ms odpovidaji 3e4 az 1e5 cteni.
    // Limit 1e6 je rezerva alespon 10x a jen pojistka proti zaseknuti. ZeroMate bit 6 nenastavuje,
    // takze tam cekani vzdy narazi na limit.
    constexpr uint32_t Tx_Drain_Max_Polls = 1000000;

    // bit 0 registru LSR: v RX FIFO je bajt
    constexpr uint32_t Lsr_Rx_Ready = 1U << 0;

    // zapis bitu 1 do MU_IIR vymaze jen RX FIFO (bit 2 by vymazal i TX)
    constexpr uint32_t Iir_Clear_Rx_Fifo = 1U << 1;

    // horni mez cteni MU_IO pri vyprazdneni RX FIFO; FIFO ma 8 B, 16 cteni je rezerva
    constexpr uint32_t Rx_Flush_Max_Reads = 16;

    // bity 1:0 registru LCR = velikost dat: 3 = 8 bitu, 0 = 7 bitu
    constexpr uint32_t Lcr_Data_Size_Mask = 0x3;
    constexpr uint32_t Lcr_Data_Size_8 = 0x3;
    constexpr uint32_t Lcr_Data_Size_7 = 0x0;
}

CUART::CUART(CAUX& aux)
    : mAUX(aux), mOpened(false) {
    spinlock_init(&mOpenLock);
    spinlock_init(&mRx_Lock);
}

void CUART::Flush_Rx() {
    mAUX.Set_Register(hal::AUX_Reg::MU_IIR, Iir_Clear_Rx_Fifo);

    // zahodime bajty z RX FIFO, ktere uz v ni jsou; cteni MU_IO je odebira
    for (uint32_t reads = 0; reads < Rx_Flush_Max_Reads; reads++) {
        if (!(mAUX.Get_Register(hal::AUX_Reg::MU_LSR) & Lsr_Rx_Ready)) {
            break;
        }

        mAUX.Get_Register(hal::AUX_Reg::MU_IO);
    }

    spinlock_lock(&mRx_Lock);
    mRx_Head = 0;
    mRx_Tail = 0;
    spinlock_unlock(&mRx_Lock);
}

bool CUART::Open() {
    // zamek, kdyby se nahodou dva procesy pokouseli otevrit UART
    spinlock_lock(&mOpenLock);

    if (mOpened) {
        spinlock_unlock(&mOpenLock);
        return false;
    }

    // rezervujeme si TX a RX piny, exkluzivne pro nas (R i W, ackoliv je jeden jen vstupni a jeden jen vystupni)
    if (!sGPIO.Reserve_Pin(14, true, true)) {
        spinlock_unlock(&mOpenLock);
        return false;
    }

    if (!sGPIO.Reserve_Pin(15, true, true)) {
        sGPIO.Free_Pin(14, true, true);
        spinlock_unlock(&mOpenLock);
        return false;
    }

    mAUX.Enable(hal::AUX_Peripherals::MiniUART);
    // zapis bitu 1 a 2 do MU_IIR vymaze RX a TX FIFO (BCM2835, AUX_MU_IIR: bit 1 = vymaz RX, bit 2 = vymaz TX),
    // takze po predchozim otevreni nezustanou stare bajty v hardwarove fronte
    mAUX.Set_Register(hal::AUX_Reg::MU_IIR, 0x6);
    mAUX.Set_Register(hal::AUX_Reg::MU_IER, 1);
    mAUX.Set_Register(hal::AUX_Reg::MU_MCR, 0);
    mAUX.Set_Register(hal::AUX_Reg::MU_CNTL, 3); // RX and TX enabled

    // nastavime GPIO 14 a 15 na jejich alt funkci 5, coz je UART kanal 1
    sGPIO.Set_GPIO_Function(14, NGPIO_Function::Alt_5);
    sGPIO.Set_GPIO_Function(15, NGPIO_Function::Alt_5);

    // povolime preruseni UARTu
    sInterruptCtl.Enable_IRQ(hal::IRQ_Source::UART);

    mOpened = true;

    // nastavime vychozi rychlost a velikost znaku
    Set_Char_Length(NUART_Char_Length::Char_8);
    Set_Baud_Rate(NUART_Baud_Rate::BR_9600);
    Set_Blocking_State(NUART_Blocking_State::Blocking);

    // az po ALT5: piny byly vstupni a RX uz bezel, takze vstup do FIFO je smeti. Open bezi v SWI s maskovanymi IRQ
    Flush_Rx();

    spinlock_unlock(&mOpenLock);

    return true;
}

void CUART::Close() {
    if (!mOpened) {
        return;
    }

    // pockame, nez se z TX FIFO odesle vsechno (posledni bajty by se jinak zahodily pri vypnuti periferie).
    // Cekani je omezene, aby se Close nemohl zaseknout
    for (uint32_t polls = 0; polls < Tx_Drain_Max_Polls; polls++) {
        if (mAUX.Get_Register(hal::AUX_Reg::MU_LSR) & Lsr_Tx_Idle) {
            break;
        }
    }

    // zakazeme AUX periferii a preruseni
    sInterruptCtl.Disable_IRQ(hal::IRQ_Source::UART);
    mAUX.Disable(hal::AUX_Peripherals::MiniUART);
    mAUX.Set_Register(hal::AUX_Reg::MU_IER, 0);

    // piny 14 a 15 prepneme na Input (tak zerou nejmin proudu)
    sGPIO.Set_GPIO_Function(14, NGPIO_Function::Input);
    sGPIO.Set_GPIO_Function(15, NGPIO_Function::Input);

    // uvolnime piny
    sGPIO.Free_Pin(14, true, true);
    sGPIO.Free_Pin(15, true, true);

    mOpened = false;
}

bool CUART::Is_Opened() const {
    return mOpened;
}

NUART_Char_Length CUART::Get_Char_Length() {
    if (!mOpened) {
        return NUART_Char_Length::Char_8;
    }

    return static_cast<NUART_Char_Length>(mAUX.Get_Register(hal::AUX_Reg::MU_LCR) & 0x1);
}

void CUART::Set_Char_Length(NUART_Char_Length len) {
    if (!mOpened) {
        return;
    }

    // errata BCM2835 - musi pro 8 bitu byt nastaven i bit 1 registru LCR, jako u 16550 (zapis 3);
    // ostatni bity LCR se zachovaji
    const uint32_t data_size = (len == NUART_Char_Length::Char_8) ? Lcr_Data_Size_8 : Lcr_Data_Size_7;
    const uint32_t lcr = mAUX.Get_Register(hal::AUX_Reg::MU_LCR);

    mAUX.Set_Register(hal::AUX_Reg::MU_LCR, (lcr & ~Lcr_Data_Size_Mask) | data_size);
}

NUART_Blocking_State CUART::Get_Blocking_State() {
    return mBlocking_State;
}

void CUART::Set_Blocking_State(NUART_Blocking_State state) {
    mBlocking_State = state;
}

NUART_Baud_Rate CUART::Get_Baud_Rate() {
    if (!mOpened) {
        return NUART_Baud_Rate::BR_1200;
    }

    return mBaud_Rate;
}

void CUART::Set_Baud_Rate(NUART_Baud_Rate rate) {
    if (!mOpened) {
        return;
    }

    mBaud_Rate = rate;

    const unsigned int val = ((hal::Default_Clock_Rate / static_cast<unsigned int>(rate)) / 8) - 1;

    mAUX.Set_Register(hal::AUX_Reg::MU_CNTL, 0);

    mAUX.Set_Register(hal::AUX_Reg::MU_BAUD, val);

    mAUX.Set_Register(hal::AUX_Reg::MU_CNTL, 3);

    // bajty prijate na stare rychlosti jsou smeti (zmena napr 9600 -> 115200 pred READY)
    Flush_Rx();
}

void CUART::Write(char c) {
    if (!mOpened) {
        return;
    }

    // dokud ma status registr priznak "vystupni fronta plna", nelze prenaset dalsi bit
    while (!(mAUX.Get_Register(hal::AUX_Reg::MU_LSR) & (1 << 5))) {
        // aktivni cekani
    }

    mAUX.Set_Register(hal::AUX_Reg::MU_IO, c);
}

void CUART::Write(const char* str) {
    if (!mOpened) {
        return;
    }

    int i;

    for (i = 0; str[i] != '\0'; i++) {
        Write(str[i]);
    }
}

void CUART::Write(const char* str, unsigned int len) {
    if (!mOpened) {
        return;
    }

    unsigned int i;

    for (i = 0; i < len; i++) {
        Write(str[i]);
    }
}

void CUART::Write(unsigned int num) {
    if (!mOpened) {
        return;
    }

    static char buf[16];

    itoa(num, buf, 10);
    Write(buf);
}

void CUART::Write_Hex(unsigned int num) {
    if (!mOpened) {
        return;
    }

    static char buf[16];

    itoa(num, buf, 16);
    Write(buf);
}

void CUART::IRQ_Callback() {
    // Mini UART se obsluhuje polingem: _internal_irq_handler tuto funkci vola pri kazdem preruseni,
    // a periodicke preruseni casovace ji tak vola casto. Bit pending v MU_IIR necteme - na skutecnem HW
    // se nikdy nenastavi: MU_IER nastavujeme jen na 1 - bity 3:2 jsou pro prijem nutne,
    // a preruseni UARTu je v kernelu povolene pod cislem 57 (PL011), ne pod 29 (Aux) (viz errata; AUX_MU_IER). 
    // ZeroMate tyto chyby skryva:
    // ma prohozene bity IER a jeho priznak TX pending zustava nastaveny, takze IIR by hlasilo preruseni trvale.
    // Prijimaci FIFO ma 8 B; pri 115200 Bd se zaplni za zhruba 0.7 ms, coz je dost casu na to, aby ho poling vyprazdnil.
    // Zapnuti IRQ 29 nebo IER = 0xD se nedela: v ZeroMate by se preruseni kvuli trvalemu TX pending vyvolavalo stale dokola.
    if (!mOpened) {
        return;
    }

    spinlock_lock(&mRx_Lock);

    while (mAUX.Get_Register(hal::AUX_Reg::MU_LSR) & 0x01) {  // RX data ready
        // Precteni znaku
        const auto c = static_cast<char>(mAUX.Get_Register(hal::AUX_Reg::MU_IO) & 0xFF);

        uint32_t next = (mRx_Head + 1) % CUART_BUF_SIZE;

        if (next == mRx_Tail) {
            // Buffer je plny -> zahodi se nejstarsi byte
            mRx_Tail = (mRx_Tail + 1) % CUART_BUF_SIZE;
        }

        mRx_Buf[mRx_Head] = c;
        mRx_Head = next;
    }

    // Pokud je cekajici soubor a buffer neni prazdny (head a tail jsou ruzne hodnoty), probudime proces
    if (mWaiting_File && mRx_Head != mRx_Tail) {
        mWaiting_File->Notify(1);
        mWaiting_File = nullptr;
    }

    spinlock_unlock(&mRx_Lock);
}

int CUART::Read_Or_Wait(char *str, unsigned int len, IFile* file) {
    spinlock_lock(&mRx_Lock);

    while (mBlocking_State == NUART_Blocking_State::Blocking && mRx_Head == mRx_Tail) {
        if (!file) {
            spinlock_unlock(&mRx_Lock);
            return 0;
        }

        spinlock_unlock(&mRx_Lock);
        // Wait nad souborem pred zablokovanim zvola Wait_For_Event
        file->Wait(1);
        spinlock_lock(&mRx_Lock);
    }

    // zjisteni delky zpravy cekajici v bufferu
    int msg_len = (mRx_Head + CUART_BUF_SIZE - mRx_Tail) % CUART_BUF_SIZE;
    if (msg_len > len) {
        // omezeni cteni na velikost userspace bufferu
        msg_len = len;
    }

    // zkopirovani znaku do userspace bufferu
    for (uint32_t i = 0; i < msg_len; i++) {
        str[i] = mRx_Buf[(mRx_Tail + i) % CUART_BUF_SIZE];
    }

    // posunuti ukazatele pro cteni z bufferu
    mRx_Tail = (mRx_Tail + msg_len) % CUART_BUF_SIZE;

    spinlock_unlock(&mRx_Lock);

    return msg_len;
}

// implementace Wait() nad souborem
void CUART::Wait_For_Event(IFile* file) {
    spinlock_lock(&mRx_Lock);

    mWaiting_File = file;

    spinlock_unlock(&mRx_Lock);
}
