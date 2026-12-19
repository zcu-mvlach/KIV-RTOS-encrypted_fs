#include <interrupt_controller.h>

#include <drivers/timer.h>
#include <drivers/trng.h>
#include <process/process_manager.h>
#include <fs/filesystem.h>

#include <drivers/uart.h>

extern "C" void Timer_Callback() {
    sProcessMgr.Schedule();
}

extern "C" unsigned char __init_task_elf[];
extern "C" unsigned int __init_task_elf_len;

extern "C" unsigned char __sos_task_elf[];
extern "C" unsigned int __sos_task_elf_len;

extern "C" unsigned char __oled_task_elf[];
extern "C" unsigned int __oled_task_elf_len;

extern "C" unsigned char __logger_task_elf[];
extern "C" unsigned int __logger_task_elf_len;

#ifdef DEMO_SET_BCAST
extern "C" unsigned char __bcast_a_task_elf[];
extern "C" unsigned int __bcast_a_task_elf_len;

extern "C" unsigned char __bcast_b_task_elf[];
extern "C" unsigned int __bcast_b_task_elf_len;

extern "C" unsigned char __bcast_c_task_elf[];
extern "C" unsigned int __bcast_c_task_elf_len;

extern "C" unsigned char __bcast_d_task_elf[];
extern "C" unsigned int __bcast_d_task_elf_len;
#endif

#ifdef DEMO_SET_PIPE
extern "C" unsigned char __pipe_a_task_elf[];
extern "C" unsigned int __pipe_a_task_elf_len;

extern "C" unsigned char __pipe_b_task_elf[];
extern "C" unsigned int __pipe_b_task_elf_len;

extern "C" unsigned char __pipe_c_task_elf[];
extern "C" unsigned int __pipe_c_task_elf_len;

extern "C" unsigned char __pipe_d_task_elf[];
extern "C" unsigned int __pipe_d_task_elf_len;
#endif

#ifdef DEMO_SET_UART
extern "C" unsigned char __uart_task_elf[];
extern "C" unsigned int __uart_task_elf_len;
#endif

extern "C" unsigned char __counter_task_elf[];
extern "C" unsigned int __counter_task_elf_len;

extern "C" unsigned char __tilt_task_elf[];
extern "C" unsigned int __tilt_task_elf_len;

extern "C" int _kernel_main(void) {
    // inicializace souboroveho systemu
    sFilesystem.Initialize();

    // TRNG se zapne a pocka na warm-up uz tady, pred planovacem: cekani v SWI s maskovanymi IRQ by jinak
    // zdrzelo ostatni procesy. Jadro drzi citac a neuzavira ho, takze generator zustava zapnuty a exkluzivni
    // DEV:trng se neotevre. Pri vyprseni limitu mWarming generator necha bezet a dalsi otevreni warm-up dokonci (trng.cpp).
    // Vysledek se ignoruje. UNVERIFIED: doba warm-up na hardwaru neni znama (odhad ~9 s), ZeroMate je pripraveny hned.
    sTRNG.Open(false);

    // vytvoreni hlavniho systemoveho (idle) procesu
    sProcessMgr.Create_Process(__init_task_elf, __init_task_elf_len, true);

    // vytvoreni vsech tasku
    // TODO: presunuti do init procesu a nejake inicializacni sekce
#ifndef DEMO_SET_UART
    // ovladace I2C a GPIO bezi v SWI s maskovanymi IRQ a busy-wait trva dele, nez RX FIFO mini UARTu (8 B,
    // pri 115200 Bd zhruba 0.7 ms) pojme, takze by se prijate bajty ztratily. Sada uart je vyhrazeny test,
    // proto tyto tasky nespoustime
    sProcessMgr.Create_Process(__sos_task_elf, __sos_task_elf_len, false);
    sProcessMgr.Create_Process(__oled_task_elf, __oled_task_elf_len, false);
#endif
#ifndef DEMO_SET_UART
    // logger drzi UART; v sade uart ho nahrazuje uart_task (UART je vyhradni, jen jeden otevreni)
    sProcessMgr.Create_Process(__logger_task_elf, __logger_task_elf_len, false);
#endif
#ifdef DEMO_SET_BCAST
    sProcessMgr.Create_Process(__bcast_a_task_elf, __bcast_a_task_elf_len, false);
    sProcessMgr.Create_Process(__bcast_b_task_elf, __bcast_b_task_elf_len, false);
    sProcessMgr.Create_Process(__bcast_c_task_elf, __bcast_c_task_elf_len, false);
    sProcessMgr.Create_Process(__bcast_d_task_elf, __bcast_d_task_elf_len, false);
#endif
#ifdef DEMO_SET_PIPE
    sProcessMgr.Create_Process(__pipe_a_task_elf, __pipe_a_task_elf_len, false);
    sProcessMgr.Create_Process(__pipe_b_task_elf, __pipe_b_task_elf_len, false);
    sProcessMgr.Create_Process(__pipe_c_task_elf, __pipe_c_task_elf_len, false);
    sProcessMgr.Create_Process(__pipe_d_task_elf, __pipe_d_task_elf_len, false);
#endif
#ifdef DEMO_SET_UART
    sProcessMgr.Create_Process(__uart_task_elf, __uart_task_elf_len, false);
#endif
#ifndef DEMO_SET_UART
    sProcessMgr.Create_Process(__counter_task_elf, __counter_task_elf_len, false);
    sProcessMgr.Create_Process(__tilt_task_elf, __tilt_task_elf_len, false);
#endif

    // zatim zakazeme IRQ casovace
    sInterruptCtl.Disable_Basic_IRQ(hal::IRQ_Basic_Source::Timer);

    // nastavime casovac - v callbacku se provadi planovani procesu
    sTimer.Enable(Timer_Callback, 0x80, NTimer_Prescaler::Prescaler_1);

    // povolime IRQ casovace
    sInterruptCtl.Enable_Basic_IRQ(hal::IRQ_Basic_Source::Timer);

    // povolime IRQ (nebudeme je maskovat) a od tohoto momentu je vse v rukou planovace
    sInterruptCtl.Set_Mask_IRQ(false);

    // vynutime prvni spusteni planovace - rovnou se naplanuje prvni proces
    sProcessMgr.Schedule();

    // tohle uz se nejspis vubec nespusti, CPU byl uz pridelen nejakemu tasku, a od ted uz se o nej budou stridat pouze tasky
    while (true) {
        // hang
    }

    return 0;
}
