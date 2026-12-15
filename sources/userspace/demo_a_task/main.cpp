#include <stdstring.h>
#include <stdfile.h>

/**
 * Demo task A
 *
 * Posila svuj tick (hex text) do kanalu a2b a ceka na odpoved z kanalu b2a.
 * Kazdy krok loguje PRED akci, aby poradi radku na UARTu odpovidalo poradi udalosti:
 *   "A send <tick>" pred zapisem do a2b, "A acq <tick>" pred blokujicim ctenim z b2a,
 *   "A recv <payload>" po precteni odpovedi.
 * Kapacita kanalu (#96) je shodna s ostatnimi tasky; pri existujicim kanalu se ignoruje.
 **/

constexpr const char* A2B_Path = "SYS:bcast/a2b#96";
constexpr const char* B2A_Path = "SYS:bcast/b2a#96";

constexpr const char* Log_Pipe_Name = "log";
constexpr uint32_t Log_Pipe_Size = 32;

// jedna zprava se zapisuje jednim write do log pipe (kapacita 32 B); vcetne '\n' musi mit nejvys 31 bajtu
constexpr uint32_t Log_Max_Len = 31;
constexpr char Log_Line_End = '\n';

// prefixy radku logu ve tvaru "<task> <druh> "; druh ma vzdy 4 znaky
constexpr const char* Log_Prefix_A_Send = "A send ";
constexpr const char* Log_Prefix_A_Acq = "A acq ";
constexpr const char* Log_Prefix_A_Recv = "A recv ";

// hex text 32bitoveho ticku ma max 8 znaku, payload z kanalu b2a ocekavame stejne dlouhy
constexpr uint32_t Hex_Base = 16;
constexpr uint32_t Tick_Text_Len = 8;
constexpr uint32_t Tick_Buf_Len = Tick_Text_Len + 1;

constexpr uint32_t Sleep_Ticks = 0x2000;

/**
 * Slozi zpravu z prefixu a textu a zapise ji jednim write do log pipe.
 * Text se zkrati, pokud by se zprava vcetne '\n' nevesla do Log_Max_Len; zprava je ukoncena '\n'.
 *
 * @param log_pipe deskriptor pipe pro log.
 * @param prefix prefix.
 * @param text text.
 * @return void.
 **/
static void log_message(uint32_t log_pipe, const char* prefix, const char* text) {
    char line[Log_Max_Len];

    const uint32_t prefix_len = strlen(prefix);
    // na konci zpravy je jeste '\n', proto -1
    const uint32_t room_for_text = Log_Max_Len - prefix_len - 1;

    const uint32_t text_len_full = strlen(text);
    const uint32_t text_len = (text_len_full < room_for_text) ? text_len_full : room_for_text;

    strncpy(line, prefix, prefix_len);
    strncpy(line + prefix_len, text, text_len);
    line[prefix_len + text_len] = Log_Line_End;

    write(log_pipe, line, prefix_len + text_len + 1);
}

/**
 * Zaloguje prefix nasledovany aktualnim tickem (hex text).
 *
 * @param log_pipe deskriptor pipe pro log.
 * @param prefix prefix.
 * @return void.
 **/
static void log_tick(uint32_t log_pipe, const char* prefix) {
    char tick_text[Tick_Buf_Len];
    itoa(get_tick_count(), tick_text, Hex_Base);

    log_message(log_pipe, prefix, tick_text);
}

int main(int argc, char** argv) {
    uint32_t a2b = open(A2B_Path, NFile_Open_Mode::Write_Only);
    uint32_t b2a = open(B2A_Path, NFile_Open_Mode::Read_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    char tick_buf[Tick_Buf_Len];
    char payload_buf[Tick_Buf_Len];

    while (true) {
        // vlastni tick posleme jako hex text; nejdriv zalogujeme odeslani, potom zapisujeme
        itoa(get_tick_count(), tick_buf, Hex_Base);
        const uint32_t tick_len = strlen(tick_buf);

        log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
        write(a2b, tick_buf, tick_len);

        // pred blokujicim ctenim logujeme, ze cekame na odpoved od B; read vraci nejvys Tick_Text_Len bytu
        log_tick(log_pipe, Log_Prefix_A_Acq);
        const uint32_t payload_len = read(b2a, payload_buf, Tick_Text_Len);
        if (payload_len < Tick_Buf_Len) {
            payload_buf[payload_len] = '\0';
        }

        log_message(log_pipe, Log_Prefix_A_Recv, payload_buf);

        sleep(Sleep_Ticks);
    }

    return 0;
}
