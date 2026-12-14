#include <stdstring.h>
#include <stdfile.h>

/**
 * Demo task B (sada pipe, plaintext)
 *
 * Test 1: ceka na tick od A z roury p_ab a odpovida svym tickem (hex text) do roury p_ba.
 * Test 2: je tichy, dokud od A nedorazi HELLOPIPE (9 bajtu). Pak je precte po trech bajtech, po kazdem kusu
 *   zaloguje radek a nakonec posle jeden 1bajtovy token. Zadny token neni poslan drive, aby nemohl splynout
 *   s odpovedmi z testu 1 (roura je proud bajtu).
 * Kazda roura ma jednoho ctenare (B cte p_ab, A cte p_ba). Log jde pres rouru "log" (kapacita 32 B).
 **/

// roury jsou vytvareny pri prvnim open s kapacitou #16 (shodne s taskem A)
constexpr const char* A2B_Path = "SYS:pipe/p_ab#16";
constexpr const char* B2A_Path = "SYS:pipe/p_ba#16";

constexpr const char* Log_Pipe_Name = "log";
constexpr uint32_t Log_Pipe_Size = 32;

// jedna zprava se zapisuje jednim write do log pipe (kapacita 32 B); vcetne '\n' musi mit nejvys 31 bajtu
constexpr uint32_t Log_Max_Len = 31;
constexpr char Log_Line_End = '\n';

// prefixy radku logu ve tvaru "<task> <druh> "
constexpr const char* Log_Prefix_B_Recv = "B recv ";
constexpr const char* Log_Prefix_B_Send = "B send ";
constexpr const char* Log_Open_Fail = "B open fail";

// kazdy test ma presne tolik kol, pak se task ukonci
constexpr uint32_t Rounds_Per_Test = 4;

// hex text 32bitoveho ticku ma max 8 znaku, payload od A je stejne dlouhy
constexpr uint32_t Hex_Base = 16;
constexpr uint32_t Tick_Text_Len = 8;
constexpr uint32_t Tick_Buf_Len = Tick_Text_Len + 1;

// test 2: A posle 9 bajtu a B je cte po Edge_Chunk_Len bajtech, takze Edge_Chunk_Count * Edge_Chunk_Len = 9
constexpr uint32_t Edge_Chunk_Len = 3;
constexpr uint32_t Edge_Chunk_Count = 3;
constexpr uint32_t Edge_Chunk_Buf_Len = Edge_Chunk_Len + 1;

// token je jeden bajt; jeho obsah se nevyuziva
constexpr char Token_Value = '+';
constexpr uint32_t Token_Len = 1;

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
 * Zapise aktualni tick jako hex text do bufferu.
 *
 * @param tick_buf buffer pro text (Tick_Buf_Len bajtu).
 * @return delka textu bez '\0'.
 **/
static uint32_t make_tick_text(char* tick_buf) {
    itoa(get_tick_count(), tick_buf, Hex_Base);
    return strlen(tick_buf);
}

int main(int argc, char** argv) {
    uint32_t ab = open(A2B_Path, NFile_Open_Mode::Read_Only);
    uint32_t ba = open(B2A_Path, NFile_Open_Mode::Write_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    // bez roury nema task smysl; chybu zalogujeme a task skonci (soubory se zavrou pri terminate)
    if (ab == Invalid_Handle || ba == Invalid_Handle) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }

    char payload_buf[Tick_Buf_Len];
    char tick_buf[Tick_Buf_Len];
    char chunk_buf[Edge_Chunk_Buf_Len];

    // test 1: B precte tick od A, zaloguje ho a odpovi svym tickem
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        // read vraci nejvys Tick_Text_Len bytu, takze index ukoncovaci nuly je vzdy uvnitr bufferu
        const uint32_t payload_len = read(ab, payload_buf, Tick_Text_Len);
        payload_buf[payload_len] = '\0';
        log_message(log_pipe, Log_Prefix_B_Recv, payload_buf);

        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_B_Send, tick_buf);
        write(ba, tick_buf, tick_len);
    }

    // test 2: zadny zapis pred HELLOPIPE; read nize ceka, az A data posle
    // 9 bajtu od A precteme po trech; kazdy kus zalogujeme, po trech kusech posleme jeden token
    for (uint32_t chunk_no = 0; chunk_no < Edge_Chunk_Count; chunk_no++) {
        // read vraci nejvys Edge_Chunk_Len bytu, takze index ukoncovaci nuly je vzdy uvnitr bufferu
        const uint32_t chunk_len = read(ab, chunk_buf, Edge_Chunk_Len);
        chunk_buf[chunk_len] = '\0';
        log_message(log_pipe, Log_Prefix_B_Recv, chunk_buf);
    }
    write(ba, &Token_Value, Token_Len);

    return 0;
}
