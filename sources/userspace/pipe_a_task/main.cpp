#include <stdstring.h>
#include <stdfile.h>

/**
 * Demo task A (sada pipe, plaintext)
 *
 * Test 1: posle tick (hex text) do roury p_ab a ceka na odpoved z roury p_ba (ping-pong s taskem B).
 * Test 2: okrajove pripady nad rourou p_ab: nulove cteni z p_ba vrati 0 a zapis vetsi nez kapacita vrati 0
 *   (oba bez tokenu). Pak posle 9 bajtu "HELLOPIPE", ktere B precte po trech bajtech, a ceka na jeden 1bajtovy
 *   token od B, ktery prijde az po jeho poslednim logu. Bajty z testu 1 v p_ba tak nemisi s tokenem.
 * Po vsech testech zaloguje hlavicku konce a skonci. Kazda roura ma jednoho ctenare (A cte p_ba, B cte p_ab).
 * Log jde pres rouru "log" (kapacita 32 B), kterou cte logger.
 **/

// roury jsou vytvareny pri prvnim open s kapacitou #16; kapacita se musi shodovat s Pipe_Capacity
constexpr const char* A2B_Path = "SYS:pipe/p_ab#16";
constexpr const char* B2A_Path = "SYS:pipe/p_ba#16";
constexpr uint32_t Pipe_Capacity = 16;

constexpr const char* Log_Pipe_Name = "log";
constexpr uint32_t Log_Pipe_Size = 32;

// jedna zprava se zapisuje jednim write do log pipe (kapacita 32 B); vcetne '\n' musi mit nejvys 31 bajtu
constexpr uint32_t Log_Max_Len = 31;
constexpr char Log_Line_End = '\n';

// hlavicka se zapisuje v kouscich; v jednom kousku je nejvys Log_Max_Len - 1 znaku textu, posledni kousek nese i '\n'
constexpr uint32_t Log_Chunk_Text_Len = Log_Max_Len - 1;

// prefixy radku logu ve tvaru "<task> <druh> "
constexpr const char* Log_Prefix_A_Send = "A send ";
constexpr const char* Log_Prefix_A_Recv = "A recv ";
constexpr const char* Log_Prefix_A_Read_Zero = "A read 0 -> ";
constexpr const char* Log_Prefix_A_Big_Write = "A big write -> ";
constexpr const char* Log_Open_Fail = "A open fail";

// hlavicky sekci demo; delsi nez Log_Max_Len se zapisuji po kouscich (log_header)
constexpr const char* Header_Demo_Begin = "----- Pipe demo -----";
constexpr const char* Header_Test_1 = "----- Test 1: A <-> B ping-pong -----";
constexpr const char* Header_Test_2 = "----- Test 2: edge cases -----";
constexpr const char* Header_Demo_End = "----- Pipe demo done -----";

// text pro test 2, ktery B precte po trech bajtech
constexpr const char* Edge_Payload = "HELLOPIPE";

// kazdy test ma presne tolik kol, pak se task ukonci
constexpr uint32_t Rounds_Per_Test = 4;

// hex text 32bitoveho ticku ma max 8 znaku, odpoved od B je stejne dlouha
constexpr uint32_t Hex_Base = 16;
constexpr uint32_t Tick_Text_Len = 8;
constexpr uint32_t Tick_Buf_Len = Tick_Text_Len + 1;

// navratova hodnota read/write je desitkove cislo, max 10 cifer u 32bitoveho cisla
constexpr uint32_t Dec_Base = 10;
constexpr uint32_t Num_Buf_Len = 11;

// token od B je jeden bajt; jeho obsah se nevyuziva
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
 * Zapise hlavicku do log pipe po kouscich, aby se vesla do kapacity zapisu (Log_Max_Len).
 * Kousky jdou za sebou bez preruseni, protoze jediny zapisujici task v tu dobu je A.
 * Posledni kousek nese '\n', takze logger spoji kousky do jednoho radku.
 *
 * @param log_pipe deskriptor pipe pro log.
 * @param text hlavicka bez '\n'.
 * @return void.
 **/
static void log_header(uint32_t log_pipe, const char* text) {
    const uint32_t text_len = strlen(text);
    uint32_t offset = 0;

    while (offset < text_len) {
        const uint32_t remaining = text_len - offset;
        const bool is_last_chunk = (remaining <= Log_Chunk_Text_Len);
        const uint32_t chunk_text_len = is_last_chunk ? remaining : Log_Chunk_Text_Len;

        char chunk[Log_Max_Len];
        strncpy(chunk, text + offset, chunk_text_len);

        uint32_t chunk_len = chunk_text_len;
        if (is_last_chunk) {
            chunk[chunk_len] = Log_Line_End;
            chunk_len++;
        }

        write(log_pipe, chunk, chunk_len);
        offset += chunk_text_len;
    }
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

/**
 * Zapise cislo jako desitkovy text do bufferu.
 *
 * @param value cislo.
 * @param num_buf buffer pro text (Num_Buf_Len bajtu).
 * @return void.
 **/
static void make_number_text(uint32_t value, char* num_buf) {
    itoa(value, num_buf, Dec_Base);
}

int main(int argc, char** argv) {
    uint32_t ab = open(A2B_Path, NFile_Open_Mode::Write_Only);
    uint32_t ba = open(B2A_Path, NFile_Open_Mode::Read_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    // bez roury nema task smysl; chybu zalogujeme a task skonci (soubory se zavrou pri terminate)
    if (ab == Invalid_Handle || ba == Invalid_Handle) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }

    char tick_buf[Tick_Buf_Len];
    char payload_buf[Tick_Buf_Len];
    char token_buf[Token_Len];
    char num_buf[Num_Buf_Len];

    // velky zapis musi mit delku vetsi nez kapacita roury, jinak by nebyl odmitnut
    char big_buf[Pipe_Capacity + 1];
    for (uint32_t i = 0; i < Pipe_Capacity + 1; i++) {
        big_buf[i] = 'X';
    }

    log_header(log_pipe, Header_Demo_Begin);

    // test 1: A posle tick a ceka na odpoved od B, takze radky A a B jsou v poradi udalosti
    log_header(log_pipe, Header_Test_1);
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
        write(ab, tick_buf, tick_len);

        // read vraci nejvys Tick_Text_Len bytu, takze index ukoncovaci nuly je vzdy uvnitr bufferu
        const uint32_t payload_len = read(ba, payload_buf, Tick_Text_Len);
        payload_buf[payload_len] = '\0';
        log_message(log_pipe, Log_Prefix_A_Recv, payload_buf);
    }

    // test 2: okrajove pripady; B je do HELLOPIPE tichy, takze p_ba nema zadna cizi data
    log_header(log_pipe, Header_Test_2);

    // nulove cteni se vrati hned s 0 a nic neprecte (token_buf se nekopiruje)
    const uint32_t zero_read = read(ba, token_buf, 0);
    make_number_text(zero_read, num_buf);
    log_message(log_pipe, Log_Prefix_A_Read_Zero, num_buf);

    // zapis vetsi nez kapacita se odmitne hned s 0 a nic nezapise
    const uint32_t big_written = write(ab, big_buf, Pipe_Capacity + 1);
    make_number_text(big_written, num_buf);
    log_message(log_pipe, Log_Prefix_A_Big_Write, num_buf);

    // 9 bajtu v jednom zapisu; B je precte po trech bajtech a jeden token prijde az po jeho poslednim logu
    log_message(log_pipe, Log_Prefix_A_Send, Edge_Payload);
    write(ab, Edge_Payload, strlen(Edge_Payload));
    read(ba, token_buf, Token_Len);

    log_header(log_pipe, Header_Demo_End);

    return 0;
}
