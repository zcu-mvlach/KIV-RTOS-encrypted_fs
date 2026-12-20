#include <stdstring.h>
#include <stdfile.h>

/**
 * Demo task A (sada bcast)
 *
 * Test 1: posila tick (hex text) do kanalu a2b a ceka na odpoved z kanalu b2a (A <-> B, stejny klic).
 * Test 2: posila jeden zaznam do kanalu rec a ceka na token d_ok od tasku D. Dalsi zaznam posle
 *   az po tokenu, takze B, C i D zaznam uz precetly a nic se neprepise.
 * Test 3: posila zaznamy do kanalu rec jako test 2, ale ceka na token f_ok od tasku B. C mezitim zkopiruje
 *   zaznam do kanalu fwd a B ho nesmi prijmout (AAD je jiny kanal, takze autentizace selze).
 * Po vsech tech testech zaloguje hlavicku konce a skonci. Kanaly a2b, b2a a rec jsou sifrovane (sifra ChaCha20-Poly1305).
 * Kapacita kanalu (#64 B plaintextu, rezie sifry se pricte) je shodna s ostatnimi tasky; pri existujicim kanalu se ignoruje.
 **/

constexpr const char* A2B_Path = "SYS:bcast/a2b#64";
constexpr const char* B2A_Path = "SYS:bcast/b2a#64";
constexpr const char* Rec_Path = "SYS:bcast/rec#64";
constexpr const char* D_Ok_Path = "SYS:bcast/d_ok#4";
constexpr const char* F_Ok_Path = "SYS:bcast/f_ok#4";

// demo klic (32 B) je jen v kodu a musi byt stejny jako u tasku B; klic v kodu je jen pro demo, v praxi by tu byt nesmel
constexpr uint8_t Demo_Key[Encryption_Max_Key_Len] = {
    0x5A, 0x13, 0xC7, 0x42, 0x9E, 0x08, 0xD1, 0x6B, 0x24, 0xF0, 0x3D, 0x87, 0x1C, 0xAE, 0x65, 0x90,
    0x2F, 0xB4, 0x7A, 0xE3, 0x06, 0xDC, 0x58, 0x11, 0xC9, 0x73, 0x8E, 0x4D, 0xA2, 0x3B, 0xF6, 0x19,
};

// parametry sifrovaneho otevreni kanalu a2b, b2a a rec
constexpr TEncryption_Params Demo_Encryption = { NEncryption_Mode::Encrypted, NCipher_Suite::ChaCha20_Poly1305, Demo_Key, Encryption_Max_Key_Len };

constexpr const char* Log_Pipe_Name = "log";
constexpr uint32_t Log_Pipe_Size = 32;

// jedna zprava se zapisuje jednim write do log pipe (kapacita 32 B); vcetne '\n' musi mit nejvys 31 bajtu
constexpr uint32_t Log_Max_Len = 31;
constexpr char Log_Line_End = '\n';

// hlavicka se zapisuje v kouscich; v jednom kousku je nejvys Log_Max_Len - 1 znaku textu, posledni kousek nese i '\n'
constexpr uint32_t Log_Chunk_Text_Len = Log_Max_Len - 1;

// prefixy radku logu ve tvaru "<task> <druh> "; druh ma vzdy 4 znaky
constexpr const char* Log_Prefix_A_Send = "A send ";
constexpr const char* Log_Prefix_A_Recv = "A recv ";
constexpr const char* Log_Open_Fail = "A open fail";

// hlavicky sekci demo; delsi nez Log_Max_Len se zapisuji po kouscich (log_header)
constexpr const char* Header_Demo_Begin = "----- Broadcast demo -----";
constexpr const char* Header_Test_1 = "----- Test 1: A <-> B, same key -----";
constexpr const char* Header_Test_2 = "----- Test 2: B key, C no key, D wrong key -----";
constexpr const char* Header_Test_3 = "----- Test 3: C copies rec record to fwd -----";
constexpr const char* Header_Demo_End = "----- Broadcast demo done -----";

// kazdy test ma presne tolik kol, pak se task ukonci
constexpr uint32_t Rounds_Per_Test = 4;

// hex text 32bitoveho ticku ma max 8 znaku, payload z kanalu b2a ocekavame stejne dlouhy
constexpr uint32_t Hex_Base = 16;
constexpr uint32_t Tick_Text_Len = 8;
constexpr uint32_t Tick_Buf_Len = Tick_Text_Len + 1;

// token od D je jeden bajt; jeho obsah se nevyuziva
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

int main(int argc, char** argv) {
    uint32_t a2b = open(A2B_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t b2a = open(B2A_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t rec = open(Rec_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t d_ok = open(D_Ok_Path, NFile_Open_Mode::Read_Only);
    uint32_t f_ok = open(F_Ok_Path, NFile_Open_Mode::Read_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    // bez kanalu nema task smysl; chybu zalogujeme a task skonci (soubory se zavrou pri terminate)
    if (a2b == Invalid_Handle || b2a == Invalid_Handle || rec == Invalid_Handle || d_ok == Invalid_Handle || f_ok == Invalid_Handle) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }

    char tick_buf[Tick_Buf_Len];
    char payload_buf[Tick_Buf_Len];
    char token_buf[Token_Len];

    log_header(log_pipe, Header_Demo_Begin);

    // test 1: A posle tick a ceka na odpoved od B, takze radky A a B jsou v poradi udalosti
    log_header(log_pipe, Header_Test_1);
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
        write(a2b, tick_buf, tick_len);

        // read vraci nejvys Tick_Text_Len bytu; odpoved od B je hex text stejne delky
        const uint32_t payload_len = read(b2a, payload_buf, Tick_Text_Len);
        if (payload_len < Tick_Buf_Len) {
            payload_buf[payload_len] = '\0';
        }
        log_message(log_pipe, Log_Prefix_A_Recv, payload_buf);
    }

    // test 2: jeden zaznam na kolo; dalsi zaznam poslu az po tokenu d_ok, kdy uz B, C i D zaznam precetly
    log_header(log_pipe, Header_Test_2);
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
        write(rec, tick_buf, tick_len);

        // blokujici cteni: D preda token az po svem zaznamu, takze tento read je jediny zapis na token v kole
        read(d_ok, token_buf, Token_Len);
    }

    // test 3: zaznam posleme do rec, C ho zkopiruje do fwd; dalsi zaznam az po tokenu f_ok od B (B uz zaznam zpracoval)
    log_header(log_pipe, Header_Test_3);
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
        write(rec, tick_buf, tick_len);

        // blokujici cteni: B preda token f_ok az po svem pokusu o cteni z fwd
        read(f_ok, token_buf, Token_Len);
    }

    log_header(log_pipe, Header_Demo_End);

    return 0;
}
