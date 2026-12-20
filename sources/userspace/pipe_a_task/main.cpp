#include <stdstring.h>
#include <stdfile.h>

/**
 * Demo task A (sada pipe)
 *
 * Test 0: plaintext roury q_ab a q_ba: ping-pong (2 kola) a okrajove pripady, pak posle "HELLOPIPE" a ceka na 1bajtovy token od B.
 * Test 1: sifrovany ping-pong pres roury p_ab (A -> B) a p_ba (B -> A), klic K.
 * Test 2: posle zaznam do p_c (C ho cte surovy) a do p_d (D ma spatny klic); ceka na token t_d od D.
 * Test 3: posle zaznam do p_c; C ho zkopiruje do p_fwd a B ho nesmi prijmout (AAD); ceka na token t_f od B.
 * Test 4: ochrana proti opakovani zaznamu. Do p_ab posle zaznam prvnim zapisovatelem, druhym zapisovatelem a znovu otevrenym
 *         zapisovatelem (B musi prijmout vsechny); pak posle jeden zaznam do p_rep, kam ho C vrati dvakrat (B smi prijmout jen prvni kopii).
 * Test 5: jedno kolo sifrovaneho ping-pongu s testovaci sifrou XOR pres roury x_ab (A -> B) a x_ba (B -> A).
 * Test 6: jeden cizi bajt do p_j (bez sifry) a pak zaznam; B ho odmitne (fmt), roura se sama obnovi a dalsi zaznam projde.
 * Kazda roura ma jednoho ctenare (jen p_rep cte nejdriv C a az po jeho tokenu B). A posila dalsi zaznam az po tokenu z predchoziho kola, takze roura nikdy nedrzi
 * dva zaznamy najednou a zadne cteni nespoji dve zpravy. Po vsech testech zaloguje hlavicku konce a skonci.
 * Sifrovane roury jsou otevreny s rezii (#64 -> #96 B); C cte p_c surove s #96, takze je to stejna roura.
 **/

// plaintext roury pro test 0 (kapacita 16 B)
constexpr const char* Q_AB_Path = "SYS:pipe/q_ab#16";
constexpr const char* Q_BA_Path = "SYS:pipe/q_ba#16";
constexpr uint32_t Plain_Pipe_Capacity = 16;

// sifrovane roury (#64 je plaintext, roura ma 96 B)
constexpr const char* P_AB_Path = "SYS:pipe/p_ab#64";
constexpr const char* P_BA_Path = "SYS:pipe/p_ba#64";
constexpr const char* P_D_Path = "SYS:pipe/p_d#64";
constexpr const char* P_C_Path = "SYS:pipe/p_c#64";
constexpr const char* P_REP_Path = "SYS:pipe/p_rep#64";

// roury pro test 5, jedine sifrovane pomoci XOR (shodne s taskem B)
constexpr const char* X_AB_Path = "SYS:pipe/x_ab#64";
constexpr const char* X_BA_Path = "SYS:pipe/x_ba#64";

// tokeny od D a od B (1 B, #4)
constexpr const char* T_D_Path = "SYS:pipe/t_d#4";
constexpr const char* T_F_Path = "SYS:pipe/t_f#4";

// demo klic (32 B) je jen v kodu a musi byt stejny jako u tasku B (D ma zamerne jiny); klic v kodu je jen pro demo, v praxi by tu byt nesmel
// test 4: sifrovana roura p_j (#64) a stejna roura otevrena bez sifry (#84, surove bajty); token t_j od B
constexpr const char* P_J_Path = "SYS:pipe/p_j#64";
constexpr const char* P_J_Raw_Path = "SYS:pipe/p_j#84";
constexpr const char* T_J_Path = "SYS:pipe/t_j#4";

// cizi bajt pred zaznamem: 0xEE neni suite XOR (2), takze hlavicka se odmitne jako fmt
constexpr char Junk_Byte = static_cast<char>(0xEE);
constexpr uint32_t Junk_Len = 1;

// demo klic (32 B) je jen v kodu a musi byt stejny jako u tasku B (D ma zamerne jiny); XOR je nebezpecny testovaci algoritmus, NENI to bezpecne sifrovani
constexpr uint8_t Demo_Key[Encryption_Max_Key_Len] = {
    0x5A, 0x13, 0xC7, 0x42, 0x9E, 0x08, 0xD1, 0x6B, 0x24, 0xF0, 0x3D, 0x87, 0x1C, 0xAE, 0x65, 0x90,
    0x2F, 0xB4, 0x7A, 0xE3, 0x06, 0xDC, 0x58, 0x11, 0xC9, 0x73, 0x8E, 0x4D, 0xA2, 0x3B, 0xF6, 0x19,
};

// parametry sifrovaneho otevreni roury p_ab, p_ba, p_d a p_c
constexpr TEncryption_Params Demo_Encryption = { NEncryption_Mode::Encrypted, NCipher_Suite::ChaCha20_Poly1305, Demo_Key, Encryption_Max_Key_Len };

// klic pro test 5 (shodny s taskem B); kazda sifra ma vlastni klic, aby slaba XOR nemohla ohrozit klic ChaCha20-Poly1305
constexpr uint8_t Xor_Key[Encryption_Max_Key_Len] = {
    0xB1, 0x4E, 0x27, 0xD8, 0x63, 0x9C, 0x05, 0xFA, 0x7D, 0x32, 0xE9, 0x16, 0xA8, 0x5B, 0xC4, 0x0F,
    0x91, 0x6A, 0x3C, 0xE5, 0x48, 0xB7, 0x1E, 0xD3, 0x74, 0x2D, 0xF8, 0x83, 0x59, 0xCE, 0x10, 0xA6,
};

// parametry sifrovaneho otevreni rour x_ab a x_ba; XOR je nebezpecna testovaci sifra, NENI to bezpecne sifrovani
constexpr TEncryption_Params Xor_Encryption = { NEncryption_Mode::Encrypted, NCipher_Suite::Xor, Xor_Key, Encryption_Max_Key_Len };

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
constexpr const char* Header_Test_0 = "----- Test 0: plain pipe -----";
constexpr const char* Header_Test_1 = "----- Test 1: A <-> B, same key -----";
constexpr const char* Header_Test_2 = "----- Test 2: C no key, D wrong key -----";
constexpr const char* Header_Test_3 = "----- Test 3: C copies record into B's pipe -----";
constexpr const char* Header_Test_4 = "----- Test 4: replay guard -----";
constexpr const char* Header_Test_5 = "----- Test 5: A <-> B, XOR -----";
constexpr const char* Header_Test_4 = "----- Test 6: junk byte in p_j -----";
constexpr const char* Header_Demo_End = "----- Pipe demo done -----";

// text pro test 0, ktery B precte po trech bajtech
constexpr const char* Edge_Payload = "HELLOPIPE";

// texty zaznamu pro test 4 (nejvys 8 znaku); task B je ocekava ve stejnem poradi
constexpr const char* Replay_Text_Writer_1 = "WRITER1";
constexpr const char* Replay_Text_Writer_2 = "WRITER2";
constexpr const char* Replay_Text_Reopened = "REOPENED";
constexpr const char* Replay_Text_Copied = "COPIED";

// test 0 ma 2 kola, testy 1 az 3 maji 4 kola
constexpr uint32_t Plain_Rounds = 2;
constexpr uint32_t Rounds_Per_Test = 4;

// hex text 32bitoveho ticku ma max 8 znaku, odpoved od B je stejne dlouha
constexpr uint32_t Hex_Base = 16;
constexpr uint32_t Tick_Text_Len = 8;
constexpr uint32_t Tick_Buf_Len = Tick_Text_Len + 1;

// navratova hodnota read/write je desitkove cislo, max 10 cifer u 32bitoveho cisla
constexpr uint32_t Dec_Base = 10;
constexpr uint32_t Num_Buf_Len = 11;

// token je jeden bajt; jeho obsah se nevyuziva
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

/**
 * Zaloguje a posle jeden zaznam testu 4 a pocka na token od B, ze ho zpracoval
 *
 * @param log_pipe deskriptor pipe pro log
 * @param file roura, do ktere se zaznam zapise
 * @param token_pipe roura s tokenem od B
 * @param text text zaznamu
 **/
static void send_replay_record(uint32_t log_pipe, uint32_t file, uint32_t token_pipe, const char* text) {
    char token_buf[Token_Len];

    log_message(log_pipe, Log_Prefix_A_Send, text);
    write(file, text, strlen(text));
    read(token_pipe, token_buf, Token_Len);
}

int main(int argc, char** argv) {
    uint32_t q_ab = open(Q_AB_Path, NFile_Open_Mode::Write_Only);
    uint32_t q_ba = open(Q_BA_Path, NFile_Open_Mode::Read_Only);
    uint32_t p_ab = open(P_AB_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t p_ba = open(P_BA_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t p_d = open(P_D_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t p_c = open(P_C_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t p_rep = open(P_REP_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t x_ab = open(X_AB_Path, NFile_Open_Mode::Write_Only, &Xor_Encryption);
    uint32_t x_ba = open(X_BA_Path, NFile_Open_Mode::Read_Only, &Xor_Encryption);
    uint32_t t_d = open(T_D_Path, NFile_Open_Mode::Read_Only);
    uint32_t t_f = open(T_F_Path, NFile_Open_Mode::Read_Only);
    uint32_t p_j = open(P_J_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t p_j_raw = open(P_J_Raw_Path, NFile_Open_Mode::Write_Only);
    uint32_t t_j = open(T_J_Path, NFile_Open_Mode::Read_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    // bez roury nema task smysl; chybu zalogujeme a task skonci (soubory se zavrou pri terminate)
    const bool all_open = (q_ab != Invalid_Handle) && (q_ba != Invalid_Handle) && (p_ab != Invalid_Handle) &&
                          (p_ba != Invalid_Handle) && (p_d != Invalid_Handle) && (p_c != Invalid_Handle) &&
                          (p_rep != Invalid_Handle) && (t_d != Invalid_Handle) && (t_f != Invalid_Handle) &&
                          (x_ab != Invalid_Handle) && (x_ba != Invalid_Handle) && (p_j != Invalid_Handle) &&
                          (p_j_raw != Invalid_Handle) && (t_j != Invalid_Handle);
    if (!all_open) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }

    char tick_buf[Tick_Buf_Len];
    char payload_buf[Tick_Buf_Len];
    char token_buf[Token_Len];
    char num_buf[Num_Buf_Len];

    // velky zapis musi mit delku vetsi nez kapacita roury, jinak by nebyl odmitnut
    char big_buf[Plain_Pipe_Capacity + 1];
    for (uint32_t i = 0; i < Plain_Pipe_Capacity + 1; i++) {
        big_buf[i] = 'X';
    }

    log_header(log_pipe, Header_Demo_Begin);

    // test 0: plaintext ping-pong a okrajove pripady; B je do HELLOPIPE tichy, takze q_ba nema zadna cizi data
    log_header(log_pipe, Header_Test_0);
    for (uint32_t round_no = 0; round_no < Plain_Rounds; round_no++) {
        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
        write(q_ab, tick_buf, tick_len);

        // read vraci nejvys Tick_Text_Len bytu, takze index ukoncovaci nuly je vzdy uvnitr bufferu
        const uint32_t payload_len = read(q_ba, payload_buf, Tick_Text_Len);
        payload_buf[payload_len] = '\0';
        log_message(log_pipe, Log_Prefix_A_Recv, payload_buf);
    }

    // nulove cteni se vrati hned s 0 a nic neprecte (token_buf se nekopiruje)
    const uint32_t zero_read = read(q_ba, token_buf, 0);
    make_number_text(zero_read, num_buf);
    log_message(log_pipe, Log_Prefix_A_Read_Zero, num_buf);

    // zapis vetsi nez kapacita se odmitne hned s 0 a nic nezapise
    const uint32_t big_written = write(q_ab, big_buf, Plain_Pipe_Capacity + 1);
    make_number_text(big_written, num_buf);
    log_message(log_pipe, Log_Prefix_A_Big_Write, num_buf);

    // 9 bajtu v jednom zapisu; B je precte po trech bajtech a jeden token prijde az po jeho poslednim logu
    log_message(log_pipe, Log_Prefix_A_Send, Edge_Payload);
    write(q_ab, Edge_Payload, strlen(Edge_Payload));
    read(q_ba, token_buf, Token_Len);

    // test 1: sifrovany ping-pong; A posle tick a ceka na odpoved od B, takze radky A a B jsou v poradi udalosti
    log_header(log_pipe, Header_Test_1);
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
        write(p_ab, tick_buf, tick_len);

        const uint32_t payload_len = read(p_ba, payload_buf, Tick_Text_Len);
        payload_buf[payload_len] = '\0';
        log_message(log_pipe, Log_Prefix_A_Recv, payload_buf);
    }

    // test 2: zaznam jde do p_c (C ho precte surovy) a do p_d (D ma spatny klic); dalsi kolo az po tokenu t_d od D
    log_header(log_pipe, Header_Test_2);
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
        write(p_c, tick_buf, tick_len);
        write(p_d, tick_buf, tick_len);

        // blokujici cteni: D preda token az po tom, co C zalogovalo svuj zaznam
        read(t_d, token_buf, Token_Len);
    }

    // test 3: zaznam jde do p_c; C ho zkopiruje do p_fwd a B ho nesmi prijmout; dalsi kolo az po tokenu t_f od B
    log_header(log_pipe, Header_Test_3);
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
        write(p_c, tick_buf, tick_len);

        // blokujici cteni: B preda token f az po svem pokusu o cteni z p_fwd
        read(t_f, token_buf, Token_Len);
    }

    // test 4a: kazde otevreni ma vlastni prefix nonce a cisluje od 0; zadny z techto zaznamu neni opakovany, takze je B musi prijmout
    log_header(log_pipe, Header_Test_4);
    send_replay_record(log_pipe, p_ab, t_f, Replay_Text_Writer_1);

    // druhy zapisovatel do stejne roury; prvni zustava otevreny
    const uint32_t p_ab_second = open(P_AB_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    if (p_ab_second == Invalid_Handle) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }
    send_replay_record(log_pipe, p_ab_second, t_f, Replay_Text_Writer_2);

    // prvni zapisovatel se zavre a otevre znovu
    close(p_ab);
    p_ab = open(P_AB_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    if (p_ab == Invalid_Handle) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }
    send_replay_record(log_pipe, p_ab, t_f, Replay_Text_Reopened);

    // test 4b: A posle zaznam jen jednou, C ho do stejne roury vrati dvakrat; token prijde, az B zkusi precist obe kopie
    send_replay_record(log_pipe, p_rep, t_f, Replay_Text_Copied);

    // test 5: stejny prubeh jako test 1, jen jedno kolo a sifra XOR
    log_header(log_pipe, Header_Test_5);
    const uint32_t xor_tick_len = make_tick_text(tick_buf);
    log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
    write(x_ab, tick_buf, xor_tick_len);

    const uint32_t xor_payload_len = read(x_ba, payload_buf, Tick_Text_Len);
    payload_buf[xor_payload_len] = '\0';
    log_message(log_pipe, Log_Prefix_A_Recv, payload_buf);

    // test 6: cizi bajt jde do roury bez sifry, pak zaznam 1; B ho odmitne (fmt), roura se zahodi, zaznam 1 se ztrati
    log_header(log_pipe, Header_Test_4);
    write(p_j_raw, &Junk_Byte, Junk_Len);

    const uint32_t first_len = make_tick_text(tick_buf);
    log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
    write(p_j, tick_buf, first_len);

    // blokujici cteni: B preda token az po tom, co zahodil proud
    read(t_j, token_buf, Token_Len);

    // zaznam 2 uz jde do cisteho proudu a B ho musi prijmout
    const uint32_t second_len = make_tick_text(tick_buf);
    log_message(log_pipe, Log_Prefix_A_Send, tick_buf);
    write(p_j, tick_buf, second_len);

    log_header(log_pipe, Header_Demo_End);

    return 0;
}
