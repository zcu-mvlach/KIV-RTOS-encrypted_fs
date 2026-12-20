#include <stdstring.h>
#include <stdfile.h>

/**
 * Demo task B (sada pipe)
 *
 * Test 0: plaintext roury q_ab a q_ba: 2 kola ping-pong; pak precte "HELLOPIPE" po trech bajtech a po treti zprave posle jeden token.
 * Test 1: sifrovany ping-pong pres p_ab (od A) a p_ba (k A), klic K.
 * Test 3: cte p_fwd (sifrovany klic K); zaznam nesmi projit (AAD je jiny kanal), kazdy pokus zaloguje a pak posle token t_f.
 * Test 4: z p_ab musi prijmout zaznamy od tri ruznych otevreni zapisovatele; z p_rep (po tokenu t_e od C) smi prijmout jen prvni
 *         ze dvou stejnych kopii, druha musi skoncit chybou Replay. Vysledek zaloguje jako "B test 4 PASS" nebo "B test 4 FAIL".
 * Test 5: jedno kolo sifrovaneho ping-pongu s testovaci sifrou XOR pres x_ab (od A) a x_ba (k A).
 * Test 6: prvni cteni z p_j narazi na cizi bajt (fmt), roura se sama obnovi; posle token t_j a dalsi zaznam z p_j prijme.
 * Kazda roura ma jednoho ctenare (B cte q_ab, p_ab, p_fwd, t_e, x_ab; A cte q_ba, p_ba, t_f, x_ba); jen p_rep cte nejdriv C a pak B. Log jde pres rouru "log" (kapacita 32 B).
 **/

// plaintext roury pro test 0 (kapacita 16 B; shodne s taskem A)
constexpr const char* Q_AB_Path = "SYS:pipe/q_ab#16";
constexpr const char* Q_BA_Path = "SYS:pipe/q_ba#16";

// sifrovane roury (#64 je plaintext, roura ma 96 B; shodne s taskem A a C)
constexpr const char* P_AB_Path = "SYS:pipe/p_ab#64";
constexpr const char* P_BA_Path = "SYS:pipe/p_ba#64";
constexpr const char* P_FWD_Path = "SYS:pipe/p_fwd#64";
constexpr const char* P_REP_Path = "SYS:pipe/p_rep#64";
constexpr const char* T_F_Path = "SYS:pipe/t_f#4";

// token od C: obe kopie zaznamu uz jsou v p_rep (1 B, #4)
constexpr const char* T_E_Path = "SYS:pipe/t_e#4";

// roury pro test 5, jedine sifrovane pomoci XOR (shodne s taskem A)
constexpr const char* X_AB_Path = "SYS:pipe/x_ab#64";
constexpr const char* X_BA_Path = "SYS:pipe/x_ba#64";

// demo klic (32 B) je jen v kodu a musi byt stejny jako u tasku A; klic v kodu je jen pro demo, v praxi by tu byt nesmel
// test 4: sifrovana roura p_j (#64, shodne s taskem A) a token t_j od B
constexpr const char* P_J_Path = "SYS:pipe/p_j#64";
constexpr const char* T_J_Path = "SYS:pipe/t_j#4";

// demo klic (32 B) je jen v kodu a musi byt stejny jako u tasku A; XOR je nebezpecny testovaci algoritmus, NENI to bezpecne sifrovani
constexpr uint8_t Demo_Key[Encryption_Max_Key_Len] = {
    0x5A, 0x13, 0xC7, 0x42, 0x9E, 0x08, 0xD1, 0x6B, 0x24, 0xF0, 0x3D, 0x87, 0x1C, 0xAE, 0x65, 0x90,
    0x2F, 0xB4, 0x7A, 0xE3, 0x06, 0xDC, 0x58, 0x11, 0xC9, 0x73, 0x8E, 0x4D, 0xA2, 0x3B, 0xF6, 0x19,
};

// parametry sifrovaneho otevreni roury p_ab, p_ba, p_fwd a p_rep
constexpr TEncryption_Params Demo_Encryption = { NEncryption_Mode::Encrypted, NCipher_Suite::ChaCha20_Poly1305, Demo_Key, Encryption_Max_Key_Len };

// klic pro test 5 (shodny s taskem A); kazda sifra ma vlastni klic, aby slaba XOR nemohla ohrozit klic ChaCha20-Poly1305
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

// prefixy radku logu ve tvaru "<task> <druh> "
constexpr const char* Log_Prefix_B_Recv = "B recv ";
constexpr const char* Log_Prefix_B_Send = "B send ";
constexpr const char* Log_Prefix_B_Fwd_Fail = "B fwd fail ";
constexpr const char* Log_Prefix_B_Fwd_Recv = "B fwd recv ";
constexpr const char* Log_Prefix_B_Fail = "B fail ";
constexpr const char* Log_Prefix_B_Test_4 = "B test 4 ";
constexpr const char* Log_Prefix_B_Junk_Fail = "B junk fail ";
constexpr const char* Log_Prefix_B_Junk_Recv = "B junk recv ";
constexpr const char* Log_Open_Fail = "B open fail";

// kazdy test ma presne tolik kol (test 0 ma 2 kola), pak se task pokracuje dalsim testem
constexpr uint32_t Plain_Rounds = 2;
constexpr uint32_t Rounds_Per_Test = 4;

// hex text 32bitoveho ticku ma max 8 znaku, payload od A je stejne dlouhy
constexpr uint32_t Hex_Base = 16;
constexpr uint32_t Tick_Text_Len = 8;
constexpr uint32_t Tick_Buf_Len = Tick_Text_Len + 1;

// test 0: A posle 9 bajtu a B je cte po Edge_Chunk_Len bajtech, takze Edge_Chunk_Count * Edge_Chunk_Len = 9
constexpr uint32_t Edge_Chunk_Len = 3;
constexpr uint32_t Edge_Chunk_Count = 3;
constexpr uint32_t Edge_Chunk_Buf_Len = Edge_Chunk_Len + 1;

// test 4: ocekavane texty zaznamu z p_ab v poradi, jak je A posila, a text zaznamu, ktery C zkopiruje (shodne s taskem A)
constexpr const char* Replay_Texts[] = { "WRITER1", "WRITER2", "REOPENED" };
constexpr uint32_t Replay_Text_Count = sizeof(Replay_Texts) / sizeof(Replay_Texts[0]);
constexpr const char* Replay_Text_Copied = "COPIED";

// token je jeden bajt; jeho obsah se nevyuziva
constexpr char Token_Value = '+';
constexpr uint32_t Token_Len = 1;

// chybovy kod z Get_Last_Error se prevadi na text; delsi cislo nez 10 cifer se nevejde
constexpr uint32_t Error_Number_Buf_Len = 12;
constexpr uint32_t Dec_Base = 10;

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

/**
 * Zaloguje duvod neuspesneho cteni podle kodu z Get_Last_Error; neznamy kod se zaloguje jako cislo.
 *
 * @param log_pipe deskriptor pipe pro log.
 * @param prefix prefix radku logu.
 * @param error_code kod chyby (hodnota NEncrypted_File_Error).
 * @return void.
 **/
static void log_failure(uint32_t log_pipe, const char* prefix, uint32_t error_code) {
    char number_text[Error_Number_Buf_Len];
    const char* reason = number_text;

    switch (static_cast<NEncrypted_File_Error>(error_code)) {
        case NEncrypted_File_Error::Auth_Failed:
            reason = "auth";
            break;
        case NEncrypted_File_Error::Replay:
            reason = "replay";
            break;
        case NEncrypted_File_Error::Bad_Format:
            reason = "fmt";
            break;
        default:
            itoa(error_code, number_text, Dec_Base);
            break;
    }

    log_message(log_pipe, prefix, reason);
}

/**
 * Precte jeden zaznam testu 4, zaloguje ho (nebo duvod chyby) a porovna ho s ocekavanym textem
 *
 * @param log_pipe deskriptor pipe pro log
 * @param file sifrovana roura, ze ktere se cte
 * @param expected_text ocekavany text zaznamu
 * @param error_code vystup: kod chyby cteni, 0 (Ok) pokud zaznam prosel
 * @return true, pokud zaznam prosel a ma ocekavany text
 **/
static bool read_replay_record(uint32_t log_pipe, uint32_t file, const char* expected_text, uint32_t* error_code) {
    char payload_buf[Tick_Buf_Len];

    const uint32_t payload_len = read(file, payload_buf, Tick_Text_Len);

    *error_code = 0;
    if (payload_len == 0) {
        // duvod ctime hned po cteni, dalsi operace na file by ho prepsala
        ioctl(file, NIOCtl_Operation::Get_Last_Error, error_code);
        log_failure(log_pipe, Log_Prefix_B_Fail, *error_code);
        return false;
    }

    payload_buf[payload_len] = '\0';
    log_message(log_pipe, Log_Prefix_B_Recv, payload_buf);

    // porovnani vcetne ukoncovaci nuly, aby neprosel jen spolecny zacatek
    return strncmp(payload_buf, expected_text, Tick_Buf_Len) == 0;
}

int main(int argc, char** argv) {
    uint32_t q_ab = open(Q_AB_Path, NFile_Open_Mode::Read_Only);
    uint32_t q_ba = open(Q_BA_Path, NFile_Open_Mode::Write_Only);
    uint32_t p_ab = open(P_AB_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t p_ba = open(P_BA_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t p_fwd = open(P_FWD_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t p_rep = open(P_REP_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t t_f = open(T_F_Path, NFile_Open_Mode::Write_Only);
    uint32_t t_e = open(T_E_Path, NFile_Open_Mode::Read_Only);
    uint32_t x_ab = open(X_AB_Path, NFile_Open_Mode::Read_Only, &Xor_Encryption);
    uint32_t x_ba = open(X_BA_Path, NFile_Open_Mode::Write_Only, &Xor_Encryption);
    uint32_t p_j = open(P_J_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t t_j = open(T_J_Path, NFile_Open_Mode::Write_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    // bez roury nema task smysl; chybu zalogujeme a task skonci (soubory se zavrou pri terminate)
    const bool all_open = (q_ab != Invalid_Handle) && (q_ba != Invalid_Handle) && (p_ab != Invalid_Handle) &&
                          (p_ba != Invalid_Handle) && (p_fwd != Invalid_Handle) && (p_rep != Invalid_Handle) &&
                          (t_f != Invalid_Handle) && (t_e != Invalid_Handle) &&
                          (x_ab != Invalid_Handle) && (x_ba != Invalid_Handle) &&
                          (p_j != Invalid_Handle) && (t_j != Invalid_Handle);
    if (!all_open) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }

    char payload_buf[Tick_Buf_Len];
    char tick_buf[Tick_Buf_Len];
    char chunk_buf[Edge_Chunk_Buf_Len];

    // test 0: plaintext ping-pong; B odpovida svym tickem
    for (uint32_t round_no = 0; round_no < Plain_Rounds; round_no++) {
        // read vraci nejvys Tick_Text_Len bytu, takze index ukoncovaci nuly je vzdy uvnitr bufferu
        const uint32_t payload_len = read(q_ab, payload_buf, Tick_Text_Len);
        payload_buf[payload_len] = '\0';
        log_message(log_pipe, Log_Prefix_B_Recv, payload_buf);

        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_B_Send, tick_buf);
        write(q_ba, tick_buf, tick_len);
    }

    // test 0, okrajovy krok: B je tichy, dokud nedorazi HELLOPIPE; 9 bajtu precteme po trech a kazdy kus zalogujeme
    for (uint32_t chunk_no = 0; chunk_no < Edge_Chunk_Count; chunk_no++) {
        // read vraci nejvys Edge_Chunk_Len bytu, takze index ukoncovaci nuly je vzdy uvnitr bufferu
        const uint32_t chunk_len = read(q_ab, chunk_buf, Edge_Chunk_Len);
        chunk_buf[chunk_len] = '\0';
        log_message(log_pipe, Log_Prefix_B_Recv, chunk_buf);
    }

    // jediny token az po poslednim logu; A ho ceka, takze jeho radek je posledni
    write(q_ba, &Token_Value, Token_Len);

    // test 1: sifrovany ping-pong; B precte tick od A a odpovi svym tickem
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t payload_len = read(p_ab, payload_buf, Tick_Text_Len);
        payload_buf[payload_len] = '\0';
        log_message(log_pipe, Log_Prefix_B_Recv, payload_buf);

        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_B_Send, tick_buf);
        write(p_ba, tick_buf, tick_len);
    }

    // test 3: zaznam z p_fwd nesmi projit (AAD kanalu p_c); kazdy pokus zalogujeme a pak dame token f od B tasku A
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t payload_len = read(p_fwd, payload_buf, Tick_Text_Len);

        // 0 = zaznam nesel desifrovat; duvod ctime hned po cteni (stejne jako u tasku D)
        uint32_t error_code = 0;
        if (payload_len == 0) {
            ioctl(p_fwd, NIOCtl_Operation::Get_Last_Error, &error_code);
            log_failure(log_pipe, Log_Prefix_B_Fwd_Fail, error_code);
        } else {
            // prijaty plaintext z p_fwd je selhani testu (AAD mel zabranit); logujeme ho jako upozorneni
            payload_buf[payload_len] = '\0';
            log_message(log_pipe, Log_Prefix_B_Fwd_Recv, payload_buf);
        }

        write(t_f, &Token_Value, Token_Len);
    }

    // test 4a: zaznamy od tri ruznych otevreni zapisovatele jsou nove, takze musi projit vsechny
    bool test_4_ok = true;
    uint32_t replay_error = 0;
    for (uint32_t text_no = 0; text_no < Replay_Text_Count; text_no++) {
        if (!read_replay_record(log_pipe, p_ab, Replay_Texts[text_no], &replay_error)) {
            test_4_ok = false;
        }

        write(t_f, &Token_Value, Token_Len);
    }

    // test 4b: cteme az po tokenu od C, jinak bychom mu mohli vzit puvodni zaznam, ktery ma teprve zkopirovat
    char token_buf[Token_Len];
    read(t_e, token_buf, Token_Len);

    // prvni kopie je pro B nova a projde
    if (!read_replay_record(log_pipe, p_rep, Replay_Text_Copied, &replay_error)) {
        test_4_ok = false;
    }

    // druha kopie ma platny tag, ale uz pouzitou nonce, takze musi skoncit prave chybou Replay
    read_replay_record(log_pipe, p_rep, Replay_Text_Copied, &replay_error);
    if (static_cast<NEncrypted_File_Error>(replay_error) != NEncrypted_File_Error::Replay) {
        test_4_ok = false;
    }

    log_message(log_pipe, Log_Prefix_B_Test_4, test_4_ok ? "PASS" : "FAIL");
    write(t_f, &Token_Value, Token_Len);

    // test 5: ping-pong se sifrou XOR; B precte tick od A a odpovi svym tickem
    const uint32_t xor_payload_len = read(x_ab, payload_buf, Tick_Text_Len);
    payload_buf[xor_payload_len] = '\0';
    log_message(log_pipe, Log_Prefix_B_Recv, payload_buf);

    const uint32_t xor_tick_len = make_tick_text(tick_buf);
    log_message(log_pipe, Log_Prefix_B_Send, tick_buf);
    write(x_ba, tick_buf, xor_tick_len);

    // test 6: prvni cteni narazi na cizi bajt, takze hlavicka se odmitne (fmt) a roura se zahodi; pak posle token t_j
    const uint32_t junk_len = read(p_j, payload_buf, Tick_Text_Len);
    if (junk_len == 0) {
        uint32_t error_code = 0;
        ioctl(p_j, NIOCtl_Operation::Get_Last_Error, &error_code);
        log_failure(log_pipe, Log_Prefix_B_Junk_Fail, error_code);
    } else {
        // prijaty zaznam je selhani testu (cizi bajt mel zaznam zahodit); logujeme ho jako upozorneni
        payload_buf[junk_len] = '\0';
        log_message(log_pipe, Log_Prefix_B_Junk_Recv, payload_buf);
    }

    write(t_j, &Token_Value, Token_Len);

    // zaznam 2 prijde do cisteho proudu; jeho text je stejny jako tick, ktery A poslal
    const uint32_t recv_len = read(p_j, payload_buf, Tick_Text_Len);
    if (recv_len == 0) {
        uint32_t error_code = 0;
        ioctl(p_j, NIOCtl_Operation::Get_Last_Error, &error_code);
        log_failure(log_pipe, Log_Prefix_B_Junk_Fail, error_code);
    } else {
        payload_buf[recv_len] = '\0';
        log_message(log_pipe, Log_Prefix_B_Junk_Recv, payload_buf);
    }

    return 0;
}
