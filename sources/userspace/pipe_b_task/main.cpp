#include <stdstring.h>
#include <stdfile.h>

/**
 * Demo task B (sada pipe)
 *
 * Test 0: plaintext roury q_ab a q_ba: 2 kola ping-pong; pak precte "HELLOPIPE" po trech bajtech a po treti zprave posle jeden token.
 * Test 1: sifrovany ping-pong pres p_ab (od A) a p_ba (k A), klic K.
 * Test 3: cte p_fwd (sifrovany klic K); zaznam nesmi projit (AAD je jiny kanal), kazdy pokus zaloguje a pak posle token t_f.
 * Test 4: prvni cteni z p_j narazi na cizi bajt (fmt), roura se sama obnovi; posle token t_j a dalsi zaznam z p_j prijme.
 * Kazda roura ma jednoho ctenare (B cte q_ab, p_ab, p_fwd, p_j; A cte q_ba, p_ba, t_f, t_j). Log jde pres rouru "log" (kapacita 32 B).
 **/

// plaintext roury pro test 0 (kapacita 16 B; shodne s taskem A)
constexpr const char* Q_AB_Path = "SYS:pipe/q_ab#16";
constexpr const char* Q_BA_Path = "SYS:pipe/q_ba#16";

// sifrovane roury (#64 je plaintext, roura ma 84 B; shodne s taskem A a C)
constexpr const char* P_AB_Path = "SYS:pipe/p_ab#64";
constexpr const char* P_BA_Path = "SYS:pipe/p_ba#64";
constexpr const char* P_FWD_Path = "SYS:pipe/p_fwd#64";
constexpr const char* T_F_Path = "SYS:pipe/t_f#4";

// test 4: sifrovana roura p_j (#64, shodne s taskem A) a token t_j od B
constexpr const char* P_J_Path = "SYS:pipe/p_j#64";
constexpr const char* T_J_Path = "SYS:pipe/t_j#4";

// demo klic (32 B) je jen v kodu a musi byt stejny jako u tasku A; XOR je nebezpecny testovaci algoritmus, NENI to bezpecne sifrovani
constexpr uint8_t Demo_Key[Encryption_Max_Key_Len] = {
    0x5A, 0x13, 0xC7, 0x42, 0x9E, 0x08, 0xD1, 0x6B, 0x24, 0xF0, 0x3D, 0x87, 0x1C, 0xAE, 0x65, 0x90,
    0x2F, 0xB4, 0x7A, 0xE3, 0x06, 0xDC, 0x58, 0x11, 0xC9, 0x73, 0x8E, 0x4D, 0xA2, 0x3B, 0xF6, 0x19,
};

// parametry sifrovaneho otevreni roury p_ab, p_ba a p_fwd
constexpr TEncryption_Params Demo_Encryption = { NEncryption_Mode::Encrypted, NCipher_Suite::Xor, Demo_Key, Encryption_Max_Key_Len };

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
 * @param prefix prefix radku (test 3: p_fwd, test 4: p_j).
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

int main(int argc, char** argv) {
    uint32_t q_ab = open(Q_AB_Path, NFile_Open_Mode::Read_Only);
    uint32_t q_ba = open(Q_BA_Path, NFile_Open_Mode::Write_Only);
    uint32_t p_ab = open(P_AB_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t p_ba = open(P_BA_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t p_fwd = open(P_FWD_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t t_f = open(T_F_Path, NFile_Open_Mode::Write_Only);
    uint32_t p_j = open(P_J_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t t_j = open(T_J_Path, NFile_Open_Mode::Write_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    // bez roury nema task smysl; chybu zalogujeme a task skonci (soubory se zavrou pri terminate)
    const bool all_open = (q_ab != Invalid_Handle) && (q_ba != Invalid_Handle) && (p_ab != Invalid_Handle) &&
                          (p_ba != Invalid_Handle) && (p_fwd != Invalid_Handle) && (t_f != Invalid_Handle) &&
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

    // test 4: prvni cteni narazi na cizi bajt, takze hlavicka se odmitne (fmt) a roura se zahodi; pak posle token t_j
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
