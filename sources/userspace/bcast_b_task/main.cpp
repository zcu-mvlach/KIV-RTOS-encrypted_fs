#include <stdstring.h>
#include <stdfile.h>

/**
 * Demo task B (sada bcast)
 *
 * Test 1: ceka na zpravu v kanalu a2b, precte ji a posle svuj tick (hex text) do kanalu b2a.
 * Test 2: ceka na zaznam v kanalu rec, precte ho s klicem K, zaloguje ho a preda token b_ok tasku C.
 * Test 3: cte kanal fwd s klicem K (zaznam, ktery C zkopiroval z rec, ma jiny AAD, takze selze autentizace).
 *   Kazde kolo zaloguje "B fwd fail <duvod>" (nebo "B fwd recv <payload>", kdyby prosel) a preda token f_ok tasku A.
 * Kazdy krok loguje PRED akci, aby poradi radku na UARTu odpovidalo poradi udalosti:
 *   "B recv <payload>" po precteni, "B send <tick>" pred zapisem do b2a.
 * Kanaly a2b, b2a, rec a fwd jsou sifrovane (sifra ChaCha20-Poly1305).
 * Kapacita kanalu (#64 B plaintextu, rezie sifry se pricte) je shodna s ostatnimi tasky; pri existujicim kanalu se ignoruje.
 **/

constexpr const char* A2B_Path = "SYS:bcast/a2b#64";
constexpr const char* B2A_Path = "SYS:bcast/b2a#64";
constexpr const char* Rec_Path = "SYS:bcast/rec#64";
constexpr const char* B_Ok_Path = "SYS:bcast/b_ok#4";
constexpr const char* Fwd_Path = "SYS:bcast/fwd#64";
constexpr const char* F_Ok_Path = "SYS:bcast/f_ok#4";

// demo klic (32 B) je jen v kodu a musi byt stejny jako u tasku A; klic v kodu je jen pro demo, v praxi by tu byt nesmel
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

// prefixy radku logu ve tvaru "<task> <druh> "; druh ma vzdy 4 znaky
constexpr const char* Log_Prefix_B_Send = "B send ";
constexpr const char* Log_Prefix_B_Recv = "B recv ";
constexpr const char* Log_Prefix_B_Fwd_Recv = "B fwd recv ";
constexpr const char* Log_Prefix_B_Fwd_Fail = "B fwd fail ";
constexpr const char* Log_Open_Fail = "B open fail";

// kazdy test ma presne tolik kol, pak se task ukonci
constexpr uint32_t Rounds_Per_Test = 4;

// hex text 32bitoveho tiku ma max 8 znaku, payload z kanalu a2b ocekavame stejne dlouhy
constexpr uint32_t Hex_Base = 16;
constexpr uint32_t Tick_Text_Len = 8;
constexpr uint32_t Tick_Buf_Len = Tick_Text_Len + 1;

// token pro C je jeden bajt; jeho obsah se nevyuziva
constexpr uint32_t Token_Len = 1;
constexpr char Token_Byte = 'k';

// token pro A v testu 3 (jeden bajt, obsah se nevyuziva)
constexpr char F_Ok_Token_Byte = 'f';

// dekadicky zapis kodu chyby, ktery neni znamy (max 10 cislic + '\0')
constexpr uint32_t Dec_Base = 10;
constexpr uint32_t Error_Number_Buf_Len = 12;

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
 * Zaloguje duvod neuspesneho cteni z fwd podle kodu z Get_Last_Error; neznamy kod se zaloguje jako cislo.
 *
 * @param log_pipe deskriptor pipe pro log.
 * @param error_code kod chyby (hodnota NEncrypted_File_Error).
 * @return void.
 **/
static void log_fwd_failure(uint32_t log_pipe, uint32_t error_code) {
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

    log_message(log_pipe, Log_Prefix_B_Fwd_Fail, reason);
}

int main(int argc, char** argv) {
    uint32_t a2b = open(A2B_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t b2a = open(B2A_Path, NFile_Open_Mode::Write_Only, &Demo_Encryption);
    uint32_t rec = open(Rec_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t b_ok = open(B_Ok_Path, NFile_Open_Mode::Write_Only);
    uint32_t fwd = open(Fwd_Path, NFile_Open_Mode::Read_Only, &Demo_Encryption);
    uint32_t f_ok = open(F_Ok_Path, NFile_Open_Mode::Write_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    // bez kanalu nema task smysl; chybu zalogujeme a task skonci (soubory se zavrou pri terminate)
    if (a2b == Invalid_Handle || b2a == Invalid_Handle || rec == Invalid_Handle || b_ok == Invalid_Handle ||
        fwd == Invalid_Handle || f_ok == Invalid_Handle) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }

    char tick_buf[Tick_Buf_Len];
    char payload_buf[Tick_Buf_Len];

    // test 1: ceka na tick od A a odpovida svym tickem
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        wait(a2b, 1);

        // read vraci nejvys Tick_Text_Len bytu
        const uint32_t payload_len = read(a2b, payload_buf, Tick_Text_Len);
        if (payload_len < Tick_Buf_Len) {
            payload_buf[payload_len] = '\0';
        }
        log_message(log_pipe, Log_Prefix_B_Recv, payload_buf);

        // vlastni tick posleme jako hex text; nejdriv zalogujeme odeslani, potom zapisujeme
        const uint32_t tick_len = make_tick_text(tick_buf);
        log_message(log_pipe, Log_Prefix_B_Send, tick_buf);
        write(b2a, tick_buf, tick_len);
    }

    // test 2: zaznam precteme s klicem K, zalogujeme a dame token C; token se posila jen jednou za kolo
    const char token = Token_Byte;
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t payload_len = read(rec, payload_buf, Tick_Text_Len);
        if (payload_len < Tick_Buf_Len) {
            payload_buf[payload_len] = '\0';
        }
        log_message(log_pipe, Log_Prefix_B_Recv, payload_buf);

        write(b_ok, &token, Token_Len);
    }

    // test 3: zaznam z fwd nesmi projit (AAD kanalu rec); kazdy pokus zalogujeme a pak dame token f_ok tasku A
    const char f_token = F_Ok_Token_Byte;
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t payload_len = read(fwd, payload_buf, Tick_Text_Len);

        // 0 = zaznam nesel desifrovat; duvod ctime hned po cteni (stejne jako u tasku D)
        uint32_t error_code = 0;
        if (payload_len == 0) {
            ioctl(fwd, NIOCtl_Operation::Get_Last_Error, &error_code);
            log_fwd_failure(log_pipe, error_code);
        } else {
            // prijaty plaintext z fwd je selhani testu (AAD mel zabranit); logujeme ho jako upozorneni
            payload_buf[payload_len] = '\0';
            log_message(log_pipe, Log_Prefix_B_Fwd_Recv, payload_buf);
        }

        write(f_ok, &f_token, Token_Len);
    }

    return 0;
}
