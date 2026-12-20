#include <stdstring.h>
#include <stdfile.h>

/**
 * Demo task D (sada pipe)
 *
 * Ctenar roury p_d se SPATNYM klicem. Kazde kolo precte zaznam; autentizace selze, read vrati 0 a duvod se zjisti
 * pres ioctl(Get_Last_Error) hned po cteni. Zaznam se spotrebuje cely, takze proud zustava zarovnany a dalsi kolo
 * cte dalsi zaznam (to dokazuje 4 kola s "D fail auth").
 * Poradi v kole: nejdriv precte zaznam, pak ceka na token t_c od C, zaloguje duvod a preda token t_d tasku A.
 * D konci po testu 2.
 **/

constexpr const char* P_D_Path = "SYS:pipe/p_d#64";
constexpr const char* T_C_Path = "SYS:pipe/t_c#4";
constexpr const char* T_D_Path = "SYS:pipe/t_d#4";

constexpr const char* Log_Pipe_Name = "log";
constexpr uint32_t Log_Pipe_Size = 32;

// jedna zprava se zapisuje jednim write do log pipe (kapacita 32 B); vcetne '\n' musi mit nejvys 31 bajtu
constexpr uint32_t Log_Max_Len = 31;
constexpr char Log_Line_End = '\n';

// prefixy radku logu ve tvaru "<task> <druh> "
constexpr const char* Log_Prefix_D_Fail = "D fail ";
constexpr const char* Log_Prefix_D_Recv = "D recv ";
constexpr const char* Log_Open_Fail = "D open fail";

// spatny demo klic (32 B, jen v kodu): musi se lisit od klice tasku A a B, takze autentizace selze
// klic v kodu je jen pro demo, v praxi by tu byt nesmel
constexpr uint8_t Wrong_Key[Encryption_Max_Key_Len] = {
    0xA4, 0x61, 0x0E, 0xB9, 0x37, 0xFA, 0x52, 0x8D, 0xC0, 0x1B, 0x6F, 0xE8, 0x95, 0x2C, 0x47, 0xD3,
    0x7E, 0x08, 0xB2, 0x59, 0xEF, 0x34, 0x9A, 0x63, 0x1D, 0xC6, 0x80, 0x4B, 0xF1, 0x3E, 0x76, 0xAC,
};

constexpr TEncryption_Params Wrong_Encryption = { NEncryption_Mode::Encrypted, NCipher_Suite::ChaCha20_Poly1305, Wrong_Key, Encryption_Max_Key_Len };

// kazdy test ma presne tolik kol, pak se task ukonci
constexpr uint32_t Rounds_Per_Test = 4;

// desitkovy text kodu chyby; 10 cifer u 32bitoveho cisla + '\0'
constexpr uint32_t Dec_Base = 10;
constexpr uint32_t Error_Number_Buf_Len = 12;

// hex text ticku ma max 8 znaku; payload zaznamu s chybnym klicem by nemel nikdy prijit
constexpr uint32_t Tick_Text_Len = 8;
constexpr uint32_t Tick_Buf_Len = Tick_Text_Len + 1;

// token je jeden bajt; jeho obsah se nevyuziva
constexpr uint32_t Token_Len = 1;
constexpr char Token_Byte = 'd';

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
 * Zaloguje duvod neuspesneho cteni podle kodu z Get_Last_Error; neznamy kod se zaloguje jako cislo.
 *
 * @param log_pipe deskriptor pipe pro log.
 * @param error_code kod chyby (hodnota NEncrypted_File_Error).
 * @return void.
 **/
static void log_failure(uint32_t log_pipe, uint32_t error_code) {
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

    log_message(log_pipe, Log_Prefix_D_Fail, reason);
}

int main(int argc, char** argv) {
    uint32_t p_d = open(P_D_Path, NFile_Open_Mode::Read_Only, &Wrong_Encryption);
    uint32_t t_c = open(T_C_Path, NFile_Open_Mode::Read_Only);
    uint32_t t_d = open(T_D_Path, NFile_Open_Mode::Write_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    // bez roury nema task smysl; chybu zalogujeme a task skonci (soubory se zavrou pri terminate)
    if (p_d == Invalid_Handle || t_c == Invalid_Handle || t_d == Invalid_Handle) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }

    char payload_buf[Tick_Buf_Len];
    char token_buf[Token_Len];
    const char token = Token_Byte;

    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        // blokujici cteni: vrati 0 s chybou, takze duvod se ctime hned po cteni
        const uint32_t payload_len = read(p_d, payload_buf, Tick_Text_Len);

        uint32_t error_code = 0;
        if (payload_len == 0) {
            ioctl(p_d, NIOCtl_Operation::Get_Last_Error, &error_code);
        }

        // token od C: C svuj zaznam zalogoval, takze radek D je az za jeho radkem
        read(t_c, token_buf, Token_Len);

        if (payload_len == 0) {
            log_failure(log_pipe, error_code);
        } else {
            // prijaty plaintext u spatneho klice by nemel nastat; logujeme ho jen jako upozorneni
            payload_buf[payload_len] = '\0';
            log_message(log_pipe, Log_Prefix_D_Recv, payload_buf);
        }

        write(t_d, &token, Token_Len);
    }

    return 0;
}
