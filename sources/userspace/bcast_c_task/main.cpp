#include <stdstring.h>
#include <stdfile.h>
#include <cipher/record_cipher.h>

/**
 * Demo task C (sada bcast)
 *
 * Surovy ctenar kanalu rec bez klice (kanal se otevira bez sifrovani). Kazdy zaznam precte jako
 * surove bajty a zaloguje jeho delku a 8 bajtu zasifrovanych dat (od bajtu 16, za hlavickou a nonce)
 * v hex tvaru, takze plaintext nikdy nevidi.
 * Poradi v kole: nejdriv precte zaznam, pak ceka na token b_ok od B, zaloguje radek a preda token c_ok tasku D.
 * Test 3 (po testu 2): kazdy zaznam z rec zkopiruje beze zmeny (raw zapis) do kanalu fwd a zaloguje "C copy <delka hex>".
 *   Zaznam je zasifrovany pro rec, takze B ho v fwd nesmi prijmout.
 * Kapacita kanalu (#96 = 64 B plaintext + 32 B rezie ChaCha20-Poly1305) je shodna s ostatnimi tasky; pri existujicim kanalu se ignoruje.
 **/

constexpr const char* Rec_Path = "SYS:bcast/rec#96";
constexpr const char* B_Ok_Path = "SYS:bcast/b_ok#4";
constexpr const char* C_Ok_Path = "SYS:bcast/c_ok#4";
constexpr const char* Fwd_Path = "SYS:bcast/fwd#96";

constexpr const char* Log_Pipe_Name = "log";
constexpr uint32_t Log_Pipe_Size = 32;

// jedna zprava se zapisuje jednim write do log pipe (kapacita 32 B); vcetne '\n' musi mit nejvys 31 bajtu
constexpr uint32_t Log_Max_Len = 31;
constexpr char Log_Line_End = '\n';

// prefixy radku logu ve tvaru "<task> <druh> "; druh ma vzdy 4 znaky
constexpr const char* Log_Prefix_C_Raw = "C raw ";
constexpr const char* Log_Prefix_C_Copy = "C copy ";
constexpr const char* Log_Open_Fail = "C open fail";

// kazdy test ma presne tolik kol, pak se task ukonci
constexpr uint32_t Rounds_Per_Test = 4;

// token od B je jeden bajt; jeho obsah se nevyuziva
constexpr uint32_t Token_Len = 1;
constexpr char Token_Byte = 'c';

// kapacita kanalu (#96) je nejvetsi zaznam; buffer je vetsi, takze cely zaznam precteme jednim ctenim
constexpr uint32_t Raw_Buf_Len = 128;

// zaznam je hlavicka (Record_Header_Len) + nonce (12 B) + zasifrovana data; loguje se zacatek dat
constexpr uint32_t Record_Nonce_Len = 12;
constexpr uint32_t Record_Data_Offset = Record_Header_Len + Record_Nonce_Len;

// kolik bajtu dat logujeme; kazdy bajt se zapisuje jako dva hex znaky (stejne velka pismena jako itoa)
constexpr uint32_t Preview_Byte_Count = 8;
constexpr uint32_t Hex_Base = 16;
constexpr uint32_t Hex_Digits_Per_Byte = 2;
constexpr uint32_t Nibble_Bits = 4;
constexpr uint32_t Nibble_Mask = 0x0F;
constexpr char Hex_Digits[] = "0123456789ABCDEF";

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
 * Zaloguje delku zaznamu (hex) a zacatek zasifrovanych dat (hex, dva znaky na bajt).
 * Pokud je zaznam kratsi nez hlavicka a nonce, data se nelogujou vubec.
 *
 * @param log_pipe deskriptor pipe pro log.
 * @param data zaznam (surove bajty).
 * @param len delka zaznamu v bajtech.
 * @return void.
 **/
static void log_raw_record(uint32_t log_pipe, const char* data, uint32_t len) {
    // text ma nejvys: 2 znaky delky + mezera + 8 bajtu po 2 znacich + '\0', vejde se do Log_Max_Len
    char text[Log_Max_Len];

    // delka v hex bez vedoucich nul (itoa); za ni mezera
    itoa(len, text, Hex_Base);
    uint32_t pos = strlen(text);
    text[pos] = ' ';
    pos++;

    // dostupna data zacinaji za hlavickou a nonce; kratky zaznam nema zadna data k logu
    const uint32_t data_len = (len > Record_Data_Offset) ? (len - Record_Data_Offset) : 0;
    const uint32_t preview_len = (data_len < Preview_Byte_Count) ? data_len : Preview_Byte_Count;
    for (uint32_t i = 0; i < preview_len; i++) {
        const uint32_t byte = static_cast<uint8_t>(data[Record_Data_Offset + i]);
        text[pos] = Hex_Digits[byte >> Nibble_Bits];
        text[pos + 1] = Hex_Digits[byte & Nibble_Mask];
        pos += Hex_Digits_Per_Byte;
    }

    text[pos] = '\0';

    log_message(log_pipe, Log_Prefix_C_Raw, text);
}

/**
 * Zaloguje delku zkopirovaneho zaznamu (hex) jako "C copy <delka>".
 *
 * @param log_pipe deskriptor pipe pro log.
 * @param len delka zaznamu v bajtech.
 * @return void.
 **/
static void log_copy(uint32_t log_pipe, uint32_t len) {
    // hex delka bez vedoucich nul; vejde se i s prefixem do Log_Max_Len
    char len_text[Log_Max_Len];
    itoa(len, len_text, Hex_Base);

    log_message(log_pipe, Log_Prefix_C_Copy, len_text);
}

int main(int argc, char** argv) {
    uint32_t rec = open(Rec_Path, NFile_Open_Mode::Read_Only);
    uint32_t b_ok = open(B_Ok_Path, NFile_Open_Mode::Read_Only);
    uint32_t c_ok = open(C_Ok_Path, NFile_Open_Mode::Write_Only);
    uint32_t fwd = open(Fwd_Path, NFile_Open_Mode::Write_Only);
    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);

    // bez kanalu nema task smysl; chybu zalogujeme a task skonci (soubory se zavrou pri terminate)
    if (rec == Invalid_Handle || b_ok == Invalid_Handle || c_ok == Invalid_Handle || fwd == Invalid_Handle) {
        log_message(log_pipe, Log_Open_Fail, "");
        return 1;
    }

    char raw_buf[Raw_Buf_Len];
    char token_buf[Token_Len];
    const char token = Token_Byte;

    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        // blokujici cteni vrati cely surovy zaznam od A
        const uint32_t raw_len = read(rec, raw_buf, Raw_Buf_Len);

        // token od B: B zaznam precetl a zalogoval, takze radek C je az za jeho radkem
        read(b_ok, token_buf, Token_Len);

        log_raw_record(log_pipe, raw_buf, raw_len);

        write(c_ok, &token, Token_Len);
    }

    // test 3: kazdy zaznam z rec posleme beze zmeny do fwd; zapisujeme presne raw_len bajtu
    for (uint32_t round_no = 0; round_no < Rounds_Per_Test; round_no++) {
        const uint32_t raw_len = read(rec, raw_buf, Raw_Buf_Len);

        log_copy(log_pipe, raw_len);
        write(fwd, raw_buf, raw_len);
    }

    return 0;
}
