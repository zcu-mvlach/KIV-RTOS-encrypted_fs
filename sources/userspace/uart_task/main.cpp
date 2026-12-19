#include <stdstring.h>
#include <stdfile.h>
#include <drivers/bridges/uart_defs.h>

/**
 * Demo task UART (sada uart)
 *
 * Sifrovany kanal na UARTu k PC skriptu misc/uart_peer/uart_peer.py. Sifra je XOR (testovaci, NENI bezpecna),
 * AAD je "DEV:uart/0". Vsechna data na drate jsou zaznamy; plaintext je ASCII text. UART je obousmerny jeden handle,
 * takze vlastni zaznam, ktery PC posle zpet, se odmitne (odraz, Replay).
 * Protokol (po kazdem otevreni UARTu board posle "READY"; PC na to posle HELLO, PC HELLO posila periodicky):
 *   1) ceka na "HELLO"; kazdy jiny zaznam se hlasi PC jako "wait text", chyba cteni jako "wait <duvod>";
 *      rozbity proud pred handshakem (Bad_Format) = nejdriv hlaseni, pak UART se znovu otevre (novy prefix nonce, novy READY)
 *   2) test 1 (stejny klic, 4 kola): "PING n" -> PC "PONG n" -> board "ok n" (nebo "bad n" / "fail <duvod> n");
 *      duplicitni "HELLO" z PC se preskoci, nejde o odpoved
 *   3) test 2 (spatny klic PC, 2 kola): "T2" -> PC posle zaznam se spatnym klicem -> "fail auth"
 *   4) test 3 (replay): "T3" -> PC posle svuj posledni PONG znovu -> "fail replay"
 *   5) test 4 (odraz): "T4" -> PC posle zpet presne tento zaznam -> "fail replay (own)"
 *   6) "UART demo done", pak konzole: kazdy radek logu z roury "log" se posle jako zaznam
 * Sada uart nespousti logger (UART je vyhradni); pri neuspesnem sifrovanem otevreni posle plain text hlaseni a zkousi to znovu.
 * Klic je jen v kodu a musi byt stejny jako v PC skriptu; neni to bezpecne sifrovani.
 **/

// demo klic (32 B) je jen v kodu; shodny s uart_peer.py, jiny nez klice ostatnich sad
constexpr uint8_t Demo_Key[Encryption_Max_Key_Len] = {
    0x3B, 0xE4, 0x17, 0x9D, 0x62, 0xC8, 0x0F, 0xA1, 0x58, 0x2E, 0xF3, 0x74, 0xD9, 0x06, 0xB5, 0x4A,
    0x8C, 0x21, 0xEE, 0x67, 0xA0, 0x3F, 0xD4, 0x19, 0x7B, 0xC2, 0x55, 0x9E, 0x30, 0xF8, 0x6D, 0xAB,
};

// parametry sifrovaneho otevreni UARTu (XOR, Read_Write)
constexpr TEncryption_Params Demo_Encryption = { NEncryption_Mode::Encrypted, NCipher_Suite::Xor, Demo_Key, Encryption_Max_Key_Len };

constexpr const char* Uart_Path = "DEV:uart/0";

// rychlost a parametry seriove linky: stejne jako logger, jen bez logu na tomto UARTu
constexpr NUART_Baud_Rate Uart_Baud_Rate = NUART_Baud_Rate::BR_115200;
constexpr NUART_Char_Length Uart_Char_Length = NUART_Char_Length::Char_8;
constexpr NUART_Blocking_State Uart_Blocking_State = NUART_Blocking_State::Blocking;

constexpr const char* Log_Pipe_Name = "log";
constexpr uint32_t Log_Pipe_Size = 32;

// jeden zaznam na drate ma nejvys 64 B plaintextu (Record_Max_Plain); text zprav se do toho vejde
constexpr uint32_t Max_Plain_Len = 64;
// konzole posila kusy logu, jeden kus je nejvys kapacita roury (32 B)
constexpr uint32_t Console_Chunk_Len = 32;

// tickovani bez zprav (kdyz neni co delat): pro cekani navzdy, pro prazdnou rouru a pro pauzu pred novym otevrenim
constexpr uint32_t Idle_Sleep_Ticks = 1000;

// pocty kol; test 1 ma 4 kola, test 2 dve kola
constexpr uint32_t Ping_Rounds = 4;
constexpr uint32_t Wrong_Key_Rounds = 2;

// desitkovy zapis cisla (n kola, kod chyby)
constexpr uint32_t Dec_Base = 10;
constexpr uint32_t Number_Buf_Len = 12;

// texty protokolu
constexpr const char* Hello_Text = "HELLO";
constexpr const char* Pong_Prefix = "PONG ";
constexpr const char* Ping_Prefix = "PING ";
constexpr const char* Ok_Prefix = "ok ";
constexpr const char* Bad_Prefix = "bad ";
constexpr const char* Fail_Prefix = "fail ";
constexpr const char* Test2_Text = "T2";
constexpr const char* Test3_Text = "T3";
constexpr const char* Test4_Text = "T4";
constexpr const char* Done_Text = "UART demo done";
constexpr const char* Ready_Text = "READY";
constexpr const char* Wait_Prefix = "wait ";
constexpr const char* Wait_Text = "wait text";

// hlaseni, kdyz sifrovane otevreni selze (napr. TRNG se jeste zahrava); posila se bez sifry, PC ho vypise jako junk
constexpr const char* Open_Failed_Text = "uart_task: encrypted open failed, retrying\n";

// vysledek jednoho cteni: delka plaintextu (0 = chyba) a kod chyby z Get_Last_Error
struct TReply {
    uint32_t len;
    uint32_t error;
};

/**
 * Pripise text do zpravy na pozici pos a vrati novou pozici. Zprava neni ukoncena nulou (delka se predava).
 *
 * @param out buffer zpravy (Max_Plain_Len bajtu).
 * @param pos aktualni delka zpravy.
 * @param text text k pripsani.
 * @return nova delka zpravy.
 **/
static uint32_t append_text(char* out, uint32_t pos, const char* text) {
    const uint32_t text_len = strlen(text);
    for (uint32_t i = 0; i < text_len && pos + i < Max_Plain_Len; i++) {
        out[pos + i] = text[i];
    }

    return (pos + text_len < Max_Plain_Len) ? pos + text_len : Max_Plain_Len;
}

/**
 * Pripise desitkove cislo do zpravy a vrati novou pozici.
 *
 * @param out buffer zpravy.
 * @param pos aktualni delka zpravy.
 * @param value cislo.
 * @return nova delka zpravy.
 **/
static uint32_t append_number(char* out, uint32_t pos, uint32_t value) {
    char number[Number_Buf_Len];
    itoa(value, number, Dec_Base);
    return append_text(out, pos, number);
}

/**
 * Pripise duvod chyby z kodu NEncrypted_File_Error (auth, replay, fmt) nebo cislo, kdyz je kod neznamy.
 *
 * @param out buffer zpravy.
 * @param pos aktualni delka zpravy.
 * @param error_code kod chyby z Get_Last_Error.
 * @return nova delka zpravy.
 **/
static uint32_t append_reason(char* out, uint32_t pos, uint32_t error_code) {
    switch (static_cast<NEncrypted_File_Error>(error_code)) {
        case NEncrypted_File_Error::Auth_Failed:
            return append_text(out, pos, "auth");
        case NEncrypted_File_Error::Replay:
            return append_text(out, pos, "replay");
        case NEncrypted_File_Error::Bad_Format:
            return append_text(out, pos, "fmt");
        default:
            return append_number(out, pos, error_code);
    }
}

/**
 * Prijme jeden zaznam. Pri chybe (len == 0) zjisti kod chyby z Get_Last_Error.
 *
 * @param uart handle UARTu.
 * @param buf buffer pro plaintext (Max_Plain_Len bajtu).
 * @return delka plaintextu a kod chyby.
 **/
static TReply receive(uint32_t uart, char* buf) {
    TReply reply = { 0, 0 };
    reply.len = read(uart, buf, Max_Plain_Len);

    if (reply.len == 0) {
        ioctl(uart, NIOCtl_Operation::Get_Last_Error, &reply.error);
    }

    return reply;
}

/**
 * Posle zpravu jako jeden zaznam (jeden write, zprava se nedeli).
 *
 * @param uart handle UARTu.
 * @param msg zprava.
 * @param len delka zpravy.
 * @return void.
 **/
static void send_message(uint32_t uart, const char* msg, uint32_t len) {
    write(uart, msg, len);
}

/**
 * true, pokud prijaty plaintext presne odpovida ocekavanemu textu.
 *
 * @param buf prijaty plaintext.
 * @param len delka prijateho plaintextu.
 * @param expected ocekavany text.
 * @return true pri shode.
 **/
static bool is_text(const char* buf, uint32_t len, const char* expected) {
    return strlen(expected) == len && strncmp(buf, expected, len) == 0;
}

/**
 * Nastavi serovou linku. Parametry se nastavuji pred prvnim ctenim: v neblokujicim rezimu by cteni vracelo 0
 * a proud by se rozbil.
 *
 * @param uart handle UARTu (otevreny bez sifrovani nebo se sifrovanim).
 * @return void.
 **/
static void configure_uart(uint32_t uart) {
    TUART_IOCtl_Params params;
    params.baud_rate = Uart_Baud_Rate;
    params.char_length = Uart_Char_Length;
    params.blocking_state = Uart_Blocking_State;
    ioctl(uart, NIOCtl_Operation::Set_Params, &params);
}

/**
 * Otevre UART se sifrovanim a nastavi serovou linku. Po nastaveni posle "READY" (kazde otevreni).
 *
 * @return handle UARTu, nebo Invalid_Handle pri neuspechu.
 **/
static uint32_t open_uart_configured() {
    const uint32_t uart = open(Uart_Path, NFile_Open_Mode::Read_Write, &Demo_Encryption);
    if (uart == Invalid_Handle) {
        return Invalid_Handle;
    }

    configure_uart(uart);

    // deska mluvi prvni: PC podle READY pozna, ze se deska otevrela, a odpovi HELLO
    send_message(uart, Ready_Text, strlen(Ready_Text));

    return uart;
}

/**
 * Hlaseni o neuspesnem sifrovanem otevreni: UART se otevre bez sifry, nastavi se stejne parametry, posle se
 * Open_Failed_Text a UART se zavre. Kdyz ani tohle selze, nic se neposila.
 *
 * @return void.
 **/
static void report_open_failure() {
    const uint32_t uart = open(Uart_Path, NFile_Open_Mode::Read_Write);
    if (uart == Invalid_Handle) {
        return;
    }

    configure_uart(uart);
    send_message(uart, Open_Failed_Text, strlen(Open_Failed_Text));
    close(uart);
}

/**
 * Otevre sifrovany UART; pri neuspechu (typicky warm-up TRNG po prvnim otevreni) posle hlaseni, chvili pocka
 * a zkusi to znovu. Vraci az po uspesnem otevreni.
 *
 * @return handle UARTu (nikdy Invalid_Handle).
 **/
static uint32_t open_uart_or_retry() {
    for (;;) {
        const uint32_t uart = open_uart_configured();
        if (uart != Invalid_Handle) {
            return uart;
        }

        report_open_failure();
        sleep(Idle_Sleep_Ticks);
    }
}

/**
 * Zavre UART a otevre ho znovu. Close uvolni vyhradni otevreni. Stare bajty v RX bufferu se pri otevreni
 * nemazou, ale dalsi cteni je vycerpa.
 *
 * @param uart handle, ktery se ma zavrit.
 * @return novy handle UARTu (nikdy Invalid_Handle).
 **/
static uint32_t reopen_uart(uint32_t uart) {
    close(uart);
    return open_uart_or_retry();
}

/**
 * Posle PC hlaseni o zaznamu, ktery neni HELLO: "wait text" pro cizi plaintext, "wait <duvod>" pri chybe cteni.
 * Hlaseni nese jen text nebo kod chyby, nikdy klic ani odmitnuty plaintext.
 *
 * @param uart handle UARTu.
 * @param reply vysledek posledniho cteni.
 * @return void.
 **/
static void report_wait(uint32_t uart, const TReply& reply) {
    if (reply.len > 0) {
        send_message(uart, Wait_Text, strlen(Wait_Text));
        return;
    }

    char msg[Max_Plain_Len];
    uint32_t out_len = append_text(msg, 0, Wait_Prefix);
    out_len = append_reason(msg, out_len, reply.error);
    send_message(uart, msg, out_len);
}

/**
 * Ceka na HELLO od PC. Kazdy jiny zaznam nebo chyba se nejdriv hlasi PC. Rozbity proud pred handshakem
 * (Bad_Format) se pak resi znovuotevrenim UARTu (novy READY), PC HELLO posila znovu.
 *
 * @param uart handle UARTu.
 * @return handle UARTu, na kterem prisel HELLO (muze byt novy po znovuotevreni).
 **/
static uint32_t wait_for_hello(uint32_t uart) {
    char buf[Max_Plain_Len];

    for (;;) {
        const TReply reply = receive(uart, buf);
        if (reply.len > 0 && is_text(buf, reply.len, Hello_Text)) {
            return uart;
        }

        report_wait(uart, reply);

        if (reply.len == 0 && reply.error == static_cast<uint32_t>(NEncrypted_File_Error::Bad_Format)) {
            uart = reopen_uart(uart);
        }
    }
}

int main(int argc, char** argv) {
    uint32_t uart = open_uart_or_retry();

    char buf[Max_Plain_Len];
    char msg[Max_Plain_Len];

    // 1) handshake: cekame na HELLO od PC
    uart = wait_for_hello(uart);

    // 2) test 1: stejny klic; PC na PING n odpovi PONG n, board to overi
    for (uint32_t n = 1; n <= Ping_Rounds; n++) {
        uint32_t len = append_text(msg, 0, Ping_Prefix);
        len = append_number(msg, len, n);
        send_message(uart, msg, len);

        TReply reply = receive(uart, buf);

        // PC posila HELLO, dokud neprijme prvni zaznam; duplicitni HELLO se preskoci, neni to odpoved
        while (reply.len > 0 && is_text(buf, reply.len, Hello_Text)) {
            reply = receive(uart, buf);
        }

        // ocekavany text je "PONG n"; sestavime ho do msg a porovname
        char expected[Max_Plain_Len];
        uint32_t expected_len = append_text(expected, 0, Pong_Prefix);
        expected_len = append_number(expected, expected_len, n);

        uint32_t out_len = 0;
        if (reply.len > 0 && reply.len == expected_len && strncmp(buf, expected, expected_len) == 0) {
            out_len = append_text(msg, 0, Ok_Prefix);
        } else if (reply.len > 0) {
            out_len = append_text(msg, 0, Bad_Prefix);
        } else {
            out_len = append_text(msg, 0, Fail_Prefix);
            out_len = append_reason(msg, out_len, reply.error);
            out_len = append_text(msg, out_len, " ");
        }

        out_len = append_number(msg, out_len, n);
        send_message(uart, msg, out_len);
    }

    // 3) test 2: PC posle zaznam se spatnym klicem; autentizace selze, read vrati 0 s Auth_Failed
    for (uint32_t round_no = 0; round_no < Wrong_Key_Rounds; round_no++) {
        send_message(uart, Test2_Text, strlen(Test2_Text));

        const TReply reply = receive(uart, buf);
        uint32_t out_len = 0;
        if (reply.len == 0 && reply.error == static_cast<uint32_t>(NEncrypted_File_Error::Auth_Failed)) {
            out_len = append_text(msg, 0, "fail auth");
        } else if (reply.len > 0) {
            out_len = append_text(msg, 0, "bad T2");
        } else {
            out_len = append_text(msg, 0, Fail_Prefix);
            out_len = append_reason(msg, out_len, reply.error);
        }
        send_message(uart, msg, out_len);
    }

    // 4) test 3: PC znovu posle svuj posledni PONG; cislo zaznamu uz bylo prijato, takze Replay
    send_message(uart, Test3_Text, strlen(Test3_Text));
    {
        const TReply reply = receive(uart, buf);
        uint32_t out_len = 0;
        if (reply.len == 0 && reply.error == static_cast<uint32_t>(NEncrypted_File_Error::Replay)) {
            out_len = append_text(msg, 0, "fail replay");
        } else if (reply.len > 0) {
            out_len = append_text(msg, 0, "bad T3");
        } else {
            out_len = append_text(msg, 0, Fail_Prefix);
            out_len = append_reason(msg, out_len, reply.error);
        }
        send_message(uart, msg, out_len);
    }

    // 5) test 4: PC vrati presne ten zaznam, ktery board poslal (odraz); prefix nonce je vlastni, takze Replay
    send_message(uart, Test4_Text, strlen(Test4_Text));
    {
        const TReply reply = receive(uart, buf);
        uint32_t out_len = 0;
        if (reply.len == 0 && reply.error == static_cast<uint32_t>(NEncrypted_File_Error::Replay)) {
            out_len = append_text(msg, 0, "fail replay (own)");
        } else if (reply.len > 0) {
            out_len = append_text(msg, 0, "bad T4");
        } else {
            out_len = append_text(msg, 0, Fail_Prefix);
            out_len = append_reason(msg, out_len, reply.error);
        }
        send_message(uart, msg, out_len);
    }

    // 6) konec demo a 7) konzole: kazdy kus logu z roury "log" posleme jako zaznam
    send_message(uart, Done_Text, strlen(Done_Text));

    uint32_t log_pipe = pipe(Log_Pipe_Name, Log_Pipe_Size);
    char chunk[Console_Chunk_Len];
    for (;;) {
        const uint32_t chunk_len = read(log_pipe, chunk, Console_Chunk_Len);
        if (chunk_len == 0) {
            sleep(Idle_Sleep_Ticks);
            continue;
        }

        send_message(uart, chunk, chunk_len);
    }

    return 0;
}
