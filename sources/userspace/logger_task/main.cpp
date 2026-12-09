#include <stdstring.h>
#include <stdfile.h>
#include <stdmutex.h>

#include <drivers/bridges/uart_defs.h>

/**
 * Logger task
 * 
 * Prijima vsechny udalosti od ostatnich tasku a oznamuje je skrz UART hostiteli
 **/

// velikost jednoho cteni z log pipe
constexpr uint32_t Log_Chunk_Len = 16;

// maximalni delka jedne zpravy; pri zaplneni se vypise to, co je v bufferu
constexpr uint32_t Line_Max_Len = 64;

// konec zpravy: '\n' (sablony tasku) nebo '\0' (zpravy zapsane jako retezec vcetne ukoncovaci nuly)
constexpr char Line_End_LF = '\n';
constexpr char Line_End_NUL = '\0';

static void fputs(uint32_t file, const char* string) {
    write(file, string, strlen(string));
}

/**
 * Vypise nasbiranou zpravu na UART jako "\r\n[ <tick>]: <zprava>"
 * Prazdne zpravy se preskakuji; po vypisu se buffer vyprazdni.
 **/
static void flush_line(uint32_t uart_file, char* line, uint32_t* line_len) {
    if (*line_len == 0) {
        return;
    }

    char tickbuf[16];
    bzero(tickbuf, 16);

    // zprava je ulozena bez ukoncovaci nuly, dopiseme ji pred vypisem
    line[*line_len] = '\0';

    fputs(uart_file, "\r\n[ ");
    itoa(get_tick_count(), tickbuf, 16);
    fputs(uart_file, tickbuf);
    fputs(uart_file, "]: ");
    fputs(uart_file, line);

    *line_len = 0;
}

int main(int argc, char** argv) {
    uint32_t uart_file = open("DEV:uart/0", NFile_Open_Mode::Write_Only);

    TUART_IOCtl_Params params;
    params.baud_rate = NUART_Baud_Rate::BR_115200;
    params.char_length = NUART_Char_Length::Char_8;
    params.blocking_state = NUART_Blocking_State::Blocking;
    ioctl(uart_file, NIOCtl_Operation::Set_Params, &params);

    fputs(uart_file, "UART task starting!");

    // +1 pro ukoncovaci nulu pred vypisem
    char chunk[Log_Chunk_Len];
    char line[Line_Max_Len + 1];
    uint32_t line_len = 0;

    uint32_t logpipe = pipe("log", 32);

    while (true) {
        wait(logpipe, 1, 0x1000);

        uint32_t v = read(logpipe, chunk, Log_Chunk_Len);
        for (uint32_t i = 0; i < v; i++) {
            const char c = chunk[i];

            if (c == Line_End_LF || c == Line_End_NUL) {
                flush_line(uart_file, line, &line_len);
                continue;
            }

            // zaplneny buffer bez konce zpravy - vypiseme, co mame, a zacneme novou zpravu
            if (line_len == Line_Max_Len) {
                flush_line(uart_file, line, &line_len);
            }

            line[line_len++] = c;
        }
    }

    return 0;
}
