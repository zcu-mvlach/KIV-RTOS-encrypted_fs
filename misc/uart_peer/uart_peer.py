#!/usr/bin/env python3
"""PC strana dema sady uart (KIV-RTOS, sifrovany UART).

Pouziti:
    uart_peer.py <port> [--baud 115200]
    uart_peer.py --self-test

Skript cte zaznamy z UARTu, overuje tag a citac, odmita vlastni prefix (odraz) a na zpravy desky reaguje:
HELLO na zacatku, PONG na PING, zaznam se spatnym klicem na T2, znovu PONG na T3 a zpetny odraz T4.
Kazdy zaznam vypise jako `raw <hex>` (to vidi utocnik) a `board: <text>` (plaintext). Klic se nikdy nevypisuje.

Handshake: deska po kazdem otevreni UARTu posle "READY" a skript na to hned posle HELLO. Dokud neprijde prvni
PING, skript posila HELLO pri startu a po READY; pred PING ho posle znovu, kdyz na lince 2 s nic neprislo
a od posledniho HELLO uplynuly take 2 s (smeti na lince zahodi tcflush). Po PING se handshake ukonci, prefix desky
se zamkne a chyba proudu se bere jako konec (rozbity proud se neda resynchronizovat). Pred handshakem novy prefix
desky znamena nove otevreni UARTu, takze citac zacina znovu.
Po zprave "UART demo done" se plaintext konzole rozdeli na radky podle '\\0' a '\\n' a kazdy vypise zvlast.

POZOR: sifra je XOR test suite z TM2 (xor_cipher.cpp). NENI bezpecna; slouzi jen k demu formatu zaznamu,
ne k ochrane dat. Stejny algoritmus musi zustat stejny jako v C kodu (zmena v TM2 vyzaduje zmenu tady).

Zaznam na drate: hlavicka (suite_id, flags, len LE16), nonce (8 B nahodny prefix + citac LE32),
zasifrovana data, tag (LE32). Tag je FNV-1a nad klicem, AAD, hlavickou, nonce a daty. AAD je b"DEV:uart/0".

Pouze standardni knihovna Pythonu 3; instalace neni potreba. Na Linuxu je potreba pristup k portu
(clenstvi ve skupine dialout, nebo sudo).
"""

import argparse
import hmac
import os
import re
import select
import sys
import termios
import time
import tty
from collections.abc import Callable
from typing import Any

# --- format zaznamu (shodny s TM2 record_cipher.h a xor_cipher.cpp) ---

SUITE_XOR = 2                       # NCipher_Suite::Xor
HEADER_LEN = 4                      # Record_Header_Len: suite_id, flags, len (LE16)
PREFIX_LEN = 8                      # nonce prefix (nahodny, jiny pro kazdeho zapisovatele)
COUNTER_LEN = 4                     # citac nonce, LE32
NONCE_LEN = PREFIX_LEN + COUNTER_LEN
TAG_LEN = 4
RECORD_OVERHEAD = HEADER_LEN + NONCE_LEN + TAG_LEN    # 20 B
MAX_PLAIN = 64                      # Record_Max_Plain
AAD = b"DEV:uart/0"                 # identifikator kanalu (cesta bez #N)

# --- hash a generator (shodne s xor_cipher.cpp) ---

MASK32 = 0xFFFFFFFF
FNV_OFFSET_BASIS = 0x811C9DC5
FNV_PRIME = 0x01000193
SEED_FALLBACK = 0x6D2B79F5          # nahrazuje seed, kdyby hash vysel 0

# demo klic (32 B): jen v kode, shodny s uart_task; NIKDY se nevypisuje
DEMO_KEY = bytes([
    0x3B, 0xE4, 0x17, 0x9D, 0x62, 0xC8, 0x0F, 0xA1, 0x58, 0x2E, 0xF3, 0x74, 0xD9, 0x06, 0xB5, 0x4A,
    0x8C, 0x21, 0xEE, 0x67, 0xA0, 0x3F, 0xD4, 0x19, 0x7B, 0xC2, 0x55, 0x9E, 0x30, 0xF8, 0x6D, 0xAB,
])

# spatny klic pro demo T2 (jiny nez DEMO_KEY, takze autentizace selze)
WRONG_KEY = bytes(range(32))

# --- protokol a casovani ---

HELLO_TEXT = b"HELLO"
READY_TEXT = b"READY"                  # deska po kazdem otevreni UARTu
PING_PREFIX = b"PING "
PONG_PREFIX = b"PONG "
DONE_TEXT = b"UART demo done"          # po tomto zaznamu deska posila konzoli (log roura)
HELLO_RESEND_SECONDS = 2               # pred PING: HELLO po tolika sekundach ticha na lince (a od posledniho HELLO)
SILENCE_HINT_SECONDS = 10              # po tolika sekundach ticha se vypise napoveda
POLL_SECONDS = 1                       # jak casto se kontroluje casovac, kdyz na port nic netece

# podporovane rychlosti portu
BAUD_CONSTANTS = {9600: termios.B9600, 115200: termios.B115200}

# indexy poli, ktera vraci termios.tcgetattr
_CFLAG = 2
_ISPEED = 4
_OSPEED = 5


class RecordError(Exception):
    """Zaznam neprosel overenim; reason je 'fmt', 'auth' nebo 'replay'."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _say(text: str) -> None:
    """Vypise radek a hned ho odesle (port se cte zaroven)."""
    print(text, flush=True)


def _fnv1a(state: int, data: bytes) -> int:
    """Prida bajty do FNV-1a hashe (stejne jako Fnv1a_Update)."""
    for byte in data:
        state = ((state ^ byte) * FNV_PRIME) & MASK32
    return state


def _xorshift32(state: int) -> int:
    """Vrati dalsi stav generatoru xorshift32 (stejne jako XorShift32_Next)."""
    state ^= (state << 13) & MASK32
    state ^= state >> 17
    state ^= (state << 5) & MASK32
    return state


def _make_seed(key: bytes, nonce: bytes) -> int:
    """Seed keystreamu z klice a nonce (stejne jako Make_Seed); nikdy 0."""
    seed = _fnv1a(FNV_OFFSET_BASIS, key)
    seed = _fnv1a(seed, nonce)
    return seed if seed != 0 else SEED_FALLBACK


def _apply_keystream(seed: int, data: bytes) -> bytes:
    """Xoruje data keystreamem; sifrovani i desifrovani je stejna operace (stejne jako Apply_Keystream)."""
    state = seed
    out = bytearray(len(data))
    for i, byte in enumerate(data):
        # jedno cislo generatoru pokryva 4 bajty, kazdy bajt bere svuj byte z 32bitoveho stavu
        if i % 4 == 0:
            state = _xorshift32(state)
        out[i] = byte ^ ((state >> (8 * (i % 4))) & 0xFF)
    return bytes(out)


def _compute_tag(key: bytes, aad: bytes, header: bytes, nonce: bytes, ciphertext: bytes) -> int:
    """32bitovy tag: FNV-1a nad klicem, AAD, hlavickou, nonce a zasifrovanymi daty (stejne jako Compute_Tag)."""
    tag = FNV_OFFSET_BASIS
    tag = _fnv1a(tag, key)
    tag = _fnv1a(tag, aad)
    tag = _fnv1a(tag, header)
    tag = _fnv1a(tag, nonce)
    return _fnv1a(tag, ciphertext)


def encrypt(key: bytes, prefix: bytes, counter: int, plain: bytes) -> bytes:
    """Vytvori cely zaznam (hlavicka, nonce, data, tag) jako Encrypt v xor_cipher.cpp."""
    if len(plain) > MAX_PLAIN:
        raise ValueError("plaintext je delsi nez MAX_PLAIN")

    header = bytes([SUITE_XOR, 0, len(plain) & 0xFF, len(plain) >> 8])
    nonce = prefix + counter.to_bytes(COUNTER_LEN, "little")
    data = _apply_keystream(_make_seed(key, nonce), plain)
    tag = _compute_tag(key, AAD, header, nonce, data)
    return header + nonce + data + tag.to_bytes(TAG_LEN, "little")


def parse_header(header: bytes) -> int:
    """Celkova delka zaznamu z hlavicky (stejne jako Parse_Common_Header); chyba = RecordError('fmt')."""
    if header[0] != SUITE_XOR:
        raise RecordError("fmt")

    data_len = header[2] | (header[3] << 8)
    if data_len > MAX_PLAIN:
        raise RecordError("fmt")

    return HEADER_LEN + NONCE_LEN + data_len + TAG_LEN


def decrypt(key: bytes, rec: bytes, last_counter: int | None) -> tuple[bytes, int]:
    """Overi a desifruje cely zaznam (poradi jako Decrypt: delka, format, tag, citac).

    last_counter je posledni prijaty citac (None, pokud zadny nebyl). Vraci (plaintext, citac).
    """
    if len(rec) < RECORD_OVERHEAD:
        raise RecordError("fmt")

    header = rec[:HEADER_LEN]
    if parse_header(header) != len(rec):
        raise RecordError("fmt")

    nonce = rec[HEADER_LEN:HEADER_LEN + NONCE_LEN]
    data = rec[HEADER_LEN + NONCE_LEN:-TAG_LEN]
    received_tag = rec[-TAG_LEN:]

    # porovnani tagu v konstantnim case, dokud neni overeno, nic se nedesifruje
    expected_tag = _compute_tag(key, AAD, header, nonce, data).to_bytes(TAG_LEN, "little")
    if not hmac.compare_digest(expected_tag, received_tag):
        raise RecordError("auth")

    counter = int.from_bytes(nonce[PREFIX_LEN:], "little")
    if last_counter is not None and counter <= last_counter:
        raise RecordError("replay")

    return _apply_keystream(_make_seed(key, nonce), data), counter


def _new_prefix() -> bytes:
    """Nahodny 8B prefix nonce pro tuto beh skriptu; nulovy se odmita."""
    while True:
        prefix = os.urandom(PREFIX_LEN)
        if any(prefix):
            return prefix


def _printable(data: bytes) -> str:
    """Text pro vypis: ASCII tisknutelne znaky, ostatni jako tecka."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def _split_console(data: bytes) -> list[bytes]:
    """Rozdeli plaintext konzole na zpravy podle '\\0' a '\\n'; prazdne kusy se vynechaji."""
    return [piece for piece in re.split(rb"[\0\n]", data) if piece]


class Peer:
    """Stav PC strany: vlastni prefix a citac, posledni prijaty citac desky, posledni PONG a faze handshaku."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._prefix = _new_prefix()
        self._counter = 0
        self._last_board_counter: int | None = None
        self._board_prefix: bytes | None = None    # prefix desky; pred handshakem se meni s novym otevrenim
        self._pong_record: bytes | None = None
        self._handshake_done = False    # true od prvniho PING desky
        self._console_mode = False      # true po zaznamu "UART demo done"
        self._last_hello = 0.0
        self._last_activity = time.monotonic()
        self._last_hint = time.monotonic()

    def run(self) -> None:
        """Posle HELLO a pak cte zaznamy od desky. Pred handshakem se smeti zahazuje, po nem chyba proudu konci."""
        self._send_hello()
        while True:
            try:
                raw = self._read_record()
            except RecordError:
                if self._handshake_done:
                    raise
                self._flush_junk("bad header")
                continue

            accepted = self._handle_board_record(raw)
            if not accepted and not self._handshake_done:
                self._flush_junk("record rejected")

    def _send(self, text: bytes, key: bytes = DEMO_KEY) -> bytes:
        """Zasifruje text a posle ho jako jeden zaznam; vrati surove bajty. Kazdy zaznam dostane dalsi citac."""
        rec = encrypt(key, self._prefix, self._counter, text)
        self._counter += 1

        os.write(self._fd, rec)
        _say(f"pc: {_printable(text)}")
        return rec

    def _send_hello(self) -> None:
        """Posle HELLO a zapamatuje si cas, aby se dal opakovat."""
        self._send(HELLO_TEXT)
        self._last_hello = time.monotonic()

    def _run_timers(self) -> None:
        """Opakovani HELLO pred handshakem a napoveda pri tichu na lince."""
        now = time.monotonic()
        line_silent = now - self._last_activity >= HELLO_RESEND_SECONDS
        hello_is_old = now - self._last_hello >= HELLO_RESEND_SECONDS
        if not self._handshake_done and line_silent and hello_is_old:
            self._send_hello()

        silent_seconds = now - self._last_activity
        if silent_seconds >= SILENCE_HINT_SECONDS and now - self._last_hint >= SILENCE_HINT_SECONDS:
            self._last_hint = now
            _say(f"no data for {int(silent_seconds)} s: reset or flash the board, check the port")

    def _read_bytes(self, count: int) -> bytes:
        """Precte presne count bajtu; mezitim bezi casovace. Konec proudu = EOFError."""
        data = bytearray()
        while len(data) < count:
            self._run_timers()
            ready, _, _ = select.select([self._fd], [], [], POLL_SECONDS)
            if not ready:
                continue

            chunk = os.read(self._fd, count - len(data))
            if not chunk:
                raise EOFError("port closed")

            self._last_activity = time.monotonic()
            data += chunk

        return bytes(data)

    def _read_record(self) -> bytes:
        """Precte zaznam od desky: 4 B hlavicka, pak zbytek podle delky (proud, bez resynchronizace)."""
        header = self._read_bytes(HEADER_LEN)
        rest = self._read_bytes(parse_header(header) - HEADER_LEN)
        return header + rest

    def _flush_junk(self, reason: str) -> None:
        """V handshakeu zahodi vsechny bajty na lince (tcflush); HELLO se pak opakuje samo."""
        termios.tcflush(self._fd, termios.TCIFLUSH)
        _say(f"junk before handshake, flushing input ({reason})")

    def _handle_board_record(self, raw: bytes) -> bool:
        """Overi zaznam od desky a vypise ho; pak reaguje na protokol. Vraci True, kdyz byl zaznam prijat."""
        _say(f"raw {raw.hex()}")

        prefix = raw[HEADER_LEN:HEADER_LEN + PREFIX_LEN]
        if prefix == self._prefix:
            _say("rejected: reflected record with our own nonce prefix")
            return False

        # po handshaku je prefix desky zamceny; zaznam s cizim prefixem je replay
        new_board_prefix = prefix != self._board_prefix
        if self._handshake_done and new_board_prefix:
            _say("rejected: replay")
            return False

        # pred handshakem novy prefix znamena nove otevreni UARTu na desce: citac se bere od nuly
        last_counter = None if new_board_prefix else self._last_board_counter
        try:
            plain, counter = decrypt(DEMO_KEY, raw, last_counter)
        except RecordError as error:
            _say(f"rejected: {error.reason}")
            return False

        # prefix a citac se meni az po overeni tagu; odmitnuty zaznam nemeni stav
        self._board_prefix = prefix
        self._last_board_counter = counter
        if plain == DONE_TEXT:
            self._console_mode = True
        if plain.startswith(PING_PREFIX):
            self._handshake_done = True
        self._print_board_text(plain)
        self._react(plain, raw)
        return True

    def _print_board_text(self, plain: bytes) -> None:
        """Vypise plaintext desky; po zprave o konci demo se konzole rozdeli na jednotlive zpravy."""
        pieces = _split_console(plain) if self._console_mode else [plain]
        for piece in pieces:
            _say(f"board: {_printable(piece)}")

    def _react(self, text: bytes, raw: bytes) -> None:
        """Protokol PC strany: READY -> HELLO (jen pred handshakem), PING -> PONG, T2 -> zaznam se spatnym klicem, T3 -> stary PONG, T4 -> odraz."""
        if text == READY_TEXT:
            if not self._handshake_done:
                self._send_hello()
        elif text.startswith(PING_PREFIX):
            self._pong_record = self._send(PONG_PREFIX + text[len(PING_PREFIX):])
        elif text == b"T2":
            self._send(b"forged by wrong key", key=WRONG_KEY)
        elif text == b"T3":
            if self._pong_record is not None:
                os.write(self._fd, self._pong_record)
                _say("pc: replay of last PONG")
        elif text == b"T4":
            os.write(self._fd, raw)
            _say("pc: reflecting the board record")


def _configure_port(fd: int, baud: int) -> None:
    """Prepne port do raw rezimu (8 bitu, bez parity) s danou rychlosti; VMIN 1, VTIME 0."""
    # tty.setraw uz nastavi CS8 a vypne PARENB, takze se doplnuji jen zbyvajici priznaky
    tty.setraw(fd)

    attrs = termios.tcgetattr(fd)
    attrs[_ISPEED] = BAUD_CONSTANTS[baud]
    attrs[_OSPEED] = BAUD_CONSTANTS[baud]
    attrs[_CFLAG] = (attrs[_CFLAG] & ~termios.CSTOPB) | termios.CLOCAL | termios.CREAD

    termios.tcsetattr(fd, termios.TCSANOW, attrs)


def _run_peer(port: str, baud: int) -> int:
    """Otevre port, nastavi ho a bezi, dokud ho uzivatel neukonci. Puvodni nastaveni portu se vzdy obnovi."""
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
    try:
        saved = termios.tcgetattr(fd)
        try:
            _configure_port(fd, baud)
            # bajty, ktere prisly pred startem skriptu (boot desky, flasher), se zahodi
            termios.tcflush(fd, termios.TCIFLUSH)
            Peer(fd).run()
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, saved)
    except KeyboardInterrupt:
        _say("stopped")
    except RecordError as error:
        # po handshaku bez resynchronizace nejde najit zacatek dalsiho zaznamu; restart desky i skriptu
        _say(f"stream lost ({error.reason}): restart the board and this script")
        return 1
    except EOFError as error:
        _say(f"error: {error}")
        return 1
    finally:
        os.close(fd)

    return 0


def _expect_error(reason: str, func: Callable[..., Any], *args: Any) -> bool:
    """True, kdyz func(*args) skonci RecordError s danym duvodem."""
    try:
        func(*args)
    except RecordError as error:
        return error.reason == reason
    return False


def _self_test() -> int:
    """Overeni bez portu: vlastni kontrola sifry a rozdeleni konzole, zadny vystup klice."""
    failures: list[str] = []

    def check(name: str, condition: bool) -> None:
        _say(("ok   " if condition else "FAIL ") + name)
        if not condition:
            failures.append(name)

    prefix = _new_prefix()
    plain = b"PONG 1"
    rec = encrypt(DEMO_KEY, prefix, 0, plain)

    # zaklad: zaznam se otevre stejnym klicem a vrati puvodni text a citac
    plain_back, counter = decrypt(DEMO_KEY, rec, None)
    check("round trip: same key returns the plaintext", plain_back == plain and counter == 0)

    # hlavicka: delka z ni souhlasi s celym zaznamem
    check("header gives the record length", parse_header(rec[:HEADER_LEN]) == len(rec))

    # spatny klic: autentizace selze a nic se nedesifruje
    check("wrong key fails auth", _expect_error("auth", decrypt, WRONG_KEY, rec, None))

    # replay: stejny zaznam druhy raz (citac uz je prijaty) se odmitne
    check("replay of an accepted counter fails", _expect_error("replay", decrypt, DEMO_KEY, rec, counter))

    # rostouci citac se prijme
    newer = encrypt(DEMO_KEY, prefix, 1, b"next")
    check("growing counter is accepted", decrypt(DEMO_KEY, newer, counter)[1] == 1)

    # poskozeny zaznam: zmena jednoho bajtu dat musi selhat na tagu
    damaged = bytearray(rec)
    damaged[HEADER_LEN + NONCE_LEN] ^= 0x01
    check("changed data byte fails auth", _expect_error("auth", decrypt, DEMO_KEY, bytes(damaged), None))

    # konzole: oddelovace '\0' i '\n' davaji samostatne zpravy, prazdne kusy se vynechaji
    check("console split on NUL and LF", _split_console(b"ab\0\0cd\nef\n") == [b"ab", b"cd", b"ef"])

    _say("self-test passed" if not failures else f"self-test FAILED: {len(failures)} check(s)")
    return 0 if not failures else 1


def main(argv: list[str] | None = None) -> int:
    """Vstupni bod: parsuje argumenty a spusti self-test nebo PC stranu."""
    parser = argparse.ArgumentParser(description="PC strana demo sifrovaneho UARTu (XOR test suite, NENI bezpecna).")
    parser.add_argument("port", nargs="?", help="seriovy port, napr. /dev/ttyUSB0")
    parser.add_argument("--baud", type=int, default=115200, choices=sorted(BAUD_CONSTANTS), help="rychlost (vychozi 115200)")
    parser.add_argument("--self-test", action="store_true", help="overeni sifry bez portu")
    args = parser.parse_args(argv)

    if args.self_test:
        return _self_test()

    if not args.port:
        parser.error("port is required (or use --self-test)")

    return _run_peer(args.port, args.baud)


if __name__ == "__main__":
    sys.exit(main())
