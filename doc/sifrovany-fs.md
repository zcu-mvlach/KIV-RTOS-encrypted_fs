# Šifrovaný filesystém v KIV-RTOS

Téma 2: šifrovací vrstva nad vstupem a výstupem souborů, včetně periferií. Řešení běží na Raspberry Pi Zero (BCM2835) s deskou KIV-DPP-02 a v emulátoru ZeroMate.

## 1. Shrnutí a popis problému

Úlohy si v KIV-RTOS posílají data přes broadcast kanály, roury a UART. Data jdou v otevřené podobě: kdokoli otevře stejný kanál, přečte je, a kdokoli do něj může zapsat.

Cíl:

- úloha při `open` řekne „šifrovaně, tímto klíčem“;
- jádro pak zápisy samo šifruje a čtení dešifruje, úloha vidí jen čistý text;
- úloha bez klíče vidí jen šifrový text (ciphertext);
- úloha se špatným klíčem dostane chybu `Auth_Failed`.

Řešení má tři části:

1. **Zapojení do systému**: rozšířený `open` o možnost šifrování (userspace + kernel úroveň), dekorátor souboru (`CEncrypted_File`) s podporou šifrování (pro maximalizaci kompatibility předchozí code base) a podpora pro broadcast, rouru a UART.
2. **Šifrování**: formát záznamu, rozhraní šifry, XOR (jen testovací) a ChaCha20-Poly1305. Popis je v kapitole 3.
3. **Opravy jádra:** chyby původního KIV-RTOS, bez kterých řešení nefungovalo. Mění chování i pro stávající úlohy.

Klíče jsou natvrdo v kódu (zadání nevyžaduje správu klíčů). KIV-RTOS nemá disk, proto se šifrují jen kanály.

## 2. Zapojení do systému

### 2.1 Rozšířený `open`

Šifrování se zapíná třetím, nepovinným parametrem stávajícího `open`:

```cpp
constexpr uint8_t Demo_Key[Encryption_Max_Key_Len] = { /* 32 B klíče */ };

TEncryption_Params params = {
    NEncryption_Mode::Encrypted,
    NCipher_Suite::Xor,
    Demo_Key,
    sizeof(Demo_Key),
};

uint32_t f = open("SYS:bcast/a2b#64", NFile_Open_Mode::Write_Only, &params);
```

- Bez třetího parametru (`nullptr`) nebo s `mode == None` jde o běžné otevření, takže stávající úlohy se nemění.
- Jádro parametry i klíč nejdřív zkopíruje do své paměti a ověří:
  - každý ukazatel musí ležet v paměti úlohy (`mem::Is_User_Range`) (více viz [kapitola 4](#4-opravy-jádra-mimo-šifrování));
  - délka klíče musí být 1-32 B;
  - šifra musí být registrovaná a délka klíče musí odpovídat šifře.
- Kopie klíče se v jádře po otevření vždy vynuluje, i při chybě.
- Číslo za `#` je velikost **čistého textu**. Režii záznamu (XOR 20 B, ChaCha 32 B) přičte jádro samo: `#64` vytvoří kanál o 84 B.
- Chybu čtení nebo zápisu (`Auth_Failed`, `Replay`, `Bad_Format`, `Too_Long`, …) úloha zjistí přes `ioctl(f, NIOCtl_Operation::Get_Last_Error, &code)`. `read` při chybě vrátí 0 a nevydá žádný čistý text.

### 2.2 Dekorátor `CEncrypted_File`

```text
běžné otevření:     opened_files[h] → původní IFile (kanál, roura, UART)
šifrované otevření: opened_files[h] → CEncrypted_File → původní IFile
```

`CFilesystem::Open` otevře původní soubor a obalí ho dekorátorem. Tabulka handlů ani `read`/`write` se nemění. Dekorátor implementuje rozhraní `IFile` (to zajišťuje kompatibilitu s předchozí verzí implementace souborového systému)

Dekorátor nezná konkrétní třídy, vše zjistí přes nové metody `IFile`:

| Metoda | K čemu slouží | Broadcast | Roura | UART |
|---|---|---|---|---|
| `Get_Capacity()` | Největší záznam, který se vejde; 0 = nešifrovat (zařízení se odmítnou) | velikost kanálu | velikost roury | RX buffer (`CUART_BUF_SIZE`) |
| <code>Preserves_Message&nbsp;<br> _Boundaries()` | Vrátí jedno čtení celou zprávu? | ano | ne (proud) | ne (proud) |
| `Get_Raw()` | Původní objekt pod dekorátorem (pro `wait`) | | | |
| `Is_Owned_By_Handle()` | Smaže se objekt při zavření? | ne (sdílený - kernel pool) | ne (sdílený - kernel pool) | ano |
| `Discard_Unread()` | Zahodí nepřečtená data | | ano | |

- **AAD (vazba na kanál):** každý záznam je podepsaný i jménem kanálu, tedy cestou bez `#N`. Záznam zkopírovaný do jiného kanálu proto neprojde (`Auth_Failed`), i když je klíč stejný.
- **Nonce:** každé otevření dostane náhodný 8B prefix z TRNG, ke kterému se přidává 4B čítač. Nulový prefix nebo dvě stejná slova z TRNG se odmítnou.
- **`wait`:** když dekorátor drží dešifrovaný text, který úloha ještě nepřečetla, hlásí „připraveno“ hned. Jinak se zeptá původního souboru.

### 2.3 Broadcast

Kanál drží vždy jen poslední zprávu a každý čtenář ji dostane celou. Jedna zpráva je proto jeden záznam a čte se jedním `read`.

Co bylo potřeba přidat:

- `Get_Capacity()` a `Preserves_Message_Boundaries() = true`.
- Úloha bez klíče (C) může číst stejný kanál souběžně. Broadcast to umožňuje, roura ne.

### 2.4 Roura

Roura je proud bajtů. Jeden `read` může vrátit jen část záznamu, nebo konec jednoho a začátek dalšího.

Co bylo potřeba přidat:

- **Skládání záznamu:** dekorátor přečte 4B hlavičku, zjistí z ní délku záznamu, ověří rozsah a dočte zbytek.
- **Celý zápis:** záznam se zapíše najednou. Roura nejdřív rezervuje místo pro všechny bajty, takže se záznamy dvou zápisů nepromíchají.
- **Špatný tag, replay:** záznam se přečte celý a zahodí. Proud zůstane zarovnaný a další záznam projde.
- **Špatná hlavička** (cizí bajt v rouře): hranice záznamů se ztratila.
  - `read` vrátí 0 s `Bad_Format` a roura zahodí všechna nepřečtená data (`CPipe::Discard_Unread`). Zablokovaný zapisovatel se probudí a další celý záznam projde. Záznamy, které čekaly za špatnou hlavičkou, se ztratí.
- **Omezení:** jeden čtenář a jeden šifrovaný zapisovatel na rouru. Čtenář bez klíče by bral záznamy skutečnému čtenáři.

### 2.5 UART

UART je také proud. Navíc je to jediný obousměrný handle a druhou stranou je PC (skript `misc/uart_peer/uart_peer.py`).

Co bylo potřeba přidat:

- `CUART_File::Get_Capacity()` vrací velikost RX bufferu; záznamy se skládají stejně jako u roury.
- **Odraz:** obě strany mají stejný klíč i AAD (`DEV:uart/0`). Kdyby PC poslalo desce zpět její vlastní záznam, prošel by. Dekorátor proto odmítne záznam s vlastním prefixem nonce jako `Replay`.
- **Sada úloh `uart` nespouští logger,** protože UART smí mít otevřený jen jedna úloha.
- **Handshake:** deska po každém otevření pošle `READY` a PC odpoví `HELLO`. PC posílá `HELLO` i po 2 s ticha, takže nezáleží na tom, kdo startuje dřív.
- **Špatná hlavička:** UART nemá `Discard_Unread`, takže deska UART zavře a znovu otevře. Otevření vyprázdní příjem.
- **Opravy UART pro skutečný hardware** (v ZeroMate fungovalo i bez nich):

| Problém | Co se dělo | Oprava |
|---|---|---|
| Příznak přerušení mini UARTu se na HW nenastaví (errata; jádro navíc povoluje IRQ 57 místo 29) | Deska nepřijala nic, PC donekonečna posílalo `HELLO` | RX se čte při každém přerušení bez kontroly `MU_IIR`, dokud `MU_LSR` hlásí data |
| Obsluha časovače může přepnout úlohu dřív, než se obslouží UART | RX FIFO (8 B, asi 0,7 ms při 115200 Bd) přeteklo, deska občas neodpověděla | V obsluze IRQ se UART čte před časovačem |
| `Close` vypnul UART, i když TX FIFO ještě vysílalo | Konec záznamu se usekl, PC dostalo poškozený záznam | `Close` počká (omezeně), až je vysílač prázdný |
| Po změně rychlosti (9600 → 115200) a před přepnutím pinů zůstalo v RX smetí | První záznam měl špatnou hlavičku a deska se zacyklila | `Open` vyprázdní FIFO; po každé změně rychlosti se vyprázdní RX FIFO i buffer |
| Původní kód nastavoval jen bit 0 `LCR`; podle errat potřebuje 8bitový režim bity 1:0 = 3 | Fungovalo jen proto, že bit 1 nechal nastavený bootloader | `LCR` = 3 pro 8 bitů |
| Úlohy sos, oled, counter a tilt volají ovladače I2C/GPIO v SWI s vypnutými přerušeními | Během jejich čekání se UART nečetl a bajty se ztrácely (`wait auth`, `wait fmt`) | Sada úloh `uart` spouští jen `init` a `uart_task` |

### 2.6 TRNG a nonce

- Prefix nonce se bere z hardwarového generátoru (TRNG). Ten se musí po zapnutí nejdřív zahřát: první čísla jsou méně náhodná a shodný prefix by znamenal opakování nonce.
- Zahřátí se dřív spouštělo při prvním šifrovaném `open`. To běží v SWI s vypnutými přerušeními, takže deska na HW zamrzla.
- Kvůli tomu ho nyní spouští `CEncrypted_File::Prepare_Nonce_Source()` při bootu (`sources/kernel/src/main.cpp`), před plánovačem, kdy ještě nic jiného neběží. Generátor zůstane zapnutý.
- Když zahřátí vyprší limit, generátor běží dál (`mWarming`) a další otevření zahřátí dokončí, místo aby začínalo od nuly.

## 3. Šifrování

*(Doplní Bc. Patejtl: formát záznamu, rozhraní `IRecord_Cipher`, XOR a ChaCha20-Poly1305, pořadí kontrol při dešifrování, testy šifer.)*

## 4. Opravy jádra mimo šifrování

Chyby původního KIV-RTOS, které šifrovaná vrstva odhalila nebo potřebovala opravit. Mění vnitřní chování i pro stávající úlohy; jejich rozhraní zůstává stejné.

### 4.1 Soubory a handly

| Kde | Před opravou | Příklad | Po opravě |
|---|---|---|---|
| `CFilesystem::Open` | Neexistující část cesty → dereference nulového ukazatele | `open("SYS:neni/x")` četl z adresy 0 | Vrátí neplatný handle; segment delší než 15 znaků se odmítne |
| SWI pro soubory | Kontrola `handle > 16` místo `>= 16` | `read(16, …)` sáhl za konec tabulky handlů | Handle 16 se odmítne ve všech SWI |
| `open` při plné tabulce | Soubor se otevřel, nevešel se do tabulky a pak se `delete`, i když byl ze sdíleného poolu (roura, broadcast) | 17. otevření roury zničilo haldu | Volný slot se hledá **před** otevřením, takže neúspěšné otevření nic neuklízí |
| `close` a ukončení úlohy | Jen `Close()`, objekty UARTu se nikdy nemazaly | Každé otevření UARTu nechalo v paměti objekt | Jedno pravidlo `Release_Opened_File`: smažou se jen objekty patřící handlu (UART, dekorátor), sdílené ne |
| UART objekt | Po smazání v ovladači zůstal ukazatel na čekající soubor | Přerušení by notifikovalo uvolněnou paměť | `Close` se nejdřív od ovladače odpojí |
| Kopírování cesty v `open` | Jádro četlo cestu přímo z paměti úlohy | Špatný ukazatel = čtení odkudkoli | Cesta se pro každé `open` zkopíruje a ověří (`Is_User_Range`, ukončovací nula v bufferu) |

### 4.2 Čekání (`wait`, `wait_all`)

| Kde | Před opravou | Příklad | Po opravě |
|---|---|---|---|
| `Notify_Process` | Porovnával adresu handlu s objektem, který notifikoval | U šifrovaného handlu se adresy liší (dekorátor ≠ kanál), takže `wait_all` nepoznal, který handle je připraven | Porovnává `Get_Raw()` a jen handly z aktuální `wait_all` sady |
| <code>CBroadcast_Channel::&nbsp;<br> Wait</code> | Po probuzení nezamkl mutex znovu; když zpráva už byla, vrátil se se zamčeným mutexem | Další zápis do kanálu se zablokoval navždy | Mutex se po každém probuzení zamkne a před návratem odemkne |
| <code>CBroadcast_Channel::&nbsp;<br> Try_Wait_All_Reserve</code> | Bez zámku | Souběh se zápisem | Pod zámkem |

### 4.3 Broadcast a roura

| Kde | Před opravou | Příklad | Po opravě |
|---|---|---|---|
| `CBroadcast_Channel::Reset` | Při prvním vytvoření nenastavil `mSize` (zůstalo 0) | Zápis do nového kanálu se ořízl na 0 B | `mSize` odpovídá bufferu vždy |
| `CPipe::Reset` | Kurzory čtení a zápisu zůstaly po minulém použití | Znovu použitá roura začala uprostřed bufferu | Kurzory se vynulují |
| `CPipe::Read(0)`, `Write(0)` | Čekaly na data nebo místo | `read(f, buf, 0)` zablokoval úlohu | Vrátí 0 hned; stejně u nealokované roury |
| `CPipe::Write` větší než roura | Čekal na místo, které nikdy nebude | Zápis 17 B do 16B roury visel navždy | Vrátí 0 hned |

### 4.4 Paměť a TRNG

| Kde | Před opravou | Příklad | Po opravě |
|---|---|---|---|
| Halda (`Alloc`) | Velikosti se nezaokrouhlovaly | 13B kopie AAD posunula další objekty na lichou adresu; ARM1176 pak při `LDM`/`STRD` spadl (ZeroMate to nemodeluje) | Velikost se zaokrouhlí na násobek 8 |
| Halda (`Free`) | Při slučování posledního bloku zapsal přes nulový ukazatel | Zápis na adresu 0 | Ošetřeno |
| TRNG neotevřený | `Get_Random_Number` vracel konstantu 4 | Prefix nonce by byl vždy stejný | Šifrovací vrstva používá `Get_Checked_Random_Number`: čeká na připravené slovo s limitem a odmítne dvě stejná slova po sobě |
| TRNG `Open` | Každé otevření generátor restartovalo a čekalo na zahřátí | Šifrované otevření na desce vypršelo | Zahřívá se jen první otevření, další jen počítají; viz 2.6 |

### 4.5 Logger a ostatní úlohy

| Kde | Před opravou | Po opravě |
|---|---|---|
| Logger: parametry UARTu | `blocking_state` neinicializovaný, takže režim byl náhodný | Nastaven na `Blocking` |
| Logger: výpis | Kusy z roury se vypisovaly, jak přišly; zprávy se slévaly | Jedna zpráva = jeden řádek `[ <tick>]: <zpráva>`; konec zprávy je `\n` nebo `\0` |
| tilt | `"Tilt UP"` bez ukončovací nuly | Nula je součástí zprávy |

## 5. Testy a spuštění

### 5.1 Sestavení

Potřeba: CMake, Make, `arm-none-eabi` GCC, `xxd`; pro UART také Python 3.

```bash
cd sources
./build.sh KIV-DPP-02
# původní KIV-RTOS bez demo úloh (logger, sos, oled, counter, tilt)
./build-encrypted.sh KIV-DPP-02 bcast
# demo šifrovaného broadcastu
./build-encrypted.sh KIV-DPP-02 pipe
# demo rour (čistý text i šifrované)
./build-encrypted.sh KIV-DPP-02 uart
# šifrovaný UART s PC skriptem
```

Výsledek je v `sources/build/`: `kernel.elf` pro ZeroMate a `kernel.srec` pro desku.

### 5.2 Spuštění

- **ZeroMate:** načíst `sources/build/kernel.elf`. Výstup loggeru je na UART terminálu emulátoru.
- **Deska:** nahrát přes UART flasher z upstream KIV-RTOS (`misc/flasher`) a číst sériovou linku (115200 Bd, 8N1).

```bash
PORT=/dev/ttyUSB0
FLASHER=<cesta>/KIV-RTOS/misc/flasher/uart_flasher
# zde nastavit spravne hodnoty pro PORT linux cestu a FLASHER cestu ke flasheru

sudo "$FLASHER" sources/build/kernel.srec "$PORT"
sudo stty -F "$PORT" 115200 raw -echo && sudo cat "$PORT"
# nahraje image na desku a vypisuje log (sady bcast a pipe, běžné sestavení)

sudo "$FLASHER" sources/build/kernel.srec "$PORT" && sudo python3 misc/uart_peer/uart_peer.py "$PORT"
# sada uart: místo cat běží PC strana
python3 misc/uart_peer/uart_peer.py --self-test
# kontrola formátu záznamu a XOR v PC skriptu bez desky
```

### 5.3 Sada úloh `bcast`

Úlohy A, B (klíč K), C (bez klíče) a D (špatný klíč); každý test má 4 kola.

| Test | Co se děje | Očekávaný log |
|---|---|---|
| 1 | A a B si posílají tick přes `a2b` a `b2a` | `A send X`, `B recv X`, `B send Y`, `A recv Y` |
| 2 | A zapíše záznam do `rec`; B ho přečte s klíčem, C bez klíče, D se špatným klíčem | `B recv X`, `C raw <délka> <hex>`, `D fail auth` |
| 3 | C zkopíruje záznam z `rec` do `fwd`, B ho čte s klíčem K | `C copy <délka>`, `B fwd fail auth` (AAD jiného kanálu) |

Konec: `----- Broadcast demo done -----`. Pořadí drží tokeny `b_ok`, `c_ok`, `d_ok`, `f_ok`.

### 5.4 Sada úloh `pipe`

| Test | Co se děje | Očekávaný log |
|---|---|---|
| 0 | Roura bez šifry: ping-pong, čtení 0 B, příliš velký zápis, `HELLOPIPE` po 3 B | `A read 0 -> 0`, `A big write -> 0`, `B recv HEL`, `LOP`, `IPE` |
| 1 | A ↔ B šifrovaně, 4 kola | `A send X`, `B recv X`, … |
| 2 | C čte `p_c` bez klíče, D čte `p_d` se špatným klíčem | `C raw <délka> <hex>`, `D fail auth` |
| 3 | C zkopíruje záznam do `p_fwd`, B ho čte | `C copy <délka>`, `B fwd fail auth` |
| 4 | A zapíše do `p_j` bez šifry 1 bajt (0xEE), pak záznam 1; po tokenu záznam 2 | `B junk fail fmt`, pak `B junk recv <tick záznamu 2>` |

Konec: `----- Pipe demo done -----`. Test 4 ukazuje, že se roura po špatné hlavičce obnoví sama.

### 5.5 Sada úloh `uart`

Deska a PC (`uart_peer.py`), stejný klíč na obou stranách:

| Krok | Deska | PC | Výsledek na desce |
|---|---|---|---|
| handshake | `READY` | `HELLO` | |
| test 1 (4 kola) | `PING n` | `PONG n` | `ok n` |
| test 2 (2 kola) | `T2` | záznam se špatným klíčem | `fail auth` |
| test 3 | `T3` | znovu poslední `PONG` | `fail replay` |
| test 4 | `T4` | vrátí desce její vlastní záznam | `fail replay (own)` |
| konec | `UART demo done` | | |

PC u každého záznamu vypíše `raw <hex>` (šifrový text) a pak `board: <text>`.

### 5.6 Výsledky

- Deska KIV-DPP-02: sady `bcast` (testy 1-3), `pipe` (testy 0-4) a `uart` (celé demo, opakovaně) prošly.
- ZeroMate: sady `bcast` (testy 1-3) a `pipe` (testy 0-3) prošly. Test 4 je zatím ověřený jen na desce. Sada `uart` je určená pro desku.

## 6. Omezení

- XOR je jen testovací šifra a **není bezpečná**.
- Klíče jsou natvrdo v kódu; neexistuje výměna klíčů.
- Jeden šifrovaný zapisovatel na kanál: šifra drží jeden čítač pro replay.
- Roura: jeden čtenář. Po špatné hlavičce se ztratí záznamy čekající za ní.
  - Vzácný případ: když cizí bajty náhodou tvoří platnou hlavičku, čtenář čeká na zbytek takového záznamu. Pokud mezitím nic nepřijde, čeká navždy. Ale prakticky téměř nemožné.
- UART nemá resynchronizaci. Po handshaku rozbitý proud ukončí PC skript a obě strany je nutné restartovat.
- V sadě `uart` neběží logger a ostatní úlohy (viz 2.5).
- Kvalita náhodnosti TRNG na HW ani doba zahřátí nejsou změřené.
- Ochrana proti replay platí jen po dobu otevření handlu; po znovuotevření historie zmizí.

## 7. Závěr

*(Doplní tým.)*

## 8. Deklarace použití AI

- **Nástroj:** Claude - Web chat UI.
- **Použití:** pomoc s pochopením zdrojových kódů KIV-RTOS, pomoc s debuggingem implementace zapojení šifrované vrstvy a debuggingem oprav jádra, brainstorming, návrhy na zjednodušení částí kódu, pomoc při čtení manuálů a errata. Architektonický návrh byl vymyslen oběma autory, AI sloužilo pouze jako porada pro ověření správnosti návrhu. 

