# Šifrovaný filesystém v KIV-RTOS

**Téma 2:** šifrovací vrstva nad vstupem a výstupem souborů, včetně periferií. Řešení běží na Raspberry Pi Zero (BCM2835) s deskou KIV-DPP-02 a v emulátoru ZeroMate.

## Obsah

1. [Shrnutí a popis problému](#shrnuti)
2. [Zapojení do systému](#zapojeni)
   - [2.1 Rozšířený `open`](#open)
   - [2.2 Dekorátor `CEncrypted_File`](#dekorator)
   - [2.3 Kde a jak se šifruje](#tok)
   - [2.4 Broadcast](#broadcast)
   - [2.5 Roura](#roura)
   - [2.6 UART](#uart)
   - [2.7 TRNG a nonce](#trng)
   - [2.8 Průchod voláním](#pruchod)
3. [Šifrování](#sifrovani)
   - [3.1 Vrstvy](#vrstvy)
   - [3.2 Formát záznamu](#zaznam)
   - [3.3 Kontext šifry](#kontext)
   - [3.4 Pořadí kontrol při dešifrování](#poradi)
   - [3.5 Ochrana proti opakování (replay)](#replay)
4. [Opravy jádra mimo šifrování](#opravy)
5. [Testy a spuštění](#testy)
6. [Omezení](#omezeni)
7. [Závěr](#zaver)
8. [Deklarace použití AI](#ai)
9. [Přehled souborů](#soubory)

<a id="shrnuti"></a>

## 1. Shrnutí a popis problému

Tasky si v KIV-RTOS posílají data přes broadcast kanály, roury a UART. Data jdou v otevřené podobě: kdokoli otevře stejný kanál, přečte je, a kdokoli do něj může zapsat.

Cíl:

- task při `open` řekne „šifrovaně, tímto klíčem“;
- jádro pak zápisy samo šifruje a čtení dešifruje, task vidí jen čistý text;
- task bez klíče vidí jen šifrový text (ciphertext);
- task se špatným klíčem dostane chybu `Auth_Failed`.

Řešení má tři části:

1. **Zapojení do systému**: rozšířený `open` o možnost šifrování (userspace + kernel úroveň), dekorátor souboru (`CEncrypted_File`) s podporou šifrování (aby zůstal kompatibilní se stávajícím kódem) a podpora pro broadcast, rouru a UART.
2. **Šifrování**: formát záznamu, rozhraní šifry, XOR (jen testovací) a ChaCha20-Poly1305. Popis je v [kapitole 3](#sifrovani).
3. **Opravy jádra:** chyby původního KIV-RTOS, bez kterých řešení nefungovalo. Mění chování i pro stávající tasky.

Seznam všech nových a změněných souborů s významem je v [kapitole 9](#soubory).

Klíče jsou natvrdo zapsány v jednotlivých tascích (zadání nevyžaduje správu klíčů). KIV-RTOS nemá disk, proto se šifrují jen kanály.

<a id="zapojeni"></a>

## 2. Zapojení do systému

<a id="open"></a>

### 2.1 Rozšířený `open`

Šifrování se zapíná třetím, nepovinným parametrem stávajícího `open`:

```cpp
constexpr uint8_t Demo_Key[Encryption_Max_Key_Len] = { /* 32 B klíče */ };

TEncryption_Params params = {
    NEncryption_Mode::Encrypted,
    NCipher_Suite::ChaCha20_Poly1305,
    Demo_Key,
    sizeof(Demo_Key),
};

uint32_t f = open("SYS:bcast/a2b#64", NFile_Open_Mode::Write_Only, &params);
```

- Bez třetího parametru (`nullptr`) nebo s `mode == None` jde o běžné otevření, takže stávající tasky se nemění.
- Jádro parametry i klíč nejdřív zkopíruje do své paměti a ověří:
  - každý ukazatel musí ležet v paměti tasku (`mem::Is_User_Range`) (více viz [kapitola 4](#opravy-soubory));
  - délka klíče musí být 1-32 B;
  - šifra musí být registrovaná a délka klíče musí přesně odpovídat šifře (ChaCha20-Poly1305 i XOR: 32 B).
- Kopie klíče se v jádře po otevření vždy vynuluje, i při chybě.
- Číslo za `#` je velikost **čistého textu**. Režii záznamu (XOR 20 B, ChaCha 32 B) přičte jádro samo: `#64` vytvoří kanál o 96 B (ChaCha), resp. 84 B (XOR).
- Chybu čtení nebo zápisu (`Auth_Failed`, `Replay`, `Bad_Format`, `Too_Long`, …) task zjistí přes `ioctl(f, NIOCtl_Operation::Get_Last_Error, &code)`. `read` při chybě vrátí 0 a nevydá žádný čistý text.

<div style="page-break-after: always;"></div>

<a id="dekorator"></a>

### 2.2 Dekorátor `CEncrypted_File`

```mermaid
flowchart LR
    subgraph bezne["Běžné otevření"]
        direction LR
        H1["opened_files[h]"] --> F1["původní IFile<br/>(kanál, roura, UART)"]
    end
    subgraph sifrovane["Šifrované otevření"]
        direction LR
        H2["opened_files[h]"] --> D["CEncrypted_File<br/>(dekorátor)"] --> F2["původní IFile<br/>(kanál, roura, UART)"]
    end
```

`CFilesystem::Open` otevře původní soubor a obalí ho dekorátorem. Tabulka handlů ani `read`/`write` se nemění. Dekorátor implementuje rozhraní `IFile` (to zajišťuje kompatibilitu s předchozí verzí implementace souborového systému).

Dekorátor nezná konkrétní třídy, vše zjistí přes nové metody `IFile`:

| Metoda | K čemu slouží | Broadcast | Roura | UART |
|---|---|---|---|---|
| `Get_Capacity()` | Největší záznam, který se vejde; 0 = nešifrovat (zařízení se odmítnou) | velikost kanálu | velikost roury | RX buffer (`CUART_BUF_SIZE`) |
| <code>Preserves_Message_&nbsp;<br>Boundaries()</code> | Vrátí jedno čtení celou zprávu? | ano | ne (proud) | ne (proud) |
| `Get_Raw()` | Původní objekt pod dekorátorem (pro `wait`) | | | |
| `Is_Owned_By_Handle()` | Smaže se objekt při zavření? | ne (sdílený - kernel pool) | ne (sdílený - kernel pool) | ano |
| `Discard_Unread()` | Zahodí nepřečtená data | | ano | |

- **AAD (vazba na kanál):** každý záznam je podepsaný i jménem kanálu, tedy cestou bez `#N`. Záznam zkopírovaný do jiného kanálu proto neprojde (`Auth_Failed`), i když je klíč stejný.
- **Nonce:** každé otevření dostane náhodný 8B prefix z TRNG, ke kterému se přidává 4B čítač. Nulový prefix nebo dvě stejná slova z TRNG se odmítnou.
- **`wait`:** když dekorátor drží dešifrovaný text, který task ještě nepřečetl, hlásí „připraveno“ hned. Jinak se zeptá původního souboru.

<div style="page-break-after: always;"></div>

<a id="tok"></a>

### 2.3 Kde a jak se šifruje

Šifrování a dešifrování zajišťuje pouze dekorátor, v jádře operačního systému, uvnitř SWI `write` a `read` (`sources/kernel/src/fs/encrypted_file.cpp`). Task ani ovladač kanálu o šifře nevědí. Šifru dekorátor volá přes rozhraní `IRecord_Cipher` (popis v [kapitole 3](#sifrovani)).

**`write(f, text, n)` $\rightarrow$ `CEncrypted_File::Write`:**

1. Kontroly: handle je otevřený pro zápis, `n > 0`, `n` se vejde do kanálu (jinak `Too_Long`), buffer leží v paměti tasku (`Is_User_Range`).
2. `Encrypt(kontext, AAD, text)` vytvoří záznam v bufferu jádra: hlavička, nonce (prefix handlu + čítač), šifrový text, tag. Čítač se při každém zápisu zvýší, takže se nonce neopakuje.
3. Celý záznam se zapíše do původního souboru (`mInner->Write`). Když neodejde celý, zápis vrátí 0 s `Io_Error`.
4. Tasku se vrátí `n` (počet bajtů čistého textu, ne záznamu).

**`read(f, buf, n)` $\rightarrow$ `CEncrypted_File::Read`:**

1. Pokud v jádře zbyl čistý text z minulého záznamu, vrátí se rovnou on.
2. Jinak se přečte nový záznam:
   - broadcast: jedno čtení = celý záznam;
   - roura, UART: hlavička $\rightarrow$ délka $\rightarrow$ zbytek záznamu ([2.5](#roura)); UART navíc odmítne vlastní záznam desky ([2.6](#uart)).
3. `Decrypt(kontext, AAD, záznam)` ověří tag a čítač (replay). Čistý text se dešifruje do bufferu jádra, ale tasku se vydá až po úspěšném ověření, jinak se vynuluje.
4. Do `buf` se zkopíruje nejvýš `n` bajtů. Zbytek čeká na další `read`. Přečtený text se v jádře vynuluje.
5. Při jakékoli chybě vrátí `read` 0, task nedostane ani kousek textu a buffery se vynulují.

```text
task A:   write("ahoj")
jádro A:  Encrypt(AAD, "ahoj") → [hlavička | nonce | šifrový text | tag]
kanál:    přenese záznam (vidí jen šifrový text)
jádro B:  Decrypt: tag a čítač v pořádku? → "ahoj"
task B:   read() → "ahoj"
task C:   read() bez klíče → celý záznam (šifrový text)
```

<a id="broadcast"></a>

### 2.4 Broadcast

Kanál drží vždy jen poslední zprávu a každý čtenář ji dostane celou. Jedna zpráva je proto jeden záznam a čte se jedním `read`.

Co bylo potřeba přidat:

- `Get_Capacity()` a `Preserves_Message_Boundaries() = true`.
- Task bez klíče (C) může číst stejný kanál souběžně. Broadcast to umožňuje, roura ne.

<a id="roura"></a>

### 2.5 Roura

Roura je proud bajtů. Jeden `read` může vrátit jen část záznamu, nebo konec jednoho a začátek dalšího.

Co bylo potřeba přidat:

- **Skládání záznamu:** dekorátor přečte 4B hlavičku, zjistí z ní délku záznamu, ověří rozsah a dočte zbytek.
- **Celý zápis:** záznam se zapíše najednou. Roura nejdřív rezervuje místo pro všechny bajty, takže se záznamy dvou zápisů nepromíchají.
- **Špatný tag, replay:** záznam se přečte celý a zahodí. Proud zůstane zarovnaný a další záznam projde.
- **Špatná hlavička** (cizí bajt v rouře): hranice záznamů se ztratila.
  - `read` vrátí 0 s `Bad_Format` a roura zahodí všechna nepřečtená data (`CPipe::Discard_Unread`). Zablokovaný zapisovatel se probudí a další celý záznam projde. Záznamy, které čekaly za špatnou hlavičkou, se ztratí.
- **Omezení:** maximálně jeden čtenář na rouru; čtenář bez klíče by bral záznamy skutečnému čtenáři. Šifrovaných zapisovatelů může být víc (nejvýše však 8 různých otevření na jeden handle čtenáře, viz [3.5](#replay)).

<a id="uart"></a>

### 2.6 UART

UART je také proud. Navíc je to jediný obousměrný handle a druhou stranou je PC (pro testování použijte skript `misc/uart_peer/uart_peer.py`, ChaCha20-Poly1305 z knihovny `cryptography`; instalace je popsána v `misc/uart_peer/README.md`).

Co bylo potřeba přidat:

- `CUART_File::Get_Capacity()` vrací velikost RX bufferu; záznamy se skládají stejně jako u [roury](#roura).
- **Odraz:** obě strany mají stejný klíč i AAD (`DEV:uart/0`). Kdyby PC poslalo desce zpět její vlastní záznam, prošel by. Dekorátor proto odmítne záznam s vlastním prefixem nonce jako `Replay`.
- **Sada tasků `uart` nespouští logger,** protože UART smí mít otevřený jen jeden task.
- **Handshake:** deska po každém otevření pošle `READY` a PC odpoví `HELLO`. PC posílá `HELLO` i po 2 s ticha, takže nezáleží na tom, kdo startuje dřív.
- **Špatná hlavička:** UART nemá `Discard_Unread`, takže deska UART zavře a znovu otevře. Otevření vyprázdní příjem.
- **Opravy UART pro skutečný hardware** (v ZeroMate fungovalo i bez nich). Zdroje: [BCM2835 ARM Peripherals](https://www.raspberrypi.org/app/uploads/2012/02/BCM2835-ARM-Peripherals.pdf) (kap. 2 Auxiliaries, kap. 7 Interrupts) a [BCM2835 errata](https://elinux.org/BCM2835_datasheet_errata):

| Problém | Co se dělo | Oprava |
|---|---|---|
| Příznak přerušení mini UARTu se na HW nenastaví ([errata](https://elinux.org/BCM2835_datasheet_errata)); jádro navíc povoluje IRQ 57 místo 29 ([Peripherals](https://www.raspberrypi.org/app/uploads/2012/02/BCM2835-ARM-Peripherals.pdf), kap. 7.5) | Deska nepřijala nic, PC donekonečna posílalo `HELLO` | RX se čte při každém přerušení bez kontroly `MU_IIR`, dokud `MU_LSR` hlásí data |
| Obsluha časovače může přepnout task dřív, než se obslouží UART | RX FIFO (8 B, [Peripherals](https://www.raspberrypi.org/app/uploads/2012/02/BCM2835-ARM-Peripherals.pdf) kap. 2.2; asi 0,7 ms při 115200 Bd) přeteklo, deska občas neodpověděla | V obsluze IRQ se UART čte před časovačem |
| `Close` vypnul UART, i když TX FIFO ještě vysílalo | Konec záznamu se usekl, PC dostalo poškozený záznam | `Close` počká (omezeně), až je vysílač prázdný |
| Po změně rychlosti (9600 $\rightarrow$ 115200) a před přepnutím pinů zůstalo v RX smetí | První záznam měl špatnou hlavičku a deska se zacyklila | `Open` vyprázdní FIFO; po každé změně rychlosti se vyprázdní RX FIFO i buffer |
| Původní kód nastavoval jen bit 0 `LCR`; podle [errat](https://elinux.org/BCM2835_datasheet_errata) potřebuje 8bitový režim bity 1:0 = 3 | Fungovalo jen proto, že bit 1 nechal nastavený bootloader | `LCR` = 3 pro 8 bitů |
| Tasky sos, oled, counter a tilt volají ovladače I2C/GPIO v SWI s vypnutými přerušeními | Během jejich čekání se UART nečetl, RX FIFO přeteklo a ze záznamu od PC zmizely bajty. Deska pak záznam odmítla (nesedí tag $\rightarrow$ `Auth_Failed`, rozpadlá hlavička $\rightarrow$ `Bad_Format`) a místo odpovědi poslala PC chybu; PC vypsalo `board: wait auth` nebo `board: wait fmt` a dál čekala na `HELLO`, takže demo nezačalo | Sada tasků `uart` spouští jen `init` a `uart_task` |

<a id="trng"></a>

### 2.7 TRNG a nonce

- Prefix nonce se bere z hardwarového generátoru (TRNG). Ten se musí po zapnutí nejdřív zahřát: první čísla jsou méně náhodná a shodný prefix by znamenal opakování nonce.
- Zahřátí se dřív spouštělo při prvním šifrovaném `open`. To běží v SWI s vypnutými přerušeními, takže deska na HW zamrzla.
- Kvůli tomu ho nyní spouští `CEncrypted_File::Prepare_Nonce_Source()` při bootu (`sources/kernel/src/main.cpp`), před plánovačem, kdy ještě nic jiného neběží. Generátor zůstane zapnutý.
- Když zahřátí vyprší limit, generátor běží dál (`mWarming`) a další otevření zahřátí dokončí, místo aby začínalo od nuly.

**Čekací limity** (`sources/kernel/src/drivers/trng.cpp`). Manuál BCM2835 TRNG nepopisuje. Registry TRNG (`Status[31:24]` = počet připravených čísel, 0x40000 zahozených čísel na začátku) proto bereme z původního ovladače KIV-RTOS a z ovladače v Linuxu ([`bcm2835-rng.c`](https://github.com/torvalds/linux/blob/master/drivers/char/hw_random/bcm2835-rng.c): `RNG_WARMUP_COUNT 0x40000`, `num_words = rng_readl(priv, RNG_STATUS) >> 24`). Čekací limity jsou náš odhad, ne změřené hodnoty. Jak čekání funguje:

- Jádro během čekání neměří čas. Ve smyčce se jen ptá generátoru: „Máš už připravené náhodné číslo?“ Odpověď je v registru `Status`: horních 8 bitů (31–24) říká, kolik čísel je připraveno.
- Limit říká, **kolikrát se jádro zeptá**, než to vzdá. Například 0x100000 ≈ milion dotazů.
- Kolik trvá jeden dotaz na desce, nebylo měřeno. 

| Konstanta | Hodnota | Proč tato |
|---|---|---|
| `TRNG_Warmup_Count` | 0x40000 slov | Převzato z původního ovladače: tolik prvních slov generátor zahodí |
| `TRNG_Warmup_Wait_Attempts` | 0x4000000 čtení (asi 67 mil.) | Zahřátí odhadnuté na asi 9 s (0x40000 × 32 bitů ≈ 8,4 Mbit při asi 1 Mbit/s). Limit je řádově velký, aby zahřátí při bootu stihlo doběhnout, ale konečný, aby rozbitý generátor nezamrazil boot navždy. Když nestačí, pokračuje `mWarming` |
| `TRNG_Word_Wait_Attempts` | 0x100000 čtení (asi 1 mil.) | Jedno slovo po zahřátí trvá jen desítky µs. Limit je s velkou rezervou, ale konečný, protože se čeká v SWI s vypnutými přerušeními |
| `Nonce_Prefix_Attempts` (`encrypted_file.cpp`) | 4 pokusy | Nulový prefix nebo dvě stejná slova jsou u funkčního generátoru téměř nemožné; 4 pokusy stačí a rozbitý generátor rychle skončí chybou `open` |

V ZeroMate je TRNG připravený hned, takže tam se limity nikdy neuplatní.

<a id="pruchod"></a>

### 2.8 Průchod voláním

Šifrovaný `open` od volání v tasku až po návrat handlu. Celé volání běží v SWI s vypnutými přerušeními, takže se mezi kroky nepřeplánuje.

```mermaid
sequenceDiagram
    autonumber
    participant T as Task (userspace)
    participant L as stdlib open()<br/>stdfile.cpp
    participant S as SWI handler<br/>interrupts.s, interrupt_controller.cpp
    participant P as CProcess_Manager<br/>Handle_Filesystem_SWI
    participant F as CFilesystem::Open
    participant D as Ovladač<br/>(broadcast, roura, UART)
    participant E as CEncrypted_File::Create
    participant C as TRNG a IRecord_Cipher

    T->>L: open(cesta, mode, ukazatel na params)
    L->>S: r0 = cesta, r1 = mode, r2 = ukazatel na params, swi 64
    Note over S: režim SYS, přerušení vypnutá
    S->>P: facility Filesystem, služba Open
    P->>P: volný slot, Copy_User_Path
    P->>P: Copy_And_Validate_Encryption_Params<br/>Is_User_Range, klíč 1-32 B, kopie klíče do jádra
    P->>F: Open(cesta, mode, ukazatel na request)
    F->>F: Get_Cipher(suite), délka klíče odpovídá šifře
    F->>F: Expand_Size_Suffix: velikost kanálu + režie záznamu
    F->>D: Open_Plain(upravená cesta)
    D-->>F: původní IFile
    F->>E: Create(raw, mode, šifra, klíč, AAD = cesta bez velikosti)
    E->>E: Get_Capacity() > režie, Preserves_Message_Boundaries()<br/>alokace kontextu, bufferů a AAD
    E->>C: Generate_Nonce_Prefix (8 B z TRNG)
    E->>C: Init_Context(klíč, prefix)
    C-->>E: Ok
    E-->>F: CEncrypted_File (dekorátor)
    F-->>P: IFile*
    P->>P: Secure_Zero(request), opened_files[slot] = dekorátor
    P-->>S: r0 = slot
    S-->>L: návrat do režimu tasku (rfeia), r0
    L-->>T: handle f

    alt kterákoli kontrola selže
        F->>D: Release_Opened_File(raw), pokud už byl otevřen
        P->>P: Secure_Zero(request)
        P-->>T: Invalid_Handle
    end
```

Další `write(f, …)` a `read(f, …)` jdou stejnou cestou (`swi 66`, `swi 65`) až do `Handle_Filesystem_SWI`. Ten zavolá `opened_files[f]->Write` / `Read`, tedy dekorátor místo ovladače:

```mermaid
sequenceDiagram
    participant A as Task A
    participant EA as CEncrypted_File (A)
    participant K as Kanál (IFile)
    participant EB as CEncrypted_File (B)
    participant B as Task B

    A->>EA: write(f, "ahoj", 4) přes SWI
    EA->>EA: kontroly (režim, délka, Is_User_Range)<br/>Encrypt(kontext, AAD, text), čítač + 1
    EA->>K: mInner->Write(celý záznam)
    EA-->>A: 4 (bajty čistého textu)
    B->>EB: read(f, buf, n) přes SWI
    EB->>K: mInner->Read (broadcast: celý záznam,<br/>roura a UART: hlavička, pak zbytek)
    K-->>EB: záznam
    EB->>EB: Decrypt(kontext, AAD, záznam): tag, čítač
    alt ověření prošlo
        EB-->>B: nejvýš n bajtů textu, zbytek čeká v jádře
    else Auth_Failed, Replay, Bad_Format
        EB-->>B: 0, kód přes ioctl Get_Last_Error
    end
```

<a id="sifrovani"></a>

## 3. Šifrování

Šifrovací část je od zbytku jádra oddělená. Dekorátor `CEncrypted_File` ([2.2](#dekorator)) neví, jakou šifru používá, a šifra neví, z jakého kanálu záznam pochází. Obě strany spojuje jediné rozhraní `IRecord_Cipher`.

<div style="page-break-after: always;"></div>

<a id="vrstvy"></a>

### 3.1 Vrstvy

```mermaid
classDiagram
    direction TB
    class CEncrypted_File {
        dekorátor v jádře
        vlastní kontext pro každý handle
    }
    class IRecord_Cipher {
        «rozhraní»
        +Info()
        +Init_Context()
        +Encrypt()
        +Decrypt()
        +Parse_Header()
        +Destroy_Context()
    }
    class CAead_Cipher_Base {
        formát záznamu a nonce
        pořadí kontrol
        ochrana proti opakování
        -Seal()*
        -Open_Unverified()*
    }
    class CXor_Cipher {
        jen testovací
        +Seal()
        +Open_Unverified()
    }
    class CChaCha20_Poly1305 {
        nad LibTomCrypt
        +Seal()
        +Open_Unverified()
    }
    CEncrypted_File --> IRecord_Cipher : volá
    IRecord_Cipher <|-- CAead_Cipher_Base
    CAead_Cipher_Base <|-- CXor_Cipher
    CAead_Cipher_Base <|-- CChaCha20_Poly1305
```

Šifrovací část je tvořena třemi vrstvami, kde každá z nich odpovídá za jinou věc a o vrstvách pod sebou ví jen to nejnutnější. Jádro tak pracuje s libovolnou šifrou stejně a konkrétní šifra se stará pouze o kryptografické vyhodnocení.

#### Rozhraní `IRecord_Cipher`

`IRecord_Cipher` je jediné místo, kde se jádro a šifra setkávají. Dekorátor `CEncrypted_File` nezná žádnou konkrétní šifru a při šifrovaném volání `open` si od správce `sCipher_Manager` vyžádá šifru podle identifikátoru `NCipher_Suite` z parametrů tasku a dál s ní pracuje pouze přes toto rozhraní.

Rozhraní popisuje práci se šifrou po celých záznamech a odpovídá tomu, co dekorátor během života handlu potřebuje:

- `Info()` vrací neměnný popis šifry: délku klíče, nonce a tagu, délku hlavičky, největší délku textu v jednom záznamu a velikost kontextu. Dekorátor z něj při `open` spočítá režii záznamu, ověří, že se záznam vejde do kanálu, a alokuje potřebnou paměť.
- `Init_Context()` a `Destroy_Context()` připraví a na konci vynulují kontext handlu ([3.3](#kontext)).
- `Encrypt()` vytvoří z textu celý záznam a `Decrypt()` celý záznam ověří a dešifruje.
- `Parse_Header()` z hlavičky zjistí délku celého záznamu, což dekorátor potřebuje u proudových kanálů ([2.5](#roura)).

Úkolem této vrstvy je oddělit *co* se se záznamem děje od toho, *jak* se šifruje. Novou šifru lze přidat bez jakéhokoli zásahu do dekorátoru, kanálů nebo systémových volání: stačí jí přidělit nový identifikátor v `NCipher_Suite` a doplnit její instanci do `CCipher_Manager::Get_Cipher`.

#### Společný základ `CAead_Cipher_Base`

Obě zaintegrované šifry patří mezi AEAD šifry (šifrování s ověřením pravosti dat i připojených údajů). Takové šifry se liší jen samotnou logikou šifrování, zatímco zbytek práce se záznamem mají shodný. Tuto shodnou část implementuje právě `CAead_Cipher_Base`:

- sestavení záznamu při zápisu a jeho rozložení při čtení ([3.2](#zaznam));
- skládání nonce z prefixu handlu a čítače a hlídání vyčerpání čítače;
- kontrolu argumentů, hlavičky a délky záznamu;
- porovnání tagu;
- ochranu proti opakování ([3.5](#replay));
- vynulování výstupu, pokud kterákoli kontrola selže.

Smyslem je, aby vše, co je pro AEAD šifry společné, bylo napsané a ověřené jen jednou. Chyba v pořadí kontrol nebo zapomenuté vynulování výstupu by jinak hrozily v každé nové šifře znovu.

Veřejné metody této třídy jsou označené jako `final`, takže je konkrétní šifra nemůže přepsat. Odvozená šifra proto nemůže vynechat ověření tagu, přeskočit kontrolu opakování ani vydat tasku neověřená data.

#### Konkrétní šifry

Konkrétní šifra dědí z `CAead_Cipher_Base` a implementuje pouze dvě soukromé metody:

- `Seal()` zašifruje text a spočítá tag;
- `Open_Unverified()` dešifruje zašifrovaný text a spočítá tag, který by záznam měl mít.

Název `Open_Unverified` vyjadřuje, že šifra tag sama neověřuje. Porovnání přijatého a očekávaného tagu provádí společný základ v `CAead_Cipher_Base` a při neshodě dešifrovaný text vynuluje. O tom, zda se výsledek vydá tasku, tak rozhoduje vždy jedno místo, nikoli každá šifra zvlášť. Šifra nerozhoduje ani o formátu záznamu, ani o čítačích - dodává pouze kryptografický výpočet.

V současnosti jsou zaintegrované dvě šifry:

- **XOR** slouží pouze k testování vrstvy a **není bezpečná**;
- **ChaCha20-Poly1305** je skutečná šifra, jejíž výpočet zajišťuje knihovna LibTomCrypt.

Algoritmus ChaCha20-Poly1305 není přímo implementovaný v projektu, ale je převzatý z volně dostupné knihovny [LibTomCrypt](https://github.com/libtom/libtomcrypt) (verze 1.18.2), kterou CMake při první konfiguraci stáhne z oficiálního vydání a ověří podle kontrolního součtu SHA-256 (`sources/libs/tomcrypt/CMakeLists.txt`). Z knihovny se překládají pouze soubory potřebné pro ChaCha20, Poly1305 a jejich kombinaci.

Pro použití tohoto řešení bylo nutné implementovat vrstvu mezi knihovnou a jádrem (`chachapoly_bridge.c`, `libc_shim.c`) a třídu `CChaCha20_Poly1305`. Most (`chachapoly_bridge.c`) skrývá hlavičky knihovny před jádrem, s jehož vlastními hlavičkami kolidují, a nabízí mu jen dvě funkce pro zašifrování a dešifrování celého záznamu, které po sobě vynulují citlivá data na zásobníku. `libc_shim.c` slouží k doplnění funkcí `memcpy` a `memset`, které knihovna potřebuje.

Knihovna je šířena pod licencí **The LibTom license**, která ji uvolňuje jako volné dílo (public domain, ve znění [Unlicense](http://unlicense.org/)). Kdokoli ji smí bez omezení kopírovat, upravovat, publikovat, používat, překládat, prodávat a šířit, ve zdrojové i přeložené podobě, pro jakýkoli účel, komerční i nekomerční. Její použití v této práci je tedy s licencí plně v souladu.

Šifra s jiným formátem nonce nebo záznamu může dědit přímo z `IRecord_Cipher` a společný základ vynechat. Za kontroly, které jinak zajišťuje `CAead_Cipher_Base`, pak odpovídá sama.

<a id="zaznam"></a>

### 3.2 Formát záznamu

**Záznam** je jednotka, kterou si šifrované handly předávají. Jeden `write` vytvoří právě jeden záznam a jeden úspěšný `Decrypt` z něj získá zpět celý původní text. Záznam je navržen tak, aby se dal ověřit a dešifrovat **sám o sobě** tj. obsahuje vše, co příjemce potřebuje, kromě klíče a názvu kanálu, které zná z vlastního `open`. Díky tomu nezáleží na tom, zda záznam přenáší broadcast, roura, nebo UART.

![Formát záznamu](./images/format-dat.svg)

Záznam se skládá ze čtyř částí, které následují za sebou v pevném pořadí. Účel jednotlivých částí je popsán v následující části:

**Hlavička** stojí na začátku a říká příjemci, jak se záznamem naložit: kterou šifrou byl záznam vytvořen a jak dlouhá jsou data. Je uložena v otevřené podobě, protože ji příjemce musí přečíst dříve, než může cokoli dešifrovat.

**Nonce** je jednorázová hodnota, kterou šifra kombinuje s klíčem. Díky ní je každý záznam zašifrovaný jinak, i když task posílá stále stejný text. Nonce má zároveň druhou roli. Její první část (*prefix*) je náhodná hodnota zvolená při otevření kanálu pro zápis, takže záznamy z různých otevření mají různé prefixy. Druhá část (*čítač*) udává pořadí záznamu v rámci jednoho prefixu. Obojí se využívá v rámci ochrany proti opakování ([3.5](#replay)).

**Šifrovaná data** nesou vlastní data v zašifrované podobě. Mají přesně stejnou délku jako původní text, šifrování nic nepřidává ani nezarovnává. Délka zprávy tedy není skrytá.

**Tag** je kontrolní hodnota, kterou šifra vypočte z klíče a z obsahu záznamu. Příjemce si ji spočítá sám a porovná s přijatou. Bez znalosti klíče nelze správný tag vytvořit, a proto shoda potvrzuje dvě věci: záznam vytvořil držitel klíče a cestou se nezměnil ani jediný bit. Nachází se na konci záznamu.

**Jednotlivá pole:**

| Bajty | Pole | Délka | Obsah | Kontrola při příjmu |
|---|---|---|---|---|
| 0 | `suite_id` | 1 B | Identifikátor šifry (`NCipher_Suite`: 1 = ChaCha20-Poly1305, 2 = XOR) | Musí odpovídat šifře handlu, jinak `Bad_Format` |
| 1 | `flags` | 1 B | Rezervováno pro budoucí použití, vždy 0 | Samostatně se nekontroluje; je chráněn tagem, takže jeho změna vede k `Auth_Failed` |
| 2–3 | `len` | 2 B | Délka šifrového textu n (little-endian) | Nejvýše `max_plain` (64 B) a musí odpovídat skutečné délce záznamu, jinak `Bad_Format` |
| 4–11 | prefix nonce | 8 B | Náhodný prefix handlu zapisovatele z TRNG ([2.7](#trng)) | Podle něj ochrana proti opakování rozlišuje zapisovatele ([3.5](#replay)) |
| 12–15 | čítač | 4 B | Pořadové číslo záznamu od 0 (little-endian) | Musí být větší než poslední přijatý čítač se stejným prefixem |
| 16 … 16+n−1 | šifrový text | n B | Zašifrovaná data, nejvýše 64 B | — |
| 16+n … | tag | T B | 16 B u ChaCha20-Poly1305, 4 B u XOR | Porovnání v konstantním čase, jinak `Auth_Failed` |

Režie záznamu je tedy 4 + 12 + T bajtů: 32 B u ChaCha20-Poly1305 a 20 B u XOR ([2.1](#open)).

Složení nonce z prefixu a čítače je důsledkem toho, že stejná nonce se stejným klíčem nesmí být nikdy použita dvakrát, jinak by bylo možné z dvou šifrových textů odvodit jejich obsah. Do jednoho kanálu přitom může zapisovat více tasků, které o sobě navzájem nevědí, a nemohou se proto domlouvat, jaké nonce použijí. Rozdělení nonce na dvě části tento problém řeší bez jakékoli koordinace. Prefix o délce 8 B se náhodně zvolí při každém `open`, takže dva handly mají téměř jistě různé prefixy. Čítač o délce 4 B se po každém záznamu zvýší, takže se nonce neopakuje ani v rámci jednoho handlu. Po 2³² − 1 záznamech vrátí `Encrypt` chybu `Nonce_Exhausted` a kanál je nutné otevřít znovu.

Tag se počítá nejen ze šifrovaného textu, ale i z hlavičky, z nonce a z AAD, tedy z názvu kanálu (cesty bez `#N`). AAD se v záznamu nepřenáší, obě strany ho znají z vlastního `open`.
- zahrnutím šifrového textu se zajistí, že nelze změnit data;
- zahrnutím hlavičky nelze změnit délku, identifikátor šifry ani příznaky;
- zahrnutím nonce nelze změnit prefix ani čítač, a tím obejít ochranu proti opakování.

AAD navíc váže záznam na konkrétní kanál, takže záznam zkopírovaný do jiného kanálu se stejným klíčem neprojde ([2.2](#dekorator)). Hlavička a nonce jsou tedy čitelné i bez klíče, ale nelze je nepozorovaně změnit.

Délka dat je v hlavičce kvůli proudovým kanálům. U broadcastu vrátí jedno čtení celou zprávu, a tedy celý záznam. Roura a UART jsou však proudy bajtů, ve kterých hranice záznamů nejsou vidět. Dekorátor proto nejprve přečte 4 B hlavičky, z pole `len` pomocí `Parse_Header` spočítá délku celého záznamu (4 + 12 + n + T) a teprve potom donačte zbytek ([2.5](#roura)). Kontrola `len ≤ max_plain` zároveň zajistí, že poškozená hlavička nevyvolá čtení za konec bufferu.

<a id="kontext"></a>

### 3.3 Kontext šifry

Objekt šifry je **bezstavový** a všechny handly ho sdílejí. Veškerý proměnný stav je uložený v **kontextu**, který si dekorátor alokuje při každém šifrovaném `open` (velikost udává `Info().context_size`):

| Položka kontextu | Význam |
|---|---|
| klíč | Kopie klíče z parametrů `open` |
| prefix nonce | Náhodný prefix tohoto handlu z TRNG ([2.7](#trng)) |
| čítač odeslaných záznamů | Po každém `Encrypt` se zvýší. Při vyčerpání vrací `Encrypt` chybu `Nonce_Exhausted`, protože by se nonce opakovala. |
| tabulka ochrany proti opakování | Poslední přijatý čítač každého zapisovatele ([3.5](#replay)) |

Důsledky tohoto návrhu:

- Každý handle má vlastní prefix, čítač i tabulku. Dva handly stejného kanálu se navzájem neovlivňují.
- Stav zanikne se zavřením handlu. `Destroy_Context` kontext vynuluje (klíč, čítače) a dekorátor paměť uvolní. Znovuotevření proto začíná s novým prefixem, čítačem od 0 a prázdnou tabulkou.
- Šifra nepotřebuje vlastní alokace ani globální proměnné. Stejnou instanci lze bezpečně použít pro libovolný počet kanálů.

<a id="poradi"></a>

### 3.4 Pořadí kontrol při dešifrování

`CAead_Cipher_Base::Decrypt` provádí kontroly v pevném pořadí:

1. **Argumenty a minimální délka** záznamu, jinak `Bad_Argument`, resp. `Bad_Format`.
2. **Hlavička:** odpovídající `suite_id`, délka dat nejvýše `max_plain` a shoda délky z hlavičky se skutečnou délkou záznamu, jinak `Bad_Format`.
3. **Tag:** `Open_Unverified` spočítá očekávaný tag, který se porovná s přijatým v konstantním čase (`Const_Time_Equal`), jinak `Auth_Failed`.
4. **Opakování:** kontrola čítače vůči tabulce ([3.5](#replay)), jinak `Replay`.

Tabulka ochrany proti opakování se mění až po úspěšném ověření tagu. Podvržený záznam proto nemůže posunout čítač ani obsadit místo v tabulce. Při jakékoli chybě se dešifrovaný text i očekávaný tag vynulují a task nedostane žádná data.

<a id="replay"></a>

### 3.5 Ochrana proti opakování (replay attack)

Platný záznam, který někdo zachytí a pošle do kanálu znovu, by bez této ochrany prošel ověřením tagu, protože klíč, nonce i AAD zůstávají stejné. Čtenář by tak tutéž zprávu přijal dvakrát nebo by přijal starší zprávu po novější.

**Jak ochrana funguje:**

- Každý zapisovatel (přesněji každé otevření kanálu pro zápis) má vlastní náhodný prefix nonce a čísluje záznamy od 0.
- Čtenář si v kontextu vede tabulku `TReplay_Guard` s nejvýše 8 položkami. Položka obsahuje prefix zapisovatele a poslední přijatý čítač.
- Po ověření tagu se záznam posoudí podle svého prefixu:
  - **známý prefix:** záznam se přijme jen tehdy, je-li čítač větší než poslední přijatý; jinak `Replay`;
  - **nový prefix a volná položka:** prefix se uloží spolu s čítačem a záznam se přijme;
  - **nový prefix a plná tabulka:** `Replay`.
- Obsazená položka se nikdy neuvolňuje. Kdyby čtenář zapisovatele „zapomněl“, bylo by možné jeho staré záznamy přehrát znovu.

Čítač se sleduje pro každý prefix zvlášť, protože do jednoho kanálu může teoreticky postupně zapisovat více handlů a každý z nich čísluje své záznamy od nuly. Jediný společný čítač pro celý kanál by proto odmítal platné záznamy. Jakmile by totiž čtenář přijal několik záznamů od jednoho zapisovatele, první záznam dalšího zapisovatele by měl nižší čítač a byl by považován za opakovaný. Stejně tak nelze stav při změně prefixu jednoduše vynulovat, protože útočník by pak mohl střídavě přehrávat staré záznamy dvou zapisovatelů a každý z nich by prošel.

Popsaný návrh má jedno omezení, které může vést k odepření služby (DoS). Tabulka patří vždy jednomu otevření čtenáře a její položky se neuvolňují. Každé otevření kanálu pro zápis, i opakované otevření stejným taskem, vygeneruje nový prefix a obsadí jednu položku. Po osmi takových otevřeních čtenář odmítá každý záznam s novým prefixem jako `Replay`, dokud sám kanál znovu neotevře. Protože se do tabulky zapisuje až po ověření tagu, může ji zaplnit pouze držitel klíče. Útočník bez klíče tímto způsobem službu neodepře, task s klíčem, který kanál opakovaně zavírá a otevírá, však ano.

Omezení by bylo možné odstranit tím, že by si jádro pamatovalo prefix a čítač zapisovatele pro dvojici (task, kanál) a při dalším otevření je obnovilo, místo aby generovalo nový prefix. Znovuotevření by pak použilo existující položku v tabulce čtenáře a tabulka by se neplnila. Čítač by se však musel obnovit přesně a nikdy ne na nižší hodnotu, jinak by se při stejném klíči opakovala nonce.

<a id="opravy"></a>

## 4. Opravy jádra mimo šifrování

Chyby původního KIV-RTOS, které šifrovaná vrstva odhalila nebo potřebovala opravit. Mění vnitřní chování i pro stávající tasky; jejich rozhraní zůstává stejné. Sloupec **Proč pro zadání** říká, proč bez opravy šifrovaná vrstva nebo demo nefungovaly.

<div style="page-break-after: always;"></div>

<a id="opravy-soubory"></a>

### 4.1 Soubory a handly

| Kde | Před opravou | Příklad | Po opravě | Proč pro zadání |
|---|---|---|---|---|
| `CFilesystem::Open` | Neexistující část cesty $\rightarrow$ dereference nulového ukazatele | `open("SYS:neni/x")` četl z adresy 0 | Vrátí neplatný handle; segment delší než 15 znaků se odmítne | Šifrované `open` jde stejnou funkcí; špatná cesta od tasku nesmí shodit jádro |
| SWI pro soubory | Kontrola `handle > 16` místo `>= 16` | `read(16, …)` sáhl za konec tabulky handlů | Handle 16 se odmítne ve všech SWI | Za tabulkou by jádro volalo neplatný objekt místo dekorátoru |
| `open` při plné tabulce | Soubor se otevřel, nevešel se do tabulky a pak se `delete`, i když byl ze sdíleného poolu (roura, broadcast) | 17. otevření roury zničilo haldu | Volný slot se hledá **před** otevřením, takže neúspěšné otevření nic neuklízí | Demo otevírá hodně kanálů a tokenů (task A sady `pipe` má v testu 4 najednou otevřeno 16 handlů, tedy celou tabulku); s dekorátorem by se navíc mazaly dva objekty |
| `close` a ukončení tasku | Jen `Close()`, objekty UARTu se nikdy nemazaly | Každé otevření UARTu nechalo v paměti objekt | Jedno pravidlo `Release_Opened_File`: smažou se jen objekty patřící handlu (UART, dekorátor), sdílené ne | Dekorátor vzniká při každém šifrovaném `open`; při zavření se musí smazat a vynulovat klíč, ale sdílený kanál ne |
| UART objekt | Po smazání v ovladači zůstal ukazatel na čekající soubor | Přerušení by notifikovalo uvolněnou paměť | `Close` se nejdřív od ovladače odpojí | Demo UART zavírá a znovu otevírá (po špatné hlavičce), takže se objekt opravdu maže |
| Kopírování cesty v `open` | Jádro četlo cestu přímo z paměti tasku | Špatný ukazatel = čtení odkudkoli | Cesta se pro každé `open` zkopíruje a ověří (`Is_User_Range`, ukončovací nula v bufferu) | Z cesty vzniká AAD; jádro ji musí mít ověřenou ve své paměti, stejně jako klíč |

<a id="opravy-cekani"></a>

### 4.2 Čekání (`wait`, `wait_all`)

| Kde | Před opravou | Příklad | Po opravě | Proč pro zadání |
|---|---|---|---|---|
| `Notify_Process` | Porovnával adresu handlu s objektem, který notifikoval | U šifrovaného handlu se adresy liší (dekorátor ≠ kanál), takže `wait_all` nepoznal, který handle je připraven | Porovnává `Get_Raw()` a jen handly z aktuální `wait_all` sady | Bez toho `wait`/`wait_all` na šifrovaném handlu nefunguje |
| <code>CBroadcast_Channel::&nbsp;<br> Wait</code> | Po probuzení nezamkl mutex znovu; když zpráva už byla, vrátil se se zamčeným mutexem | Další zápis do kanálu se zablokoval navždy | Mutex se po každém probuzení zamkne a před návratem odemkne | Demo na kanálech čeká opakovaně (tokeny, 4 kola); po prvním čekání se zastavilo |
| <code>CBroadcast_Channel::&nbsp;<br> Try_Wait_All_Reserve</code> | Bez zámku | Souběh se zápisem | Pod zámkem | B, C a D čtou stejný kanál, zatímco A zapisuje |

<a id="opravy-kanaly"></a>

### 4.3 Broadcast a roura

| Kde | Před opravou | Příklad | Po opravě | Proč pro zadání |
|---|---|---|---|---|
| `CBroadcast_Channel::Reset` | Při prvním vytvoření nenastavil `mSize` (zůstalo 0) | Zápis do nového kanálu se ořízl na 0 B | `mSize` odpovídá bufferu vždy | Oříznutý záznam neprojde ověřením, první zpráva by vždy selhala |
| `CPipe::Reset` | Indexy čtení a zápisu (`mRead_Cur`, `mWrite_Cur`) zůstaly po minulém použití | Znovu použitá roura začala uprostřed bufferu | Indexy se vynulují | Šifrovaná roura musí začínat hlavičkou; posunutý začátek = `Bad_Format` |
| `CPipe::Read(0)`, `Write(0)` | Čekaly na data nebo místo | `read(f, buf, 0)` zablokoval task | Vrátí 0 hned; stejně u nealokované roury | Dekorátor čte záznam po částech; žádné volání nesmí task zablokovat navždy |
| `Pipe_Count` (počet rour v jádře) | 16 | Sada `pipe` potřebuje 17 rour (testy, tokeny, log); 17. roura se neotevřela | 32 | Každý test má vlastní rouru, aby se záznamy testů nemíchaly |
| `CPipe::Write` větší než roura | Čekal na místo, které nikdy nebude | Zápis 17 B do 16B roury visel navždy | Vrátí 0 hned | Záznam je o režii větší než text; příliš velký zápis musí skončit chybou, ne zablokováním |

<a id="opravy-pamet"></a>

### 4.4 Paměť a TRNG

| Kde | Před opravou | Příklad | Po opravě | Proč pro zadání |
|---|---|---|---|---|
| Halda (`Alloc`) | Velikosti se nezaokrouhlovaly | 13B kopie AAD posunula další objekty na lichou adresu; ARM1176 pak při `LDM`/`STRD` spadl (ZeroMate to nemodeluje) | Velikost se zaokrouhlí na násobek 8 | Dekorátor alokuje AAD a buffery různých délek; na desce to shodilo demo |
| Halda (`Free`) | Při slučování posledního bloku zapsal přes nulový ukazatel | Zápis na adresu 0 | Ošetřeno | Dekorátor alokuje a uvolňuje paměť při každém `open`/`close` |
| TRNG neotevřený | `Get_Random_Number` vracel konstantu 4 | Prefix nonce by byl vždy stejný | Šifrovací vrstva používá `Get_Checked_Random_Number`: čeká na připravené slovo s limitem a odmítne dvě stejná slova po sobě | Stejný prefix znamená opakování nonce, a to šifru prolomí |
| TRNG `Open` | Každé otevření generátor restartovalo a čekalo na zahřátí | Šifrované otevření na desce vypršelo | Zahřívá se jen první otevření, další jen počítají; viz [2.7](#trng) | Každé šifrované `open` bere prefix z TRNG |

<a id="opravy-logger"></a>

### 4.5 Logger a ostatní tasky

| Kde | Před opravou | Po opravě | Proč pro zadání |
|---|---|---|---|
| Logger: parametry UARTu | `blocking_state` neinicializovaný, takže režim byl náhodný | Nastaven na `Blocking` | Výsledky testů sad `bcast` a `pipe` se čtou z logu |
| Logger: výpis | Kusy z roury se vypisovaly, jak přišly; zprávy se slévaly | Jedna zpráva = jeden řádek `[ <tick>]: <zpráva>`; konec zprávy je `\n` nebo `\0` | Slité zprávy testů se nedaly vyhodnotit |
| tilt | `"Tilt UP"` bez ukončovací nuly | Nula je součástí zprávy | Bez nuly logger zprávu slil s další |

<a id="testy"></a>

## 5. Testy a spuštění

<a id="sestaveni"></a>

### 5.1 Sestavení

Potřeba: CMake, Make, `arm-none-eabi` GCC, `xxd`; pro UART také Python 3.10+ a knihovna `cryptography`. První konfigurace CMake stáhne knihovnu LibTomCrypt (ChaCha20-Poly1305), takže poprvé je potřeba internet.

```bash
cd sources
./build.sh KIV-DPP-02
# původní KIV-RTOS bez demo tasků (logger, sos, oled, counter, tilt) 
./build-encrypted.sh KIV-DPP-02 bcast
# demo šifrovaného broadcastu
./build-encrypted.sh KIV-DPP-02 pipe
# demo rour (čistý text i šifrované)
./build-encrypted.sh KIV-DPP-02 uart
# šifrovaný UART s PC skriptem
```

Výsledek je v `sources/build/`: `kernel.elf` pro ZeroMate a `kernel.srec` pro desku.

<a id="spusteni"></a>

### 5.2 Spuštění

- **ZeroMate:** načíst `sources/build/kernel.elf`. Výstup loggeru je na UART terminálu emulátoru.
- **Deska:** nahrát přes UART flasher z upstream KIV-RTOS (`misc/flasher`) a číst sériovou linku (115200 Bd, 8N1).
- **Před každým testem desku odpojit a znovu připojit.** Po připojení běží bootloader, který čeká na flasher; jinak dál běží předchozí image a nový se nenahraje, případně test začne s UARTem a TRNG ve stavu z minulého běhu.
- Nahrání a spuštění testu jsou spojené `&&`, takže se log začne číst hned po nahrání a nic z něj neuteče.

<!-- Aby codeblock nebyl rozdělen -->
<div style="page-break-after: always;"></div>

```bash
PORT=/dev/ttyUSB0
FLASHER=<cesta>/KIV-RTOS/misc/flasher/uart_flasher
# zde nastavit spravne hodnoty pro PORT linux cestu a FLASHER cestu ke flasheru

sudo "$FLASHER" sources/build/kernel.srec "$PORT" && sudo stty -F "$PORT" 115200 raw -echo && sudo cat "$PORT"
# nahraje image na desku a hned vypisuje log (sady bcast a pipe, běžné sestavení)

python3 -m venv misc/uart_peer/.venv && misc/uart_peer/.venv/bin/pip install -r misc/uart_peer/requirements.txt
# pro přípravu .venv prostředí s potřebnými knihovnami

./misc/uart_peer/.venv/bin/python misc/uart_peer/uart_peer.py --self-test
# kontrola formátu záznamu a šifry v PC skriptu bez desky

sudo "$FLASHER" sources/build/kernel.srec "$PORT" && sudo ./misc/uart_peer/.venv/bin/python misc/uart_peer/uart_peer.py "$PORT"
# sada uart: ověří PC skript, nahraje image a hned spustí PC stranu místo cat
```

### 5.3 Řízení pořadí

Tasky běží souběžně, ale testy potřebují pevné pořadí: broadcast drží jen poslední zprávu, takže A nesmí přepsat záznam, dokud ho nepřečtou všichni čtenáři. Pořadí drží:

- **blokující `read`:** čtenář čeká, až zpráva přijde (ping-pong v testu 1 sady `bcast` a v testech 0, 1 a 5 sady `pipe`);
- **tokeny:** malé kanály (`#4`, bez šifry). Task po svém kroku zapíše token, další task na něj čeká blokujícím `read` a teprve pak pokračuje. Každý token se v kole jednou zapíše a jednou přečte, takže se nic nezasekne;
  - `bcast`: `b_ok` (B $\rightarrow$ C), `c_ok` (C $\rightarrow$ D), `d_ok` (D $\rightarrow$ A), `f_ok` (B $\rightarrow$ A);
  - `pipe`: `t_c` (C $\rightarrow$ D), `t_d` (D $\rightarrow$ A), `t_e` (C $\rightarrow$ B), `t_f` (B $\rightarrow$ A), `t_j` (B $\rightarrow$ A);
- **`uart`:** dotaz a odpověď. Deska pošle krok, PC odpoví, deska teprve pak pokračuje.

<a id="test-bcast"></a>

### 5.4 Sada tasků `bcast`

Tasky A, B (klíč K), C (bez klíče) a D (špatný klíč); každý test má 4 kola.

| Test | Co se děje | Očekávaný log |
|---|---|---|
| 1 | A a B si posílají tick přes `a2b` a `b2a` | `A send X`, `B recv X`, `B send Y`, `A recv Y` |
| 2 | A zapíše záznam do `rec`; B ho přečte s klíčem, C bez klíče, D se špatným klíčem | `B recv X`, `C raw <délka> <hex>`, `D fail auth` |
| 3 | C zkopíruje záznam z `rec` do `fwd`, B ho čte s klíčem K | `C copy <délka>`, `B fwd fail auth` (AAD jiného kanálu) |

Konec: `----- Broadcast demo done -----`.

<a id="test-pipe"></a>

### 5.5 Sada tasků `pipe`

Tasky A, B (klíč K), C (bez klíče) a D (špatný klíč). Test 0 má 2 kola ping-pongu, testy 1 až 3 mají 4 kola, test 5 jedno kolo. D po testu 2 končí.

| Test | Co se děje | Očekávaný log |
|---|---|---|
| 0 | Roura bez šifry: ping-pong, čtení 0 B, příliš velký zápis, `HELLOPIPE` po 3 B | `A read 0 -> 0`, `A big write -> 0`, `B recv HEL`, `LOP`, `IPE` |
| 1 | A ↔ B šifrovaně, 4 kola | `A send X`, `B recv X`, … |
| 2 | C čte `p_c` bez klíče, D čte `p_d` se špatným klíčem | `C raw <délka> <hex>`, `D fail auth` |
| 3 | C zkopíruje záznam do `p_fwd`, B ho čte | `C copy <délka>`, `B fwd fail auth` |
| 4 | Ochrana proti opakování: do `p_ab` píše první zapisovatel, druhý zapisovatel a znovu otevřený první. Pak A pošle jeden záznam do `p_rep`, C ho přečte a vrátí do stejné roury dvakrát | `B recv WRITER1`, `WRITER2`, `REOPENED`, `B recv COPIED`, `B fail replay`, `B test 4 PASS` |
| 5 | A ↔ B jedno kolo s testovací šifrou XOR (`x_ab`, `x_ba`, vlastní klíč) | `A send X`, `B recv X`, `B send Y`, `A recv Y` |
| 6 | A zapíše do `p_j` bez šifry 1 bajt (0xEE), pak záznam 1; po tokenu záznam 2 | `B junk fail fmt`, pak `B junk recv <tick záznamu 2>` |

Konec: `----- Pipe demo done -----`. Test 6 ukazuje, že se roura po špatné hlavičce obnoví sama. Záznam 1, který v rouře čekal za cizím bajtem, se přitom zahodí, a proto B přijme až záznam 2. Délky v logu (`C raw`, `C copy`) jsou hexadecimálně, např. `23` = 35 B = 3 B textu + 32 B režie ChaCha.

<a id="test-uart"></a>

### 5.6 Sada tasků `uart`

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

**Proč sada `uart` nejde otestovat v ZeroMate:**

- Sériový terminál ZeroMate má jen textové pole. Odešle napsané znaky do první nuly a vždy přidá konec řádku. Záznam je ale binární (nonce, tag, nulové bajty).
- Každý záznam závisí na náhodném prefixu nonce a na čítači, takže ho musí spočítat program až za běhu. ZeroMate nenabízí sériový port, ke kterému by se připojil `uart_peer.py`.
- Hlavní opravy UARTu ([2.6](#uart)) řeší chování skutečného HW (příznak přerušení, přetečení FIFO), které ZeroMate nemodeluje. Emulátor by je stejně neověřil.

### 5.7 Výsledky

Šifra je pevně daná v kódu tasků. Všechny šifrované kanály používají ChaCha20-Poly1305, jen test 5 sady `pipe` používá XOR. Každý běh sad `bcast` a `pipe` tedy ověřuje obě šifry.

- **Deska KIV-DPP-02:** běžné sestavení (`build.sh`) startuje. Sady `bcast` (testy 1-3), `pipe` (testy 0-6) a `uart` (celé demo, 6 spuštění za sebou) prošly, prošel i `--self-test` PC skriptu.
- **ZeroMate:** sady `bcast` (testy 1-3) a `pipe` (testy 0-6) prošly. Sada `uart` je určená jen pro desku ([5.6](#test-uart)).

<a id="omezeni"></a>

## 6. Omezení

- XOR je jen testovací šifra a **není bezpečná**.
- Klíče jsou natvrdo v kódu; neexistuje výměna klíčů.
- Ochrana proti opakování si na každém handlu čtenáře pamatuje nejvýš 8 zapisovatelů (prefixů nonce) a nikdy je nezapomíná. Každé otevření zapisovatele, i znovuotevření, zabere jedno místo; další nový zapisovatel dostane `Replay`.
  - UART: každé spuštění PC skriptu je nový zapisovatel. Po zhruba 8 spuštěních bez resetu desky je nutné desku resetovat.
- Roura: jeden čtenář. Po špatné hlavičce se ztratí záznamy čekající za ní.
  - Vzácný případ: když cizí bajty náhodou tvoří platnou hlavičku, čtenář čeká na zbytek takového záznamu. Pokud mezitím nic nepřijde, čeká navždy. Ale prakticky k tomu téměř nenajde.
- UART nemá resynchronizaci. Po handshaku rozbitý proud ukončí PC skript a obě strany je nutné restartovat.
- V sadě `uart` neběží logger a ostatní tasky (viz [2.6](#uart)).
- Kvalita náhodnosti TRNG na HW ani doba zahřátí nejsou změřené.
- Ochrana proti replay platí jen po dobu otevření handlu; po znovuotevření historie zmizí.

<a id="zaver"></a>

## 7. Závěr

Cílem práce bylo doplnit do KIV-RTOS šifrovací vrstvu nad vstupem a výstupem souborů tak, aby task pouze při otevření kanálu uvedl šifru a klíč a dál pracoval s čistým textem. Tento cíl se podařilo splnit pro broadcast kanály, roury i UART.

Řešení je postaveno tak, aby co nejméně zasahovalo do původního kódu. Šifrování je přidáno dekorátorem `CEncrypted_File` nad stávajícím `IFile`, takže kanály, roury ani ovladač UARTu nemusí o šifrování vědět. Samotná šifra je oddělena rozhraním `IRecord_Cipher` a společným základem `CAead_Cipher_Base`, který jednotně zajišťuje formát záznamu, správu nonce, ověření tagu i ochranu proti opakování. Konkrétní šifra tak dodává jen zašifrování a dešifrování. Kromě testovací šifry XOR je zapojena ChaCha20-Poly1305 z knihovny LibTomCrypt.

Řešení bylo ověřeno na desce KIV-DPP-02 i v emulátoru ZeroMate s oběma šiframi (XOR i ChaCha20-Poly1305) a všechny sady testů (`bcast`, `pipe`, `uart`) i samotest PC skriptu prošly. Sada `uart` se spouští jen na desce, protože ZeroMate neumí připojit PC stranu (viz [5.6](#test-uart)).

Řešení má omezení popsaná v [kapitole 6](#omezeni), zejména klíče zapsané přímo v kódu a omezenou paměť ochrany proti opakování. Přirozeným pokračováním by byla správa a výměna klíčů a přesunutí stavu nonce a ochrany proti opakování do jádra, aby přetrvaly i znovuotevření handlu (viz [3.5](#replay))

<a id="ai"></a>

## 8. Deklarace použití AI

- **Nástroj:** Claude - Web chat UI.
- **Použití:** pomoc s pochopením zdrojových kódů KIV-RTOS, pomoc s debuggingem implementace zapojení šifrované vrstvy a debuggingem oprav jádra, brainstorming, návrhy na zjednodušení částí kódu, pomoc při čtení manuálů a errata. Architektonický návrh byl vymyslen oběma autory, AI sloužilo pouze jako porada pro ověření správnosti návrhu.

<a id="soubory"></a>

## 9. Přehled souborů

Rychlé vyhledání: co který soubor dělá. Cesty jsou relativně k `sources/`, pokud není uvedeno jinak. **Nový** = soubor v původním KIV-RTOS není a vznikl při řešení zadání.

### 9.1 Zapojení šifrování (jádro)

| Soubor | Stav | Význam |
|---|---|---|
| `kernel/include/fs/encryption_params.h` | nový | `TEncryption_Params` (parametry `open` z tasku), `TEncryption_Request` (kopie v jádře), kódy chyb `NEncrypted_File_Error` ([2.1](#open)) |
| `kernel/include/fs/encrypted_file.h`, `kernel/src/fs/encrypted_file.cpp` | nový | Dekorátor `CEncrypted_File`: šifrování při zápisu, dešifrování při čtení, skládání záznamu z proudu, prefix nonce z TRNG ([2.2](#dekorator), [2.3](#tok)) |
| `kernel/include/fs/filesystem.h` | změněn | Nové metody `IFile`: `Get_Capacity`, `Preserves_Message_Boundaries`, `Get_Raw`, `Is_Owned_By_Handle`, `Discard_Unread` ([2.2](#dekorator)) |
| `kernel/src/fs/filesystem.cpp` | změněn | `CFilesystem::Open` s parametry šifrování (velikost `#N` + režie, obalení dekorátorem); `Release_Opened_File`; kontrola cesty ([4.1](#opravy-soubory)) |
| `kernel/src/process/process_manager.cpp`, `kernel/include/process/process_manager.h` | změněn | SWI `open`: kopie a ověření cesty, parametrů a klíče; volný slot před otevřením; meze handlů; `Notify_Process` přes `Get_Raw`; IOCtl `Get_Last_Error` ([2.1](#open), [4.1](#opravy-soubory), [4.2](#opravy-cekani)) |
| `kernel/include/process/swi.h` | změněn | Nová operace IOCtl `Get_Last_Error` |
| `kernel/include/memory/memmap.h` | změněn | `mem::Is_User_Range`: leží rozsah v paměti tasku? |
| `kernel/src/main.cpp` | změněn | `Prepare_Nonce_Source` při bootu ([2.7](#trng)); spuštění tasků podle demo sady |

### 9.2 Šifry

| Soubor | Stav | Význam |
|---|---|---|
| `kernel/include/cipher/record_cipher.h`, `kernel/src/cipher/record_cipher.cpp` | nový | Rozhraní `IRecord_Cipher`, výsledky `NCipher_Result`, identifikátory šifer ([kapitola 3](#sifrovani)) |
| `kernel/include/cipher/cipher.h`, `kernel/src/cipher/cipher.cpp` | nový | Správce registrovaných šifer (`sCipher_Manager`) |
| `kernel/include/cipher/cipher_utils.h`, `kernel/src/cipher/cipher_utils.cpp` | nový | `Secure_Zero`, `Const_Time_Equal`, pomocné funkce little-endian |
| `kernel/include/cipher/suites/xor_cipher.h`, `kernel/src/cipher/suites/xor_cipher.cpp` | nový | XOR, jen testovací a **nebezpečná** šifra |
| `kernel/include/cipher/aead_cipher_base.h`, `kernel/src/cipher/aead_cipher_base.cpp` | nový | Společný základ šifer: kontext kanálu, formát záznamu, pořadí kontrol |
| `kernel/include/cipher/replay_guard.h`, `kernel/src/cipher/replay_guard.cpp` | nový | Ochrana proti opakování: poslední čítač pro každého zapisovatele (nejvýš 8) |
| `kernel/include/cipher/suites/chacha20_poly1305.h`, `kernel/src/cipher/suites/chacha20_poly1305.cpp` | nový | ChaCha20-Poly1305 nad knihovnou LibTomCrypt |
| `libs/tomcrypt/` (`CMakeLists.txt`, `chachapoly_bridge.c`, `include/chachapoly_bridge.h`, `libc_shim.c`) | nový | Stažení a překlad LibTomCrypt 1.18.2 (jen ChaCha20-Poly1305; volně dostupná pod licencí The LibTom license, viz [3.1](#vrstvy)), most pro integraci šifry, `memcpy`/`memset` pro knihovnu |

### 9.3 Kanály a ovladače

| Soubor | Stav | Význam |
|---|---|---|
| `kernel/include/process/broadcast_channel.h`, `kernel/src/process/broadcast_channel.cpp` | změněn | Schopnosti `IFile` pro broadcast; opravy `Reset`, `Wait`, `Try_Wait_All_Reserve` ([2.4](#broadcast), [4.2](#opravy-cekani), [4.3](#opravy-kanaly)) |
| `kernel/include/process/pipe.h`, `kernel/src/process/pipe.cpp` | změněn | Schopnosti `IFile` pro rouru, `Discard_Unread`; opravy `Reset`, `Read(0)`, `Write(0)`, velkého zápisu ([2.5](#roura), [4.3](#opravy-kanaly)) |
| `kernel/include/fs/drivers/uart_fs.h` | změněn | `CUART_File`: kapacita = RX buffer, vlastnictví handlem, odpojení od ovladače při `Close` ([2.6](#uart)) |
| `kernel/include/drivers/uart.h`, `kernel/src/drivers/uart.cpp` | změněn | Opravy mini UARTu pro HW: čtení RX bez `IIR`, `Flush_Rx`, `LCR` = 3, čekání na TX při `Close` ([2.6](#uart)) |
| `kernel/src/interrupt_controller.cpp` | změněn | UART se obslouží před časovačem ([2.6](#uart)) |
| `kernel/include/drivers/trng.h`, `kernel/src/drivers/trng.cpp` | změněn | Zahřátí jen při prvním otevření, `mWarming`, `Get_Checked_Random_Number`, čekací limity ([2.7](#trng), [4.4](#opravy-pamet)) |
| `kernel/include/process/resource_manager.h` | změněn | `Pipe_Count` 16 $\rightarrow$ 32 ([4.3](#opravy-kanaly)) |
| `kernel/src/memory/kernel_heap.cpp` | změněn | Zarovnání alokací na 8 B, oprava `Free` ([4.4](#opravy-pamet)) |

### 9.4 Knihovna a tasky

| Soubor | Stav | Význam |
|---|---|---|
| `stdlib/include/stdfile.h`, `stdlib/src/stdfile.cpp` | změněn | `open` s třetím nepovinným parametrem `TEncryption_Params*` ([2.1](#open)) |
| `userspace/bcast_a_task` … `bcast_d_task` | nový | Sada `bcast`: A, B (klíč K), C (bez klíče), D (špatný klíč) ([5.4](#test-bcast)) |
| `userspace/pipe_a_task` … `pipe_d_task` | nový | Sada `pipe`: testy 0–6 nad rourami ([5.5](#test-pipe)) |
| `userspace/uart_task` | nový | Sada `uart`: deska proti PC skriptu ([5.6](#test-uart)) |
| `userspace/logger_task/main.cpp` | změněn | `Blocking` UART, jedna zpráva = jeden řádek ([4.5](#opravy-logger)) |
| `userspace/tilt_task/main.cpp` | změněn | Zpráva s ukončovací nulou ([4.5](#opravy-logger)) |
| `kernel/src/test_processes.cpp` | změněn | Vložené ELF obrazy tasků podle demo sady |

### 9.5 Sestavení, nástroje a dokumentace

| Soubor | Stav | Význam |
|---|---|---|
| `build-encrypted.sh` | nový | Sestavení s demo sadou: `./build-encrypted.sh <deska> bcast\|pipe\|uart` ([5.1](#sestaveni)) |
| `CMakeLists.txt`, `userspace/CMakeLists.txt` | změněn | Volba `DEMO_SET` (platí jen pro jedno sestavení), registrace demo tasků |
| `misc/uart_peer/uart_peer.py` (kořen repozitáře) | nový | PC strana sady `uart` (ChaCha20-Poly1305), `--self-test` bez desky ([5.2](#spusteni)) |
| `misc/uart_peer/README.md`, `requirements.txt` (kořen repozitáře) | nový | Instalace venv a závislostí PC skriptu, očekávaný výstup |
| `doc/sifrovany-fs.md`, `doc/pdf-style.css` (kořen repozitáře) | nový | Tento dokument a styl pro export do PDF |
