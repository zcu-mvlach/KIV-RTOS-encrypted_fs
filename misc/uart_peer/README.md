# uart_peer

PC strana dema `uart`: šifrovaná komunikace s deskou přes sériovou linku (ChaCha20-Poly1305).

Potřebujete Linux (nebo WSL s připojeným USB převodníkem) a Python 3.10 nebo novější.

## Instalace (jen poprvé)

Na Debianu a Ubuntu nejdřív doinstalujte podporu pro venv:

```bash
sudo apt install python3-venv
```

Pak ve složce `misc/uart_peer`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python uart_peer.py --self-test
```

Poslední příkaz má skončit řádkem `self-test passed`. Desku k němu nepotřebujete.

## Spuštění

1. Ve složce `sources` sestavte sadu `uart` a nahrajte `build/kernel.img` na desku:

   ```bash
   ./build-encrypted.sh <KIV-DPP-01|KIV-DPP-02|NONE> uart
   ```

2. Ve složce `misc/uart_peer` spusťte skript (port podle svého převodníku):

   ```bash
   python uart_peer.py /dev/ttyUSB0
   ```

Na pořadí nezáleží, skript i deska na sebe počkají. Skript ukončíte pomocí Ctrl+C.

## Očekávaný výstup

Bez řádků `raw` a `pc:` má výpis obsahovat:

```
board: PING 1
board: ok 1
...
board: ok 4
board: T2
board: fail auth
board: T2
board: fail auth
board: T3
board: fail replay
board: T4
board: fail replay (own)
board: UART demo done
```

Řádky `fail` jsou správně: deska má podvržené, zopakované a odražené záznamy odmítnout.
Samotné `UART demo done` nestačí, vypíše se i tehdy, když testy selžou.

## Časté problémy

| Problém | Řešení |
|---|---|
| `missing library` | Skript neběží z venv, použijte `.venv/bin/python` |
| `no data for 10 s` před prvním `PING` | Zkontrolujte port a sadu `uart` na desce, pak desku resetujte |
| `rejected: replay` nebo se demo zastaví | Restartujte desku i skript |
