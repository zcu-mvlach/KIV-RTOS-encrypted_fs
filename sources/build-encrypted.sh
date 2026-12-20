#!/bin/bash

# Sestaveni s jednou sadou demo tasku sifrovaneho FS; sada je povinna.
# Pouziti: ./build-encrypted.sh <KIV-DPP-01|KIV-DPP-02|NONE> <bcast|pipe|uart>
#   bcast - demo sifrovaneho broadcastu
#   pipe  - demo rour (plaintext a sifrovane)
#   uart  - sifrovany UART s PC skriptem misc/uart_peer/uart_peer.py
# Bez tasku (jen puvodni KIV-RTOS) sestavi ./build.sh. Cisteni build adresaru resi ./build.sh clean.

DEMO_SET=$2

if [ "$DEMO_SET" != "bcast" ] && [ "$DEMO_SET" != "pipe" ] && [ "$DEMO_SET" != "uart" ]; then
    echo "Missing or unknown demo set: '${DEMO_SET:-}' (required: bcast, pipe or uart)"
    echo "Usage: $0 <KIV-DPP-01|KIV-DPP-02|NONE> <bcast|pipe|uart>"
    exit 1
fi

mkdir -p build >/dev/null 2>&1
cd build

EXPANSION_BOARD=NONE
if [ "$1" == "KIV-DPP-01" ]; then
    EXPANSION_BOARD=KIVDPP01
elif [ "$1" == "KIV-DPP-02" ]; then
    EXPANSION_BOARD=KIVDPP02
fi

# DEMO_SET se predava vzdy, aby v CMake cache nezustala sada z minuleho sestaveni
cmake -G "Unix Makefiles" -DCMAKE_TOOLCHAIN_FILE="../misc/cmake/toolchain-arm-none-eabi-rpi0.cmake" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DUSE_EXPANSION_BOARD=$EXPANSION_BOARD -DDEMO_SET=$DEMO_SET ..

cmake --build . --parallel
