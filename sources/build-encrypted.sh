#!/bin/bash

# Sestaveni s vybranou sadou demo tasku sifrovaneho FS.
# Pouziti: ./build-encrypted.sh <KIV-DPP-01|KIV-DPP-02|NONE> [bcast|pipe|none]
#   bcast - demo sifrovaneho broadcastu (vychozi)
#   pipe  - demo plaintextovych rour (step 4a)
#   none  - jen puvodni tasky KIV-RTOS
# Cisteni build adresaru resi ./build.sh clean.

DEMO_SET=${2:-bcast}

if [ "$DEMO_SET" != "bcast" ] && [ "$DEMO_SET" != "pipe" ] && [ "$DEMO_SET" != "none" ]; then
    echo "Unknown demo set: $DEMO_SET (supported: bcast, pipe, none)"
    echo "Usage: $0 <KIV-DPP-01|KIV-DPP-02|NONE> [bcast|pipe|none]"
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
