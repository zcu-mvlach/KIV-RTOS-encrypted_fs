CMAKE_MINIMUM_REQUIRED(VERSION 3.14)

PROJECT(kiv_os_rpios CXX C ASM)

SET(USE_EXPANSION_BOARD "KIVDPP02" CACHE STRING "Type of expansion board connected to RPi0 (KIVDPP02, KIVDPP01 or NONE)")

SET(CMAKE_EXECUTABLE_SUFFIX ".elf" CACHE STRING "Executable suffix" FORCE)

IF (NOT STANDALONE_BUILD)
    SET(COMPLETE_BUILD ON CACHE INTERNAL "Complete build with standard library and userspace")
ENDIF()

ADD_DEFINITIONS(-g)

INCLUDE_DIRECTORIES("${CMAKE_CURRENT_SOURCE_DIR}/kernel/include/")

INCLUDE_DIRECTORIES("${CMAKE_CURRENT_SOURCE_DIR}/stdlib/include/")

INCLUDE_DIRECTORIES("${CMAKE_CURRENT_SOURCE_DIR}/stdutils/include/")

# budeme vyvijet jen pro RPi0, takze tady proste natvrdo napiseme cesty k hlavickam a pridame define
INCLUDE_DIRECTORIES("${CMAKE_CURRENT_SOURCE_DIR}/kernel/include/board/rpi0/")
ADD_DEFINITIONS(-DRPI0)

IF (USE_EXPANSION_BOARD STREQUAL "KIVDPP02")
    ADD_DEFINITIONS(-DEXPANSION_BOARD=KIVDPP02)
ELSEIF (USE_EXPANSION_BOARD STREQUAL "KIVDPP01")
    ADD_DEFINITIONS(-DEXPANSION_BOARD=KIVDPP01)
ELSEIF (USE_EXPANSION_BOARD STREQUAL "NONE")
    ADD_DEFINITIONS(-DNO_EXPANSION_BOARD)
ELSE()
    MESSAGE(FATAL_ERROR "Unknown expansion board type: ${USE_EXPANSION_BOARD}. Supported types are KIVDPP02, KIVDPP01 or NONE.")
ENDIF()

MESSAGE(STATUS "Building for RPi0 with expansion board: ${USE_EXPANSION_BOARD}")

# sada demo tasku: none (vychozi, jen puvodni tasky), bcast, pipe nebo uart (sifrovany UART s PC skriptem)
# -DDEMO_SET plati jen pro jedno nakonfigurovani (build-encrypted.sh): hodnota se z cache hned odstrani,
# takze bezne ./build.sh vzdy sestavi vychozi sadu bez ohledu na predchozi sestaveni
IF (DEFINED CACHE{DEMO_SET})
    SET(DEMO_SET_REQUESTED "$CACHE{DEMO_SET}")
    UNSET(DEMO_SET CACHE)
    SET(DEMO_SET "${DEMO_SET_REQUESTED}")
ELSE()
    SET(DEMO_SET "none")
ENDIF()

IF (DEMO_SET STREQUAL "bcast")
    ADD_DEFINITIONS(-DDEMO_SET_BCAST)
ELSEIF (DEMO_SET STREQUAL "pipe")
    ADD_DEFINITIONS(-DDEMO_SET_PIPE)
ELSEIF (DEMO_SET STREQUAL "uart")
    ADD_DEFINITIONS(-DDEMO_SET_UART)
ELSEIF (DEMO_SET STREQUAL "none")
    # bez demo tasku
ELSE()
    MESSAGE(FATAL_ERROR "Unknown demo set: ${DEMO_SET}. Supported sets are none, bcast, pipe or uart.")
ENDIF()

MESSAGE(STATUS "Demo set: ${DEMO_SET}")

# rekurzivne pridame vsechny zdrojaky z kernel podslozky
FILE(GLOB_RECURSE kernel_src "kernel/*.cpp" "kernel/*.c" "kernel/*.h" "kernel/*.hpp" "kernel/*.s")

# pridame knihovnu utilit (ovladani zarizeni z userspace, apod)
FILE(GLOB_RECURSE stdutils_src "stdutils/*.cpp" "stdutils/*.c" "stdutils/*.h" "stdutils/*.hpp" "stdutils/*.s")

# pridame cil - sestavujeme jen kernel
ADD_EXECUTABLE(kernel ${kernel_src})

# specifikujeme linker skript - potrebujeme vlastni definici pametoveho layoutu
SET(KERNEL_LINKER_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/kernel/link.ld")
TARGET_LINK_OPTIONS(kernel PRIVATE -T${KERNEL_LINKER_SCRIPT})

# pridame podslozku - standardni knihovnu
ADD_SUBDIRECTORY(stdlib)

# pridame sifru ChaCha20-Poly1305 z knihovny LibTomCrypt (stahne se pri prvnim konfigurovani)
ADD_SUBDIRECTORY(libs/tomcrypt)

# pridame userspace
ADD_SUBDIRECTORY(userspace)

# prilinkujeme standardni knihovnu a sifru do kernelu
TARGET_LINK_LIBRARIES(kernel kivrtos_tomcrypt kivrtos_stdlib gcc)

# po dokonceni sestaveni musime jeste zkonvertovat vystupy
# 1) zkompilovany ELF soubor na surovou binarni mapu pro RPi bootloader (kernel.img)
# 2) pro pruzkumne ucely i disassembly vysledne binarky
# 3) SREC dump pro UART bootloader
ADD_CUSTOM_COMMAND(
    TARGET kernel POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} ./kernel${CMAKE_EXECUTABLE_SUFFIX} -O binary ./kernel.img
    COMMAND ${CMAKE_OBJDUMP} -l -S -D ./kernel${CMAKE_EXECUTABLE_SUFFIX} > ./kernel.asm
    COMMAND ${CMAKE_OBJCOPY} --srec-forceS3 ./kernel${CMAKE_EXECUTABLE_SUFFIX} -O srec kernel.srec
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
