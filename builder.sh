#!/bin/bash

# Check for the BlocksDS environment
: "${BLOCKSDS:?Environment variable BLOCKSDS is not set}"
: "${ARM_NONE_EABI_PATH:?Environment variable ARM_NONE_EABI_PATH is not set}"

# Ensure we have the required keys
if [[ ! -f "biosnds7.rom" ]]; then
  echo "Fatal: biosnds7.rom not found in the current directory."
  exit 1
fi
if [[ ! -f "biosdsi7.rom" ]]; then
  echo "Fatal: biosdsi7.rom not found in the current directory."
  exit 1
fi

mkdir -p build
mkdir -p dist

# Clone required repos and subrepos
git clone --depth=1 https://github.com/LNH-team/dspico-firmware build/dspico-firmware
(cd build/dspico-firmware && git submodule update --init)
(cd build/dspico-firmware/pico-sdk && git submodule update --init)
git clone --depth=1 --recursive https://github.com/davidgfnet/dspico-bootloader build/dspico-bootloader
git clone --depth=1 --recursive https://github.com/LNH-team/dspico-dldi build/dspico-dldi

# Build DLDI and bootloader
(cd build/dspico-dldi && make all)
(cd build/dspico-bootloader && make all)
# DLDI patch the bootloader
$BLOCKSDS/tools/dlditool/dlditool build/dspico-dldi/DSpico.dldi build/dspico-bootloader/BOOTLOADER.nds
# Encrypt NDS
./dsromdecryptor.py build/dspico-bootloader/BOOTLOADER.nds build/dspico-firmware/roms/default.nds

# Build firmware using the previous bootloader ROM
(cd build/dspico-firmware && ./compile.sh)

# Output dir
cp build/dspico-firmware/build/DSpico.* dist/


