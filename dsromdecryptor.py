#!/usr/bin/env python3
"""
DSRomEncryptor by Gericom - Python port
Encrypts Nintendo DS/DSi ROM files
"""

import argparse, struct, sys
from pathlib import Path


# CRC-16 Implementation
CRC16_TABLE = [
    0x0000, 0xC0C1, 0xC181, 0x0140, 0xC301, 0x03C0, 0x0280, 0xC241, 0xC601, 0x06C0, 0x0780, 0xC741, 0x0500,
    0xC5C1, 0xC481, 0x0440, 0xCC01, 0x0CC0, 0x0D80, 0xCD41, 0x0F00, 0xCFC1, 0xCE81, 0x0E40, 0x0A00, 0xCAC1,
    0xCB81, 0x0B40, 0xC901, 0x09C0, 0x0880, 0xC841, 0xD801, 0x18C0, 0x1980, 0xD941, 0x1B00, 0xDBC1, 0xDA81,
    0x1A40, 0x1E00, 0xDEC1, 0xDF81, 0x1F40, 0xDD01, 0x1DC0, 0x1C80, 0xDC41, 0x1400, 0xD4C1, 0xD581, 0x1540,
    0xD701, 0x17C0, 0x1680, 0xD641, 0xD201, 0x12C0, 0x1380, 0xD341, 0x1100, 0xD1C1, 0xD081, 0x1040, 0xF001,
    0x30C0, 0x3180, 0xF141, 0x3300, 0xF3C1, 0xF281, 0x3240, 0x3600, 0xF6C1, 0xF781, 0x3740, 0xF501, 0x35C0,
    0x3480, 0xF441, 0x3C00, 0xFCC1, 0xFD81, 0x3D40, 0xFF01, 0x3FC0, 0x3E80, 0xFE41, 0xFA01, 0x3AC0, 0x3B80,
    0xFB41, 0x3900, 0xF9C1, 0xF881, 0x3840, 0x2800, 0xE8C1, 0xE981, 0x2940, 0xEB01, 0x2BC0, 0x2A80, 0xEA41,
    0xEE01, 0x2EC0, 0x2F80, 0xEF41, 0x2D00, 0xEDC1, 0xEC81, 0x2C40, 0xE401, 0x24C0, 0x2580, 0xE541, 0x2700,
    0xE7C1, 0xE681, 0x2640, 0x2200, 0xE2C1, 0xE381, 0x2340, 0xE101, 0x21C0, 0x2080, 0xE041, 0xA001, 0x60C0,
    0x6180, 0xA141, 0x6300, 0xA3C1, 0xA281, 0x6240, 0x6600, 0xA6C1, 0xA781, 0x6740, 0xA501, 0x65C0, 0x6480,
    0xA441, 0x6C00, 0xACC1, 0xAD81, 0x6D40, 0xAF01, 0x6FC0, 0x6E80, 0xAE41, 0xAA01, 0x6AC0, 0x6B80, 0xAB41,
    0x6900, 0xA9C1, 0xA881, 0x6840, 0x7800, 0xB8C1, 0xB981, 0x7940, 0xBB01, 0x7BC0, 0x7A80, 0xBA41, 0xBE01,
    0x7EC0, 0x7F80, 0xBF41, 0x7D00, 0xBDC1, 0xBC81, 0x7C40, 0xB401, 0x74C0, 0x7580, 0xB541, 0x7700, 0xB7C1,
    0xB681, 0x7640, 0x7200, 0xB2C1, 0xB381, 0x7340, 0xB101, 0x71C0, 0x7080, 0xB041, 0x5000, 0x90C1, 0x9181,
    0x5140, 0x9301, 0x53C0, 0x5280, 0x9241, 0x9601, 0x56C0, 0x5780, 0x9741, 0x5500, 0x95C1, 0x9481, 0x5440,
    0x9C01, 0x5CC0, 0x5D80, 0x9D41, 0x5F00, 0x9FC1, 0x9E81, 0x5E40, 0x5A00, 0x9AC1, 0x9B81, 0x5B40, 0x9901,
    0x59C0, 0x5880, 0x9841, 0x8801, 0x48C0, 0x4980, 0x8941, 0x4B00, 0x8BC1, 0x8A81, 0x4A40, 0x4E00, 0x8EC1,
    0x8F81, 0x4F40, 0x8D01, 0x4DC0, 0x4C80, 0x8C41, 0x4400, 0x84C1, 0x8581, 0x4540, 0x8701, 0x47C0, 0x4680,
    0x8641, 0x8201, 0x42C0, 0x4380, 0x8341, 0x4100, 0x81C1, 0x8081, 0x4040
]


def calculate_crc16(data: bytes) -> int:
    """Calculate CRC-16 of data"""
    result = 0xFFFF
    for byte in data:
        result = (result >> 8) ^ CRC16_TABLE[(result ^ byte) & 0xFF]
    return result & 0xFFFF


# Blowfish Implementation
class Blowfish:
    P_TABLE_ENTRY_COUNT = 18
    S_BOX_COUNT = 4
    S_BOX_ENTRY_COUNT = 256
    KEY_TABLE_P_TABLE_LENGTH = P_TABLE_ENTRY_COUNT * 4
    KEY_TABLE_S_BOXES_LENGTH = S_BOX_COUNT * S_BOX_ENTRY_COUNT * 4
    KEY_TABLE_LENGTH = KEY_TABLE_P_TABLE_LENGTH + KEY_TABLE_S_BOXES_LENGTH
    BLOCK_LENGTH = 8

    def __init__(self, key_table: bytes):
        if len(key_table) < self.KEY_TABLE_LENGTH:
            raise ValueError("Key table length is invalid")

        # Read P table (18 uint32s)
        self.p_table = list(struct.unpack('<18I', key_table[0:72]))

        # Read S-boxes (4 boxes of 256 uint32s each)
        self.s_boxes = []
        offsets = [0x48, 0x448, 0x848, 0xC48]
        for offset in offsets:
            box = list(struct.unpack('<256I', key_table[offset:offset + 1024]))
            self.s_boxes.append(box)

    def encrypt_block(self, data: bytearray, offset: int = 0):
        """Encrypt 8 bytes in-place"""
        val = struct.unpack('<Q', data[offset:offset + 8])[0]
        encrypted = self.encrypt_u64(val)
        struct.pack_into('<Q', data, offset, encrypted)

    def encrypt_u64(self, val: int) -> int:
        """Encrypt a single 64-bit value"""
        y = val & 0xFFFFFFFF
        x = (val >> 32) & 0xFFFFFFFF

        for i in range(16):
            z = (self.p_table[i] ^ x) & 0xFFFFFFFF
            a = self.s_boxes[0][(z >> 24) & 0xFF]
            b = self.s_boxes[1][(z >> 16) & 0xFF]
            c = self.s_boxes[2][(z >> 8) & 0xFF]
            d = self.s_boxes[3][z & 0xFF]
            # C# operator precedence: + before ^
            # So c ^ b + a means c ^ (b + a)
            x = ((d + (c ^ ((b + a) & 0xFFFFFFFF))) & 0xFFFFFFFF) ^ y
            x &= 0xFFFFFFFF
            y = z

        return ((x ^ self.p_table[16]) | ((y ^ self.p_table[17]) << 32)) & 0xFFFFFFFFFFFFFFFF

    def encrypt(self, data: bytearray):
        """Encrypt data in-place (must be multiple of 8 bytes)"""
        if len(data) % 8 != 0:
            raise ValueError("Data length must be multiple of 8")
        for i in range(0, len(data), 8):
            self.encrypt_block(data, i)


# Key Transform
def transform_table(game_code: int, level: int, modulo: int, key_table: bytes) -> bytearray:
    """Transform blowfish table based on game code and level"""
    new_table = bytearray(key_table[:Blowfish.KEY_TABLE_LENGTH])

    key_code = bytearray(12)
    struct.pack_into('<I', key_code, 0, game_code & 0xFFFFFFFF)
    struct.pack_into('<I', key_code, 4, (game_code >> 1) & 0xFFFFFFFF)
    struct.pack_into('<I', key_code, 8, (game_code << 1) & 0xFFFFFFFF)

    if level >= 1:
        apply_key_code(key_code, modulo, new_table)
    if level >= 2:
        apply_key_code(key_code, modulo, new_table)

    val4 = struct.unpack('<I', key_code[4:8])[0]
    val8 = struct.unpack('<I', key_code[8:12])[0]
    struct.pack_into('<I', key_code, 4, (val4 << 1) & 0xFFFFFFFF)
    struct.pack_into('<I', key_code, 8, (val8 >> 1) & 0xFFFFFFFF)

    if level >= 3:
        apply_key_code(key_code, modulo, new_table)

    return new_table


def apply_key_code(key_code: bytearray, modulo: int, key_table: bytearray):
    """Apply key code transformation to key table"""
    blowfish = Blowfish(bytes(key_table))
    # Encrypt in-place using offsets, not slices (slices create copies!)
    blowfish.encrypt_block(key_code, 4)  # Encrypt key_code[4:12]
    blowfish.encrypt_block(key_code, 0)  # Encrypt key_code[0:8]

    # XOR P table with key_code (big endian read)
    for i in range(Blowfish.P_TABLE_ENTRY_COUNT):
        table_val = struct.unpack('<I', key_table[i * 4:(i * 4) + 4])[0]
        key_val = struct.unpack('>I', key_code[(i * 4) % modulo:((i * 4) % modulo) + 4])[0]
        struct.pack_into('<I', key_table, i * 4, table_val ^ key_val)

    scratch = bytearray(8)
    for i in range(0, Blowfish.KEY_TABLE_LENGTH, Blowfish.BLOCK_LENGTH):
        blowfish = Blowfish(bytes(key_table))
        blowfish.encrypt(scratch)
        key_table[i:i + 4] = scratch[4:8]
        key_table[i + 4:i + 8] = scratch[0:4]


# Blowfish Locator
class BlowfishLocator:
    NTR_BLOWFISH_NAME = "ntrBlowfish.bin"
    TWL_BLOWFISH_NAME = "twlBlowfish.bin"
    TWL_DEV_BLOWFISH_NAME = "twlDevBlowfish.bin"
    BIOS_NDS_7_NAME = "biosnds7.rom"
    BIOS_DSI_7_NAME = "biosdsi7.rom"
    BIOS_NDS_7_LENGTH = 0x4000
    BIOS_NDS_7_BLOWFISH_OFFSET = 0x30
    BIOS_DSI_7_LENGTH = 0x10000
    BIOS_DSI_7_BLOWFISH_OFFSET = 0xC6D0

    def __init__(self):
        self.app_dir = Path(__file__).parent

    def try_get_ntr_blowfish(self):
        """Try to get NTR blowfish key"""
        # Try direct file
        blowfish = self._try_load_file(self.NTR_BLOWFISH_NAME)
        if blowfish and len(blowfish) == Blowfish.KEY_TABLE_LENGTH:
            return blowfish

        # Try from BIOS dump
        bios = self._try_load_file(self.BIOS_NDS_7_NAME)
        if bios and len(bios) == self.BIOS_NDS_7_LENGTH:
            offset = self.BIOS_NDS_7_BLOWFISH_OFFSET
            return bios[offset:offset + Blowfish.KEY_TABLE_LENGTH]

        return None

    def try_get_twl_blowfish(self):
        """Try to get TWL blowfish key"""
        # Try direct file
        blowfish = self._try_load_file(self.TWL_BLOWFISH_NAME)
        if blowfish and len(blowfish) == Blowfish.KEY_TABLE_LENGTH:
            return blowfish

        # Try from BIOS dump
        bios = self._try_load_file(self.BIOS_DSI_7_NAME)
        if bios and len(bios) == self.BIOS_DSI_7_LENGTH:
            offset = self.BIOS_DSI_7_BLOWFISH_OFFSET
            return bios[offset:offset + Blowfish.KEY_TABLE_LENGTH]

        return None

    def try_get_twl_dev_blowfish(self):
        """Try to get TWL dev blowfish key"""
        return self._try_load_file(self.TWL_DEV_BLOWFISH_NAME)

    def _try_load_file(self, filename: str):
        """Try to load file from application directory"""
        try:
            return (self.app_dir / filename).read_bytes()
        except:
            return None


# Main Program
SECURE_AREA_ID = 0x6A624F7972636E65  # "encryObj"
ROM_HEADER_GAME_CODE_OFFSET = 0xC
ROM_HEADER_UNIT_CODE_OFFSET = 0x12
ROM_HEADER_TWL_FLAGS_OFFSET = 0x1C
ROM_HEADER_ARM9_OFFSET_OFFSET = 0x20
ROM_HEADER_SECURE_AREA_CRC_OFFSET = 0x6C
ROM_HEADER_NTR_AREA_END_OFFSET = 0x90
ROM_HEADER_TWL_AREA_START_OFFSET = 0x92
ROM_HEADER_CRC_OFFSET = 0x15E
ROM_NTR_BLOWFISH_P_TABLE_OFFSET = 0x1600
ROM_NTR_BLOWFISH_S_BOXES_OFFSET = 0x1C00
ROM_SECURE_AREA_START_OFFSET = 0x4000
ROM_ENCRYPTED_SECURE_AREA_END_OFFSET = 0x4800
ROM_SECURE_AREA_END_OFFSET = 0x8000
ROM_TWL_BLOWFISH_P_TABLE_OFFSET = 0x600
ROM_TWL_BLOWFISH_S_BOXES_OFFSET = 0xC00
TWL_CHUNK_SHIFT = 19
TWL_CHUNK_SIZE = 0x80000
UNIT_CODE_TWL_FLAG = 2
TWL_FLAGS_HAS_TWL_EXCLUSIVE_AREA_FLAG = 1


def insert_test_patterns(rom_data: bytearray):
    """Insert test patterns into ROM"""
    rom_data[0x3000:0x3008] = bytes([0xFF, 0x00, 0xFF, 0x00, 0xAA, 0x55, 0xAA, 0x55])

    for i in range(8, 0x200):
        rom_data[0x3000 + i] = i & 0xFF

    for i in range(0x200):
        rom_data[0x3200 + i] = 0xFF - (i & 0xFF)

    rom_data[0x3400:0x3600] = bytes(0x200)  # 0x00
    rom_data[0x3600:0x3800] = bytes([0xFF] * 0x200)
    rom_data[0x3800:0x3A00] = bytes([0x0F] * 0x200)
    rom_data[0x3A00:0x3C00] = bytes([0xF0] * 0x200)
    rom_data[0x3C00:0x3E00] = bytes([0x55] * 0x200)
    rom_data[0x3E00:0x3FFF] = bytes([0xAA] * 0x1FF)
    rom_data[0x3FFF] = 0


def should_rom_have_twl_area(rom_data: bytearray) -> bool:
    """Check if ROM should have TWL area"""
    return (rom_data[ROM_HEADER_UNIT_CODE_OFFSET] & UNIT_CODE_TWL_FLAG) != 0 and \
           (rom_data[ROM_HEADER_TWL_FLAGS_OFFSET] & TWL_FLAGS_HAS_TWL_EXCLUSIVE_AREA_FLAG) != 0


def process_rom(input_path: str, output_path: str, use_dsi_dev: bool):
    """Main ROM processing function"""
    locator = BlowfishLocator()

    # Load NTR blowfish
    ntr_blowfish = locator.try_get_ntr_blowfish()
    if not ntr_blowfish:
        print("Error: Could not load ntr blowfish key.")
        return False

    # Load ROM
    rom_data = bytearray(Path(input_path).read_bytes())

    # Get game code and transform NTR table
    game_code = struct.unpack('<I', rom_data[ROM_HEADER_GAME_CODE_OFFSET:ROM_HEADER_GAME_CODE_OFFSET + 4])[0]
    ntr_table = transform_table(game_code, 2, 8, ntr_blowfish)

    # Copy NTR table to ROM
    rom_data[ROM_NTR_BLOWFISH_P_TABLE_OFFSET:ROM_NTR_BLOWFISH_P_TABLE_OFFSET + Blowfish.KEY_TABLE_P_TABLE_LENGTH] = \
        ntr_table[0:Blowfish.KEY_TABLE_P_TABLE_LENGTH]
    rom_data[ROM_NTR_BLOWFISH_S_BOXES_OFFSET:ROM_NTR_BLOWFISH_S_BOXES_OFFSET + Blowfish.KEY_TABLE_S_BOXES_LENGTH] = \
        ntr_table[Blowfish.KEY_TABLE_P_TABLE_LENGTH:Blowfish.KEY_TABLE_P_TABLE_LENGTH + Blowfish.KEY_TABLE_S_BOXES_LENGTH]

    # Insert test patterns
    insert_test_patterns(rom_data)

    # Process secure area
    arm9_offset = struct.unpack('<I', rom_data[ROM_HEADER_ARM9_OFFSET_OFFSET:ROM_HEADER_ARM9_OFFSET_OFFSET + 4])[0]
    if ROM_SECURE_AREA_END_OFFSET - arm9_offset > 0:
        secure_crc = calculate_crc16(rom_data[arm9_offset:ROM_SECURE_AREA_END_OFFSET])
        existing_crc = struct.unpack('<H', rom_data[ROM_HEADER_SECURE_AREA_CRC_OFFSET:ROM_HEADER_SECURE_AREA_CRC_OFFSET + 2])[0]

        if existing_crc != secure_crc:
            # Encrypt secure area
            secure_table = transform_table(game_code, 3, 8, ntr_blowfish)
            blowfish = Blowfish(bytes(secure_table))

            # Encrypt secure area ID
            encrypted_id = blowfish.encrypt_u64(SECURE_AREA_ID)
            encrypted_id = Blowfish(bytes(ntr_table)).encrypt_u64(encrypted_id)
            struct.pack_into('<Q', rom_data, ROM_SECURE_AREA_START_OFFSET, encrypted_id)

            # Encrypt secure area data
            for offset in range(ROM_SECURE_AREA_START_OFFSET + 8, ROM_ENCRYPTED_SECURE_AREA_END_OFFSET, 8):
                blowfish.encrypt_block(rom_data, offset)

            # Update secure area CRC
            secure_crc = calculate_crc16(rom_data[arm9_offset:ROM_SECURE_AREA_END_OFFSET])
            struct.pack_into('<H', rom_data, ROM_HEADER_SECURE_AREA_CRC_OFFSET, secure_crc)

    # Process TWL area
    try:
        if should_rom_have_twl_area(rom_data):
            twl_area_start = struct.unpack('<H', rom_data[ROM_HEADER_TWL_AREA_START_OFFSET:ROM_HEADER_TWL_AREA_START_OFFSET + 2])[0] * TWL_CHUNK_SIZE

            if twl_area_start == 0:
                # Add TWL area to ROM
                twl_area_start_value = (len(rom_data) + (TWL_CHUNK_SIZE - 1)) >> TWL_CHUNK_SHIFT
                twl_area_start = twl_area_start_value * TWL_CHUNK_SIZE
                struct.pack_into('<H', rom_data, ROM_HEADER_NTR_AREA_END_OFFSET, twl_area_start_value)
                struct.pack_into('<H', rom_data, ROM_HEADER_TWL_AREA_START_OFFSET, twl_area_start_value)
                rom_data.extend(bytes(twl_area_start + 0x8000 - len(rom_data)))

            # Get TWL table
            if use_dsi_dev:
                twl_table = locator.try_get_twl_dev_blowfish()
                if not twl_table:
                    print("Error: Could not load twl dev blowfish key.")
                    return False
            else:
                twl_blowfish = locator.try_get_twl_blowfish()
                if not twl_blowfish:
                    print("Error: Could not load twl blowfish key.")
                    return False
                twl_table = transform_table(game_code, 1, 8, twl_blowfish)

            # Copy TWL table to ROM
            rom_data[twl_area_start + ROM_TWL_BLOWFISH_P_TABLE_OFFSET:twl_area_start + ROM_TWL_BLOWFISH_P_TABLE_OFFSET + Blowfish.KEY_TABLE_P_TABLE_LENGTH] = \
                twl_table[0:Blowfish.KEY_TABLE_P_TABLE_LENGTH]
            rom_data[twl_area_start + ROM_TWL_BLOWFISH_S_BOXES_OFFSET:twl_area_start + ROM_TWL_BLOWFISH_S_BOXES_OFFSET + Blowfish.KEY_TABLE_S_BOXES_LENGTH] = \
                twl_table[Blowfish.KEY_TABLE_P_TABLE_LENGTH:Blowfish.KEY_TABLE_P_TABLE_LENGTH + Blowfish.KEY_TABLE_S_BOXES_LENGTH]
    except Exception as e:
        print(f"Warning: Couldn't insert twl blowfish: {e}")

    # Fix header CRC
    header_crc = calculate_crc16(rom_data[0:ROM_HEADER_CRC_OFFSET])
    struct.pack_into('<H', rom_data, ROM_HEADER_CRC_OFFSET, header_crc)

    # Write output
    Path(output_path).write_bytes(rom_data)
    return True


def main():
    parser = argparse.ArgumentParser(
        description='DSRomEncryptor by Gericom - Encrypts Nintendo DS/DSi ROM files',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument('input_path', help='Path to input .nds file')
    parser.add_argument('output_path', help='Path to output .nds file')
    parser.add_argument('--dsidev', action='store_true', help='Use DSi dev blowfish')

    args = parser.parse_args()

    success = process_rom(args.input_path, args.output_path, args.dsidev)
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
