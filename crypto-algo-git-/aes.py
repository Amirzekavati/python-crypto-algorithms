from typing import List

class AES:
    # =============================================================================
    #                            AES CONSTANTS
    # =============================================================================

    #: S-Box for SubBytes (encryption)
    S_BOX = [
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    ]

    #: Inverse S-Box for InvSubBytes (decryption)
    INV_S_BOX = [
        0x52,0x09,0x6A,0xD5,0x30,0x36,0xA5,0x38,0xBF,0x40,0xA3,0x9E,0x81,0xF3,0xD7,0xFB,
        0x7C,0xE3,0x39,0x82,0x9B,0x2F,0xFF,0x87,0x34,0x8E,0x43,0x44,0xC4,0xDE,0xE9,0xCB,
        0x54,0x7B,0x94,0x32,0xA6,0xC2,0x23,0x3D,0xEE,0x4C,0x95,0x0B,0x42,0xFA,0xC3,0x4E,
        0x08,0x2E,0xA1,0x66,0x28,0xD9,0x24,0xB2,0x76,0x5B,0xA2,0x49,0x6D,0x8B,0xD1,0x25,
        0x72,0xF8,0xF6,0x64,0x86,0x68,0x98,0x16,0xD4,0xA4,0x5C,0xCC,0x5D,0x65,0xB6,0x92,
        0x6C,0x70,0x48,0x50,0xFD,0xED,0xB9,0xDA,0x5E,0x15,0x46,0x57,0xA7,0x8D,0x9D,0x84,
        0x90,0xD8,0xAB,0x00,0x8C,0xBC,0xD3,0x0A,0xF7,0xE4,0x58,0x05,0xB8,0xB3,0x45,0x06,
        0xD0,0x2C,0x1E,0x8F,0xCA,0x3F,0x0F,0x02,0xC1,0xAF,0xBD,0x03,0x01,0x13,0x8A,0x6B,
        0x3A,0x91,0x11,0x41,0x4F,0x67,0xDC,0xEA,0x97,0xF2,0xCF,0xCE,0xF0,0xB4,0xE6,0x73,
        0x96,0xAC,0x74,0x22,0xE7,0xAD,0x35,0x85,0xE2,0xF9,0x37,0xE8,0x1C,0x75,0xDF,0x6E,
        0x47,0xF1,0x1A,0x71,0x1D,0x29,0xC5,0x89,0x6F,0xB7,0x62,0x0E,0xAA,0x18,0xBE,0x1B,
        0xFC,0x56,0x3E,0x4B,0xC6,0xD2,0x79,0x20,0x9A,0xDB,0xC0,0xFE,0x78,0xCD,0x5A,0xF4,
        0x1F,0xDD,0xA8,0x33,0x88,0x07,0xC7,0x31,0xB1,0x12,0x10,0x59,0x27,0x80,0xEC,0x5F,
        0x60,0x51,0x7F,0xA9,0x19,0xB5,0x4A,0x0D,0x2D,0xE5,0x7A,0x9F,0x93,0xC9,0x9C,0xEF,
        0xA0,0xE0,0x3B,0x4D,0xAE,0x2A,0xF5,0xB0,0xC8,0xEB,0xBB,0x3C,0x83,0x53,0x99,0x61,
        0x17,0x2B,0x04,0x7E,0xBA,0x77,0xD6,0x26,0xE1,0x69,0x14,0x63,0x55,0x21,0x0C,0x7D
    ]

    #: Round constant for Key Expansion
    RCON = [
        0x00000000,
        0x01000000,
        0x02000000,
        0x04000000,
        0x08000000,
        0x10000000,
        0x20000000,
        0x40000000,
        0x80000000,
        0x1b000000,
        0x36000000,
        0x6c000000,
        0xd8000000,
        0xab000000,
        0x4d000000,
        0x9a000000
    ]

    #: Number of columns (Nb) is always 4 for AES
    NB = 4

    # Key lengths -> (Nk, Nr) mapping
    # Nk = Number of 32-bit words in key, Nr = Number of rounds
    KEY_SIZES = {
        16: (4, 10),  # 128-bit
        24: (6, 12),  # 192-bit
        32: (8, 14)   # 256-bit
    }


    def __init__(self, key: bytes):
        """
        Initialize AES instance with the given key.
        :param key: Key as bytes (16, 24, or 32 bytes).
        """
        # TODO: Store the key as instance variable
        # TODO: Store the length of the key
        # TODO: Generate expanded key by calling key_expansion()
        # TODO: Store the number of rounds (Nr) from KEY_SIZES
        self.key = key  # FIXME
        len_key = len(key)   # FIXME        
        self.expanded_key = AES.key_expansion(key)  # FIXME: call key_expansion()
        self.Nr = AES.KEY_SIZES[len_key][1]   # FIXME: get from KEY_SIZES


    # =============================================================================
    #                        HELPER & UTILITY FUNCTIONS
    # =============================================================================

    @staticmethod
    def sub_word(word: int) -> int:
        """
        Apply the S-Box to a 4-byte word.
        
        HINT: 
        - Extract each byte from the 32-bit word
        - Apply S_BOX lookup to each byte
        - Recombine into a 32-bit integer
        
        :param word: 32-bit integer
        :return: Word after S-Box substitution
        """
        # TODO: Extract 4 bytes from word (most significant to least)
        # TODO: Apply S_BOX to each byte
        # TODO: Combine back into integer
        
        b0 = AES.S_BOX[(word >> 24) & 0xFF]
        b1 = AES.S_BOX[(word >> 16) & 0xFF]
        b2 = AES.S_BOX[(word >> 8) & 0xFF]
        b3 = AES.S_BOX[word & 0xFF]
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3

    @staticmethod
    def rot_word(word: int) -> int:
        """
        Cyclically permute the bytes of a word (rotate left by 1 byte).
        
        Example: word = [b0, b1, b2, b3] -> returns [b1, b2, b3, b0]
        
        HINT:
        - Extract bytes
        - Rotate left by one position
        - Recombine
        
        :param word: 32-bit integer
        :return: Rotated word
        """
        # TODO: Extract 4 bytes from word
        # TODO: Rotate bytes: move byte 1 to position 0, byte 2 to 1, etc.
        # TODO: Combine back into integer
        return ((word << 8) & 0xFFFFFFFF) | ((word >> 24) & 0xFF)


    @staticmethod
    def bytes_to_matrix(b: bytes) -> List[List[int]]:
        """
        Converts a 16-byte array into a 4x4 matrix (column-major order).
        
        AES uses column-major order: 
        - First 4 bytes go to column 0 (rows 0-3)
        - Next 4 bytes go to column 1 (rows 0-3)
        - Etc.
        
        Example: b[0] -> state[0][0], b[1] -> state[1][0], b[4] -> state[0][1]
        
        :param b: 16-byte input
        :return: 4x4 matrix as list of rows
        """
        # TODO: Create empty 4x4 matrix (list of 4 rows, each with 4 columns)
        # TODO: Fill in column-major order
        return [[b[i + 4*j]for j in range(4)] for i in range(4)]

    @staticmethod
    def matrix_to_bytes(matrix: List[List[int]]) -> bytes:
        """
        Converts a 4x4 matrix back to a bytes object (column-major order).
        
        Inverse of bytes_to_matrix
        
        :param matrix: 4x4 state matrix
        :return: 16-byte output
        """
        # TODO: Extract bytes in column-major order
        # TODO: Convert to bytes object
        return bytes(matrix[i][j] for j in range(4) for i in range(4))

    @staticmethod
    def xor_bytes(a: bytes, b: bytes) -> bytes:
        """
        XOR two byte strings of the same length.
        
        :param a: First byte string
        :param b: Second byte string
        :return: XOR result
        """
        # TODO: XOR each byte of a with corresponding byte of b
        return bytes(i ^ j for i, j in zip(a, b))


    @staticmethod
    def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
        """
        Applies PKCS7 padding to make data a multiple of the block size.
        
        PKCS7: If block_size = 16 and data is 14 bytes, add 2 bytes of value 0x02.
        If data is already multiple, add full block of 0x10 (16).
        
        :param data: Input data
        :param block_size: Block size (16 for AES)
        :return: Padded data
        """
        # TODO: Calculate padding length
        # TODO: Create padding bytes
        # TODO: Append padding to data
        pad_len = block_size - (len(data) % block_size)
        return data + bytes([pad_len] * pad_len)

    @staticmethod
    def pkcs7_unpad(data: bytes) -> bytes:
        """
        Removes PKCS7 padding from data.
        
        HINT: The last byte indicates the padding length
        
        :param data: Padded data
        :return: Unpadded data
        """
        # TODO: Get padding length from last byte
        # TODO: Verify padding is correct (optional)
        # TODO: Remove padding and return
        pad_len = data[-1]
        return data[:-pad_len]

    # =============================================================================
    #                          KEY EXPANSION
    # =============================================================================

    @staticmethod
    def key_expansion(key: bytes) -> List[int]:
        """
        Given a key (128, 192, or 256 bits), generate the expanded key schedule.
        
        Algorithm:
        1. Convert key bytes to words (each word = 4 bytes, big-endian)
        2. Generate Nb*(Nr+1) words
        3. For i from Nk to end:
           - temp = previous word
           - If i % Nk == 0: apply RotWord, SubWord, XOR with RCON
           - Else if Nk > 6 and i % Nk == 4: apply SubWord
           - expanded_words[i] = expanded_words[i - Nk] XOR temp
        
        :param key: Original key as bytes
        :return: Expanded key as list of 32-bit integers
        """
        
        key_size = len(key)
        # print(key_size)
        if key_size not in AES.KEY_SIZES:
            raise ValueError("Key must be 128, 192, or 256 bits (16, 24, or 32 bytes).")

        Nk, Nr = AES.KEY_SIZES[key_size]
        
        # TODO: Convert key bytes to initial words (list of integers)
        key_words = []
        # Hint: Use a loop: for i in range(0, key_size, 4):
        #       Combine 4 bytes into 32-bit integer
        for i in range(0, key_size, 4):
            key_words.append(
                (key[i] << 24) |
                (key[i+1] << 16) | 
                (key[i+2] << 8) |
                (key[i+3])
            )
        
        # TODO: Initialize expanded_words array with size NB * (Nr + 1)
        # TODO: Copy initial key words to expanded_words
        expanded_words = key_words[:]
        
        # ------------
        # In AES-128
        # ------------
        # wi = f(wi-1)^(wi-4)  if i mod 4 == 0
        # wi = (wi-1) ^ (wi-4) if i mod 4 != 0
        
        # ------------
        # In AES-192
        # ------------
        # wi = f(wi-1)^(wi-6)  if i mod 6 == 0
        # wi = (wi-1) ^ (wi-6) if i mod 6 != 0
        
        # ------------
        # In AES-256
        # ------------
        # wi = f(wi-1)^(wi-8)  if i mod 8 == 0
        # wi = (wi-1) ^ (wi-8) if i mod 4 != 0
        # wi = S(wi-1) ^ (wi-8) if i mod 8 == 4
           
        # TODO: Generate remaining words
        for i in range(Nk, AES.NB * (Nr + 1)):
            # TODO: Get temp = expanded_words[i - 1]
            temp = expanded_words[i-1]
            # TODO: If i % Nk == 0:
            #       Apply rot_word, then sub_word, then XOR with RCON
            if i % Nk == 0:
                temp = AES.sub_word(AES.rot_word(temp)) ^ AES.RCON[i//Nk]
            elif Nk > 6 and i % Nk == 4:
                temp = AES.sub_word(temp)
            # TODO: Else if Nk > 6 and i % Nk == 4:
            #       Apply sub_word only
            
            # TODO: expanded_words[i] = expanded_words[i - Nk] XOR temp
            expanded_words.append(expanded_words[i - Nk] ^ temp)
        
        return expanded_words


    # =============================================================================
    #                      AES ENCRYPTION ROUTINES
    # =============================================================================

    @staticmethod
    def sub_bytes(state: List[List[int]]) -> None:
        """
        Substitute each byte in the state with the S-Box.
        
        HINT: Loop through each cell and replace with S_BOX[byte]
        
        :param state: 4x4 state matrix (modified in place)
        """
        # TODO: Replace each byte with S_BOX lookup
        for i in range(4):
            for j in range(4):
                state[i][j] = AES.S_BOX[state[i][j]]

    @staticmethod
    def shift_rows(state: List[List[int]]) -> None:
        """
        Shift rows to the left.
        
        Row 0: left shift by 0 (no change)
        Row 1: left shift by 1
        Row 2: left shift by 2
        Row 3: left shift by 3
        
        :param state: 4x4 state matrix (modified in place)
        """
        # TODO: Shift row 1 left by 1
        # TODO: Shift row 2 left by 2
        # TODO: Shift row 3 left by 3
        state[1] = state[1][1:] + state[1][:1]
        state[2] = state[2][2:] + state[2][:2]
        state[3] = state[3][3:] + state[3][:3]

    # همه محاسبات در GF(2^8) انجام می‌شود.

    ###
    #جمع = XOR
    #    ضرب = ضرب چندجمله‌ای + کاهش با polynomial خاص
    #    پلی‌نوم AES:
    ###
    
    @staticmethod
    def xtime(a: int) -> int: # multiple to number 2 in galva meidan : in Mixcolumns AES
        """
        Multiply by 2 in the Galois Field GF(2^8) using AES irreducible polynomial x^8 + x^4 + x^3 + x + 1.
        
        Algorithm:
        - Left shift by 1
        - If result > 0xFF, XOR with 0x1B (reduction polynomial)
        - AND with 0xFF to keep within byte
        
        :param a: Byte value to multiply (0-255)
        :return: a * 2 in GF(2^8)
        """
        # TODO: Left shift a by 1
        # TODO: If bit 8 (0x100) is set, XOR with 0x1B
        # TODO: Mask to 0xFF and return
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        return a & 0xFF

    @staticmethod
    def mix_columns(state: List[List[int]]) -> None:
        """
        Mix columns using matrix multiplication in GF(2^8).
        
        Each column is transformed as:
        [02 03 01 01]   [s0]
        [01 02 03 01] * [s1]
        [01 01 02 03]   [s2]
        [03 01 01 02]   [s3]
        
        Use xtime for multiplication by 2, and XOR for addition.
        
        HINT: 
        3 * x = (2 * x) XOR x
        Multiplications are in GF(2^8)
        
        :param state: 4x4 state matrix (modified in place)
        """
        # TODO: For each column (0-3)
        #       Extract the 4 bytes of the column
        #       Compute the 4 output bytes using xtime and XOR
        #       Write back to column
        for j in range(4):
            s0, s1, s2, s3 = [state[i][j] for i in range(4)]
            
            state[0][j] = AES.xtime(s0) ^ (AES.xtime(s1) ^ s1) ^ s2 ^ s3
            state[1][j] = s0 ^ AES.xtime(s1) ^ (AES.xtime(s2) ^ s2) ^ s3
            state[2][j] = s0 ^ s1 ^ AES.xtime(s2) ^ (AES.xtime(s3) ^ s3)
            state[3][j] = (AES.xtime(s0) ^ s0) ^ s1 ^ s2 ^ AES.xtime(s3)

    @staticmethod
    def add_round_key(state: List[List[int]], round_key: List[int], round_idx: int) -> None:
        """
        XOR the state with the round key.
        
        The round key is extracted from expanded_key starting at round_idx*4.
        Each round key word is 4 bytes, applied to a column of the state.
        
        :param state: 4x4 state matrix (modified in place)
        :param round_key: Expanded key words list
        :param round_idx: Current round number (0 to Nr)
        """
        # TODO: For each column i (0-3):
        #       Get word = round_key[round_idx*4 + i] as 4 bytes
        #       XOR word with column i of state (bytes: state[0][i] to state[3][i])
        for i in range(4):
            word = round_key[round_idx*4 + i]

            state[0][i] ^= (word >> 24) & 0xFF
            state[1][i] ^= (word >> 16) & 0xFF
            state[2][i] ^= (word >> 8) & 0xFF
            state[3][i] ^= word & 0xFF

    @staticmethod
    def encrypt_block(plaintext_block: bytes, expanded_key: List[int], num_round: int) -> bytes:
        """
        Encrypt a single 16-byte block using AES.
        
        Order of operations:
        1. AddRoundKey (initial)
        2. For round = 1 to num_round - 1:
           - SubBytes
           - ShiftRows
           - MixColumns
           - AddRoundKey
        3. Final round (no MixColumns):
           - SubBytes
           - ShiftRows
           - AddRoundKey
        
        :param plaintext_block: 16-byte input
        :param expanded_key: Expanded key schedule
        :param num_round: Number of rounds (10, 12, or 14)
        :return: 16-byte ciphertext block
        """
        # TODO: Convert plaintext_block to state matrix
        # TODO: Initial AddRoundKey (round 0)
        # TODO: Main rounds (1 to num_round-1)
        # TODO: Final round (no MixColumns)
        # TODO: Convert state back to bytes and return
        state = AES.bytes_to_matrix(plaintext_block)
        
        AES.add_round_key(state, expanded_key, 0)
        
        for i in range(1, num_round):
            AES.sub_bytes(state)
            AES.shift_rows(state)
            AES.mix_columns(state)
            AES.add_round_key(state, expanded_key, i)
            
        AES.sub_bytes(state)
        AES.shift_rows(state)
        AES.add_round_key(state, expanded_key, num_round)
        
        return AES.matrix_to_bytes(state)
    
    # =============================================================================
    #                      AES DECRYPTION ROUTINES
    # =============================================================================

    @staticmethod
    def inv_sub_bytes(state: List[List[int]]) -> None:
        """
        Inverse S-Box substitution using INV_S_BOX.
        
        :param state: 4x4 state matrix (modified in place)
        """
        # TODO: Replace each byte with INV_S_BOX lookup
        for i in range(4):
            for j in range(4):
                state[i][j] = AES.INV_S_BOX[state[i][j]]

    @staticmethod
    def inv_shift_rows(state: List[List[int]]) -> None:
        """
        Inverse shift rows (right rotation).
        
        Row 0: shift right by 0
        Row 1: shift right by 1
        Row 2: shift right by 2
        Row 3: shift right by 3
        
        :param state: 4x4 state matrix (modified in place)
        """
        # TODO: Shift row 1 right by 1
        # TODO: Shift row 2 right by 2
        # TODO: Shift row 3 right by 3
        state[1] = state[1][-1:] + state[1][:-1]
        state[2] = state[2][-2:] + state[2][:-2]
        state[3] = state[3][-3:] + state[3][:-3]

    @staticmethod
    def mul(a: int, b: int) -> int:
        """
        Multiply two bytes a and b in GF(2^8) using xtime.
        
        Algorithm (Russian peasant multiplication):
        - Initialize result = 0
        - While b > 0:
          - If b & 1: result ^= a
          - a = xtime(a)
          - b >>= 1
        - Return result
        
        :param a: First byte
        :param b: Second byte
        :return: a * b in GF(2^8)
        """
        # TODO: Implement multiplication using xtime
        result = 0
        while b > 0:
            if b & 1:
                result ^= a
            a = AES.xtime(a)
            b >>= 1
        return result

    @staticmethod
    def inv_mix_columns(state: List[List[int]]) -> None:
        """
        Inverse MixColumns for decryption.
        
        Inverse matrix:
        [0E 0B 0D 09]
        [09 0E 0B 0D]
        [0D 09 0E 0B]
        [0B 0D 09 0E]
        
        Use mul() for multiplications.
        
        :param state: 4x4 state matrix (modified in place)
        """
        # TODO: For each column:
        #       Compute using mul() with constants 0x0E, 0x0B, 0x0D, 0x09
        for i in range(4):
            s0, s1, s2, s3 = [state[r][i] for r in range(4)]

            state[0][i] = AES.mul(s0,0x0e)^AES.mul(s1,0x0b)^AES.mul(s2,0x0d)^AES.mul(s3,0x09)
            state[1][i] = AES.mul(s0,0x09)^AES.mul(s1,0x0e)^AES.mul(s2,0x0b)^AES.mul(s3,0x0d)
            state[2][i] = AES.mul(s0,0x0d)^AES.mul(s1,0x09)^AES.mul(s2,0x0e)^AES.mul(s3,0x0b)
            state[3][i] = AES.mul(s0,0x0b)^AES.mul(s1,0x0d)^AES.mul(s2,0x09)^AES.mul(s3,0x0e)

    @staticmethod
    def decrypt_block(ciphertext_block: bytes, expanded_key: List[int], num_round: int) -> bytes:
        """
        Decrypt a single 16-byte block using AES.
        
        Order of operations (inverse of encryption):
        1. AddRoundKey (with last round key)
        2. For round = num_round-1 down to 1:
           - InvShiftRows
           - InvSubBytes
           - AddRoundKey
           - InvMixColumns
        3. Final round (no InvMixColumns):
           - InvShiftRows
           - InvSubBytes
           - AddRoundKey (with round 0)
        
        :param ciphertext_block: 16-byte input
        :param expanded_key: Expanded key schedule
        :param num_round: Number of rounds
        :return: 16-byte plaintext block
        """
        # TODO: Convert ciphertext_block to state matrix
        # TODO: Initial AddRoundKey (round num_round)
        # TODO: Main rounds (num_round-1 down to 1)
        # TODO: Final round (no InvMixColumns)
        # TODO: Convert state back to bytes and return
        
        state = AES.bytes_to_matrix(ciphertext_block)

        AES.add_round_key(state, expanded_key, num_round)

        for i in range(num_round-1,0,-1):
            AES.inv_shift_rows(state)
            AES.inv_sub_bytes(state)
            AES.add_round_key(state, expanded_key, i)
            AES.inv_mix_columns(state)

        AES.inv_shift_rows(state)
        AES.inv_sub_bytes(state)
        AES.add_round_key(state, expanded_key, 0)

        return AES.matrix_to_bytes(state)

    # =============================================================================
    #                    MULTI-BLOCK ENCRYPT/DECRYPT
    # =============================================================================

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        AES encrypt the plaintext with the given key.
        Applies PKCS7 padding.
        
        :param plaintext: Input plaintext
        :return: Ciphertext as bytes (padded to multiple of 16)
        """
        # TODO: Apply PKCS7 padding (block_size=16)
        # TODO: Split into 16-byte blocks
        # TODO: Encrypt each block using encrypt_block (with self.Nr)
        # TODO: Concatenate and return
        plaintext = AES.pkcs7_pad(plaintext)

        result = b""
        for i in range(0, len(plaintext), 16):
            block = plaintext[i:i+16]
            result += AES.encrypt_block(block, self.expanded_key, self.Nr)

        return result

    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        AES decrypt the ciphertext with the given key.
        Removes PKCS7 padding.
        
        :param ciphertext: Input ciphertext (multiple of 16 bytes)
        :return: Decrypted plaintext (unpadded)
        """
        # TODO: Split into 16-byte blocks
        # TODO: Decrypt each block using decrypt_block (with self.Nr)
        # TODO: Concatenate, remove PKCS7 padding, and return
        result = b""

        for i in range(0, len(ciphertext), 16):
            block = ciphertext[i:i+16]
            result += AES.decrypt_block(block, self.expanded_key, self.Nr)

        return AES.pkcs7_unpad(result)


def main():
    """
    Demonstration of an end-to-end AES encryption/decryption pipeline.
    
    """
    # input_string = "Hello, AES from scratch with 256-bit key"
    # # input_string = input()
    # print("Original plaintext:", input_string)    
    # # Convert to bytes
    # plaintext = input_string.encode("utf-8")
    
    # #  You can also try 16 or 24 bytes for 128 or 192 bits.
    # key = b"xQOzaF0eypaierZmCQxuHyvv"
    # print(f"Key: {key}")  

    # # Create an AES instance with the given key
    # aes_instance = AES(key)
    # # Encrypt
    # ciphertext = aes_instance.encrypt(plaintext)
    # print("Ciphertext (hex):", ciphertext.hex())

    # # Decrypt
    # decrypted = aes_instance.decrypt(ciphertext)
    # print("Decrypted plaintext:", decrypted.decode("utf-8"))

    line1 = input()
    mode = line1.split(":", 1)[1].strip()
    line2 = input()
    key = line2.split(":", 1)[1].strip()
    key = bytes.fromhex(key)
    aes = AES(key)
    
    line3 = input()
    if mode == "encrypt":
        plaintext = line3.split(":", 1)[1][1:]
        ciphertext = aes.encrypt(plaintext.encode('utf-8'))
        print(ciphertext.hex())
    elif mode == "decrypt":
        ciphertext = line3.split(":", 1)[1][1:]
        ciphertext_bytes = bytes.fromhex(ciphertext)
        plaintext = aes.decrypt(ciphertext_bytes)
        print(plaintext.decode('utf-8'))
        
    
    

if __name__ == "__main__":
    main()