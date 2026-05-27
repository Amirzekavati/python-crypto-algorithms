from typing import List, Tuple

class DES:
    # -----------------------------------------------------------------------------
    #                           DES PERMUTATION TABLES
    # -----------------------------------------------------------------------------

    #: Initial Permutation table (64 bits)
    IP_TABLE = [
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6,
        64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9,  1,
        59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7
    ]

    #: Final Permutation table (64 bits)
    FP_TABLE = [
        40, 8, 48, 16, 56, 24, 64, 32,
        39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28,
        35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9, 49, 17, 57, 25
    ]

    #: PC1 (Permuted Choice 1) - 64-bit key -> 56-bit key
    PC1 = [
        57, 49, 41, 33, 25, 17, 9,
        1,  58, 50, 42, 34, 26, 18,
        10, 2,  59, 51, 43, 35, 27,
        19, 11, 3,  60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15,
        7,  62, 54, 46, 38, 30, 22,
        14, 6,  61, 53, 45, 37, 29,
        21, 13, 5,  28, 20, 12, 4
    ]

    #: PC2 (Permuted Choice 2) - 56-bit key -> 48-bit subkey
    PC2 = [
        14, 17, 11, 24, 1,  5,
        3,  28, 15, 6,  21, 10,
        23, 19, 12, 4,  26, 8,
        16, 7,  27, 20, 13, 2,
        41, 52, 31, 37, 47, 55,
        30, 40, 51, 45, 33, 48,
        44, 49, 39, 56, 34, 53,
        46, 42, 50, 36, 29, 32
    ]

    #: Number of left shifts in each round
    SHIFT_TABLE = [ 
        1, 1, 2, 2, 2, 2, 2, 2,
        1, 2, 2, 2, 2, 2, 2, 1
    ]

    #: Expansion table (32 bits -> 48 bits)
    E_TABLE = [
        32, 1,  2,  3,  4,  5,
        4,  5,  6,  7,  8,  9,
        8,  9,  10, 11, 12, 13,
        12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21,
        20, 21, 22, 23, 24, 25,
        24, 25, 26, 27, 28, 29,
        28, 29, 30, 31, 32, 1
    ]

    #: S-Boxes (eight of them, each 4x16)
    S_BOXES = [
        # S1
        [
            [14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7],
            [ 0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8],
            [ 4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0],
            [15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13]
        ],
        # S2
        [
            [15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10],
            [ 3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5],
            [ 0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15],
            [13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9]
        ],
        # S3
        [
            [10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8],
            [13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1],
            [13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7],
            [ 1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12]
        ],
        # S4
        [
            [ 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15],
            [13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9],
            [10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4],
            [ 3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14]
        ],
        # S5
        [
            [ 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9],
            [14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6],
            [ 4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14],
            [11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3]
        ],
        # S6
        [
            [12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11],
            [10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8],
            [ 9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6],
            [ 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13]
        ],
        # S7
        [
            [ 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1],
            [13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6],
            [ 1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2],
            [ 6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12]
        ],
        # S8
        [
            [13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7],
            [ 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2],
            [ 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8],
            [ 2,  1, 14,  7,  4, 10,  8, 13, 15,  9,  3,  5,  6, 12, 11,  0]
        ]
    ]

    #: P-Box permutation (32 bits)
    P_TABLE = [
        16, 7,  20, 21,
        29, 12, 28, 17,
        1,  15, 23, 26,
        5,  18, 31, 10,
        2,  8,  24, 14,
        32, 27, 3,  9,
        19, 13, 30, 6,
        22, 11, 4,  25
    ]

    num_round = 16

    def __init__(self, key: bytes, method: str = "xor_based"):
        """
        Initialize DES instance with the given 8-byte key.
        
        :param key: 8-byte key (64 bits) - note that only 56 bits are effectively used.
        :param method: Feistel function type ("standard", "xor_based", "and_based").
        """
        # TODO: Store the key and method as instance variables
        # TODO: Convert key to bits using _int_to_bits (length 64)
        # TODO: Generate subkeys by calling generate_subkeys()
        self.key = key      # FIXME
        self.method = method   # FIXME
        key_int =int.from_bytes(key)
        key_bits = self._int_to_bits(key_int, 64)      # FIXME: convert key to bits
        self.subkeys = DES.generate_subkeys(key_bits)  # FIXME: generate_subkeys(key_bits)


    # -----------------------------------------------------------------------------
    #                           HELPER FUNCTIONS
    # -----------------------------------------------------------------------------

    @staticmethod
    def _permute(bits: List[int], table: List[int]) -> List[int]:
        """
        Permute the given bits according to a permutation table.
        
        HINT: 
        - Create a new list of length len(table)
        - For each position i in table, bits[table[i]-1] goes to position i
        - Tables use 1-indexed positions, so subtract 1 for 0-indexing
        
        :param bits: Input list of bits
        :param table: Permutation table (1-indexed positions)
        :return: Permuted list of bits
        """
        # TODO: Implement permutation using table (1-indexed)

        return [bits[i-1] for i in table]
    
    @staticmethod
    def _left_rotate(bits: List[int], n: int) -> List[int]:
        """
        Left-rotate a list of bits by n positions.
        
        Example: [1,2,3,4] rotated by 2 -> [3,4,1,2]
        
        :param bits: List of bits
        :param n: Number of positions to rotate
        :return: Rotated list
        """
        # TODO: Implement left rotation
        n %= len(bits)
        return bits[n:] + bits[:n]

    @staticmethod
    def _bits_to_int(bits: List[int]) -> int:
        """
        Convert a list of bits to an integer.
        
        Example: [1,0,1] -> 5
        
        :param bits: List of bits (0 or 1)
        :return: Integer value
        """
        # TODO: Convert bits to integer (most significant bit first)
        value = 0
        for bit in bits:
            value = (value << 1) | bit
            
        return value

    @staticmethod
    def _int_to_bits(value: int, length: int) -> List[int]:
        """
        Convert an integer to a list of bits of a given length.
        
        Example: value=5, length=3 -> [1,0,1]
        
        :param value: Integer to convert
        :param length: Desired bit length (pad with leading zeros if needed)
        :return: List of bits
        """
        # TODO: Convert integer to bits, pad with leading zeros to reach length
        return [(value >> (length - 1 - i)) & 1 for i in range(length)]

    @staticmethod
    def _xor_bits(a: List[int], b: List[int]) -> List[int]:
        """
        XOR two lists of bits element-wise.
        
        :param a: First list of bits
        :param b: Second list of bits
        :return: XOR result list
        """
        # TODO: XOR each corresponding pair of bits
        return [x^y for x,y in zip(a,b)]
    
    @staticmethod
    def _and_bits(a: List[int], b: List[int]) -> List[int]:
        """
        AND two lists of bits element-wise.
        
        :param a: First list of bits
        :param b: Second list of bits
        :return: AND result list
        """
        # TODO: AND each corresponding pair of bits
        return [x&y for x,y in zip(a,b)]

    
    @staticmethod
    def pkcs7_pad(data: bytes, block_size: int = 8) -> bytes:
        """
        Applies PKCS7 padding to make data a multiple of the block size.
        
        PKCS7: If block_size = 8 and data is 6 bytes, add 2 bytes of value 0x02.
        If data is already multiple, add full block of 0x08 (8).
        
        :param data: Input data
        :param block_size: Block size (8 for DES)
        :return: Padded data
        """
        # TODO: Calculate padding length
        # TODO: Create padding bytes (each = padding_length)
        # TODO: Append padding to data
        padding_length = block_size - (len(data) % block_size)
        return data + bytes([padding_length]) * padding_length
        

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
        padding_length = data[-1]
        return data[:-padding_length]
    
    # -----------------------------------------------------------------------------
    #                   KEY SCHEDULING (SUBKEY GENERATION)
    # -----------------------------------------------------------------------------

    @staticmethod
    def generate_subkeys(key_64: List[int]) -> List[List[int]]:
        """
        Generate 16 round subkeys (each 48 bits) from a 64-bit key.
        
        Steps:
        1. Apply PC1 to get 56-bit key (C0 + D0, each 28 bits)
        2. For each round i from 0 to 15:
           - Left rotate C and D by SHIFT_TABLE[i] positions
           - Combine C and D (56 bits)
           - Apply PC2 to get 48-bit subkey
        
        :param key_64: 64-bit key as list of bits
        :return: List of 16 subkeys (each as list of 48 bits)
        """
        # TODO: Apply PC1 permutation to get 56-bit key
        key_56 = DES._permute(key_64, DES.PC1)  # FIXME: permute key_64 with PC1
        
        # TODO: Split into C (first 28 bits) and D (last 28 bits)
        C = key_56[:28]  # FIXME
        D = key_56[28:]  # FIXME
        
        subkeys = []
        
        # TODO: For each of 16 rounds:
        #   - Left rotate C and D by SHIFT_TABLE[round]
        #   - Combine C + D
        #   - Apply PC2 to get 48-bit subkey
        #   - Append to subkeys list
        for i in range(16):
            C = DES._left_rotate(C, DES.SHIFT_TABLE[i])
            D = DES._left_rotate(D, DES.SHIFT_TABLE[i])
            CD = C + D
            Ki = DES._permute(CD, DES.PC2)
            subkeys.append(Ki)
                    
        return subkeys

    # -----------------------------------------------------------------------------
    #                           FEISTEL FUNCTION
    # -----------------------------------------------------------------------------

    @staticmethod
    def feistel_function(r_bits: List[int], subkey: List[int], method: str = "standard") -> List[int]:
        """
        Implements the Feistel function with different methods.
        
        Options:
        - "standard": Full DES expansion + S-boxes + P-box
        - "xor_based": Simple XOR with subkey (truncated to 32 bits)
        - "and_based": Simple AND with subkey (truncated to 32 bits)
        
        :param r_bits: 32-bit right half of data
        :param subkey: 48-bit subkey for this round
        :param method: "standard", "xor_based", or "and_based"
        :return: 32-bit output
        """
        E = DES._permute(r_bits, DES.E_TABLE)
        
        if method == "xor_based":
            # TODO: Implement XOR-based Feistel:
            # 1. Expand r_bits to 48 bits using E_TABLE
            # 2. XOR with subkey
            # 3. Return first 32 bits (truncate)
            out48 = DES._xor_bits(E, subkey)
            return out48[:32]

            
        elif method == "and_based":
            # TODO: Implement AND-based Feistel:
            # 1. Expand r_bits to 48 bits using E_TABLE
            # 2. AND with subkey
            # 3. Return first 32 bits
            out48 = DES._and_bits(E, subkey)
            return out48[:32]

        elif method == "standard":
            # TODO: Implement standard DES Feistel function:
            # 1. Expand r_bits to 48 bits using E_TABLE
            # 2. XOR with subkey
            # 3. Split into 8 groups of 6 bits
            # 4. For each group:
            #    - First and last bits form row (0-3)
            #    - Middle 4 bits form column (0-15)
            #    - Look up value in S_BOXES[i][row][column]
            #    - Convert 4-bit value to bits
            # 5. Concatenate all 8 S-box outputs (32 bits total)
            # 6. Apply P_TABLE permutation
            # 7. Return result
            xor48 = DES._xor_bits(E, subkey)
            blocks = [xor48[i*6:(i+1)*6] for i in range(8)]
            out32 = []
            for i, block in enumerate(blocks):
                row = (block[0] << 1 | block[5])
                col = DES._bits_to_int(block[1:5])
                value = DES.S_BOXES[i][row][col]
                out32 += DES._int_to_bits(value, 4)
                
            return DES._permute(out32, DES.P_TABLE)

        else:
            raise ValueError("Invalid method! Choose 'standard', 'xor_based' or 'and_based'.")
            

    # -----------------------------------------------------------------------------
    #                   BLOCK ENCRYPTION/DECRYPTION METHODS
    # -----------------------------------------------------------------------------

    def encrypt_block(self, block: bytes) -> bytes:
        """
        Encrypt a single 8-byte block using DES.
        
        Steps:
        1. Convert block to 64 bits
        2. Apply Initial Permutation (IP_TABLE)
        3. Split into L0 (left 32 bits) and R0 (right 32 bits)
        4. For each round 0 to 15:
           - L_next = R_current
           - R_next = L_current XOR Feistel(R_current, subkey[round])
        5. Combine (R16 + L16) - note the swap!
        6. Apply Final Permutation (FP_TABLE)
        7. Convert back to bytes
        
        :param block: 8-byte input block
        :return: 8-byte ciphertext block
        """
        # TODO: Convert block to integer, then to bits (64 bits)
        block_int = int.from_bytes(block)
        block_bits = DES._int_to_bits(block_int, 64)  # FIXME
        
        # TODO: Apply initial permutation
        permuted_bits = DES._permute(block_bits, DES.IP_TABLE)  # FIXME: _permute with IP_TABLE
        
        # TODO: Split into L and R (32 bits each)
        L = permuted_bits[:32]  # FIXME: first 32 bits
        R = permuted_bits[32:]  # FIXME: last 32 bits
        
        # TODO: 16 rounds of Feistel
        for round in range(self.num_round):
            # Save current R as next L
            # New R = L XOR feistel_function(R, subkey[round])
            next_L = R
            f = DES.feistel_function(R, self.subkeys[round], self.method)
            next_R = DES._xor_bits(L, f)
            L,R = next_L, next_R 
        
        # TODO: Swap (R becomes left, L becomes right)
        combined = R + L  # FIXME: R + L
        
        # TODO: Apply final permutation
        ciphertext_bits = DES._permute(combined, DES.FP_TABLE)  # FIXME: _permute with FP_TABLE
        
        # TODO: Convert to bytes and return
        cipher_int = DES._bits_to_int(ciphertext_bits)
        return cipher_int.to_bytes(8)
        

    def decrypt_block(self, block: bytes) -> bytes:
        """
        Decrypt a single 8-byte block using DES.
        
        Decryption is identical to encryption but subkeys are used in reverse order.
        
        Steps (same as encryption but with reversed subkeys):
        1. Convert block to 64 bits
        2. Apply Initial Permutation
        3. Split into L and R
        4. For round 0 to 15:
           - L_next = R_current
           - R_next = L_current XOR Feistel(R_current, subkeys[15-round])
        5. Combine (R16 + L16)
        6. Apply Final Permutation
        7. Convert back to bytes
        
        :param block: 8-byte input block
        :return: 8-byte plaintext block
        """
        # TODO: Similar to encrypt_block, but use subkeys in reverse order
        block_int = int.from_bytes(block)
        block_bits = self._int_to_bits(block_int, 64)

        permuted = DES._permute(block_bits, DES.IP_TABLE)

        L = permuted[:32]
        R = permuted[32:]

        for i in range(16):
            next_L = R
            f = DES.feistel_function(R, self.subkeys[15 - i], self.method)
            next_R = DES._xor_bits(L, f)
            L, R = next_L, next_R

        combined = R + L
        plain_bits = DES._permute(combined, DES.FP_TABLE)
        plain_int = DES._bits_to_int(plain_bits)
        return plain_int.to_bytes(8)
        

    def triple_des_encrypt(data: bytes, key_hex: str, method: str) -> bytes:
        key_bytes = bytes.fromhex(key_hex)
        k1 = key_bytes[:8]
        k2 = key_bytes[8:]
        
        des1 = DES(k1, method)
        des2 = DES(k2, method)
        des3 = DES(k1, method)

        padded = DES.pkcs7_pad(data, 8)
        result = b""

        for i in range(0, len(padded), 8):
            block = padded[i:i+8]
            block = des3.encrypt_block(des2.decrypt_block(des1.encrypt_block(block)))
            result += block

        return result

    def triple_des_decrypt(data: bytes, key_hex: str, method: str) -> bytes:
        key_bytes = bytes.fromhex(key_hex)
        k1 = key_bytes[:8]
        k2 = key_bytes[8:]

        des1 = DES(k1, method)
        des2 = DES(k2, method)
        des3 = DES(k1, method)

        result = b""

        for i in range(0, len(data), 8):
            block = data[i:i+8]
            block = des3.decrypt_block(des2.encrypt_block(des1.decrypt_block(block)))
            result += block

        return DES.pkcs7_unpad(result)



def main():  # SINGLE TEST FOR CORRECT FUNCTIONALITY
    """
    Demonstration of an end-to-end DES encryption/decryption pipeline.
    1. Takes an input string.
    2. Encrypts it with a given 8-byte key.
    3. Prints the encrypted bytes in hex.
    4. Decrypts and prints the final plaintext.
    """
    
    mode_line = input().strip()
    key_line = input().strip()
    method_line = input().strip()
    plaintext_line = input().strip()

    mode = mode_line.split(":",1)[1].strip()
    key_hex = key_line.split(":",1)[1].strip()
    method = method_line.split(":",1)[1].strip()
    plaintext_str = plaintext_line.split(":",1)[1].strip()
    
    if mode == "encrypt":
        # plaintext -> bytes
        plaintext = plaintext_str.encode("utf-8")
        ciphertext = DES.triple_des_encrypt(plaintext, key_hex, method)
        print(ciphertext.hex())

    elif mode == "decrypt":
        plaintext = DES.triple_des_decrypt(bytes.fromhex(plaintext_str), key_hex, method)
        print(plaintext.decode(errors="ignore"))

if __name__ == "__main__":
    main()