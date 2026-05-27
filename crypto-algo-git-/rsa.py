
import sympy
from typing import Tuple
import random
import sys

class RSA:
    """
    RSA encryption/decryption with PKCS#1 v1.5 padding and automatic chunking.
    """
    # --------------------------------------------------------------
    # Helper: generate a random prime in [lower, upper] using self.rng
    # --------------------------------------------------------------
    def get_prime(self, lower: int, upper: int) -> int:
        """
        Generate a prime number in the range [lower, upper].
        Use self.rng.randint(lower, upper) to get a candidate,
        then test primality with sympy.isprime(candidate).
        Repeat until a prime is found.
        """
        # TODO: implement prime generation loop
        while True:
            candidate = self.rng.randint(lower, upper)
            if (sympy.isprime(candidate)):
                return candidate

    # --------------------------------------------------------------
    # Constructor: set up RSA parameters
    # --------------------------------------------------------------
    def __init__(self, bit_size: int = 1024, p=None, q=None, e: int = 65537, seed: int = 42):
        """
        Initialize RSA instance.
        - If p and q are given, use them.
        - Otherwise generate two distinct primes of length 'bit_size' bits.
        - Compute n = p*q, phi = (p-1)*(q-1)
        - Verify that e is coprime with phi, then compute d = e^{-1} mod phi.
        - Compute block sizes: k = ceil(bit_length(n)/8) (ciphertext block length)
          and max_plaintext_bytes = k - 11 (because PKCS#1 v1.5 uses 11 bytes overhead)
        """
        # Create a local deterministic RNG with the given seed
        self.rng = random.Random(seed)

        # ------------------- Prime generation -------------------
        if p is None or q is None:
            lower = 2 ** (int(bit_size) - 1)
            upper = (2 ** int(bit_size)) - 1

            # TODO: generate p and q using self.get_prime(lower, upper)
            # Ensure p != q
            p = self.get_prime(lower, upper)
            q = self.get_prime(lower, upper)
            while p == q:
                q = self.get_prime(lower, upper)
            

        # Store p, q, n, phi
        self.p = p
        self.q = q
        self.n = p * q
        self.phi = (p - 1) * (q - 1)

        # ------------------- Public exponent validation -------------------
        # TODO: check that 1 < e < phi and gcd(e, phi) == 1
        # Raise ValueError if not satisfied
        if not (1 < e < self.phi) or sympy.gcd(e, self.phi) != 1:
            raise ValueError("The constraints is not satisfied!")
        
        self.e = e
        # TODO: compute d = modular inverse of e modulo phi
        self.d = pow(e, -1, self.phi)   

        # ------------------- Block sizes -------------------
        self.k = (self.n.bit_length() + 7) // 8          # ciphertext block size in bytes
        self.max_plaintext_bytes = self.k - 11           # maximum plaintext bytes per chunk (PKCS#1 v1.5)
        if self.max_plaintext_bytes <= 0:
            raise ValueError(f"Modulus too small (k={self.k}, need at least 12 bytes)")

    # --------------------------------------------------------------
    # Key access methods
    # --------------------------------------------------------------
    def get_public_key(self) -> Tuple[int, int]:
        """Return (n, e)."""
        # TODO: return the public key
        return (self.n, self.e)
        
    def get_private_key(self) -> Tuple[int, int]:
        """Return (n, d)."""
        # TODO: return the private key
        return (self.n, self.d)

    # --------------------------------------------------------------
    # PKCS#1 v1.5 padding
    # --------------------------------------------------------------
    def _add_padding(self, plaintext: bytes) -> bytes:
        """
        Apply PKCS#1 v1.5 padding:
        - pad = 0x00 || 0x02 || PS || 0x00 || plaintext
        - PS (padding string) consists of random non-zero bytes
        - length of PS = k - len(plaintext) - 3
        """
        # TODO: compute ps_len, raise error if negative
        # TODO: generate random non-zero padding using self.rng.randint(1,255)
        # TODO: return padded bytes
        ps_len = self.k - len(plaintext) - 3
        if ps_len < 8:
            raise ValueError("Plaintext too long for PKCS#1 v1.5 padding")

        ps = bytes(self.rng.randint(1, 255) for _ in range(ps_len))
        return b'\x00\x02' + ps + b'\x00' + plaintext

    def _remove_padding(self, padded: bytes) -> bytes:
        """
        Remove PKCS#1 v1.5 padding.
        - Verify padded length equals k
        - Verify first two bytes are 0x00, 0x02
        - Locate the first 0x00 after position 2 (separator)
        - Return everything after that separator
        """
        # TODO: check length and header
        # TODO: find separator index and extract plaintext
        if len(padded) != self.k:
            raise ValueError("Invalid padded block length")

        if padded[0] != 0x00 or padded[1] != 0x02:
            raise ValueError("Invalid padding header")

        sep_index = padded.find(b'\x00', 2)
        if sep_index == -1:
            raise ValueError("Padding separator not found")

        if sep_index < 10:  # 2 bytes header + at least 8 bytes PS
            raise ValueError("Padding too short")

        ps = padded[2:sep_index]
        if any(b == 0 for b in ps):
            raise ValueError("Invalid padding string")

        return padded[sep_index + 1:]

    # --------------------------------------------------------------
    # Single‑block operations
    # --------------------------------------------------------------
    def encrypt_chunk(self, plaintext: bytes) -> bytes:
        """
        Encrypt a single chunk:
        - Add padding to obtain a byte string of length k
        - Convert to integer m (big‑endian)
        - Compute ciphertext integer c = m^e mod n
        - Convert c to bytes of length k (big‑endian)
        """
        # TODO: implement
        padded = self._add_padding(plaintext)
        m = int.from_bytes(padded, 'big')
        c = pow(m, self.e, self.n)
        return c.to_bytes(self.k, 'big')        

    def decrypt_chunk(self, ciphertext: bytes) -> bytes:
        """
        Decrypt a single chunk:
        - Convert ciphertext bytes to integer c
        - Compute m = c^d mod n
        - Convert m to bytes of length k (big‑endian)
        - Remove padding and return the plaintext
        """
        # TODO: implement
        if len(ciphertext) != self.k:
            raise ValueError("Invalid ciphertext block length")

        c = int.from_bytes(ciphertext, 'big')
        m = pow(c, self.d, self.n)
        padded = m.to_bytes(self.k, 'big')
        return self._remove_padding(padded)

    # --------------------------------------------------------------
    # Multi‑chunk encryption / decryption
    # --------------------------------------------------------------
    def encrypt(self, data: bytes) -> bytes:
        """
        Encrypt arbitrary‑length data:
        - Split data into chunks of size max_plaintext_bytes
        - Encrypt each chunk with encrypt_chunk
        - Concatenate all ciphertext blocks
        """
        # TODO: implement chunking and encryption
        chunks = [
            data[i:i + self.max_plaintext_bytes]
            for i in range(0, len(data), self.max_plaintext_bytes)
        ]
        return b''.join(self.encrypt_chunk(chunk) for chunk in chunks)


    def decrypt(self, data: bytes) -> bytes:
        if len(data) % self.k != 0:
            raise ValueError("Ciphertext length is not a multiple of block size")

        chunks = [data[i:i+self.k] for i in range(0, len(data), self.k)]
        out = b''
        for chunk in chunks:
            out += self.decrypt_chunk(chunk)
        return out

def parse_input(text):
    data = {}
    for line in text.strip().splitlines():
        key, value = line.split(":", 1)
        data[key.strip()] = value.strip()
    return data
# --------------------------------------------------------------
# Simple test
# --------------------------------------------------------------
if __name__ == "__main__":
    line1 = input()
    mode = line1.split(":")[1].strip()
    line2 = input()
    bit_size = int(line2.split(":")[1].strip())
    rsa = RSA(bit_size=bit_size, seed=42)
    
    if mode == "encrypt":
        line3 = input()
        plaintext = line3.split(":", 1)[1].strip()
        
        ciphertext = rsa.encrypt(plaintext.encode('utf-8'))
        print(ciphertext.hex())

    elif mode == "decrypt":
        line3 = input()
        n = line3.split(":", 1)[1].strip()
        line4 = input()
        d = line4.split(":", 1)[1].strip()
        line5 = input()
        ciphertext = line5.split(":", 1)[1].strip()
        
        rsa.n = int(n)
        rsa.d = int(d)
        rsa.k = (rsa.n.bit_length() + 7) // 8
        rsa.max_plaintext_bytes = rsa.k - 11
        
        ciphertext_bytes = bytes.fromhex(ciphertext)

        plaintext = rsa.decrypt(ciphertext_bytes)
        print(plaintext.decode())
