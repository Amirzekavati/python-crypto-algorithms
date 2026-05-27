import hashlib
import sys
from typing import Tuple

class DSA:
    """
    Digital Signature Algorithm (DSA) implementation.
    Students must complete all TODO sections.
    """
    
    def __init__(self, params: dict):
        """
        Initialize DSA with parameters from the dictionary.
        
        :param params: Dictionary containing DSA parameters
            - 'p': prime modulus
            - 'q': prime divisor of p-1
            - 'g': generator (g^q mod p = 1)
            - 'x': private key (0 < x < q)
            - 'y': public key (y = g^x mod p)
            - 'message': message to sign/verify (bytes or str)
            - 'r': signature component r (for verification)
            - 's': signature component s (for verification)
        """
        self.p = params.get('p')
        self.q = params.get('q')
        self.g = params.get('g')
        self.x = params.get('x')
        self.y = params.get('y')
        self.message = params.get('message', b'')
        self.r = params.get('r', 0)
        self.s = params.get('s', 0)

    def hash_message(self) -> int:
        """
        Hash the message using SHA-256 and return as integer modulo q.
        
        Steps:
        1. Ensure self.message is bytes (if it's a string, encode to UTF-8)
        2. Create SHA-256 hash object
        3. Update hash with the message
        4. Get the digest and convert to integer (big-endian)
        5. Return the hash value modulo self.q
        
        :return: Hash value as integer in range [0, q-1]
        """
        # Convert message to bytes if necessary
        msg = self.message
        if isinstance(msg, str):
            msg = msg.encode('utf-8')
        elif not isinstance(msg, bytes):
            msg = str(msg).encode('utf-8')
        
        # Compute SHA-256 hash
        h = hashlib.sha256(msg).digest()
        h_int = int.from_bytes(h, 'big')
        return h_int % self.q

    def sign(self, k: int = 0x358d182f103d110f6e957ee3b88c09785aa76476) -> Tuple[str, str, str]:
        """
        Generate DSA signature.
        
        Steps:
        1. Validate that k is between 1 and q-1
        2. Compute r = (g^k mod p) mod q
           - If r == 0, raise error
        3. Compute hash of message: h = hash_message()
        4. Compute modular inverse of k modulo q: k_inv = k^(-1) mod q
        5. Compute s = k_inv * (h + x*r) mod q
           - If s == 0, raise error
        6. Store r and s in self.r and self.s
        7. Compute y = g^x mod p (if not already set)
        8. Return (r, s, y) as hexadecimal strings without '0x' prefix
        
        :param k: Ephemeral key (default provided for testing)
        :return: Tuple of (r_hex, s_hex, y_hex)
        :raises ValueError: If k is invalid, r or s is zero, or parameters missing
        """
        if not (1 <= k < self.q):
            raise ValueError("k must be in range 1..q-1")
        
        # Compute r = (g^k mod p) mod q
        r = pow(self.g, k, self.p) % self.q
        if r == 0:
            raise ValueError("r is zero, choose another k")
        
        h = self.hash_message()
        k_inv = pow(k, -1, self.q)
        s = (k_inv * (h + self.x * r)) % self.q
        if s == 0:
            raise ValueError("s is zero, choose another k")
        
        self.r = r
        self.s = s
        
        # Compute public key y if missing
        if self.y is None:
            self.y = pow(self.g, self.x, self.p)
        
        return (hex(r)[2:], hex(s)[2:], hex(self.y)[2:])

    def verify(self) -> bool:
        """
        Verify DSA signature.
        
        Steps:
        1. Verify all required parameters exist (p, q, g, y, r, s, message)
        2. Check that 0 < r < q and 0 < s < q
        3. Check that 0 < y < p and y^q mod p == 1 (y is in the subgroup)
        4. Compute w = s^(-1) mod q (modular inverse of s)
        5. Compute hash of message: h = hash_message()
        6. Compute u1 = (h * w) mod q
        7. Compute u2 = (r * w) mod q
        8. Compute v = (g^u1 * y^u2 mod p) mod q
        9. Return True if v == r, False otherwise
        
        :return: True if signature is valid, False otherwise
        :raises ValueError: If required parameters are missing
        """
        if any(v is None for v in [self.p, self.q, self.g, self.y, self.r, self.s, self.message]):
            raise ValueError("Missing required parameters for verification")
        
        r, s = self.r, self.s
        if not (0 < r < self.q and 0 < s < self.q):
            return False
        if not (0 < self.y < self.p):
            return False
        if pow(self.y, self.q, self.p) != 1:
            return False
        
        w = pow(s, -1, self.q)
        h = self.hash_message()
        u1 = (h * w) % self.q
        u2 = (r * w) % self.q
        v = (pow(self.g, u1, self.p) * pow(self.y, u2, self.p)) % self.p % self.q
        return v == r


if __name__ == "__main__":
    # Parse input from stdin
    params = {}
    mode = None
    
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        if ':' in line:
            key, value = line.split(':', 1)
            key = key.strip()
            value = value.strip()
            if key == 'mode':
                mode = value
            elif key in ('p', 'q', 'g', 'x', 'y', 'r', 's'):
                params[key] = int(value, 16)
            elif key == 'message':
                params[key] = value   # keep as string
            # ignore other lines like 'Plain text'
    
    if mode is None:
        sys.exit(1)
    
    dsa = DSA(params)
    
    if mode == 'sign':
        r_hex, s_hex, y_hex = dsa.sign()
        print(f"r: {r_hex}")
        print(f"s: {s_hex}")
        print(f"y: {y_hex}")
    elif mode == 'verify':
        valid = dsa.verify()
        print(f"verification: {'valid' if valid else 'invalid'}")