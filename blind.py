import ast
import math
import random
import re
import sys
from typing import Tuple

try:
    import sympy
except Exception:
    sympy = None


def egcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def mod_inverse(a: int, m: int) -> int:
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("inverse does not exist")
    return x % m


def is_prime(n: int) -> bool:
    if sympy is not None:
        return bool(sympy.isprime(n))

    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2

    # Deterministic-style fixed bases are enough for these contest-sized tests.
    for a in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]:
        if a >= n - 2:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        ok = False
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                ok = True
                break
        if not ok:
            return False
    return True


class RSA:
    """
    RSA key generator compatible with the course template behavior.
    bit_size is the size of each prime, so n is roughly 2 * bit_size bits.
    """

    def __init__(self, bit_size: int = 512, e: int = 65537, seed: int = 42):
        self.bit_size = int(bit_size)
        self.e = int(e)
        self.rng = random.Random(seed)
        self._generate_keys()

    def _generate_prime(self) -> int:
        low = 2 ** (self.bit_size - 1)
        high = 2 ** self.bit_size - 1
        while True:
            candidate = self.rng.randint(low, high)
            if is_prime(candidate):
                return int(candidate)

    def _generate_keys(self):
        while True:
            p = self._generate_prime()
            q = self._generate_prime()
            if p == q:
                continue
            phi = (p - 1) * (q - 1)
            if math.gcd(self.e, phi) == 1:
                self.p = p
                self.q = q
                self.n = p * q
                self.d = mod_inverse(self.e, phi)
                return

    def get_public_key(self):
        return self.n, self.e

    def get_private_key(self):
        return self.n, self.d


class BlindSignature:
    """
    Minimal RSA Blind Signature implementation.
    1. Blind:    m' = m * r^e mod n
    2. Sign:     s' = (m')^d mod n
    3. Unblind:  s = s' * r^{-1} mod n
    4. Verify:   s^e mod n == m
    """

    def __init__(self, rsa: RSA = None, n: int = None, e: int = None, d: int = None):
        self.rsa = rsa
        if rsa is not None:
            self.n, self.e = rsa.get_public_key()
            _, self.d = rsa.get_private_key()
        else:
            self.n = int(n)
            self.e = int(e)
            self.d = None if d is None else int(d)

    def _msg_to_int(self, message: bytes) -> int:
        return int.from_bytes(message, byteorder="big")

    def blind(self, message: bytes, random_r: int = None) -> Tuple[int, int, bytes]:
        m = self._msg_to_int(message)

        if random_r is not None:
            r = int(random_r)
        else:
            rng = self.rsa.rng if self.rsa is not None and hasattr(self.rsa, "rng") else random.Random(42)
            while True:
                r = rng.randint(2, self.n - 1)
                if math.gcd(r, self.n) == 1:
                    break

        r_e = pow(r, self.e, self.n)
        m_prime = (m * r_e) % self.n
        size = (self.n.bit_length() + 7) // 8
        commitment_bytes = r.to_bytes(size, byteorder="big")
        return m_prime, r, commitment_bytes

    def sign_blind(self, blinded_message: int) -> int:
        return pow(int(blinded_message), self.d, self.n)

    def unblind(self, blind_signature: int, blinding_factor_r: int) -> int:
        r_inv = mod_inverse(int(blinding_factor_r), self.n)
        return (int(blind_signature) * r_inv) % self.n

    def verify(self, message: bytes, signature: int) -> bool:
        m = self._msg_to_int(message)
        return pow(int(signature), self.e, self.n) == m

    def sign(self, message: bytes) -> int:
        m = self._msg_to_int(message)
        return pow(m, self.d, self.n)


def parse_input(text: str) -> dict:
    data = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        data[key.strip()] = value.strip()
    return data


def parse_messages(value: str):
    value = value.strip()
    try:
        parsed = ast.literal_eval(value)
        if isinstance(parsed, (list, tuple)):
            return [str(x) for x in parsed]
    except Exception:
        pass

    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    return [part.strip().strip("'\"") for part in re.split(r"\s*,\s*", value) if part.strip()]


def main():
    data = parse_input(sys.stdin.read())
    scenario = data.get("scenario", "")
    bit_size = int(data.get("bit_size", "512"))
    e = int(data.get("e", "65537"))

    if scenario == "sign":
        rsa = RSA(bit_size=bit_size, e=e, seed=42)
        blind_sig = BlindSignature(rsa)
        message = data.get("message", "").encode()
        print("signature:", blind_sig.sign(message))

    elif scenario == "verify":
        n = int(data["n"])
        signature = int(data["signature"])
        message = data.get("message", "").encode()
        blind_sig = BlindSignature(n=n, e=e)
        print("result:", "valid" if blind_sig.verify(message, signature) else "invalid")

    elif scenario == "blindness_test":
        n = int(data["n"])
        signature = int(data["signature"])
        messages = parse_messages(data.get("messages", "[]"))
        blind_sig = BlindSignature(n=n, e=e)
        results = [blind_sig.verify(msg.encode(), signature) for msg in messages]
        print("verification_results:", results)


if __name__ == "__main__":
    main()
