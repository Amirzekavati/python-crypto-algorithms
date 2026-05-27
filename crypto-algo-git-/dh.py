from typing import List
import secrets
from typing import Optional

class DiffieHellman:

    def __init__(self, p: int, g: int, private_key: Optional[int] = None):
        """
        Initialize DiffieHellman with a prime p and generator g.
        Optionally supply a custom private_key (for testing). If not provided,
        a random private_key will be generated.
        
        TODO: Implement the constructor:
        1. Store p, g as instance variables
        2. Store private_key (use provided value or call _generate_private_key())
        3. Compute and store public_key using the formula: public_key = g^private_key mod p
        """
        self.p = p
        self.g = g
        
        if private_key is not None:
            self.private_key = private_key
        else:
            self.private_key = self._generate_private_key()
            
        self.public_key = pow(self.g, self.private_key, self.p)
    
    def _generate_private_key(self) -> int:
        """
        Generate a random private key using the 'secrets' module.
        
        TODO: Generate a random private key in the range [1, p-1] (inclusive)
        Hint: Use secrets.randbelow(self.p - 1) and add 1
        """
        return secrets.randbelow(self.p - 1) + 1


    def get_public_key(self) -> int:
        """
        Simple getter for public_key.
        
        TODO: Return the public_key instance variable
        """
        return self.public_key

    def compute_shared_secret(self, other_public_key: int) -> int:
        """
        Compute the shared secret/key using the other party's public key.
        
        TODO: Compute and return the shared secret using the formula:
        shared_secret = other_public_key^private_key mod p
        Hint: Use pow(base, exponent, modulus) for modular exponentiation
        """
        return pow(other_public_key, self.private_key, self.p)
    
    
if __name__ == "__main__":
    line1 = input()
    mode = line1.split(":")[1].strip()

    line2 = input()
    p = int(line2.split(":")[1].strip())

    line3 = input()
    g = int(line3.split(":")[1].strip())

    line4 = input()
    private_key = int(line4.split(":")[1].strip())

    dh = DiffieHellman(p, g, private_key)

    if mode == "compute_public":
        print(dh.get_public_key())

    elif mode == "compute_secret":
        line5 = input()
        other_public_key = int(line5.split(":")[1].strip())

        shared_secret = dh.compute_shared_secret(other_public_key)
        print(shared_secret)
