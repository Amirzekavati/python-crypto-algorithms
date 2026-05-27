class EllipticCurve:
    """
    Elliptic curve over a finite field: y^2 = x^3 + ax + b (mod p)
    Students must complete all TODO sections.
    """
    
    def __init__(self, a, b, p):
        """
        Initialize elliptic curve with parameters a, b, and prime modulus p.
        
        :param a: Coefficient of x
        :param b: Constant term
        :param p: Prime modulus
        """
        # TODO: Store the curve parameters modulo p
        # - self.a = a % p
        # - self.b = b % p
        # - self.p = p
        # raise NotImplementedError
        self.a = a % p
        self.b = b % p
        self.p = p

    def scalar_multiplication(self, k, P):
        """
        Compute scalar multiplication k * P using double-and-add algorithm.
        
        Steps:
        1. If k == 0 or P is None, return None (point at infinity)
        2. Initialize result as None (point at infinity)
        3. Convert k to binary and iterate through bits from MSB to LSB
        4. For each bit, double the result (add point to itself)
        5. If the current bit is 1, add P to the result
        6. Return the final point
        
        Note: This is a naive implementation for educational purposes.
        For production, use double-and-add algorithm for efficiency.
        
        :param k: Scalar multiplier (integer)
        :param P: Point on the curve (x, y)
        :return: k * P as a tuple (x, y) or None for point at infinity
        """
        # TODO: Implement scalar multiplication
        # Hint: Use a loop with double-and-add method
        # Helper method: self.add_points()
        # raise NotImplementedError
        if k == 0 or P is None:
            return None
        # Convert to binary using bits from MSB to LSB
        bits = []
        temp = k
        while temp > 0:
            bits.append(temp & 1)
            temp >>= 1
        bits.reverse()
        result = None
        for bit in bits:
            result = self.add_points(result, result)  # double
            if bit == 1:
                result = self.add_points(result, P)   # add
        return result

    def add_points(self, p1, p2):
        """
        Add two points on the elliptic curve.
        
        Cases:
        1. If either point is None (point at infinity), return the other point
        2. If points are vertical (x1 == x2 and y1 != y2), return None (point at infinity)
        3. If points are the same (p1 == p2), use doubling formula
        4. Otherwise, use addition formula
        
        Formulas:
        - Doubling (p1 == p2):
            slope m = (3*x1^2 + a) / (2*y1) mod p
            x3 = m^2 - 2*x1 mod p
            y3 = m*(x1 - x3) - y1 mod p
        
        - Addition (p1 != p2):
            slope m = (y2 - y1) / (x2 - x1) mod p
            x3 = m^2 - x1 - x2 mod p
            y3 = m*(x1 - x3) - y1 mod p
        
        :param p1: First point (x1, y1) or None
        :param p2: Second point (x2, y2) or None
        :return: p1 + p2 as a tuple (x, y) or None for point at infinity
        """
        # TODO: Implement point addition
        # Hint: Use pow(denominator, -1, self.p) for modular inverse
        # Handle cases: p1 is None, p2 is None, p1 == p2 (doubling), p1 != p2 (addition)
        # raise NotImplementedError
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        # Check for vertical line (point and its inverse)
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if p1 == p2:  # Doubling
            if y1 == 0:
                return None
            # Slope m = (3*x1^2 + a) / (2*y1)
            numerator = (3 * x1 * x1 + self.a) % self.p
            denominator = (2 * y1) % self.p
            m = numerator * pow(denominator, -1, self.p) % self.p
            x3 = (m * m - 2 * x1) % self.p
            y3 = (m * (x1 - x3) - y1) % self.p
        else:  # Addition
            numerator = (y2 - y1) % self.p
            denominator = (x2 - x1) % self.p
            m = numerator * pow(denominator, -1, self.p) % self.p
            x3 = (m * m - x1 - x2) % self.p
            y3 = (m * (x1 - x3) - y1) % self.p
        return (x3, y3)


class ECDH:
    """
    Elliptic Curve Diffie-Hellman key exchange.
    Students must complete all TODO sections.
    """
    
    def __init__(self, curve: EllipticCurve, base_point, private_key, other_public_key=None):
        """
        Initialize ECDH key exchange.
        
        :param curve: EllipticCurve instance
        :param base_point: Base point G on the curve (x, y)
        :param private_key: Private key (integer)
        :param other_public_key: Other party's public key (optional)
        """
        # TODO: Store the curve, base point, and private key
        # TODO: Store other_public_key if provided
        # - self.curve = curve
        # - self.base_point = base_point
        # - self.private_key = private_key
        # - self.other_public_key = other_public_key (if not None)
        # raise NotImplementedError
        self.curve = curve
        self.base_point = base_point
        self.private_key = private_key
        self.other_public_key = other_public_key

    def get_public_key(self):
        """
        Compute public key from private key and base point.
        
        Public key = private_key * base_point
        
        :return: Public key point (x, y) using scalar multiplication
        """
        # TODO: Compute and return public key using scalar multiplication
        # Hint: Use self.curve.scalar_multiplication()
        # raise NotImplementedError
        return self.curve.scalar_multiplication(self.private_key, self.base_point)

    def set_other_public_key(self, other_public_key):
        """
        Set the other party's public key.
        
        :param other_public_key: Other party's public key point (x, y)
        """
        # TODO: Store the other party's public key
        # raise NotImplementedError
        self.other_public_key = other_public_key

    def get_shared_secret(self):
        """
        Compute shared secret using private key and other party's public key.
        
        Shared secret = private_key * other_public_key
        
        :return: Shared secret point (x, y) using scalar multiplication
        """
        # TODO: Compute and return shared secret
        # Hint: Use self.curve.scalar_multiplication()
        # Note: Ensure other_public_key has been set before calling this
        # raise NotImplementedError
        if self.other_public_key is None:
            raise ValueError("Other party's public key not set")
        return self.curve.scalar_multiplication(self.private_key, self.other_public_key)


# Example usage
if __name__ == "__main__":
    # Modified main to read input from stdin and produce output as required
    import sys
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
            else:
                params[key] = int(value)
    if mode == 'public':
        curve = EllipticCurve(params['curve_a'], params['curve_b'], params['curve_p'])
        base_point = (params['base_point_x'], params['base_point_y'])
        private_key = params['private_key']
        ecdh = ECDH(curve, base_point, private_key)
        pub = ecdh.get_public_key()
        print(f"public_key_x: {pub[0]}")
        print(f"public_key_y: {pub[1]}")
    elif mode == 'secret':
        curve = EllipticCurve(params['curve_a'], params['curve_b'], params['curve_p'])
        base_point = (params['base_point_x'], params['base_point_y'])
        private_key = params['private_key']
        other_pub = (params['other_public_key_x'], params['other_public_key_y'])
        ecdh = ECDH(curve, base_point, private_key, other_public_key=other_pub)
        secret = ecdh.get_shared_secret()
        print(f"shared_secret_x: {secret[0]}")
        print(f"shared_secret_y: {secret[1]}")