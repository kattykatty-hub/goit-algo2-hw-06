import hashlib


class BloomFilter:
    def __init__(self, size=1000, num_hashes=3):
        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = [0] * size

    def _hashes(self, value: str):
        """
        Generate multiple hashes for a value.
        """
        for i in range(self.num_hashes):
            hash_val = int(hashlib.md5((value + str(i)).encode()).hexdigest(), 16)
            yield hash_val % self.size

    def add(self, value: str):
        """
        Add a value to the Bloom Filter.
        """
        if not isinstance(value, str) or value == "":
            return
        for h in self._hashes(value):
            self.bit_array[h] = 1

    def contains(self, value: str):
        """
        Check if a value is possibly in the Bloom Filter.
        """
        if not isinstance(value, str) or value == "":
            return False
        return all(self.bit_array[h] == 1 for h in self._hashes(value))


def check_password_uniqueness(bloom_filter: BloomFilter, passwords: list):
    """
    Check a list of passwords for uniqueness using the Bloom Filter.
    Returns a dictionary: password -> status.
    """
    results = {}
    for password in passwords:
        if not isinstance(password, str) or password == "":
            results[password] = "invalid password"
            continue

        if bloom_filter.contains(password):
            results[password] = "already used"
        else:
            results[password] = "unique"
            bloom_filter.add(password)
    return results


if __name__ == "__main__":
    # Initialize Bloom Filter
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Add existing passwords
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for p in existing_passwords:
        bloom.add(p)

    # Check new passwords
    new_passwords = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords)

    # Windows-safe printing
    for pwd, status in results.items():
        print("Password '{}' - {}.".format(pwd, status))
