from task1.bloom_filter import BloomFilter, check_password_uniqueness
from task2.hyperloglog import compare_methods


def demo_bloom_filter():
    print("\n=== Bloom Filter Demo ===")

    bloom = BloomFilter(size=1000, num_hashes=3)
    existing_passwords = ["password123", "admin123", "qwerty123"]

    for p in existing_passwords:
        bloom.add(p)

    new_passwords = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords)

    for pwd, status in results.items():
        print("Password '{}' - {}.".format(pwd, status))


def demo_hyperloglog():
    print("\n=== HyperLogLog vs Exact Count Demo ===")
    compare_methods("task2/lms-stage-access.log")


if __name__ == "__main__":
    demo_bloom_filter()
    demo_hyperloglog()
