import re
import time
import hashlib


class HyperLogLog:
    def __init__(self, b=12):
        self.b = b
        self.m = 1 << b
        self.registers = [0] * self.m

    @staticmethod
    def _hash(x: str) -> int:
        return int(hashlib.sha1(x.encode()).hexdigest(), 16)

    def add(self, value: str):
        x = self._hash(value)
        j = x & (self.m - 1)
        w = x >> self.b

        rank = 1
        while w & 1 == 0 and rank <= 64:
            rank += 1
            w >>= 1

        self.registers[j] = max(self.registers[j], rank)

    def count(self):
        m = self.m
        registers = self.registers
        alpha = 0.7213 / (1 + 1.079 / m)
        estimate = alpha * m * m / sum(2.0 ** -r for r in registers)
        return estimate


def load_ips_from_log(path: str):
    """
    Load IP addresses from log file.
    Invalid lines are ignored.
    """
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    ips = []

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            match = ip_pattern.search(line)
            if match:
                ips.append(match.group(0))

    return ips


def compare_methods(log_path: str):
    ips = load_ips_from_log(log_path)

    # Exact count
    start = time.time()
    exact_count = len(set(ips))
    exact_time = time.time() - start

    # HyperLogLog count
    hll = HyperLogLog(b=12)
    start = time.time()
    for ip in ips:
        hll.add(ip)
    hll_count = hll.count()
    hll_time = time.time() - start

    # Windows-safe printing
    print("\nResults comparison:")
    print("{:<25} {:<20} {:<20}".format("", "Exact Count", "HyperLogLog"))
    print("{:<25} {:<20} {:<20}".format("Unique elements", exact_count, round(hll_count, 2)))
    print("{:<25} {:<20.5f} {:<20.5f}".format("Execution time (s)", exact_time, hll_time))


if __name__ == "__main__":
    log_file_path = "C:/Users/admin/Desktop/goit-algo2-hw-06/task2/lms-stage-access.log"
    compare_methods(log_file_path)
