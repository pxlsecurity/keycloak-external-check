import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from keycloak_external_check.httpc import Client  # noqa: E402


class RateLimitAcrossThreads(unittest.TestCase):
    """Threads share one Client; together they must not go faster than --rate."""

    def test_eight_threads_keep_the_rate(self):
        rate, per_thread, threads = 20.0, 5, 8
        client = Client(rate=rate)
        interval = 1.0 / rate
        times, lock = [], threading.Lock()
        start = threading.Barrier(threads)

        def worker():
            start.wait()
            for _ in range(per_thread):
                client._wait()
                with lock:
                    times.append(time.monotonic())

        pool = [threading.Thread(target=worker) for _ in range(threads)]
        for t in pool:
            t.start()
        for t in pool:
            t.join()
        times.sort()
        total = per_thread * threads
        self.assertEqual(len(times), total)
        tolerance = 0.01
        gaps = [b - a for a, b in zip(times, times[1:])]
        self.assertGreaterEqual(min(gaps), interval - tolerance, f"two sends {min(gaps):.4f}s apart")
        self.assertGreaterEqual(times[-1] - times[0], (total - 1) * interval - tolerance)

    def test_rate_zero_means_no_wait(self):
        client = Client(rate=0)
        began = time.monotonic()
        for _ in range(200):
            client._wait()
        self.assertLess(time.monotonic() - began, 0.5)


if __name__ == "__main__":
    unittest.main()
