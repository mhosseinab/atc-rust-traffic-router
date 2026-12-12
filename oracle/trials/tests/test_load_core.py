import os
import socket
from threading import Event
import unittest

from load_core import nearest_rank, proc_snapshot, trial, with_proc_samples


class SchedulerChecks(unittest.TestCase):
    def test_rate_budget_and_mismatch(self):
        def probe(index):
            if index == 1:
                raise ValueError("deliberate changed destination")
            return "route-a"

        metrics, rows = trial(probe, rate=5, seconds=1, max_in_flight=2)
        self.assertEqual(metrics["offered"], 5)
        self.assertEqual(metrics["results"], {"validated": 4, "wire_mismatch": 1})
        self.assertEqual([row.order for row in rows], list(range(5)))
        self.assertEqual(nearest_rank(range(1, 1001), 99.9), 999)

    def test_no_hidden_queue_under_saturation(self):
        release = Event()

        def run():
            def probe(_index):
                release.wait(timeout=1.1)
                return "route-a"
            return trial(probe, rate=10, seconds=1, max_in_flight=1)

        (metrics, rows), samples = with_proc_samples(os.getpid(), set(), run)
        self.assertEqual(metrics["offered"], 10)
        self.assertEqual(metrics["results"], {"validated": 1, "client_capacity": 9})
        self.assertEqual(len(rows), 10)
        self.assertGreaterEqual(len(samples), 3)
        self.assertGreaterEqual(samples[-1]["cpu_ns"], samples[0]["cpu_ns"])
        self.assertIn("peak_rss_bytes", proc_snapshot(os.getpid(), set()))


    def test_queue_snapshot_distinguishes_dual_transport(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind(("127.0.0.1", 0))
            tcp.listen(1)
            _, port = tcp.getsockname()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind(("127.0.0.1", port))
                snapshot = proc_snapshot(os.getpid(), {port})
                self.assertEqual(set(snapshot["listen_socket_queues"]), {f"tcp:{port}", f"udp:{port}"})
                self.assertEqual(snapshot["udp_rx_kernel_drops"], {str(port): 0})
    @unittest.skipUnless(socket.has_ipv6, "IPv6 loopback is unavailable")
    def test_queue_snapshot_reads_ipv6_proc_table(self):
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as tcp:
            tcp.bind(("::1", 0))
            tcp.listen(1)
            port = tcp.getsockname()[1]
            snapshot = proc_snapshot(os.getpid(), {port})
            self.assertEqual(set(snapshot["listen_socket_queues"]), {f"tcp:{port}"})


if __name__ == "__main__":
    unittest.main()
