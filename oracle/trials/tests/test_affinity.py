"""Non-load controls for CPU placement and frozen trial envelopes."""

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from xml.etree import ElementTree

from affinity import actor_command, bind_trial_cpus, trial_cpu_sets
from run import DEFAULT_SETTINGS, FAULT_WORKLOAD, STEERING_WORKLOAD, process_limits


class CapacityEnvelopeChecks(unittest.TestCase):
    def test_isolated_cpu_plan_and_small_host_fallback(self):
        self.assertEqual(trial_cpu_sets([4, 6, 8, 10, 12, 14, 16]), ((4, 6, 8, 10), (12, 14)))
        self.assertEqual(trial_cpu_sets([8, 2, 4, 6, 10]), ((2, 4, 6, 8), (2, 4, 6, 8)))
        self.assertEqual(trial_cpu_sets([5, 2]), ((2, 5), (2, 5)))

    def test_taskset_exec_retains_actor_pid_and_uses_actual_actor_cpus(self):
        saved = os.sched_getaffinity(0)
        if len(saved) < 6:
            self.skipTest("disjoint affinity control requires six logical CPUs")
        try:
            permitted, actors, driver = bind_trial_cpus()
            self.assertEqual(set(permitted), saved)
            self.assertEqual(tuple(sorted(os.sched_getaffinity(0))), driver)
            self.assertFalse(set(actors) & set(driver))
            probe = "import json, os; print(json.dumps([os.getpid(), sorted(os.sched_getaffinity(0))]))"
            command = actor_command([sys.executable, "-c", probe], actors)
            with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
                output, _ = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0)
                actual_pid, actual_cpus = json.loads(output)
                self.assertEqual(actual_pid, process.pid)
                self.assertEqual(tuple(actual_cpus), actors)
        finally:
            os.sched_setaffinity(0, saved)

    def test_load_counts_rates_and_pressure_limits_are_preserved(self):
        expected = {
            "http": {"cold": (25, 1, 256), "warmup": (50, 2, 256),
                     "warm": (50, 8, 256), "saturating": (400, 4, 64)},
            "dns": {"cold": (40, 1, 256), "warmup": (100, 2, 256),
                    "warm": (100, 8, 256), "saturating": (800, 4, 64)},
            "https": {"cold": (15, 1, 256), "warmup": (50, 2, 256),
                      "warm": (50, 8, 256), "saturating": (400, 4, 64)},
        }
        self.assertEqual(DEFAULT_SETTINGS, expected)
        self.assertEqual(FAULT_WORKLOAD, (400, 15, 64))
        self.assertEqual(STEERING_WORKLOAD, (100, 10, 256))

    def test_capacity_log_scopes_access_off_to_s13(self):
        config = Path(__file__).resolve().parents[2] / "cases/13/capacity-log.xml"
        xml = ElementTree.parse(config)
        access = xml.find("./Loggers/Logger[@name='org.apache.traffic_control.traffic_router.core.access']")
        self.assertEqual(access.attrib["level"], "OFF")
        self.assertEqual(access.attrib["additivity"], "false")
        self.assertEqual(xml.find("./Loggers/Root").attrib["level"], "WARN")
        self.assertEqual(xml.find("./Loggers/Root/AppenderRef").attrib["ref"], "console")
        self.assertEqual(set(process_limits(os.getpid())["cgroup"]),
                         {"pids.max", "memory.max", "cpu.max", "cpuset.cpus.effective"})


if __name__ == "__main__":
    unittest.main()
