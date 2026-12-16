import unittest
from reinstall_guest import (CAPTURE, CHANGE, FRESH, PROMPT, STOP, failed_boot,
                             fault_cases, guest, legacy_case, mode_case,
                             renew_management_lease, run_matrix)


class GuestAcceptance(unittest.TestCase):
    def test_vpn_only(self):
        mode_case("vpn")

    def test_pending_combined(self):
        mode_case("both")

    def test_legacy_recovery(self):
        legacy_case()

    def test_fault_recovery_and_guard_startup(self):
        with guest() as vm:
            vm.run(FRESH, timeout=300)
            vm.run(PROMPT + CHANGE)
            fault_cases(vm)
            vm.run(CAPTURE)
            renew_management_lease(vm)
            self.assertEqual(int(vm.run(STOP)), 0)
            failed_boot(vm)

    def test_isolated_deployment(self):
        evidence = run_matrix()
        self.assertGreater(evidence["control_packets"], 0)
        self.assertEqual(evidence["external_port_53_packets"], 0)
        self.assertEqual(set(evidence["cases"]), set(range(1, 10)))
        for number, result in evidence["cases"].items():
            self.assertIs(result, True, number)
        self.assertGreater(evidence["shared_cache_hits"], 0)
        self.assertTrue(evidence["rollback_matches"])
        self.assertEqual(evidence["oom_kills"], 0)


if __name__ == "__main__":
    unittest.main()
