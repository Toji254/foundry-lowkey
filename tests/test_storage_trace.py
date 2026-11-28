from __future__ import annotations

import unittest

from lowkey.storage_trace import normalize_struct_logs


A = "0x" + "11" * 20
B = "0x" + "22" * 20
C = "0x" + "33" * 20
SLOT_A = "0x" + "00" * 31 + "01"
SLOT_B = "0x" + "00" * 31 + "02"
VALUE_1 = "0x" + "00" * 31 + "07"
VALUE_2 = "0x" + "00" * 31 + "09"


def word(address: str) -> str:
    return "0x" + ("0" * 24) + address[2:]


def call_stack(target: str) -> list[str]:
    # CALL stack is shown bottom-to-top; target is the second word from top.
    return ["0x0", "0x0", "0x0", "0x0", "0x0", word(target), "0x0"]


class StorageTraceTests(unittest.TestCase):
    def test_attributes_sload_and_sstore_to_nested_call_frame(self):
        trace = {
            "type": "CALL", "from": A, "to": A, "input": "0x",
            "calls": [{
                "type": "CALL", "from": A, "to": B, "input": "0x",
                "calls": [],
            }],
        }
        logs = [
            {"depth": 1, "op": "SLOAD", "stack": [SLOT_A]},
            {"depth": 1, "op": "CALL", "stack": call_stack(B)},
            {"depth": 2, "op": "SLOAD", "stack": [SLOT_B]},
            {"depth": 2, "op": "POP", "stack": [SLOT_B, VALUE_1]},
            {"depth": 2, "op": "SSTORE", "stack": [VALUE_2, SLOT_B]},
            {"depth": 1, "op": "STOP", "stack": []},
        ]
        report = normalize_struct_logs(trace, logs)
        self.assertTrue(report["supported"], report)
        self.assertEqual(report["access_count"], 3)
        self.assertEqual(report["read_count"], 2)
        self.assertEqual(report["write_count"], 1)
        self.assertEqual(report["frame_storage"]["0"][0]["account"], A)
        self.assertEqual(report["frame_storage"]["1"][0]["account"], B)
        self.assertEqual(report["frame_storage"]["1"][1]["new_value"], VALUE_2)
        self.assertTrue(report["frame_storage"]["1"][1]["is_write"])

    def test_delegatecall_uses_callers_storage_context(self):
        trace = {
            "type": "CALL", "from": A, "to": A,
            "calls": [{"type": "DELEGATECALL", "from": A, "to": C, "calls": []}],
        }
        logs = [
            {"depth": 1, "op": "DELEGATECALL", "stack": call_stack(C)},
            {"depth": 2, "op": "SLOAD", "stack": [SLOT_A]},
            {"depth": 1, "op": "STOP", "stack": []},
        ]
        report = normalize_struct_logs(trace, logs)
        self.assertTrue(report["supported"], report)
        self.assertEqual(report["frame_storage"]["1"][0]["account"], A)

    def test_records_code_and_storage_addresses_and_unique_program_counters(self):
        trace = {
            "type": "CALL", "from": A, "to": A,
            "calls": [{
                "type": "DELEGATECALL", "from": A, "to": C,
                "calls": [],
            }],
        }
        logs = [
            {"depth": 1, "pc": 0, "op": "PUSH1", "stack": []},
            {"depth": 1, "pc": 2, "op": "DELEGATECALL", "stack": call_stack(C)},
            {"depth": 2, "pc": 0, "op": "SLOAD", "stack": [SLOT_A]},
            {"depth": 2, "pc": 1, "op": "STOP", "stack": []},
            {"depth": 1, "pc": 3, "op": "STOP", "stack": []},
        ]
        report = normalize_struct_logs(trace, logs)
        self.assertTrue(report["supported"], report)
        self.assertTrue(report["source_mapping_supported"], report)
        root = report["frame_execution"]["0"]
        implementation = report["frame_execution"]["1"]
        self.assertEqual(root["code_address"], A)
        self.assertEqual(root["storage_address"], A)
        self.assertEqual(root["program_counters"], [0, 2, 3])
        self.assertEqual(implementation["code_address"], C)
        self.assertEqual(implementation["storage_address"], A)
        self.assertEqual(implementation["program_counters"], [0, 1])

    def test_missing_or_unmatched_program_counter_evidence_never_claims_source_support(self):
        trace = {
            "type": "CALL", "from": A, "to": A,
            "calls": [{"type": "CALL", "from": A, "to": B, "calls": []}],
        }
        missing_pc = normalize_struct_logs(
            trace,
            [
                {"depth": 1, "pc": 0, "op": "CALL", "stack": call_stack(B)},
                {"depth": 2, "op": "STOP", "stack": []},
                {"depth": 1, "pc": 1, "op": "STOP", "stack": []},
            ],
        )
        self.assertFalse(missing_pc["source_mapping_supported"])
        self.assertEqual(missing_pc["program_counter_issues"], 1)

        incomplete_tree = normalize_struct_logs(
            {"type": "CALL", "from": A, "to": A, "calls": [
                {"type": "CALL", "from": A, "to": B, "calls": []}
            ]},
            [{"depth": 1, "pc": 0, "op": "STOP", "stack": []}],
        )
        self.assertFalse(incomplete_tree["source_mapping_supported"])

    def test_unmatched_storage_frame_fails_closed(self):
        trace = {"type": "CALL", "from": A, "to": A, "calls": []}
        logs = [
            {"depth": 1, "op": "CALL", "stack": call_stack(B)},
            {"depth": 2, "op": "SLOAD", "stack": [SLOT_B]},
        ]
        report = normalize_struct_logs(trace, logs)
        self.assertFalse(report["supported"])
        self.assertEqual(report["unmapped_storage_accesses"], 1)

    def test_missing_stack_fails_closed(self):
        trace = {"type": "CALL", "from": A, "to": A, "calls": []}
        report = normalize_struct_logs(trace, [{"depth": 1, "op": "SLOAD"}])
        self.assertFalse(report["supported"])
        self.assertEqual(report["unmapped_storage_accesses"], 1)

    def test_step_limit_fails_closed(self):
        trace = {"type": "CALL", "from": A, "to": A, "calls": []}
        report = normalize_struct_logs(
            trace, [{"depth": 1, "op": "STOP", "stack": []}],
            max_steps=1,
        )
        self.assertTrue(report["supported"])
        limited = normalize_struct_logs(
            trace,
            [{"depth": 1, "op": "STOP", "stack": []}, {"depth": 1, "op": "STOP", "stack": []}],
            max_steps=1,
        )
        self.assertFalse(limited["supported"])


if __name__ == "__main__":
    unittest.main()
