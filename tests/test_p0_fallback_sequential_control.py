from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "p0-fallback-sequential-control.py"
)
TARGET = "0x" + "11" * 20
ATTACKER = "0x" + "22" * 20
OWNER = "0x" + "33" * 20


def load_helper():
    spec = importlib.util.spec_from_file_location("p0_fallback_control_helper", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not load P0 fallback control helper")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class P0FallbackSequentialControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.helper = load_helper()
        self.temp = tempfile.TemporaryDirectory(prefix="lowkey-p0-control-test-")
        self.original_cwd = Path.cwd()
        os.chdir(self.temp.name)
        Path(".audit").mkdir()

    def tearDown(self) -> None:
        os.chdir(self.original_cwd)
        self.temp.cleanup()

    def _patch_prepare_dependencies(self, rpc_side_effect, send_side_effect):
        return (
            patch.object(self.helper, "rpc", side_effect=rpc_side_effect),
            patch.object(self.helper, "send_and_wait", side_effect=send_side_effect),
            patch.object(self.helper, "cast_binary", return_value="cast"),
            patch.object(
                self.helper.subprocess,
                "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="0x1234", stderr=""
                ),
            ),
        )

    def test_attack_setup_reverts_control_and_reuses_same_base(self) -> None:
        events = []

        def fake_rpc(method, params):
            events.append(("rpc", method, params))
            if method == "eth_accounts":
                return [OWNER, ATTACKER]
            if method == "eth_chainId":
                return "0x7a69"
            if method == "evm_snapshot":
                return "0x1"
            if method == "evm_revert":
                return True
            raise AssertionError(f"Unexpected RPC method: {method}")

        def fake_send(owner, target, calldata, value="0x0"):
            events.append(("send", calldata, value))
            return "0x" + "aa" * 32, {"status": "0x1"}

        patches = self._patch_prepare_dependencies(fake_rpc, fake_send)
        with contextlib.ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            with contextlib.redirect_stdout(io.StringIO()):
                self.helper.prepare(TARGET, ATTACKER, "1")
                snapshot_path = self.helper._snapshot_path()
                self.assertTrue(snapshot_path.is_file())
                saved = json.loads(snapshot_path.read_text(encoding="utf-8"))
                self.assertEqual(saved["target"], TARGET.lower())
                self.assertEqual(saved["chain_id"], "0x7a69")
                self.assertEqual(saved["snapshot_id"], "0x1")
                self.helper.prepare(TARGET, ATTACKER, "2")

        self.assertFalse(snapshot_path.exists())
        send_positions = [i for i, event in enumerate(events) if event[0] == "send"]
        snapshot_position = next(
            i for i, event in enumerate(events)
            if event[:2] == ("rpc", "evm_snapshot")
        )
        revert_position = next(
            i for i, event in enumerate(events)
            if event[:2] == ("rpc", "evm_revert")
        )
        self.assertEqual(len(send_positions), 2)
        self.assertLess(snapshot_position, send_positions[0])
        self.assertLess(send_positions[0], revert_position)
        self.assertLess(revert_position, send_positions[1])

    def test_attack_setup_fails_closed_without_control_snapshot(self) -> None:
        events = []

        def fake_rpc(method, params):
            events.append(method)
            if method == "eth_accounts":
                return [OWNER, ATTACKER]
            if method == "eth_chainId":
                return "0x7a69"
            raise AssertionError(f"Unexpected RPC method: {method}")

        patches = self._patch_prepare_dependencies(
            fake_rpc, lambda *args, **kwargs: self.fail("transaction must not be sent")
        )
        with contextlib.ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            with self.assertRaisesRegex(RuntimeError, "snapshot is missing or invalid"):
                self.helper.prepare(TARGET, ATTACKER, "2")

    def test_attack_setup_fails_closed_when_anvil_cannot_revert(self) -> None:
        snapshot_path = self.helper._snapshot_path()
        snapshot_path.write_text(
            json.dumps({
                "target": TARGET.lower(),
                "chain_id": "0x7a69",
                "snapshot_id": "0x1",
            }),
            encoding="utf-8",
        )

        def fake_rpc(method, params):
            if method == "eth_accounts":
                return [OWNER, ATTACKER]
            if method == "eth_chainId":
                return "0x7a69"
            if method == "evm_revert":
                return False
            raise AssertionError(f"Unexpected RPC method: {method}")

        patches = self._patch_prepare_dependencies(
            fake_rpc, lambda *args, **kwargs: self.fail("transaction must not be sent")
        )
        with contextlib.ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            with self.assertRaisesRegex(RuntimeError, "could not restore"):
                self.helper.prepare(TARGET, ATTACKER, "2")

        self.assertTrue(snapshot_path.exists())


if __name__ == "__main__":
    unittest.main()
