import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "lowkey") not in sys.path:
    sys.path.insert(0, str(ROOT / "lowkey"))

import bootstrap


class NativeCommandPlannerTests(unittest.TestCase):
    def _project(self, manifest, source=None):
        tmp=tempfile.TemporaryDirectory()
        root=Path(tmp.name)
        for path, content in manifest.items():
            p=root/path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        if source:
            p=root/source[0]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(source[1], encoding="utf-8")
        return tmp, root

    def test_package_test_script_uses_declared_manager(self):
        tmp, root=self._project({
            "package.json": json.dumps({"scripts":{"test":"hardhat test"}})
        })
        try:
            with patch.object(bootstrap.shutil, "which", side_effect=lambda name: "/usr/bin/npm" if name == "npm" else None):
                result=bootstrap.project_test_command({"root": str(root), "backend":"node"}, root)
            self.assertEqual(result[1], ["npm", "run", "test"])
        finally:
            tmp.cleanup()

    def test_foundry_test(self):
        tmp, root=self._project({"foundry.toml":"[profile.default]\n"})
        try:
            result=bootstrap.project_test_command({"root":str(root),"backend":"foundry"}, root)
            self.assertEqual(result[1], ["forge","test"])
        finally:
            tmp.cleanup()

    def test_anchor_test(self):
        tmp, root=self._project({"Anchor.toml":"[provider]\ncluster = \"localnet\"\n"})
        try:
            with patch.object(bootstrap.shutil, "which", side_effect=lambda name: "/usr/bin/anchor" if name == "anchor" else None):
                result=bootstrap.project_test_command({"root":str(root),"backend":"solana-anchor"}, root)
            self.assertEqual(result[1], ["anchor","test"])
        finally:
            tmp.cleanup()

    def test_cargo_test(self):
        tmp, root=self._project({"Cargo.toml":"[package]\nname=\"demo\"\nversion=\"0.1.0\"\n"})
        try:
            with patch.object(bootstrap.shutil, "which", side_effect=lambda name: "/usr/bin/cargo" if name == "cargo" else None):
                result=bootstrap.project_test_command({"root":str(root),"backend":"cargo"}, root)
            self.assertEqual(result[1][0:2], ["cargo","test"])
        finally:
            tmp.cleanup()

    def test_python_pytest_requires_tests(self):
        tmp, root=self._project({
            "pyproject.toml":"[project]\nname=\"demo\"\nversion=\"0.1.0\"\n",
            "tests/test_smoke.py":"def test_smoke(): pass\n",
        })
        try:
            with patch.object(bootstrap.shutil, "which", side_effect=lambda name: "/usr/bin/uv" if name == "uv" else None):
                result=bootstrap.project_test_command({"root":str(root),"backend":"python"}, root)
            self.assertEqual(result[1], ["uv","run","pytest"])
        finally:
            tmp.cleanup()

class NativeBuildPlannerTests(unittest.TestCase):
    def test_cosmwasm_build_uses_cargo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                '[package]\nname="cw"\nversion="0.1.0"\n[dependencies]\ncosmwasm-std="2"\n',
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")
            with patch.object(bootstrap.shutil, "which", side_effect=lambda name: "/usr/bin/cargo" if name == "cargo" else None):
                result = bootstrap.project_build_command({"root": str(root), "backend": "cosmwasm"}, root)
            self.assertIsNotNone(result)
            self.assertEqual(result[1][0:2], ["cargo", "build"])


class LauncherRoutingTests(unittest.TestCase):
    def test_hardhat_init_and_clean_have_dedicated_routing(self):
        launcher = (Path(__file__).resolve().parents[1] / "bin" / "lk").read_text(
            encoding="utf-8"
        )
        self.assertIn('if [[ "${1:-}" == "hardhat" ]]', launcher)
        self.assertIn('hardhat_tools.py" "$@"', launcher)
        self.assertIn('if [[ "${1:-}" == "clean" ]]', launcher)
        self.assertIn('hardhat_tools.py" clean "$@"', launcher)

    def test_build_help_preempts_build_planner_without_overriding_specialist_help(self):
        launcher = (Path(__file__).resolve().parents[1] / "bin" / "lk").read_text(
            encoding="utf-8"
        )
        debug_route = launcher.index('if [[ "${1:-}" == "forge" && "${2:-}" == "debug" ]]')
        build_route = launcher.index('if [[ "${1:-}" == "build" ]]')
        build_block = launcher[build_route:launcher.index("# Source risk is available", build_route)]
        self.assertLess(debug_route, build_route)
        self.assertLess(build_block.index('for arg in "$@"'), build_block.index('foundry_build.py'))
        self.assertIn('exec python3 "$HOME/.lowkey/lk.py" "$@"', build_block)
        self.assertIn("# A Hardhat test may be the first project command", launcher)
        self.assertIn('# Contextual help for commands that are not handled by an earlier specialist', launcher)

    def test_build_and_test_are_not_short_circuited_to_forge(self):
        launcher = (Path(__file__).resolve().parents[1] / "bin" / "lk").read_text(
            encoding="utf-8"
        )
        # The top-level AI repair shim recognizes build/test only to strip
        # invocation-local --guide/--lazy flags. It must then fall through to
        # the native project router rather than execute Forge itself.
        repair_shim, remainder = launcher.split("# Native attack encyclopedia", 1)
        self.assertIn("build|test|", repair_shim)
        self.assertIn('set -- "${repair_args[@]}"', repair_shim)
        self.assertNotIn("exec forge", repair_shim)
        self.assertNotIn("forge_tools.py\" test", remainder)
        self.assertIn(
            'exec python3 "$HOME/.lowkey/command_wrapper.py" "build" -- python3 "$HOME/.lowkey/foundry_build.py" "$@"',
            remainder,
        )
        self.assertIn('exec python3 "$HOME/.lowkey/lk.py" "$@"', remainder)




    def test_eth_flow_has_a_dedicated_read_only_route_and_root_help(self):
        launcher = (Path(__file__).resolve().parents[1] / "bin" / "lk").read_text(
            encoding="utf-8"
        )
        self.assertIn('if [[ "${1:-}" == "flow" && "${2:-}" == "eth" ]]', launcher)
        self.assertIn('eth_flow.py" "$@"', launcher)
        root_help = (Path(__file__).resolve().parents[1] / "lowkey" / "lk.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("lk flow eth", root_help)
        self.assertNotIn("LOWKEY_SOURCE_HELP", launcher)

    def test_block_state_diff_route_uses_shared_command_wrapper(self):
        launcher = (Path(__file__).resolve().parents[1] / "bin" / "lk").read_text(
            encoding="utf-8"
        )
        state_diff = launcher.split('if [[ "${1:-}" == "state-diff" ]]', 1)[1].split(
            "# Read-only EVM block/header inspection", 1
        )[0]
        self.assertIn('command_wrapper.py" "state-diff"', state_diff)
        self.assertNotIn('exec python3 "$HOME/.lowkey/godmode.py" "$@"', state_diff)


if __name__ == "__main__":
    unittest.main()
