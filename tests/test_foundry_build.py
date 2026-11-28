from __future__ import annotations

import json
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lowkey"))

import foundry_build
import hardhat_tools
import project_detection


class FoundryBuildPlannerTests(unittest.TestCase):
    def write(self, root, relative, text):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_build_help_short_alias_lists_ai_failure_modes_without_running_build(self):
        import contextlib
        import io

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = foundry_build.run_build(["--h"])
        rendered = output.getvalue()
        self.assertEqual(result, 0)
        self.assertIn("LOWKEY HELP  •  lk build", rendered)
        self.assertIn("--guide", rendered)
        self.assertIn("--lazy", rendered)
        self.assertIn("mutually exclusive", rendered)
        self.assertIn("lk build --lazy", rendered)
        for item in (
            "What it does:", "When to use:", "COMMAND VARIATIONS",
            "OPTIONS / MODES", "RELATED COMMANDS", "HELP TIP",
            "--root <DIR>", "--member <MEMBER>", "--scope <full|production|tests|scripts|target>",
            "--target <SOURCE|CONTRACT>", "--low-memory", "--plan", "--json",
            "--guide", "--lazy", "FORGE OPTIONS",
        ):
            self.assertIn(item, rendered)

    def test_build_help_long_alias_lists_ai_failure_modes_without_running_build(self):
        import contextlib
        import io

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = foundry_build.run_build(["--help"])
        self.assertEqual(result, 0)
        self.assertIn("--guide", output.getvalue())
        self.assertIn("--lazy", output.getvalue())

    def test_native_hardhat_build_bootstraps_missing_local_dependencies_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "hardhat.config.js", "module.exports = {};\n")
            self.write(
                root,
                "package.json",
                '{"name":"gmx","devDependencies":{"hardhat":"^2.6.1"}}\n',
            )
            info = {
                "root": str(root),
                "kind": "hardhat",
                "backend": "hardhat",
                "stacks": ["hardhat"],
            }
            binary = root / "node_modules" / ".bin" / "hardhat"

            with (
                patch.object(project_detection, "detect_project", side_effect=[info, info]),
                patch.object(foundry_build.bootstrap, "_local_hardhat_binary", side_effect=[None, binary]),
                patch.object(project_detection, "bootstrap_project", return_value=0) as prepare,
                patch.object(
                    foundry_build.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=0),
                ) as run,
                patch.object(foundry_build.hardhat_tools, "prepare_readiness", return_value=0) as readiness,
            ):
                code = foundry_build._run_native_fallback(["--verbose"])

            self.assertEqual(code, 0)
            prepare.assert_called_once_with(info, reason="build", safe_node_install=True)
            readiness.assert_called_once_with(root.resolve(), binary)
            command = run.call_args.args[0]
            self.assertEqual(command[1:], [str(ROOT / "lowkey" / "lk.py"), "build", "--verbose"])
            self.assertEqual(pathlib.Path(run.call_args.kwargs["cwd"]), pathlib.Path.cwd())

    def test_native_hardhat_build_stops_when_dependency_bootstrap_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "hardhat.config.js", "module.exports = {};\n")
            self.write(
                root,
                "package.json",
                '{"name":"gmx","devDependencies":{"hardhat":"^2.6.1"}}\n',
            )
            info = {
                "root": str(root),
                "kind": "hardhat",
                "backend": "hardhat",
                "stacks": ["hardhat"],
            }

            with (
                patch.object(project_detection, "detect_project", return_value=info),
                patch.object(foundry_build.bootstrap, "_local_hardhat_binary", return_value=None),
                patch.object(project_detection, "bootstrap_project", return_value=1) as prepare,
                patch.object(foundry_build.subprocess, "run") as run,
            ):
                code = foundry_build._run_native_fallback([])

            self.assertEqual(code, 1)
            prepare.assert_called_once_with(info, reason="build", safe_node_install=True)
            run.assert_not_called()

    def test_hardhat_first_test_command_prepares_missing_local_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "hardhat.config.js", "module.exports = {};\n")
            self.write(
                root,
                "package.json",
                '{"name":"gmx","devDependencies":{"hardhat":"^2.6.1"}}\n',
            )
            info = {
                "root": str(root),
                "kind": "hardhat",
                "backend": "hardhat",
                "stacks": ["hardhat"],
            }
            binary = root / "node_modules" / ".bin" / "hardhat"

            with (
                patch.object(hardhat_tools, "_selected_project", return_value=(root, info)),
                patch.object(hardhat_tools, "_local_hardhat", side_effect=[None, binary]),
                patch.object(
                    hardhat_tools.project_detection,
                    "bootstrap_project",
                    return_value=0,
                ) as prepare,
                patch.object(hardhat_tools, "prepare_readiness", return_value=0) as readiness,
            ):
                code = hardhat_tools.run_prepare(reason="test")

            self.assertEqual(code, 0)
            prepare.assert_called_once_with(info, reason="test", safe_node_install=True)
            readiness.assert_called_once_with(root, binary)

    def test_hardhat_prepare_skips_install_when_local_binary_already_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "hardhat.config.js", "module.exports = {};\n")
            self.write(
                root,
                "package.json",
                '{"name":"gmx","devDependencies":{"hardhat":"^2.6.1"}}\n',
            )
            info = {
                "root": str(root),
                "kind": "hardhat",
                "backend": "hardhat",
                "stacks": ["hardhat"],
            }
            binary = root / "node_modules" / ".bin" / "hardhat"

            with (
                patch.object(hardhat_tools, "_selected_project", return_value=(root, info)),
                patch.object(hardhat_tools, "_local_hardhat", return_value=binary),
                patch.object(hardhat_tools.project_detection, "bootstrap_project") as prepare,
                patch.object(hardhat_tools, "prepare_readiness", return_value=0) as readiness,
            ):
                code = hardhat_tools.run_prepare(reason="test")

            self.assertEqual(code, 0)
            prepare.assert_not_called()
            readiness.assert_called_once_with(root, binary)

    def test_non_hardhat_native_build_fallback_does_not_bootstrap_node_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            info = {"root": str(root), "kind": "generic", "backend": "generic", "stacks": []}

            with (
                patch.object(project_detection, "detect_project", return_value=info),
                patch.object(project_detection, "bootstrap_project") as prepare,
                patch.object(
                    foundry_build.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=0),
                ) as run,
            ):
                code = foundry_build._run_native_fallback([])

            self.assertEqual(code, 0)
            prepare.assert_not_called()
            run.assert_called_once()


    def test_collect_resources_reads_ram_swap_zram_psi_and_cgroup(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            proc = base / "proc"
            sysfs = base / "sys"
            self.write(proc, "meminfo", "MemTotal:       8192000 kB\nMemAvailable:   6144000 kB\nSwapTotal:      7340032 kB\nSwapFree:       5242880 kB\n")
            self.write(proc, "swaps", "Filename Type Size Used Priority\n/dev/zram0 partition 7340032 2097152 100\n")
            self.write(proc, "pressure/memory", "some avg10=2.00 avg60=1.00 avg300=0.50 total=100\nfull avg10=0.25 avg60=0.10 avg300=0.05 total=10\n")
            self.write(sysfs, "block/zram0/mm_stat", "1000000 500000 300000 0 0 0 0\n")
            self.write(sysfs, "fs/cgroup/memory.max", str(7 * 1024 ** 3))
            self.write(sysfs, "fs/cgroup/memory.current", str(2 * 1024 ** 3))

            snapshot = foundry_build.collect_resources(proc, sysfs, cpu_count=8)

            self.assertEqual(snapshot["memory_total_bytes"], 7 * 1024 ** 3)
            self.assertEqual(snapshot["memory_available_bytes"], 5 * 1024 ** 3)
            self.assertEqual(snapshot["swap_used_bytes"], 2 * 1024 ** 3)
            self.assertEqual(snapshot["zram_used_bytes"], 300000)
            self.assertEqual(snapshot["memory_psi_full_avg10"], 0.25)
            self.assertGreaterEqual(snapshot["cpu_count"], 1)

    def test_thread_selection_is_deterministic_and_conservative(self):
        small = {
            "memory_total_bytes": 8 * 1024 ** 3,
            "memory_available_bytes": 6 * 1024 ** 3,
            "cpu_count": 16,
            "swap_total_bytes": 8 * 1024 ** 3,
            "swap_used_bytes": 0,
            "memory_psi_full_avg10": 0.0,
        }
        self.assertEqual(foundry_build.select_threads(small)[0], 1)
        self.assertEqual(foundry_build.select_threads(small, low_memory=True)[0], 1)
        self.assertEqual(foundry_build.select_threads(small, explicit=5)[0], 5)
        self.assertTrue(foundry_build.select_threads(small, explicit=5)[2])

        large = {
            "memory_total_bytes": 32 * 1024 ** 3,
            "memory_available_bytes": 12 * 1024 ** 3,
            "cpu_count": 8,
            "swap_total_bytes": 0,
            "swap_used_bytes": 0,
            "memory_psi_full_avg10": 0.0,
        }
        self.assertEqual(foundry_build.select_threads(large)[0], 4)

    def test_build_plan_production_scope_uses_package_config_and_import_closure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "foundry.toml",
                '[profile.default]\nsrc = "contracts"\ntest = "spec"\nscript = "deploy"\nsolc = "0.8.35"\noptimizer = true\noptimizer_runs = 200\nvia_ir = true\n',
            )
            self.write(root, "contracts/Vault.sol", "pragma solidity ^0.8.20; contract Vault {}")
            self.write(root, "spec/Vault.t.sol", "contract VaultTest {}")
            self.write(root, "deploy/Deploy.s.sol", "contract Deploy {}")
            with patch.object(foundry_build, "load_foundry_config", return_value=({
                "src": "contracts", "test": "spec", "script": "deploy",
                "solc": "0.8.35", "optimizer": True, "optimizer_runs": 200, "via_ir": True,
            }, "effective test config")), patch.object(foundry_build, "collect_resources", return_value={
                "memory_total_bytes": 8 * 1024 ** 3,
                "memory_available_bytes": 6 * 1024 ** 3,
                "swap_total_bytes": 0,
                "swap_used_bytes": 0,
                "zram_used_bytes": 0,
                "cpu_count": 8,
                "memory_psi_some_avg10": 0.0,
                "memory_psi_full_avg10": 0.0,
            }):
                plan = foundry_build.build_plan(root, scope="production")

            self.assertEqual(plan["config_file"], str(root / "foundry.toml"))
            self.assertEqual(plan["config_source"], "effective test config")
            self.assertEqual(plan["scope_paths"], ["contracts"])
            self.assertIn("contracts", plan["forge_args"])
            self.assertIn("--threads", plan["forge_args"])
            self.assertEqual(plan["threads"], 1)
            self.assertTrue(plan["via_ir"])
            self.assertFalse(plan["side_effects"]["deploy"])
            self.assertFalse(plan["side_effects"]["cache_delete"])

    def test_build_plan_honors_cli_config_path_over_environment_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "src"\n')
            self.write(root, "foundry-env.toml", '[profile.default]\nsrc = "env-src"\n')
            self.write(root, "foundry-cli.toml", '[profile.default]\nsrc = "contracts"\n')
            self.write(root, "src/Default.sol", "contract Default {}")
            self.write(root, "env-src/Environment.sol", "contract Environment {}")
            self.write(root, "contracts/Cli.sol", "contract Cli {}")
            resources = {
                "memory_total_bytes": 16 * 1024 ** 3,
                "memory_available_bytes": 12 * 1024 ** 3,
                "swap_total_bytes": 0,
                "swap_used_bytes": 0,
                "zram_used_bytes": 0,
                "cpu_count": 8,
                "memory_psi_some_avg10": 0.0,
                "memory_psi_full_avg10": 0.0,
            }
            with patch.dict(foundry_build.os.environ, {"FOUNDRY_CONFIG": "foundry-env.toml"}), \
                 patch.object(foundry_build.forge_tools, "forge_path", return_value=None), \
                 patch.object(foundry_build, "collect_resources", return_value=resources):
                plan = foundry_build.build_plan(
                    root,
                    scope="production",
                    forge_args=["--config-path", "foundry-cli.toml"],
                )

            self.assertEqual(plan["config_file"], str((root / "foundry-cli.toml").resolve()))
            self.assertEqual(plan["scope_paths"], ["contracts"])

    def test_large_scope_warns_when_one_compiler_worker_may_still_be_risky(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "src"\n')
            for index in range(181):
                self.write(root, f"src/Contract{index}.sol", f"contract Contract{index} {{}}")

            resources = {
                "memory_total_bytes": 8 * 1024 ** 3,
                "memory_available_bytes": 6 * 1024 ** 3,
                "swap_total_bytes": 7 * 1024 ** 3,
                "swap_used_bytes": 2 * 1024 ** 3,
                "zram_used_bytes": 2 * 1024 ** 3,
                "cpu_count": 8,
                "memory_psi_some_avg10": 0.0,
                "memory_psi_full_avg10": 0.0,
            }
            with patch.object(foundry_build.forge_tools, "forge_path", return_value=None), \
                 patch.object(foundry_build, "collect_resources", return_value=resources):
                plan = foundry_build.build_plan(root, scope="production")

            self.assertEqual(plan["source_file_count"], 181)
            self.assertEqual(plan["threads"], 1)
            self.assertTrue(any(
                "may exceed available memory even with one compiler worker" in warning
                for warning in plan["warnings"]
            ))
            self.assertTrue(any(
                "no validated per-compiler memory estimate" in warning
                for warning in plan["warnings"]
            ))

    def test_target_contract_name_resolves_only_in_configured_source_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "src"\ntest = "test"\n')
            self.write(root, "src/TrancheVault.sol", "contract TrancheVault {}")
            self.write(root, "test/TrancheVault.t.sol", "contract TrancheVaultTest {}")
            self.assertEqual(
                foundry_build._resolve_target(root, "TrancheVault", {"src": "src"}),
                "src/TrancheVault.sol",
            )

    def test_build_failure_classifier_separates_oom_from_solidity_errors(self):
        oom = foundry_build.classify_build_failure("error: out of memory while allocating", 1)
        killed = foundry_build.classify_build_failure("", -9)
        solidity = foundry_build.classify_build_failure("Error (7576): Undeclared identifier", 1)
        timeout = foundry_build.classify_build_failure("", 124, timed_out=True)
        self.assertEqual(oom["category"], "resource_exhaustion")
        self.assertEqual(killed["category"], "process_terminated")
        self.assertIn("not prove", killed["reason"])
        self.assertEqual(solidity["category"], "compiler_or_source_error")
        self.assertEqual(timeout["category"], "timeout")

    def test_explicit_member_selection_records_workspace_configuration_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "package.json", '{"private": true, "workspaces": ["packages/*"]}')
            self.write(root, "packages/perps/foundry.toml", "[profile.default]\\n")
            with patch.object(foundry_build.forge_tools, "record_operation_impact") as record_impact:
                selected, error = foundry_build._resolve_project_root(
                    root, member="packages/perps"
                )
            self.assertIsNone(error)
            self.assertEqual(selected, (root / "packages/perps").resolve())
            record_impact.assert_called_once()
            self.assertEqual(record_impact.call_args.args[1], "lk build select workspace member")
            self.assertEqual(record_impact.call_args.kwargs["boundary"], "LOCAL_FILESYSTEM")
            self.assertIn("CONFIGURATION_MUTATION", record_impact.call_args.kwargs["impacts"])
            self.assertEqual(
                project_detection.workspace_selection(root),
                (root / "packages/perps").resolve(),
            )

    def test_child_package_overrides_stale_workspace_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "package.json", '{"private": true, "workspaces": ["packages/*"]}')
            self.write(root, "packages/perps/foundry.toml", "[profile.default]\n")
            self.write(root, "packages/perps/src/Vault.sol", "contract Vault {}")
            self.write(root, "packages/spot/foundry.toml", "[profile.default]\n")
            self.write(root, "packages/spot/src/Spot.sol", "contract Spot {}")
            project_detection.set_workspace_selection(root, root / "packages/spot")

            selected, error = foundry_build._resolve_project_root(root / "packages/perps/src")

            self.assertIsNone(error)
            self.assertEqual(selected, root / "packages/perps")

    def test_workspace_root_requires_selection_when_multiple_foundry_members_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "package.json", '{"private": true, "workspaces": ["packages/*"]}')
            self.write(root, "packages/perps/foundry.toml", "[profile.default]\n")
            self.write(root, "packages/spot/foundry.toml", "[profile.default]\n")

            selected, error = foundry_build._resolve_project_root(root)

            self.assertIsNone(selected)
            self.assertIn("multiple Foundry members", error)
            self.assertIn("lk workspace select", error)

    def test_workspace_root_config_does_not_hide_nested_foundry_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "package.json", '{"private": true, "workspaces": ["packages/*"]}')
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "root-src"\n')
            self.write(root, "packages/perps/foundry.toml", '[profile.default]\nsrc = "src"\n')
            self.write(root, "packages/spot/foundry.toml", '[profile.default]\nsrc = "src"\n')

            selected, error = foundry_build._resolve_project_root(root)

            self.assertIsNone(selected)
            self.assertIn("multiple Foundry members", error)
            self.assertTrue(project_detection.set_workspace_selection(root, root / "packages/spot"))

            selected, error = foundry_build._resolve_project_root(root)

            self.assertIsNone(error)
            self.assertEqual(selected, root / "packages/spot")

    def test_workspace_root_with_one_nested_foundry_member_selects_the_member(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "package.json", '{"private": true, "workspaces": ["packages/*"]}')
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "root-src"\n')
            self.write(root, "packages/perps/foundry.toml", '[profile.default]\nsrc = "src"\n')

            selected, error = foundry_build._resolve_project_root(root)

            self.assertIsNone(error)
            self.assertEqual(selected, root / "packages/perps")

    def test_child_non_foundry_member_does_not_inherit_workspace_foundry_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "package.json", '{"private": true, "workspaces": ["packages/*"]}')
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "src"\n')
            self.write(root, "packages/frontend/package.json", '{"name":"frontend","scripts":{"build":"vite build"}}')

            selected, error = foundry_build._resolve_project_root(root / "packages/frontend")

            self.assertIsNone(error)
            self.assertIsNone(selected)

    def test_lk_cli_routes_positional_build_target_through_planner(self):
        import os
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "contracts"\n')
            self.write(root, "contracts/PositionManager.sol", "contract PositionManager {}")
            isolated_home = root / "home"
            isolated_home.mkdir()
            env = os.environ.copy()
            env.update({
                "HOME": str(isolated_home),
                "XDG_CONFIG_HOME": str(isolated_home / ".config"),
                "XDG_DATA_HOME": str(isolated_home / ".local/share"),
                "XDG_STATE_HOME": str(isolated_home / ".local/state"),
                "PYTHONPATH": str(ROOT / "lowkey"),
            })
            completed = subprocess.run(
                [sys.executable, str(ROOT / "lowkey" / "lk.py"), "build", "PositionManager.sol", "--plan"],
                cwd=root, env=env, capture_output=True, text=True, timeout=30,
            )

            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertIn("Scope        : target -> contracts/PositionManager.sol", completed.stdout)
            self.assertIn("Plan only: no compiler was started", completed.stdout)

    def test_run_build_resolves_positional_source_file_as_target_scope(self):
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "contracts"\n')
            self.write(root, "contracts/PositionManager.sol", "contract PositionManager {}")
            resources = {
                "memory_total_bytes": 8 * 1024 ** 3,
                "memory_available_bytes": 6 * 1024 ** 3,
                "swap_total_bytes": 0, "swap_used_bytes": 0,
                "zram_used_bytes": 0, "cpu_count": 4,
                "memory_psi_some_avg10": 0.0,
                "memory_psi_full_avg10": 0.0,
            }
            output = io.StringIO()
            with (
                patch.object(foundry_build, "_resolve_project_root", return_value=(root, None)),
                patch.object(foundry_build, "load_foundry_config", return_value=({"src": "contracts"}, "test config")),
                patch.object(foundry_build, "collect_resources", return_value=resources),
                contextlib.redirect_stdout(output),
            ):
                result = foundry_build.run_build(["PositionManager.sol", "--root", str(root), "--plan"])

            self.assertEqual(result, 0)
            self.assertIn("Scope        : target -> contracts/PositionManager.sol", output.getvalue())
            self.assertIn("Plan only: no compiler was started", output.getvalue())

    def test_run_build_resolves_positional_contract_name_as_target_scope(self):
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "contracts"\n')
            self.write(root, "contracts/PositionManager.sol", "contract PositionManager {}")
            resources = {
                "memory_total_bytes": 8 * 1024 ** 3,
                "memory_available_bytes": 6 * 1024 ** 3,
                "swap_total_bytes": 0, "swap_used_bytes": 0,
                "zram_used_bytes": 0, "cpu_count": 4,
                "memory_psi_some_avg10": 0.0,
                "memory_psi_full_avg10": 0.0,
            }
            output = io.StringIO()
            with (
                patch.object(foundry_build, "_resolve_project_root", return_value=(root, None)),
                patch.object(foundry_build, "load_foundry_config", return_value=({"src": "contracts"}, "test config")),
                patch.object(foundry_build, "collect_resources", return_value=resources),
                contextlib.redirect_stdout(output),
            ):
                result = foundry_build.run_build(["PositionManager", "--root", str(root), "--plan"])

            self.assertEqual(result, 0)
            self.assertIn("Scope        : target -> contracts/PositionManager.sol", output.getvalue())

    def test_run_build_rejects_missing_positional_target_instead_of_running_full_build(self):
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "contracts"\n')
            output = io.StringIO()
            errors = io.StringIO()
            with (
                patch.object(foundry_build, "_resolve_project_root", return_value=(root, None)),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(errors),
            ):
                result = foundry_build.run_build(["MissingContract", "--root", str(root), "--plan"])

            self.assertNotEqual(result, 0)
            self.assertIn("no source file or contract named 'MissingContract'", errors.getvalue())
            self.assertNotIn("Scope        : full", output.getvalue())

    def test_run_build_rejects_positional_and_explicit_targets_together(self):
        import contextlib
        import io

        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            result = foundry_build.run_build(["Vault.sol", "--target", "Vault"])
        self.assertNotEqual(result, 0)
        self.assertIn("provide a target either positionally or with --target", errors.getvalue())

    def test_run_build_preserves_unknown_forge_option_values_as_forge_args(self):
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "src"\n')
            self.write(root, "src/Vault.sol", "contract Vault {}")
            resources = {
                "memory_total_bytes": 8 * 1024 ** 3,
                "memory_available_bytes": 6 * 1024 ** 3,
                "swap_total_bytes": 0, "swap_used_bytes": 0,
                "zram_used_bytes": 0, "cpu_count": 4,
                "memory_psi_some_avg10": 0.0,
                "memory_psi_full_avg10": 0.0,
            }
            output = io.StringIO()
            with (
                patch.object(foundry_build, "_resolve_project_root", return_value=(root, None)),
                patch.object(foundry_build, "load_foundry_config", return_value=({"src": "src"}, "test config")),
                patch.object(foundry_build, "collect_resources", return_value=resources),
                contextlib.redirect_stdout(output),
            ):
                result = foundry_build.run_build(["--skip", "test", "--plan"], root=root)

            self.assertEqual(result, 0)
            self.assertIn("Scope        : full", output.getvalue())
            self.assertIn("--skip", output.getvalue())

    def test_build_plan_honors_explicit_foundry_config_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", '[profile.default]\nsrc = "src"\ntest = "test"\n')
            self.write(root, "foundry-ci.toml", '[profile.default]\nsrc = "contracts"\ntest = "spec"\n')
            self.write(root, "src/Vault.sol", "contract Vault {}")
            self.write(root, "contracts/Vault.sol", "contract Vault {}")
            with patch.dict(foundry_build.os.environ, {"FOUNDRY_CONFIG": "foundry-ci.toml"}), \
                 patch.object(foundry_build.forge_tools, "forge_path", return_value=None), \
                 patch.object(foundry_build, "collect_resources", return_value={
                     "memory_total_bytes": 8 * 1024 ** 3,
                     "memory_available_bytes": 6 * 1024 ** 3,
                     "swap_total_bytes": 0,
                     "swap_used_bytes": 0,
                     "zram_used_bytes": 0,
                     "cpu_count": 8,
                     "memory_psi_some_avg10": 0.0,
                     "memory_psi_full_avg10": 0.0,
                 }):
                plan = foundry_build.build_plan(root, scope="production")

            self.assertEqual(plan["config_file"], str((root / "foundry-ci.toml").resolve()))
            self.assertEqual(plan["scope_paths"], ["contracts"])
            self.assertIn("foundry-ci.toml", plan["config_source"])


if __name__ == "__main__":
    unittest.main()
