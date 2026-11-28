import importlib.util
import pathlib
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "lowkey" / "project_tools.py"

spec = importlib.util.spec_from_file_location("project_tools", MODULE)
project_tools = importlib.util.module_from_spec(spec)
spec.loader.exec_module(project_tools)


class ProjectToolsTests(unittest.TestCase):
    def write(self, root, relative, text):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_detects_foundry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", "[profile.default]\nsrc = 'src'\n")
            self.write(root, "src/Vault.sol", "pragma solidity ^0.8.20; contract Vault {}")
            project = project_tools.detect_project(root)
            self.assertEqual(project["kind"], "foundry")
            self.assertIn("solidity", project["languages"])
            self.assertEqual(project["sources"]["solidity"], 1)

    def test_detects_cairo_starknet_from_scarb(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "Scarb.toml", "[package]\nname = \"staking\"\nversion = \"0.1.0\"\n")
            self.write(root, "src/staking.cairo", "fn main() {}\n")
            project = project_tools.detect_project(root)
            self.assertEqual(project["kind"], "cairo-starknet")
            self.assertIn("cairo", project["languages"])
            self.assertIn("scarb", project["build_systems"])
            self.assertEqual(project["configs"]["scarb"], "Scarb.toml")

    def test_detects_vyper_uv_from_pyproject_without_src(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "pyproject.toml",
                """
[project]
name = "storage-proofs"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["vyper>=0.4.0", "snekmate==0.1.0"]
""",
            )
            self.write(root, "uv.lock", "version = 1\n")
            self.write(root, "contracts/oracle.vy", "@external\ndef price() -> uint256: return 1\n")
            project = project_tools.detect_project(root)
            self.assertIn(project["kind"], {"vyper-uv", "vyper"})
            self.assertIn("vyper", project["languages"])
            self.assertIn("contracts", project["source_roots"])
            self.assertEqual(project["sources"]["vyper"], 1)

    def test_detects_mixed_foundry_vyper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", "[profile.default]\n")
            self.write(root, "pyproject.toml", '[project]\\ndependencies = ["vyper>=0.4.0"]\\n')
            self.write(root, "src/Vault.sol", "pragma solidity ^0.8.20; contract Vault {}")
            self.write(root, "contracts/Vault.vy", "@external\ndef ping(): pass\n")
            project = project_tools.detect_project(root)
            self.assertEqual(project["kind"], "mixed-foundry-vyper")
            self.assertEqual(project["sources"]["solidity"], 1)
            self.assertEqual(project["sources"]["vyper"], 1)

    def test_first_party_lib_source_is_not_hidden_by_directory_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "lib/Protocol.sol", "pragma solidity ^0.8.20; contract Protocol {}")
            files = project_tools.project_source_files(root, {"sol"})
            self.assertEqual(
                [path.relative_to(root).as_posix() for path in files],
                ["lib/Protocol.sol"],
            )

    def test_remapped_lib_dependency_is_hidden_from_source_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "remappings.txt", "@openzeppelin/=lib/openzeppelin-contracts/contracts/\n")
            self.write(
                root,
                "lib/openzeppelin-contracts/contracts/Ownable.sol",
                "pragma solidity ^0.8.20; abstract contract Ownable {}",
            )
            self.write(root, "src/Vault.sol", "pragma solidity ^0.8.20; contract Vault {}")
            files = project_tools.project_source_files(root, {"sol"})
            self.assertEqual(
                [path.relative_to(root).as_posix() for path in files],
                ["src/Vault.sol"],
            )

    def test_dependency_graph_connects_local_solidity_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "src/Factory.sol",
                'pragma solidity ^0.8.20; import "./Pool.sol"; contract Factory is Pool {}',
            )
            self.write(root, "src/Pool.sol", "pragma solidity ^0.8.20; contract Pool {}")
            graph = project_tools.build_dependency_graph(root)
            resolved = [
                edge for edge in graph["edges"]
                if edge["kind"] == "import" and edge["to"] == "src/Pool.sol"
            ]
            self.assertEqual(len(resolved), 1)
            self.assertTrue(resolved[0]["resolved"])

    def test_dependency_graph_understands_vyper_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "contracts/main.vy",
                "from interfaces.pool import IPool\\n@external\\ndef ping():\\n    pass\\n",
            )
            self.write(
                root,
                "contracts/interfaces/pool.vyi",
                "interface IPool:\\n    def ping(): nonpayable\\n",
            )
            graph = project_tools.build_dependency_graph(root)
            self.assertEqual(graph["summary"]["imports"], 1)
            self.assertEqual(graph["summary"]["unresolved_imports"], 0)
            edge = graph["edges"][0]
            self.assertEqual(edge["to"], "contracts/interfaces/pool.vyi")
            self.assertTrue(edge["resolved"])

    def test_dependency_graph_reports_relative_vyper_import_symbol_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "contracts/main.vy",
                "from . import Math\n@external\ndef ping():\n    return 1\n",
            )

            graph = project_tools.build_dependency_graph(root)

            self.assertEqual(graph["summary"]["unresolved_imports"], 1)
            edge = graph["edges"][0]
            self.assertEqual(edge["raw"], ".")
            self.assertEqual(edge["symbols"], "Math")
            self.assertEqual(edge["to"], "Math")
            self.assertFalse(edge["resolved"])

    def test_dependency_graph_marks_installed_vyper_package_as_external_resolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "contracts/main.vy",
                "from snekmate.auth import access_control\n",
            )
            package = root / ".venv/lib/python3.12/site-packages/snekmate"
            package.mkdir(parents=True)

            graph = project_tools.build_dependency_graph(root)

            self.assertEqual(graph["summary"]["unresolved_imports"], 0)
            self.assertEqual(graph["summary"]["external_imports"], 1)
            edge = graph["edges"][0]
            self.assertTrue(edge["external"])
            self.assertTrue(edge["resolved"])

    def test_dependency_graph_resolves_vyper_package_style_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "contracts/scrvusd/oracles/ScrvusdOracleV2.vy",
                "@external\ndef price() -> uint256:\n    return 1\n",
            )
            self.write(
                root,
                "tests/scrvusd/contracts/ScrvusdOracleMock.vy",
                "from contracts.scrvusd.oracles import ScrvusdOracleV2\n",
            )

            graph = project_tools.build_dependency_graph(root)

            self.assertEqual(graph["summary"]["unresolved_imports"], 0)
            edge = next(edge for edge in graph["edges"] if edge["from"].startswith("tests/"))
            self.assertEqual(
                edge["to"],
                "contracts/scrvusd/oracles/ScrvusdOracleV2.vy",
            )
            self.assertTrue(edge["resolved"])
            self.assertFalse(edge["external"])

    def test_dependency_graph_resolves_common_node_modules_solidity_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "contracts/Verifier.sol",
                'pragma solidity ^0.8.20; import "hamdiallam/Solidity-RLP@2.0.7/contracts/RLPReader.sol"; contract Verifier {}\n',
            )
            self.write(
                root,
                "node_modules/solidity-rlp/contracts/RLPReader.sol",
                "pragma solidity ^0.8.20; library RLPReader {}\n",
            )

            graph = project_tools.build_dependency_graph(root)

            edge = graph["edges"][0]
            self.assertTrue(edge["resolved"])
            self.assertTrue(edge["external"])
            self.assertEqual(
                pathlib.Path(edge["to"]).as_posix(),
                "node_modules/solidity-rlp/contracts/RLPReader.sol",
            )
            self.assertEqual(graph["summary"]["unresolved_imports"], 0)

    def test_detect_project_reports_installed_vyper_compiler(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "contracts/Vault.vy", "# pragma version ^0.4.0\n")
            completed = type("Completed", (), {"returncode": 0, "stdout": "0.4.3+commit.test\n", "stderr": ""})()
            with (
                patch.object(project_tools.shutil, "which", side_effect=lambda name: "/usr/bin/vyper" if name == "vyper" else None),
                patch.object(project_tools.subprocess, "run", return_value=completed),
            ):
                project = project_tools.detect_project(root)
            self.assertEqual(project["vyper_compiler"], "0.4.3+commit.test")

    def test_detect_project_reports_solidity_compiler_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "contracts/Verifier.sol",
                "pragma solidity ^0.8.18; contract Verifier {}\n",
            )
            self.write(
                root,
                "scripts/deploy.py",
                'compiler_args = {"solc_version": "0.8.18"}\n',
            )

            project = project_tools.detect_project(root)

            self.assertEqual(project["solidity_compilers"], ["0.8.18"])

    def test_detect_project_treats_git_only_submodule_directory_as_uninitialized(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                ".gitmodules",
                "[submodule \"contracts/xdao\"]\n"
                "\tpath = contracts/xdao\n"
                "\turl = https://example.com/xdao.git\n",
            )
            submodule = root / "contracts/xdao"
            submodule.mkdir(parents=True)
            (submodule / ".git").mkdir()

            project = project_tools.detect_project(root)

            self.assertTrue(project["submodules"][0]["present"])
            self.assertFalse(project["submodules"][0]["initialized"])

    def test_detect_project_reports_python_version_and_submodules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                ".python-version",
                "3.12\n",
            )
            self.write(
                root,
                ".gitmodules",
                "[submodule \"contracts/xdao\"]\n"
                "\tpath = contracts/xdao\n"
                "\turl = https://example.com/xdao.git\n",
            )
            submodule = root / "contracts/xdao"
            submodule.mkdir(parents=True)
            self.write(root, "contracts/xdao/README.md", "initialized")

            project = project_tools.detect_project(root)

            self.assertEqual(project["python"]["version_file"], "3.12")
            self.assertEqual(len(project["submodules"]), 1)
            self.assertTrue(project["submodules"][0]["initialized"])

    def test_dependency_graph_uses_foundry_remappings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", "[profile.default]\nsrc = 'src'\n")
            self.write(root, "remappings.txt", "@openzeppelin/=lib/openzeppelin-contracts/contracts/\n")
            self.write(
                root,
                "src/Vault.sol",
                'pragma solidity ^0.8.20; import "@openzeppelin/access/Ownable.sol"; contract Vault is Ownable {}',
            )
            self.write(
                root,
                "lib/openzeppelin-contracts/contracts/access/Ownable.sol",
                "pragma solidity ^0.8.20; abstract contract Ownable {}",
            )
            graph = project_tools.build_dependency_graph(root)
            edge = next(edge for edge in graph["edges"] if edge["kind"] == "import")
            self.assertTrue(edge["resolved"])
            self.assertTrue(edge["external"])
            self.assertEqual(edge["to"], "lib/openzeppelin-contracts/contracts/access/Ownable.sol")

    def test_dependency_graph_ignores_comment_call_sites(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(
                root,
                "src/Vault.sol",
                "pragma solidity ^0.8.20; contract Vault { "
                "// target.call(ignored)\n"
                "/* target.delegatecall(ignored) */\n"
                "function f(address target) external { target.call(\"x\"); } }",
            )
            graph = project_tools.build_dependency_graph(root)
            calls = graph["nodes"][0]["calls"]
            self.assertEqual(len(calls), 1)
            self.assertEqual(
                [call["kind"] for call in calls],
                ["low-level-call"],
            )
            self.assertTrue(all(call["line"] > 1 for call in calls))

    def test_package_local_foundry_remappings_classify_same_workspace_and_external_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "package.json", '{"private": true, "workspaces": ["packages/*"]}')
            self.write(
                root,
                "packages/perps/foundry.toml",
                """[profile.default]
src = "src"
remappings = [
  "@perps/=src/",
  "@shared/=../shared/src/",
  "@openzeppelin/=lib/openzeppelin-contracts/contracts/"
]
""",
            )
            self.write(root, "packages/shared/foundry.toml", '[profile.default]\nsrc = "src"\n')
            self.write(
                root,
                "packages/perps/src/Engine.sol",
                """pragma solidity ^0.8.20;
import "@perps/Types.sol";
import "@shared/IOracle.sol";
import "@openzeppelin/access/Ownable.sol";
contract Engine is IOracle, Ownable {}
""",
            )
            self.write(root, "packages/perps/src/Types.sol", "pragma solidity ^0.8.20; library Types {}")
            self.write(root, "packages/shared/src/IOracle.sol", "pragma solidity ^0.8.20; interface IOracle {}")
            self.write(
                root,
                "packages/perps/lib/openzeppelin-contracts/contracts/access/Ownable.sol",
                "pragma solidity ^0.8.20; abstract contract Ownable {}",
            )

            graph = project_tools.build_dependency_graph(root / "packages/perps")
            imports = [edge for edge in graph["edges"] if edge["kind"] == "import"]
            provenance = {edge["raw"]: edge.get("provenance") for edge in imports}

            self.assertEqual(provenance["@perps/Types.sol"], "same-package")
            self.assertEqual(provenance["@shared/IOracle.sol"], "workspace")
            self.assertEqual(provenance["@openzeppelin/access/Ownable.sol"], "third-party")
            self.assertEqual(graph["summary"]["local_imports"], 1)
            self.assertEqual(graph["summary"]["workspace_imports"], 1)
            self.assertEqual(graph["summary"]["external_imports"], 1)
            self.assertTrue(any("packages/shared/src/IOracle.sol" in node["file"] for node in graph["nodes"]))

    def test_workspace_root_project_map_includes_nested_package_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "package.json", '{"private": true, "workspaces": ["packages/*"]}')
            self.write(root, "packages/perps/foundry.toml", '[profile.default]\nsrc = "src"\ntest = "test"\n')
            self.write(root, "packages/perps/src/Perps.sol", "pragma solidity ^0.8.20; contract Perps {}")
            self.write(root, "packages/perps/test/Perps.t.sol", "contract PerpsTest {}")
            self.write(root, "packages/shared/foundry.toml", '[profile.default]\nsrc = "src"\n')
            self.write(root, "packages/shared/src/Shared.sol", "pragma solidity ^0.8.20; library Shared {}")

            project = project_tools.detect_project(root)
            graph = project_tools.build_dependency_graph(root)
            node_paths = {node["file"] for node in graph["nodes"]}

            self.assertEqual(project["scope_type"], "workspace")
            self.assertEqual(project["source_file_count"], 2)
            self.assertEqual(len(project["workspace_members"]), 2)
            self.assertIn("packages/perps/src/Perps.sol", node_paths)
            self.assertIn("packages/shared/src/Shared.sol", node_paths)
            self.assertTrue(project_tools._protocol_node({"file": "packages/perps/src/Perps.sol", "declarations": []}))
            self.assertFalse(project_tools._protocol_node({"file": "packages/perps/test/Perps.t.sol", "declarations": []}))

    def test_graph_render_is_human_and_excludes_generated_support_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", "[profile.default]\nsrc = 'src'\n")
            self.write(
                root,
                "src/BountyArena.sol",
                "pragma solidity ^0.8.20; contract BountyArena { function pay(address x) external { x.call{value: 1}(''); } }",
            )
            self.write(root, "script/LowkeyPoC_BountyArena.s.sol", "contract LowkeyPoC_BountyArena {}")
            self.write(root, "test/Poc_locked_ether.t.sol", "contract Poc_locked_ether {}")
            output = __import__("io").StringIO()
            from contextlib import redirect_stdout
            with redirect_stdout(output):
                result = project_tools.render_project_map(root)
            rendered = output.getvalue()
            self.assertIn("LOWKEY PROJECT MAP", rendered)
            self.assertIn("BountyArena", rendered)
            self.assertIn("Low-level calls", rendered)
            self.assertIn("Generated PoCs/tests/scripts are evidence", rendered)
            application_section = rendered.split(
                "1. CONTRACT DECLARATIONS IN THE APPLICATION GRAPH", 1
            )[1].split("2. HOW DOES IT DEPEND ON OTHER CODE?", 1)[0]
            self.assertNotIn("LowkeyPoC_BountyArena.s.sol", application_section)
            self.assertNotIn("Poc_locked_ether.t.sol", application_section)
            self.assertEqual(result["human"]["contracts"][0][0], "BountyArena")

    def test_project_map_renders_compiler_deployment_relationships_without_guessing_addresses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            node = {
                "id": "src/Vault.sol",
                "file": "src/Vault.sol",
                "language": "solidity",
                "declarations": [{"name": "Vault", "kind": "contract", "inherits": []}],
                "calls": [],
            }
            compiler_edges = [
                {
                    "from": "src/Vault.sol:Vault",
                    "to": "src/libraries/Math.sol:Math",
                    "kind": "solidity-library-link",
                    "confidence": "CONFIRMED",
                    "auto_deploy": True,
                    "link_references": [[120, 20]],
                },
                {
                    "from": "src/Vault.sol:Vault",
                    "to": "src/Child.sol:Child",
                    "kind": "creation-expression",
                    "confidence": "CONFIRMED",
                    "factory_created": True,
                    "auto_deploy": False,
                },
                {
                    "from": "src/Vault.sol:Vault",
                    "to": "src/interfaces/IToken.sol:IToken",
                    "kind": "typed-parameter-reference",
                    "confidence": "INFERRED",
                    "parameter_name": "token",
                },
                {
                    "from": "src/Vault.sol:Vault",
                    "to": "src/Vault.sol:Vault#constructor._token",
                    "kind": "constructor-input",
                    "parameter_name": "_token",
                    "parameter_path": "_token",
                    "abi_type": "address",
                    "value_kind": "contract-typed-reference",
                    "resolution_status": "CONTRACT_INSTANCE_UNRESOLVED",
                    "requires_resolution": True,
                    "auto_deploy": False,
                },
                {
                    "from": "src/Vault.sol:Vault",
                    "to": "src/Vault.sol:Vault#constructor._treasury",
                    "kind": "constructor-input",
                    "parameter_name": "_treasury",
                    "parameter_path": "_treasury",
                    "abi_type": "address",
                    "value_kind": "address-value-unclassified",
                    "resolution_status": "ADDRESS_SEMANTICS_UNCLASSIFIED",
                    "requires_resolution": True,
                    "auto_deploy": False,
                },
                {
                    "from": "src/Vault.sol:Vault",
                    "to": "src/Vault.sol:Vault#constructor._fee",
                    "kind": "constructor-input",
                    "parameter_name": "_fee",
                    "parameter_path": "_fee",
                    "abi_type": "uint16",
                    "value_kind": "primitive-value",
                    "resolution_status": "CONSTRUCTOR_VALUE_REQUIRED",
                    "requires_resolution": True,
                    "auto_deploy": False,
                },
            ]
            graph = {
                "nodes": [node],
                "edges": [],
                "compiler_dependencies": {
                    "available": True,
                    "matched_units": 1,
                    "stale_units": 0,
                    "edges": compiler_edges,
                    "constructor_input_count": 3,
                    "unavailable_constructor_abi_count": 0,
                    "library_order_complete": True,
                    "library_cycles": [],
                },
            }
            project = {
                "root": str(root),
                "kind": "foundry",
                "analysis": {"analysis_status": "AVAILABLE", "coverage": "COMPLETE", "source_file_count": 1, "languages": {"solidity": 1}},
                "solidity_compilers": ["0.8.24"],
                "vyper_compiler": None,
            }
            output = __import__("io").StringIO()
            from contextlib import redirect_stdout
            with (
                patch.object(project_tools, "detect_project", return_value=project),
                patch.object(project_tools, "build_dependency_graph", return_value=graph),
                patch.object(project_tools, "_protocol_node", return_value=True),
                redirect_stdout(output),
            ):
                result = project_tools.render_project_map(root)

            rendered = output.getvalue()
            self.assertIn("5. COMPILER-BACKED DEPLOYMENT RELATIONSHIPS", rendered)
            self.assertIn("Math.sol:Math [CONFIRMED", rendered)
            self.assertIn("Contract creation expressions: 1", rendered)
            self.assertIn("Contract-typed constructor references: 1", rendered)
            self.assertIn("_token: address [CONTRACT_INSTANCE_UNRESOLVED]", rendered)
            self.assertIn("_treasury: address [ADDRESS_SEMANTICS_UNCLASSIFIED]", rendered)
            self.assertIn("_fee: uint16 [CONSTRUCTOR_VALUE_REQUIRED]", rendered)
            self.assertIn("none are auto-deployed", rendered)
            self.assertIn("plain address is not classified", rendered)
            self.assertEqual(
                len(result["human"]["compiler_dependencies"]["edges"]),
                len(compiler_edges),
            )

    def test_graph_render_explains_call_evidence_trust(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", "[profile.default]\nsrc = 'src'\n")
            self.write(
                root,
                "src/Vault.sol",
                "pragma solidity ^0.8.20; contract Vault { function f(address target) external { target.call(''); target.foo(); } }",
            )
            output = __import__("io").StringIO()
            from contextlib import redirect_stdout
            with redirect_stdout(output):
                project_tools.render_project_map(root)
            rendered = output.getvalue()
            self.assertIn("meaning: exact source syntax matched", rendered)
            self.assertIn("trust: HIGH for the presence of that syntax", rendered)
            self.assertIn("meaning: the source-pattern scanner found possible call sites", rendered)
            self.assertIn("trust: LOW", rendered)
            self.assertIn("false positives/negatives are possible", rendered)

    def test_project_map_call_site_records_keep_source_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", "[profile.default]\nsrc = 'src'\n")
            self.write(
                root,
                "src/nested/Vault.sol",
                "pragma solidity ^0.8.20;\n"
                "contract Vault {\n"
                "    function invoke(address target) external {\n"
                '        target.call("");\n'
                '        target.delegatecall("");\n'
                "    }\n"
                "}\n",
            )

            output = __import__("io").StringIO()
            from contextlib import redirect_stdout
            with redirect_stdout(output):
                result = project_tools.render_project_map(root)

            calls = result["human"]["low_level_calls"]
            self.assertEqual(
                [(call["file"], call["line"]) for call in calls],
                [
                    ("src/nested/Vault.sol", 4),
                    ("src/nested/Vault.sol", 5),
                ],
            )
            rendered = output.getvalue()
            self.assertIn('src/nested/Vault.sol:4: .call("");', rendered)
            self.assertIn('src/nested/Vault.sol:5: .delegatecall("");', rendered)
            self.assertEqual(
                [(call["contract"], call["function"], call["operation"]) for call in calls],
                [("Vault", "invoke", "call"), ("Vault", "invoke", "delegatecall")],
            )
            self.assertIn("Contract : Vault", rendered)
            self.assertIn("Function : invoke", rendered)
            self.assertIn("Operation: delegatecall", rendered)

    def test_project_map_call_context_handles_constructor_modifier_and_multiple_contracts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", "[profile.default]\nsrc = 'src'\n")
            self.write(
                root,
                "src/Context.sol",
                "pragma solidity ^0.8.20;\n"
                "contract Vault {\n"
                "    modifier onlyAdmin(address target) {\n"
                '        target.staticcall("");\n'
                "        _;\n"
                "    }\n"
                "    constructor(address target) {\n"
                '        target.delegatecall("");\n'
                "    }\n"
                "    function invoke(address target) external onlyAdmin(target) {\n"
                '        target.call("");\n'
                "    }\n"
                "}\n"
                "contract Router {\n"
                "    function route(address target) external {\n"
                '        target.call("");\n'
                "    }\n"
                "}\n",
            )
            self.write(
                root,
                "src/Legacy.sol",
                "pragma solidity ^0.5.0;\n"
                "contract Legacy {\n"
                "    function() external payable {\n"
                '        msg.sender.call.value(1)("");\n'
                "    }\n"
                "}\n",
            )

            result = project_tools.render_project_map(root)
            calls = result["human"]["low_level_calls"]

            self.assertEqual(
                [(call["contract"], call["function"], call["operation"]) for call in calls],
                [
                    ("Vault", "modifier onlyAdmin", "staticcall"),
                    ("Vault", "constructor", "delegatecall"),
                    ("Vault", "invoke", "call"),
                    ("Router", "route", "call"),
                    ("Legacy", "fallback", "call"),
                ],
            )

    def test_solidity_compiler_versions_use_numeric_semver_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", "[profile.default]\nsrc = 'src'\n")
            self.write(root, "src/Vault.sol", "pragma solidity ^0.5.0; contract Vault {}\n")
            self.write(root, "src/Token.sol", "pragma solidity ^0.6.0; contract Token {}\n")
            self.write(root, "src/Router.sol", "pragma solidity ^0.6.2; contract Router {}\n")
            self.write(root, "src/Pool.sol", "pragma solidity ^0.6.12; contract Pool {}\n")

            project = project_tools.detect_project(root)

            self.assertEqual(
                project["solidity_compilers"],
                ["0.5.0", "0.6.0", "0.6.2", "0.6.12"],
            )

    def test_source_inventory_excludes_audit_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "contracts/Oracle.vy", "@external\ndef ping(): pass\n")
            self.write(root, ".audit/evidence/fake.vy", "garbage")
            files = project_tools.project_source_files(root)
            self.assertEqual([p.relative_to(root).as_posix() for p in files], ["contracts/Oracle.vy"])


    def test_legacy_source_walker_rejects_external_symlinks_and_deduplicates_internal_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            root = base / "project"
            (root / "src").mkdir(parents=True)
            (root / "shared").mkdir()
            outside = base / "outside.sol"
            outside.write_text("contract OutsideSecret {}\n", encoding="utf-8")
            internal = root / "shared" / "Internal.sol"
            internal.write_text("contract InternalSource {}\n", encoding="utf-8")
            try:
                (root / "src" / "ExternalAlias.sol").symlink_to(outside)
                (root / "src" / "InternalAlias.sol").symlink_to(internal)
                (root / "src" / "InternalAlias2.sol").symlink_to(internal)
            except (NotImplementedError, OSError) as exc:
                self.skipTest(f"symbolic links are unavailable: {exc}")

            scanned = project_tools._walk_files(root, {".sol"})
            self.assertNotIn(outside.resolve(), scanned)
            self.assertEqual(scanned.count(internal.resolve()), 1)


if __name__ == "__main__":
    unittest.main()


    def test_solidity_source_inventory_lists_first_party_files_and_classifies_support(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "foundry.toml", "[profile.default]\n")
            self.write(root, "contracts/core/Vault.sol", "pragma solidity ^0.6.0;\ncontract Vault {}\n")
            self.write(root, "contracts/interfaces/IVault.sol", "interface IVault {}\n")
            self.write(root, "test/Vault.t.sol", "contract VaultTest {}\n")
            self.write(root, "scripts/Deploy.sol", "contract Deploy {}\n")
            self.write(root, "lib/Protocol.sol", "library Protocol {}\n")
            self.write(
                root,
                "remappings.txt",
                "@openzeppelin/=lib/openzeppelin-contracts/contracts/\n",
            )
            self.write(
                root,
                "lib/openzeppelin-contracts/contracts/Ownable.sol",
                "abstract contract Ownable {}\n",
            )

            inventory = project_tools.solidity_source_inventory(root)
            by_path = {item["path"]: item for item in inventory["files"]}

            self.assertTrue(inventory["complete"])
            self.assertEqual(inventory["files_discovered"], 5)
            self.assertEqual(inventory["files_inspected"], 5)
            self.assertEqual(
                set(by_path),
                {
                    "contracts/core/Vault.sol",
                    "contracts/interfaces/IVault.sol",
                    "test/Vault.t.sol",
                    "scripts/Deploy.sol",
                    "lib/Protocol.sol",
                },
            )
            self.assertEqual(by_path["contracts/core/Vault.sol"]["type_group"], "contracts")
            self.assertEqual(by_path["contracts/interfaces/IVault.sol"]["type_group"], "interfaces")
            self.assertEqual(by_path["test/Vault.t.sol"]["scope"], "tests")
            self.assertEqual(by_path["scripts/Deploy.sol"]["scope"], "scripts")
            self.assertEqual(by_path["lib/Protocol.sol"]["scope"], "application")
            self.assertEqual(
                inventory["excluded_directories"],
                [{"path": "lib/openzeppelin-contracts/contracts", "reason": "recognized dependency boundary"}],
            )

    def test_solidity_source_inventory_reports_directory_enumeration_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            blocked = root / "contracts" / "private"
            blocked.mkdir(parents=True)
            self.write(root, "contracts/Vault.sol", "contract Vault {}\n")
            real_scandir = project_tools.os.scandir

            def failing_scandir(path):
                if pathlib.Path(path).resolve() == blocked.resolve():
                    raise PermissionError("permission denied for test")
                return real_scandir(path)

            with patch.object(project_tools.os, "scandir", side_effect=failing_scandir):
                inventory = project_tools.solidity_source_inventory(root)

            self.assertFalse(inventory["complete"])
            self.assertEqual(inventory["files_inspected"], 1)
            self.assertTrue(
                any(
                    item["path"] == "contracts/private" and item["phase"] == "enumerate"
                    for item in inventory["uninspected"]
                )
            )

    def test_solidity_source_inventory_reports_file_read_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = self.write(root, "src/Vault.sol", "contract Vault {}\n")
            real_read_bytes = pathlib.Path.read_bytes

            def failing_read_bytes(path):
                if path.resolve() == source.resolve():
                    raise PermissionError("read denied for test")
                return real_read_bytes(path)

            with patch.object(pathlib.Path, "read_bytes", failing_read_bytes):
                inventory = project_tools.solidity_source_inventory(root)

            self.assertFalse(inventory["complete"])
            self.assertEqual(inventory["files_discovered"], 1)
            self.assertEqual(inventory["files_inspected"], 0)
            self.assertEqual(inventory["uninspected"][0]["phase"], "read")
            self.assertEqual(inventory["uninspected"][0]["path"], "src/Vault.sol")

    def test_solidity_source_inventory_enforces_per_file_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.write(root, "src/Large.sol", "contract Large { uint256 value; }\n")

            inventory = project_tools.solidity_source_inventory(root, max_file_bytes=8)

            self.assertFalse(inventory["complete"])
            self.assertEqual(inventory["files_discovered"], 1)
            self.assertEqual(inventory["files_inspected"], 0)
            self.assertEqual(inventory["uninspected"][0]["phase"], "size-limit")


    def test_solidity_source_inventory_reports_symlink_subtrees(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "real-contracts"
            target.mkdir()
            self.write(root, "real-contracts/Hidden.sol", "contract Hidden {}\n")
            link = root / "linked-contracts"
            try:
                link.symlink_to(target, target_is_directory=True)
            except (OSError, NotImplementedError) as error:
                self.skipTest(f"directory symlinks are unavailable: {error}")

            inventory = project_tools.solidity_source_inventory(root)

            self.assertFalse(inventory["complete"])
            self.assertEqual(inventory["files_discovered"], 1)
            self.assertTrue(
                any(
                    item["path"] == "linked-contracts" and item["phase"] == "symlink"
                    for item in inventory["uninspected"]
                )
            )
