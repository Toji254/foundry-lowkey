#!/usr/bin/env python3
"""LowkeyForge: a thin, audit-focused interface over the native Forge CLI."""
from __future__ import annotations
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterable, Sequence

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))
import audit_context
try:
    import operation_safety
except ImportError:
    operation_safety = None
try:
    from network_manager import NetworkManager, NetworkError
except ImportError:
    try:
        from lowkey.network_manager import NetworkManager, NetworkError
    except ImportError:
        NetworkManager = None
        NetworkError = RuntimeError
try:
    import project_tools
except ImportError:
    project_tools = None

NATIVE_COMMANDS = {
    "build", "test", "script", "create", "inspect", "snapshot", "coverage",
    "fmt", "lint", "flatten", "verify-contract",
    "verify-check", "verify-bytecode", "tree", "install", "remove", "update",
    "init", "clean", "cache", "config", "remappings", "bind",
    "bind-json", "doc", "compiler", "eip712", "soldeer",
    "completions", "clone", "fuzz", "lsp",
}

def die(message: str, code: int = 2) -> int:
    print(f"LowkeyForge: {message}", file=sys.stderr)
    return code

def forge_path() -> str | None:
    return shutil.which("forge")


def _forge_timeout(args: Sequence[str]) -> int | None:
    if "--watch" in args:
        return None
    raw = os.environ.get("LOWKEY_FORGE_TIMEOUT", "900")
    try:
        requested = int(raw)
    except (TypeError, ValueError):
        requested = 900
    return max(30, min(requested, 7200))


def _run_bounded_process(
    command: Sequence[str],
    cwd: Path,
    *,
    capture_output: bool,
    timeout: int | None,
):
    process = subprocess.Popen(
        list(command),
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture_output else None,
        stderr=subprocess.PIPE if capture_output else None,
        text=True,
        start_new_session=(os.name == "posix"),
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return subprocess.CompletedProcess(list(command), process.returncode, stdout, stderr), False
    except subprocess.TimeoutExpired as exc:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGTERM)
            else:
                process.kill()
        except OSError:
            pass
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
            except OSError:
                pass
            stdout, stderr = process.communicate()
        if stdout is None:
            stdout = exc.stdout or ""
        if stderr is None:
            stderr = exc.stderr or ""
        return subprocess.CompletedProcess(list(command), 124, stdout, stderr), True


def _project_root() -> Path:
    return Path(audit_context.foundry_project_root() or Path.cwd()).resolve()


def _project_vyper_sources(root: Path) -> list[Path]:
    ignored = {
        ".git", ".audit", ".venv", ".tox", ".nox", "__pycache__",
        ".pytest_cache", "node_modules", "cache", "out", "artifacts",
        "build", "dist", "lib", "tests", "test", "fixtures", "mocks", "mock",
    }
    return sorted(
        path for path in root.rglob("*.vy")
        if path.is_file() and not any(part in ignored for part in path.parts)
    )


def _vyper_output(root: Path, source: Path, fmt: str) -> tuple[int, str, str]:
    binary = shutil.which("vyper")
    if not binary:
        return 127, "", "vyper was not found on PATH"
    returncode = subprocess.run(
        [binary, "-f", fmt, str(source)],
        cwd=root,
        capture_output=True,
        text=True,
    )
    return returncode.returncode, returncode.stdout.strip(), returncode.stderr.strip()


def run_vyper_build(quiet: bool = False) -> int:
    """Compile Vyper sources into Lowkey-owned normalized ABI artifacts."""
    root = _project_root()
    sources = _project_vyper_sources(root)
    if not sources:
        return die("no Vyper sources found in the current project.")

    binary = shutil.which("vyper")
    if not binary:
        return die("vyper was not found on PATH. Install the project compiler first.", 1)

    output_dir = root / ".audit" / "build" / "vyper"
    output_dir.mkdir(parents=True, exist_ok=True)
    failures = 0
    built = 0

    for source in sources:
        outputs = {}
        source_failed = False
        for fmt in ("abi", "bytecode", "bytecode_runtime", "layout"):
            code, stdout, stderr = _vyper_output(root, source, fmt)
            if code != 0:
                failures += 1
                source_failed = True
                if not quiet:
                    print(
                        f"Vyper build failed: {source.relative_to(root)} ({fmt})",
                        file=sys.stderr,
                    )
                    print(stderr or stdout or "compiler returned non-zero status", file=sys.stderr)
                break
            outputs[fmt] = stdout

        if source_failed or not outputs:
            continue

        try:
            abi = json.loads(outputs["abi"])
        except json.JSONDecodeError:
            failures += 1
            print(f"Vyper returned invalid ABI JSON: {source}", file=sys.stderr)
            continue

        bytecode = outputs["bytecode"].strip()
        runtime_bytecode = outputs["bytecode_runtime"].strip()
        try:
            layout = json.loads(outputs["layout"])
        except json.JSONDecodeError:
            layout = {}

        artifact = {
            "contractName": source.stem,
            "sourceName": source.relative_to(root).as_posix(),
            "abi": abi,
            "bytecode": {"object": bytecode},
            "deployedBytecode": {"object": runtime_bytecode},
            "storageLayout": layout,
            "language": "Vyper",
            "compiler": {"name": "vyper", "version": subprocess.run(
                [binary, "--version"], cwd=root, capture_output=True, text=True
            ).stdout.strip()},
        }
        destination = output_dir / f"{source.stem}.json"
        destination.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
        built += 1

    audit_context.record_tool(
        "vyper-build",
        root,
        status="completed" if failures == 0 else "failed",
        summary=f"compiled {built} Vyper contract(s)",
        data={"contracts": built, "failures": failures},
    )
    if not quiet:
        print(f"Vyper build: {built} contract(s) compiled.")
        print(f"Artifacts: {output_dir}")
    return 1 if failures else 0

def _project_kind(root: Path) -> str:
    if project_tools is not None:
        try:
            return str(project_tools.detect_project(root).get("kind") or "generic")
        except Exception:
            pass
    if (root / "foundry.toml").is_file():
        return "foundry"
    if any(root.glob("hardhat.config.*")):
        return "hardhat"
    if (root / "brownie-config.yaml").is_file():
        return "brownie"
    if _project_vyper_sources(root):
        return "vyper"
    return "generic"


def _run_native_project(command: list[str], root: Path, label: str) -> int:
    try:
        result = subprocess.run(command, cwd=root)
    except OSError as exc:
        return die(f"could not execute {label}: {exc}", 1)
    audit_context.record_tool(
        label,
        root,
        status="completed" if result.returncode == 0 else "failed",
        summary=" ".join(command),
        data={"command": command, "exit_code": result.returncode},
    )
    return result.returncode


def run_forge(args: Sequence[str], quiet: bool = False) -> int:
    """Run Forge with a bounded non-interactive timeout."""
    binary = forge_path()
    if not binary:
        return die("forge was not found on PATH. Install Foundry first.")
    root = audit_context.foundry_project_root()
    timeout = _forge_timeout(args)
    try:
        if quiet:
            result = subprocess.run(
                [binary, *args],
                cwd=root,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                start_new_session=(os.name == "posix"),
            )
            code = result.returncode
            if code != 0:
                combined = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
                if combined:
                    print(
                        f"\nForge {args[0] if args else 'command'} failed:\n"
                        + "\n".join(combined.splitlines()[-24:]),
                        file=sys.stderr,
                    )
        else:
            code = subprocess.run(
                [binary, *args],
                cwd=root,
                stdin=subprocess.DEVNULL,
                timeout=timeout,
                start_new_session=(os.name == "posix"),
            ).returncode
    except subprocess.TimeoutExpired:
        code = 124
        print(
            f"TIMEOUT: forge {args[0] if args else 'command'} exceeded {timeout}s. "
            "No security conclusion is supported by this run.",
            file=sys.stderr,
        )
    except OSError as exc:
        return die(f"could not execute forge: {exc}", 1)

    data = {"command": args[0] if args else None, "exit_code": code, "timeout": code == 124}
    status = "completed" if code == 0 else "failed"
    audit_context.emit("forge-command", root, tool="forge", status=status, summary=f"forge {args[0] if args else ''}".strip(), data=data)
    audit_context.record_tool("forge", root, status=status, summary=f"forge {args[0] if args else ''}".strip(), data={**data, "last_command": data["command"], "last_exit_code": code})
    return code


def command_available(command: str) -> bool:
    binary = forge_path()
    if not binary:
        return False
    try:
        return subprocess.run(
            [binary, command, "--help"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            start_new_session=(os.name == "posix"),
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False

def supported_native_commands() -> set[str]:
    return {command for command in NATIVE_COMMANDS if command_available(command)}

def has_verbosity(args: Sequence[str]) -> bool:
    return any(
        arg == "--verbosity"
        or bool(re.fullmatch(r"-v+", arg))
        for arg in args
    )


LOWKEY_GENERATED_PATH_MARKERS = (
    "test/Lowkey",
    "script/Lowkey",
)

_SOURCE_PATH_RE = re.compile(
    r"(?<![\w.-])(?:[A-Za-z0-9_.@~+-]+/)+[A-Za-z0-9_.@~+-]+\."
    r"(?:sol|vy|vyi|rs|cairo|move|go|js|ts|tsx|yul|huff):\d+(?::\d+)?"
)
_DIAGNOSTIC_SUMMARY_FOOTERS = (
    re.compile(r"\s*Error: aborting due to \d+ linter warning\(s\)\.?\s*"),
    re.compile(r"\s*Error: (?:solar|forge(?: --lint)?) reported \d+ errors?(?:; see the diagnostics printed above)?\.?\s*"),
)

def _diagnostic_paths(block: str) -> list[str]:
    return [item.replace("\\", "/") for item in _SOURCE_PATH_RE.findall(str(block or ""))]

def _is_diagnostic_summary_footer(block: str) -> bool:
    text = str(block or "").strip()
    return bool(text) and any(pattern.fullmatch(text) for pattern in _DIAGNOSTIC_SUMMARY_FOOTERS)

def _is_generated_diagnostic_block(block: str) -> bool:
    paths = _diagnostic_paths(block)
    if not paths:
        return False
    generated = [p for p in paths if any(marker in p for marker in LOWKEY_GENERATED_PATH_MARKERS)]
    project = [p for p in paths if not any(marker in p for marker in LOWKEY_GENERATED_PATH_MARKERS)]
    return bool(generated) and not project

def _filter_generated_diagnostics(output: str) -> tuple[str, int]:
    text = str(output or "")
    if not text.strip():
        return "", 0
    blocks = re.split(r"\n\s*\n", text)
    kept = []
    filtered = 0
    for block in blocks:
        if _is_diagnostic_summary_footer(block):
            continue
        if _is_generated_diagnostic_block(block):
            filtered += 1
            continue
        kept.append(block)
    return "\n\n".join(kept).strip(), filtered

def _strip_generated_lint_abort(blocks: Sequence[str]) -> list[str]:
    return [block for block in blocks if not _is_diagnostic_summary_footer(block)]


def run_forge_diagnostics(args: Sequence[str], label: str, quiet: bool = False) -> int:
    """Run Forge diagnostics with a hard timeout and generated-only filtering."""
    binary = forge_path()
    root = audit_context.foundry_project_root()
    if not binary:
        return die("forge was not found on PATH. Install Foundry first.")
    try:
        result = subprocess.run(
            [binary, *args],
            cwd=root,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=_forge_timeout(args),
            start_new_session=(os.name == "posix"),
        )
        timed_out = False
    except subprocess.TimeoutExpired:
        result = subprocess.CompletedProcess([binary, *args], 124, "", "")
        timed_out = True
    except OSError as exc:
        return die(f"could not execute forge: {exc}", 1)

    combined = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    evidence_dir = root / ".audit" / "forge"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_path = evidence_dir / f"{label}.latest.txt"
    evidence_path.write_text(combined + ("\n" if combined else ""), encoding="utf-8")

    blocks = re.split(r"\n\s*\n", combined) if combined else []
    project_blocks = _strip_generated_lint_abort(
        [block for block in blocks if block.strip() and not _is_generated_diagnostic_block(block)]
    )
    visible, filtered = _filter_generated_diagnostics(combined)

    if timed_out:
        effective_code = 124
        filtered = 0
    else:
        effective_code = result.returncode
        if result.returncode != 0 and filtered == 0:
            generated_present = any(marker in combined for marker in LOWKEY_GENERATED_PATH_MARKERS)
            abort_only = generated_present and all(
                not _diagnostic_paths(block)
                or _is_generated_diagnostic_block(block)
                or _is_diagnostic_summary_footer(block)
                for block in blocks if block.strip()
            )
            if abort_only:
                filtered = 1
                project_blocks = []
        if result.returncode != 0 and filtered and not project_blocks:
            effective_code = 0

    if timed_out:
        print(
            f"TIMEOUT: forge {label} exceeded the configured bound. "
            "No security conclusion is supported by this run.",
            file=sys.stderr,
        )
    elif visible and (not quiet or effective_code != 0):
        print(visible, file=sys.stderr if effective_code != 0 else sys.stdout)
    if filtered and not quiet:
        print(
            f"LowkeyForge: filtered {filtered} diagnostic(s) from Lowkey-generated helper files; "
            f"evidence: {evidence_path}"
        )

    data = {
        "command": list(args),
        "command_text": " ".join(str(item) for item in args),
        "exit_code": effective_code,
        "raw_exit_code": result.returncode,
        "timeout": bool(timed_out),
        "filtered": filtered,
        "evidence": str(evidence_path),
    }
    status = "completed" if effective_code == 0 else "failed"
    audit_context.emit("forge-command", root, tool="forge", status=status, summary=f"forge {label}", data=data)
    audit_context.record_tool(f"forge-{label}", root, status=status, summary=f"forge {label}", data=data)
    return effective_code


def run_slither_preflight(root: Path, quiet: bool = False) -> int:
    """Run Lowkey's normalized Slither reporter when available."""
    helper = Path(__file__).with_name("slither_tools.py")
    binary = shutil.which("slither")

    if not binary:
        if not quiet:
            print("LowkeyForge: skipping Slither (not found on PATH).")
        audit_context.record_tool(
            "slither",
            root,
            status="skipped",
            summary="Slither is not installed",
            data={"available": False},
        )
        return 0

    if helper.is_file():
        try:
            command = [sys.executable, str(helper)]
            if quiet:
                command.append("--quiet")
            result = subprocess.run(
                command,
                cwd=root,
                timeout=900,
                start_new_session=(os.name == "posix"),
            )
            return result.returncode
        except OSError as exc:
            print(
                f"LowkeyForge: could not execute Lowkey Slither reporter: {exc}",
                file=sys.stderr,
            )
            return 1

    command = [
        binary,
        str(root),
        "--exclude-dependencies",
        "--disable-color",
        "--fail-none",
    ]
    try:
        if quiet:
            result = subprocess.run(
                command,
                cwd=root,
                capture_output=True,
                text=True,
                timeout=900,
                start_new_session=(os.name == "posix"),
            )
            if result.returncode != 0 and result.stderr:
                print(result.stderr.rstrip(), file=sys.stderr)
            return result.returncode
        print("\n=== LOWKEY STATIC: SLITHER ===")
        return subprocess.run(command, cwd=root).returncode
    except OSError as exc:
        print(f"LowkeyForge: could not execute Slither: {exc}", file=sys.stderr)
        return 1


def _has_path_filter(args: Sequence[str]) -> bool:
    return any(arg in {"--match-path", "--no-match-path"} for arg in args)


def _supports_option(command: str, option: str) -> bool:
    binary = forge_path()
    if not binary:
        return False
    try:
        result = subprocess.run(
            [binary, command, "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            start_new_session=(os.name == "posix"),
        )
    except OSError:
        return False
    return option in ((result.stdout or "") + (result.stderr or ""))



def _geiger_command(extra: Sequence[str] = ()) -> list[str] | None:
    """Return the current unsafe-cheatcode lint command, with legacy fallback."""
    extra = list(extra)
    if command_available("lint") and _supports_option("lint", "--only-lint"):
        return ["lint", "--only-lint", "unsafe-cheatcode", *extra]
    if command_available("geiger"):
        return ["geiger", *extra]
    return None


def _profile_from_args(args: Sequence[str]) -> str | None:
    """Return an explicitly selected Foundry profile, when present."""
    for index, arg in enumerate(args):
        if arg == "--profile" and index + 1 < len(args):
            return str(args[index + 1])
        if arg.startswith("--profile="):
            return arg.split("=", 1)[1]
    return None


def _resolved_forge_config(root: Path, args: Sequence[str] = ()) -> dict:
    """Read Forge's effective configuration instead of guessing from foundry.toml."""
    binary = forge_path()
    if not binary:
        return {}

    command = [binary, "config", "--json"]
    profile = _profile_from_args(args)
    if profile:
        command.extend(["--profile", profile])

    try:
        result = subprocess.run(command, cwd=root, capture_output=True, text=True)
    except OSError:
        return {}
    if result.returncode != 0:
        return {}

    try:
        payload = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        return {}
    return payload if isinstance(payload, dict) else {}


def _has_flag(args: Sequence[str], *names: str) -> bool:
    return any(
        arg in names or any(arg.startswith(name + "=") for name in names)
        for arg in args
    )


def _coverage_needs_ir(root: Path, args: Sequence[str]) -> bool:
    """Detect whether the effective project config relies on via-IR."""
    config = _resolved_forge_config(root, args)
    return bool(config.get("via_ir"))


def _coverage_compatibility_flags(root: Path, args: Sequence[str], quiet: bool = False) -> list[str]:
    """Add coverage-only compiler compatibility flags without editing project config."""
    if _has_flag(args, "--ir-minimum", "--via-ir", "--no-via-ir"):
        return []
    if not _coverage_needs_ir(root, args):
        return []
    if not _supports_option("coverage", "--ir-minimum"):
        print(
            "LowkeyForge: project uses via-IR, but this Forge does not expose "
            "coverage --ir-minimum; coverage may use an incompatible compiler mode.",
            file=sys.stderr,
        )
        return []

    if not quiet:
        print(
            "LowkeyForge: detected via_ir=true in the effective Foundry config; "
            "using forge coverage --ir-minimum to match the project's compiler constraints."
        )
    return ["--ir-minimum"]


def _is_stack_too_deep(output: str) -> bool:
    text = str(output or "").lower()
    return "stack too deep" in text or "stack-too-deep" in text



def _parse_coverage_metric(cell: str) -> tuple[str, int, int] | None:
    match = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)%\s*\(\s*(\d+)\s*/\s*(\d+)\s*\)\s*", cell)
    if not match:
        return None
    return match.group(1), int(match.group(2)), int(match.group(3))


def _parse_coverage_table(output: str) -> list[dict[str, object]]:
    """Extract Foundry coverage rows so Lowkey can render a clearer audit summary."""
    rows: list[dict[str, object]] = []
    in_table = False
    for line in str(output or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("| File") and "% Lines" in stripped and "% Statements" in stripped:
            in_table = True
            continue
        if not in_table:
            continue
        if stripped.startswith(("+", "╭", "╰", "├", "-")):
            continue
        if not stripped.startswith("|"):
            if stripped:
                break
            continue

        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 5:
            continue
        name = cells[0]
        metrics = {}
        for key, cell in zip(("lines", "statements", "branches", "functions"), cells[1:5]):
            metrics[key] = _parse_coverage_metric(cell)
        if name and any(value is not None for value in metrics.values()):
            rows.append({"file": name, **metrics})
    return rows


def _coverage_gap(metric: tuple[str, int, int] | None) -> str:
    if metric is None:
        return "N/A"
    _, covered, total = metric
    return str(max(total - covered, 0))


def _coverage_project_paths(root: Path) -> list[str]:
    """Return configured first-party source prefixes without invoking Forge."""
    prefixes: list[str] = []
    for name in ("foundry.toml",):
        path = root / name
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = re.search(r'(?m)^\s*src\s*=\s*["\']([^"\']+)["\']', content)
        if match:
            value = match.group(1).strip().strip("/\\").replace("\\", "/")
            if value:
                prefixes.append(value)
    return prefixes or ["src", "contracts"]



def _coverage_cell(metric: tuple[str, int, int] | None) -> str:
    if metric is None:
        return "—"
    percent, covered, total = metric
    return f"{covered}/{total} ({percent}%)"


def _coverage_uncovered(metric: tuple[str, int, int] | None) -> str:
    if metric is None:
        return "—"
    _, covered, total = metric
    return str(max(total - covered, 0))


def _format_coverage_report(output: str, root: Path | None = None) -> str:
    """Render application coverage without counting Lowkey helper scripts."""
    rows = _parse_coverage_table(output)
    if root is not None:
        prefixes = _coverage_project_paths(root)
        filtered_rows = [
            row for row in rows
            if any(
                str(row.get("file") or "").replace("\\", "/").lstrip("./").startswith(prefix + "/")
                for prefix in prefixes
            )
        ]
        if filtered_rows:
            rows = filtered_rows
    if not rows:
        return ""

    lines = [
        "\nCOVERAGE TABLE",
        "==============",
        "What this means:",
        "  Lines      = source-code lines executed by tests",
        "  Statements = executable statements executed by tests",
        "  Branches   = decision paths exercised by tests",
        "  Functions  = functions reached by tests",
        "  Each cell is: tested / total (percentage). 'Not exercised' shows the gap.",
        "",
    ]

    widths = {
        "file": 44,
        "lines": 18,
        "statements": 22,
        "branches": 19,
        "functions": 19,
        "gap": 26,
    }
    header = (
        f"{'File':<{widths['file']}} "
        f"{'Lines':>{widths['lines']}} "
        f"{'Statements':>{widths['statements']}} "
        f"{'Branches':>{widths['branches']}} "
        f"{'Functions':>{widths['functions']}} "
        f"{'Not exercised (L/S/B/F)':>{widths['gap']}}"
    )
    separator = "-" * (
        widths["file"] + widths["lines"] + widths["statements"] +
        widths["branches"] + widths["functions"] + widths["gap"] + 5
    )
    lines.extend([header, separator])

    for row in rows:
        cells = {
            "lines": _coverage_cell(row["lines"]),
            "statements": _coverage_cell(row["statements"]),
            "branches": _coverage_cell(row["branches"]),
            "functions": _coverage_cell(row["functions"]),
        }
        gaps = " / ".join(
            _coverage_uncovered(row[key])
            for key in ("lines", "statements", "branches", "functions")
        )
        lines.append(
            f"{str(row['file']):<{widths['file']}} "
            f"{cells['lines']:>{widths['lines']}} "
            f"{cells['statements']:>{widths['statements']}} "
            f"{cells['branches']:>{widths['branches']}} "
            f"{cells['functions']:>{widths['functions']}} "
            f"{gaps:>{widths['gap']}}"
        )

    total = next((row for row in rows if str(row["file"]).strip() == "Total"), None)
    if total:
        lines.append(separator)
        total_cells = [
            _coverage_cell(total[key])
            for key in ("lines", "statements", "branches", "functions")
        ]
        lines.append(
            f"{'All reported files':<{widths['file']}} "
            f"{total_cells[0]:>{widths['lines']}} "
            f"{total_cells[1]:>{widths['statements']}} "
            f"{total_cells[2]:>{widths['branches']}} "
            f"{total_cells[3]:>{widths['functions']}}"
        )

    lines.extend([
        "",
        "Read it like this: 312/322 (96.89%) means 312 lines were exercised and 10 were not.",
        "High coverage improves test confidence, but it does not prove the behavior is secure.",
    ])
    return "\n".join(lines)


def _strip_coverage_table(output: str) -> str:
    """Remove only Foundry's raw coverage box; Lowkey prints the readable table instead."""
    lines = str(output or "").splitlines()
    kept: list[str] = []
    in_table = False
    saw_header = False

    for line in lines:
        stripped = line.strip()

        if stripped.startswith("╭") and "──" not in stripped:
            # Foundry's coverage box starts immediately before the File header.
            in_table = True
            continue

        if stripped.startswith("| File") and "% Lines" in stripped and "% Statements" in stripped:
            in_table = True
            saw_header = True
            continue

        if in_table:
            if (
                stripped.startswith("|")
                or stripped.startswith("+")
                or stripped.startswith("╭")
                or stripped.startswith("╰")
                or stripped.startswith("├")
            ):
                continue
            if saw_header:
                in_table = False
                saw_header = False
            else:
                # Keep non-table text from before the coverage header.
                in_table = False

        kept.append(line)

    return "\n".join(kept).strip()


def run_coverage_audit(command: Sequence[str], root: Path, quiet: bool = False) -> int:
    """Run coverage and retry once with IR minimum when coverage hits stack-too-deep."""
    binary = forge_path()
    if not binary:
        return die("forge was not found on PATH. Install Foundry first.")

    def execute(current: Sequence[str]):
        try:
            result = subprocess.run([binary, *current], cwd=root, text=True, capture_output=True)
        except OSError as exc:
            return None, str(exc)
        combined = "\n".join(part for part in (result.stdout, result.stderr) if part)
        visible_stdout = _strip_coverage_table(result.stdout) if result.stdout else ""
        visible_stderr = _strip_coverage_table(result.stderr) if result.stderr else ""
        coverage_report = _format_coverage_report(combined, root)
        if not quiet:
            if visible_stdout:
                print(visible_stdout, end="" if visible_stdout.endswith("\n") else "\n")
            if visible_stderr:
                print(visible_stderr, file=sys.stderr, end="" if visible_stderr.endswith("\n") else "\n")
        if coverage_report:
            print(coverage_report)
        if quiet and result.returncode != 0 and combined.strip():
            print("\nForge coverage failed:\n" + "\n".join(combined.splitlines()[-24:]), file=sys.stderr)
        return result, combined

    result, output = execute(command)
    if result is None:
        return die(f"could not execute forge coverage: {output}", 1)
    attempts = 1
    if result.returncode != 0 and _is_stack_too_deep(output) and not _has_flag(command, "--ir-minimum", "--via-ir", "--no-via-ir"):
        if _supports_option("coverage", "--ir-minimum"):
            retry = [*command, "--ir-minimum"]
            attempts = 2
            if not quiet:
                print("LowkeyForge: coverage compilation hit stack too deep; retrying once with --ir-minimum without modifying the project's foundry.toml.")
            result, retry_output = execute(retry)
            if result is None:
                return die(f"could not execute forge coverage retry: {retry_output}", 1)
        else:
            print("LowkeyForge: coverage hit stack too deep, but this Forge does not support --ir-minimum; leaving coverage failed.", file=sys.stderr)
    status = "completed" if result.returncode == 0 else "failed"
    audit_context.emit("forge-command", root, tool="forge", status=status, summary="forge coverage", data={"command":"coverage","exit_code":result.returncode,"attempts":attempts})
    audit_context.record_tool("forge-coverage", root, status=status, summary=f"forge coverage ({attempts} attempt{'s' if attempts != 1 else ''})", data={"exit_code":result.returncode,"attempts":attempts})
    return result.returncode
def _project_owned_tests(root: Path) -> list[Path]:
    test_root = root / "test"
    if not test_root.is_dir():
        return []
    return [path for path in test_root.rglob("*.t.sol") if not path.name.startswith("Lowkey_")]


def _dashboard_status(state: dict | None) -> tuple[str, str]:
    if not isinstance(state, dict):
        return "NOT RUN", "no evidence recorded"
    status = str(state.get("status") or "").lower()
    if status in {"completed", "pass", "passed"}:
        return "PASS", str(state.get("summary") or "completed")
    if status in {"skipped", "skip"}:
        return "SKIPPED", str(state.get("summary") or "skipped")
    if status in {"failed", "fail"}:
        return "FAIL", str(state.get("summary") or "failed")
    if status == "running":
        return "RUNNING", str(state.get("summary") or "running")
    return status.upper() or "UNKNOWN", str(state.get("summary") or "recorded")


def render_audit_dashboard(
    root: Path, pipeline_code: int = 0, *, execution_failed: bool | None = None,
) -> int:
    """Render an evidence dashboard using the project's detected toolchain."""
    context = audit_context.load(root)
    tools = context.get("tools", {}) if isinstance(context.get("tools"), dict) else {}

    kind = "foundry"
    languages = []
    if project_tools is not None:
        try:
            profile = project_tools.detect_project(root)
            kind = str(profile.get("kind") or "generic")
            languages = list(profile.get("languages") or [])
        except Exception:
            pass
    foundry_kind = kind in {"foundry", "mixed-foundry-vyper"}

    rows = []
    if foundry_kind:
        row_specs = [
            ("forge-build", "Forge build"),
            ("slither", "Slither"),
            ("forge-lint", "Forge lint"),
            ("forge-geiger", "Forge geiger"),
            ("forge-tests", "Forge tests"),
            ("forge-coverage", "Coverage"),
            ("generator", "PoC evidence"),
        ]
        mandatory_keys = ("forge-build", "forge-tests", "forge-coverage")
    else:
        row_specs = [
            ("project-build", "Project build"),
            ("slither", "Slither"),
            ("project-tests", "Project tests"),
            ("project-coverage", "Coverage"),
            ("generator", "PoC evidence"),
        ]
        mandatory_keys = ("project-build", "project-tests", "project-coverage")

    for key, label in row_specs:
        state = tools.get(key)
        status, detail = _dashboard_status(state)
        if key == "slither" and isinstance(state, dict):
            count = state.get("finding_count")
            if count is not None:
                detail = f"{count} finding(s)"
        elif key == "generator" and isinstance(state, dict):
            mode = str(state.get("mode") or "")
            summary = str(state.get("summary") or "")
            candidate = mode == "poc" or "candidate-not-validated" in summary.lower()
            if candidate:
                status = "REVIEW"
                detail = "candidate; impact/chain run unvalidated"
            elif mode == "test" or "replay" in summary.lower():
                status = "REVIEW"
                detail = "call replay; not an exploit proof"
            elif status == "PASS":
                detail = "no PoC validation evidence recorded"
                status = "REVIEW"
            if state.get("candidate_signal"):
                detail += f" | {state['candidate_signal']}"
        rows.append((label, status, detail))

    signals = context.get("signals", [])
    security_patterns = [
        item for item in signals
        if isinstance(item, dict) and item.get("category") == "security-pattern"
    ]
    security_reviews = sum(
        1 for item in security_patterns
        if str(item.get("verification_status") or "CANDIDATE").upper() == "REVIEW"
    )
    security_confirmed = sum(
        1 for item in security_patterns
        if str(item.get("verification_status") or "CANDIDATE").upper() == "CONFIRMED"
    )
    security_candidates = sum(
        1 for item in security_patterns
        if str(item.get("verification_status") or "CANDIDATE").upper() == "CANDIDATE"
    )
    open_signals = sum(
        1 for item in signals
        if isinstance(item, dict) and item.get("status") == "open"
    )
    focused = context.get("focus") if isinstance(context.get("focus"), dict) else None

    mandatory_states = []
    for key in mandatory_keys:
        state = tools.get(key)
        mandatory_states.append(
            str(state.get("status") or "").lower()
            if isinstance(state, dict) else ""
        )

    mandatory_pass = all(state in {"completed", "skipped", "pass", "passed"} for state in mandatory_states)
    # Exit code 2 from the final audit summary means REVIEW NEEDED, not that
    # the build/test/coverage pipeline itself failed. Early command failures
    # keep the default behavior; summary callers pass this run's execution result.
    if execution_failed is None:
        execution_failed = pipeline_code not in (None, 0)
    pipeline_failed = bool(execution_failed) or any(
        state in {"failed", "fail"} for state in mandatory_states
    )
    static_failures = any(
        isinstance(tools.get(key), dict)
        and str(tools.get(key, {}).get("status") or "").lower() in {"failed", "fail"}
        for key in ("slither", "forge-lint", "forge-geiger")
    )

    target_data = context.get("target") if isinstance(context.get("target"), dict) else {}
    has_target = bool(target_data.get("address"))
    if pipeline_failed:
        overall = "PIPELINE FAILED"
    elif not has_target or open_signals or static_failures:
        overall = "REVIEW NEEDED"
    else:
        overall = "BASELINE PASS"

    print("\n=== LOWKEY AUDIT DASHBOARD ===")
    print("=" * 88)
    target_label = target_data.get("contract") or target_data.get("address") or "not configured"
    print(f"Project kind: {kind}")
    print(f"Target : {target_label}")
    if not has_target:
        print("         No live project target is connected; run 'lk lab' or 'lk audit auto' for local reproduction.")
        print("         Static baseline: run 'lk audit --checks'")
    print(f"Actor  : {context.get('actor') or 'none'}")
    print(f"Signals: {open_signals} open")
    print(
        "Security patterns: "
        f"{len(security_patterns)} total | "
        f"{security_reviews} review | {security_confirmed} confirmed | {security_candidates} candidate"
    )
    if focused:
        print(f"Focus  : {focused.get('signal_id') or focused.get('title') or 'active'}")
    pattern_ids = [str(item.get("pattern_id") or item.get("check")) for item in security_patterns if item.get("pattern_id") or item.get("check")]
    if pattern_ids:
        print("Patterns: " + ", ".join(pattern_ids))
    print(f"Overall: {overall}")
    print("\n+------------------+------------+------------------------------------------------+")
    print("| Step             | Status     | Details                                        |")
    print("+------------------+------------+------------------------------------------------+")
    for label, status, detail in rows:
        label = str(label)[:16]
        status = str(status)[:10]
        detail = str(detail).replace("\n", " ")
        if len(detail) > 46:
            detail = detail[:43] + "..."
        print(f"| {label:<16} | {status:<10} | {detail:<46} |")
    print("+------------------+------------+------------------------------------------------+")
    print("Evidence: .audit/context.json + .audit/events.jsonl")
    print("Heuristic/static results are investigation leads, not vulnerability verdicts.")
    if open_signals:
        print(f"Review state: {open_signals} open signal(s) require human investigation.")
    if static_failures:
        print("Review state: one or more static checks failed; inspect tool evidence.")
    if not has_target:
        print("Live audit state: INCOMPLETE")
        print("  Passing project checks only proves the available static/native baseline ran.")
        print("  Run 'lk lab' or 'lk walkthrough --auto' for a disposable local target.")
    return 1 if pipeline_failed else 0




def run_test_audit(args: Sequence[str]) -> int:
    forwarded = list(args)
    if not has_verbosity(forwarded):
        forwarded.insert(0, "-vvvv")
    return run_forge(["test", *forwarded])


def run_inspect_audit(args: Sequence[str]) -> int:
    if not args:
        return die("usage: lk forge inspect-audit <ContractName> [forge options]")
    contract, extra = args[0], list(args[1:])
    code = run_forge(["build", *extra])
    if code != 0:
        return code
    failures = 0
    for title, field in [
        ("ABI", "abi"), ("METHODS", "methods"), ("ERRORS", "errors"),
        ("EVENTS", "events"), ("STORAGE", "storage-layout"),
    ]:
        print(f"\n=== {title} ===")
        code = run_forge(["inspect", contract, field, *extra])
        if code != 0:
            print(
                f"LowkeyForge: inspect field '{field}' failed; continuing.",
                file=sys.stderr,
            )
            if failures == 0:
                failures = code
    return failures


def run_audit(args: Sequence[str]) -> int:
    """Run the complete Foundry audit baseline, including static checks by default."""
    root = _project_root()
    # This module is the native Forge execution layer. The outer lk audit
    # router already selected the Foundry backend, so do not rediscover the
    # project here and reject isolated/unit-test callers.
    # This module is entered only after Lowkey's audit router selects the
    # native Forge backend. Do not gate these checks on a second project
    # re-detection here: callers and unit tests may invoke this layer directly.
    checks = "--no-checks" not in args
    verbose = "--verbose" in args
    quiet = not verbose
    forwarded = [
        a for a in args
        if a not in {"--checks", "--no-checks", "--verbose", "--quiet"}
    ]

    test_cmd = ["test", *forwarded]
    if not has_verbosity(forwarded):
        test_cmd.insert(1, "-vvv")
    if not _has_path_filter(forwarded):
        test_cmd.extend(["--no-match-path", "test/Lowkey_*"])

    coverage_cmd = ["coverage", *forwarded]
    coverage_cmd.extend(_coverage_compatibility_flags(root, forwarded, quiet=quiet))

    steps = [("build", ["build", "--skip", "test", "--skip", "script"])]
    if checks:
        steps.append(("slither", None))
        steps.append(("lint", ["lint"]) if command_available("lint") else ("lint", None))
        geiger = _geiger_command()
        steps.append(("geiger", geiger) if geiger else ("geiger", None))
    else:
        for key, summary in (
            ("slither", "static Slither check disabled"),
            ("forge-lint", "static Forge lint disabled"),
            ("forge-geiger", "unsafe-cheatcode check disabled"),
        ):
            audit_context.record_tool(
                key,
                root,
                status="skipped",
                summary=summary,
                data={"enabled": False},
            )
    steps.extend([("tests", test_cmd), ("coverage", coverage_cmd)])
    execution_codes: dict[str, int] = {}

    print("LOWKEY CONNECTED AUDIT")
    print("======================")
    print(f"Project : {root}")
    print(f"Mode    : {'verbose' if verbose else 'quiet'}")
    pipeline_labels = ["build"]
    if checks:
        pipeline_labels.extend(["Slither", "lint", "unsafe-cheatcodes"])
    pipeline_labels.extend(["tests", "coverage"])
    print("Pipeline: " + " -> ".join(pipeline_labels))
    print()

    project_owned_tests = _project_owned_tests(root)
    if not project_owned_tests:
        print("Tests   : no project-owned Forge tests (Lowkey experiments excluded)")

    for label, command in steps:
        if label == "slither":
            code = run_slither_preflight(root, quiet=quiet)
        elif label == "lint":
            if command is None:
                audit_context.record_tool(
                    "forge-lint",
                    root,
                    status="skipped",
                    summary="Forge lint is unavailable in this Forge version",
                    data={"available": False},
                )
                code = 0
            else:
                code = run_forge_diagnostics(command, label, quiet=quiet)
        elif label == "geiger":
            if command is None:
                audit_context.record_tool(
                    "forge-geiger",
                    root,
                    status="skipped",
                    summary="unsafe-cheatcode lint is unavailable in this Forge version",
                    data={"available": False},
                )
                code = 0
            else:
                code = run_forge_diagnostics(command, label, quiet=quiet)
        elif label == "coverage":
            code = run_coverage_audit(command, root, quiet=quiet)
        else:
            code = run_forge(command, quiet=quiet)

        execution_codes[label] = code

        if label == "build":
            audit_context.record_tool(
                "forge-build",
                root,
                status="completed" if code == 0 else "failed",
                summary="forge build",
                data={"exit_code": code},
            )
        elif label == "tests":
            audit_context.record_tool(
                "forge-tests",
                root,
                status="completed" if code == 0 else "failed",
                summary=(
                    f"forge test ({len(project_owned_tests)} project-owned test file(s))"
                    if project_owned_tests
                    else "forge test ran, but no project-owned test files were found"
                ),
                data={
                    "exit_code": code,
                    "project_owned_test_files": len(project_owned_tests),
                },
            )

        context = audit_context.load(root)
        detail = ""
        if label == "slither":
            state = context.get("tools", {}).get("slither", {})
            if isinstance(state, dict):
                count = state.get("finding_count")
                if count is not None:
                    detail = f" — {count} finding(s)"
        elif label in {"lint", "geiger"}:
            key = "forge-lint" if label == "lint" else "forge-geiger"
            state = context.get("tools", {}).get(key, {})
            if isinstance(state, dict):
                filtered = state.get("filtered")
                if filtered:
                    detail = f" — {filtered} Lowkey diagnostic(s) filtered"
        elif label == "tests" and not project_owned_tests:
            detail = " — no project-owned test files found"

        print(f"{'PASS' if code == 0 else 'FAIL':<5} {label:<9}{detail}")

        if code != 0:
            print(f"\nLowkeyForge: audit stopped at {label}.", file=sys.stderr)
            render_audit_dashboard(root, pipeline_code=code)
            return code

    # Do not auto-generate a PoC without an explicit security-impact assertion.
    # Investigative signals are leads; they are not enough to invent an exploit property.

    print("\nAUDIT SUMMARY")
    print("=============")
    context = audit_context.load(root)
    target_data = context.get("target") if isinstance(context.get("target"), dict) else {}
    has_target = bool(target_data.get("address"))
    tool_states = context.get("tools", {}) if isinstance(context.get("tools"), dict) else {}
    open_signals = sum(
        1
        for item in (context.get("signals") or [])
        if isinstance(item, dict) and item.get("status") == "open"
    )
    # Use the exit codes captured during THIS run for build/tests/coverage.
    # Persisted context is useful for reports but must not override fresh execution
    # evidence or cause a successful run to be classified as a tool failure.
    pipeline_ok = all(
        execution_codes.get(key) == 0
        for key in ("build", "tests", "coverage")
    )

    required_static_steps = ("slither", "forge-lint", "forge-geiger")
    static_checks_complete = bool(checks) and all(
        isinstance(tool_states.get(key), dict)
        and tool_states.get(key, {}).get("status") == "completed"
        for key in required_static_steps
    )

    if not pipeline_ok:
        result_label = "PIPELINE FAILED"
        result_code = 1
    elif not project_owned_tests:
        result_label = "INCOMPLETE — NO PROJECT-OWNED TESTS FOUND"
        result_code = 2
    elif not has_target:
        result_label = "STATIC BASELINE — NO LIVE TARGET"
        result_code = 2
    elif open_signals or not static_checks_complete:
        result_label = "REVIEW NEEDED"
        result_code = 2
    else:
        result_label = "BASELINE PASS"
        result_code = 0

    # The CLI exit status must agree with the displayed verdict. A completed
    # build/test run is not a clean audit when required static checks were
    # skipped, project-owned tests are absent, the live target is unverified,
    # or open investigation signals remain.
    render_audit_dashboard(root, pipeline_code=result_code, execution_failed=not pipeline_ok)

    print(f"Result  : {result_label}")
    if not has_target:
        print("Live    : NOT CONNECTED")
        print("Fix     : run 'lk lab' for a disposable local target.")
    elif open_signals:
        print(f"Review  : {open_signals} open signal(s) still require investigation.")
    else:
        print("Review  : no open evidence signals recorded by Lowkey.")
    print("Artifacts: .audit/context.json + tool evidence")
    print("Next    : lk findings | lk context")
    return result_code


def _forge_option_value(args: Sequence[str], option: str) -> str | None:
    for index, item in enumerate(args):
        value = str(item)
        if value == option and index + 1 < len(args):
            return str(args[index + 1])
        if value.startswith(option + "="):
            return value.split("=", 1)[1]
    return None


def _forge_rpc_json(rpc_url: str, method: str, params: list | None = None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode("utf-8")
    request = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        body = json.loads(response.read().decode("utf-8"))
    if not isinstance(body, dict):
        raise ValueError("RPC returned a malformed response")
    if body.get("error"):
        raise ValueError(str(body["error"]))
    return body.get("result")


def _forge_broadcast_network_identity(root: Path, rpc_url: str | None) -> dict:
    """Do not confuse loopback/private endpoints with Lowkey-owned Anvil."""
    if not rpc_url:
        return {
            "identity_verified": False,
            "managed_session_verified": False,
            "execution_boundary": "UNKNOWN",
            "reason": "Forge broadcast has no explicit RPC URL; endpoint identity is unknown.",
        }
    if operation_safety is None:
        return {
            "identity_verified": False,
            "managed_session_verified": False,
            "execution_boundary": "UNKNOWN",
            "reason": "The shared operation-safety module is not installed.",
        }
    try:
        chain_raw = _forge_rpc_json(rpc_url, "eth_chainId", [])
        chain_id = int(str(chain_raw), 16) if str(chain_raw).lower().startswith("0x") else int(chain_raw)
        genesis = _forge_rpc_json(rpc_url, "eth_getBlockByNumber", ["0x0", False])
        genesis_hash = genesis.get("hash") if isinstance(genesis, dict) else None
        managed = None
        if NetworkManager is not None:
            manager = NetworkManager(root, shutil.which("anvil") or "anvil")
            for item in manager.list():
                if str(item.get("rpc") or "").rstrip("/").lower() != str(rpc_url).rstrip("/").lower():
                    continue
                status = manager.status(str(item.get("name") or ""))
                if (
                    isinstance(status, dict)
                    and status.get("process_owned") is True
                    and status.get("rpc_healthy") is True
                    and status.get("identity_block_matches") is True
                ):
                    managed = status
                    break
        managed_session = None
        if managed:
            managed_session = {
                "id": managed.get("id"),
                "rpc": managed.get("rpc"),
                "chain_id": managed.get("chain_id"),
                "genesis_hash": managed.get("genesis_hash"),
                "identity_block_hash": managed.get("identity_block_hash"),
                "identity_block_matches": managed.get("identity_block_matches") is True,
                "rpc_healthy": managed.get("rpc_healthy") is True,
                "process_owned": managed.get("process_owned") is True,
            }
        identity = operation_safety.identify_network(
            rpc_url,
            chain_id=chain_id,
            genesis_hash=genesis_hash,
            managed_session=managed_session,
        )
        identity["reason"] = (
            "Verified process-owned Lowkey Anvil session and identity block."
            if identity.get("managed_session_verified")
            else "RPC identity is known, but it is not a process-owned Lowkey Anvil session."
        )
        return identity
    except Exception as error:
        return {
            "identity_verified": False,
            "managed_session_verified": False,
            "execution_boundary": "UNKNOWN",
            "reason": f"RPC identity could not be verified ({type(error).__name__}: {error}).",
        }


def record_operation_impact(
    root: Path,
    command: str,
    operation: str,
    *,
    boundary: str,
    mode: str,
    impacts: Sequence[str],
    risks: Sequence[str] = (),
    irreversible: bool | None = None,
    rpc_url: str | None = None,
    network: dict | None = None,
) -> dict:
    """Record a shared multidimensional impact classification for native Forge/Hardhat paths."""
    impact = operation_safety.classify_operation(
        operation,
        rpc_url=rpc_url,
        network=network,
        execution_boundary=boundary,
        execution_mode=mode,
        impact_categories=list(impacts),
        risk_attributes=list(risks),
        irreversible=irreversible,
    ) if operation_safety is not None else {
        "execution_boundary": "UNKNOWN",
        "execution_mode": "UNKNOWN",
        "impact_categories": ["UNKNOWN_IMPACT"],
        "risk_attributes": ["UNKNOWN_IMPACT"],
    }
    try:
        audit_context.emit(
            "operation-impact", root, tool="operation-safety", status="classified",
            summary=str(command), data={"command": str(command), **impact},
        )
    except Exception:
        pass
    return impact


def _forge_project_execution_fingerprint(root: Path) -> dict:
    """Hash bounded project Solidity/config inputs without exposing their contents."""
    root = root.resolve()
    excluded = {
        ".git", ".lowkey", ".audit", ".venv", "venv", ".tox", "node_modules",
        "out", "cache", "broadcast", "artifacts", "build", "dist", "target", "coverage",
    }
    candidates: set[Path] = set()
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        directories[:] = [
            name for name in sorted(directories)
            if name.casefold() not in excluded and not (current_path / name).is_symlink()
        ]
        for name in files:
            path = current_path / name
            if path.is_symlink():
                continue
            relative = path.relative_to(root).as_posix()
            if path.suffix.lower() == ".sol" or relative in {
                "foundry.toml", "remappings.txt", "soldeer.lock", ".env", ".gitmodules",
            }:
                candidates.add(path)
                if len(candidates) > 10000:
                    raise ValueError("project execution plan exceeds the 10,000-file safety limit")
    manifest = []
    total_bytes = 0
    for path in sorted(candidates, key=lambda item: item.relative_to(root).as_posix()):
        stat = path.stat()
        total_bytes += stat.st_size
        if stat.st_size > 32 * 1024 * 1024 or total_bytes > 200 * 1024 * 1024:
            raise ValueError("project execution plan exceeds the bounded 200 MiB source/configuration limit")
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        manifest.append({"path": path.relative_to(root).as_posix(), "size": stat.st_size, "sha256": digest.hexdigest()})
    payload = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "file_count": len(manifest),
        "bytes_hashed": total_bytes,
        "manifest_sha256": hashlib.sha256(payload).hexdigest(),
    }


def _forge_transaction_sender(args: Sequence[str], rpc_url: str) -> str | None:
    explicit_sender = _forge_option_value(args, "--sender") or _forge_option_value(args, "--from")
    private_key = _forge_option_value(args, "--private-key")
    account_name = _forge_option_value(args, "--account")
    cast = shutil.which("cast")
    signer_address = None
    if private_key:
        if not cast:
            return None
        try:
            result = subprocess.run(
                [cast, "wallet", "address", "--private-key", private_key],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
            )
            matches = re.findall(r"0x[0-9a-fA-F]{40}", result.stdout or "")
            if result.returncode == 0 and matches:
                signer_address = matches[-1].lower()
        except (OSError, subprocess.TimeoutExpired):
            return None
        if not signer_address:
            return None
    elif account_name:
        if not cast:
            return None
        try:
            result = subprocess.run(
                [cast, "wallet", "address", "--account", account_name],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
            )
            matches = re.findall(r"0x[0-9a-fA-F]{40}", result.stdout or "")
            if result.returncode == 0 and matches:
                signer_address = matches[-1].lower()
        except (OSError, subprocess.TimeoutExpired):
            return None
        if not signer_address:
            return None
    elif any(_forge_option_value(args, option) is not None for option in ("--mnemonic", "--mnemonic-path")):
        # Mnemonic/HD signer resolution must be explicit; do not assume account 0.
        return None

    if explicit_sender:
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", explicit_sender):
            return None
        explicit_sender = explicit_sender.lower()
        if signer_address and signer_address != explicit_sender:
            return None
        return explicit_sender
    if signer_address:
        return signer_address
    try:
        accounts = _forge_rpc_json(rpc_url, "eth_accounts", [])
        if isinstance(accounts, list):
            return next((str(item).lower() for item in accounts if re.fullmatch(r"0x[0-9a-fA-F]{40}", str(item))), None)
    except Exception:
        return None
    return None


def _forge_broadcast_plan(root: Path, command: str, args: Sequence[str]) -> dict:
    operation = str(command or "").lower()
    values = list(args or [])
    rpc_url = _forge_option_value(values, "--rpc-url")
    if not rpc_url:
        raise ValueError("an explicit --rpc-url is required for a Forge broadcast")
    network = _forge_broadcast_network_identity(root, rpc_url)
    if network.get("managed_session_verified") is not True or not network.get("identity_fingerprint"):
        raise ValueError(str(network.get("reason") or "network identity is not process-owned and verified"))
    sender = _forge_transaction_sender(values, rpc_url)
    if not sender:
        raise ValueError("the transaction sender could not be independently resolved; supply --sender/--from or use a managed Anvil account")
    script_path = None
    script_sha256 = None
    if operation == "script":
        positional = [str(item) for item in values if not str(item).startswith("-")]
        if not positional:
            raise ValueError("Forge script path could not be resolved")
        candidate = Path(positional[0]).expanduser()
        candidate = (root / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()
        if not candidate.is_file() or not candidate.is_relative_to(root.resolve()):
            raise ValueError("Forge script must be an existing file inside the active project")
        script_path = candidate.relative_to(root.resolve()).as_posix()
        script_sha256 = hashlib.sha256(candidate.read_bytes()).hexdigest()
    source_manifest = _forge_project_execution_fingerprint(root)
    safe_arguments = []
    hide_next = False
    for item in values:
        value = str(item)
        if hide_next:
            safe_arguments.append("<BOUND_SECRET>")
            hide_next = False
            continue
        if value in {"--private-key", "--rpc-url"}:
            safe_arguments.append(value)
            hide_next = True
            continue
        if value.startswith("--private-key="):
            safe_arguments.append("--private-key=<BOUND_SECRET>")
            continue
        if value.startswith("--rpc-url="):
            safe_arguments.append("--rpc-url=<BOUND_NETWORK>")
            continue
        safe_arguments.append(value)
    # The complete process environment can influence vm.env* calls and Foundry
    # configuration; hash it in memory but never print or persist raw values.
    environment_payload = json.dumps(sorted((str(k), str(v)) for k, v in os.environ.items()), separators=(",", ":")).encode("utf-8")
    environment_sha256 = hashlib.sha256(environment_payload).hexdigest()
    forge_version = "UNKNOWN"
    binary = forge_path()
    if binary:
        try:
            version = subprocess.run([binary, "--version"], cwd=root, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
            if version.returncode == 0:
                forge_version = str(version.stdout or "").strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
    canonical = {
        "operation": operation.upper(),
        "arguments": safe_arguments,
        "network_identity": network.get("identity_fingerprint"),
        "chain_id": network.get("chain_id"),
        "genesis_hash": network.get("genesis_hash"),
        "rpc_endpoint_fingerprint": network.get("endpoint_fingerprint"),
        "managed_session_id": network.get("managed_session_id"),
        "sender": sender,
        "script_path": script_path,
        "script_sha256": script_sha256,
        "project_source_manifest_sha256": source_manifest["manifest_sha256"],
        "project_source_file_count": source_manifest["file_count"],
        "project_source_bytes": source_manifest["bytes_hashed"],
        "environment_sha256": environment_sha256,
        "forge_version": forge_version,
    }
    digest = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    display_name = Path(script_path).name if script_path else (next((item for item in safe_arguments if not item.startswith("-")), "create"))
    return {
        "intent_sha256": digest,
        "confirmation_phrase": f"RUN LOCAL FORGE {display_name} {digest[:12].upper()}",
        "network": network,
        "operation": operation,
        "sender": sender,
        "script_path": script_path,
        "script_sha256": script_sha256,
        "source_manifest": source_manifest,
        "environment_sha256": environment_sha256,
        "forge_version": forge_version,
        "limitations": [
            "The approval binds the project Solidity/configuration manifest, script file, command arguments, sender, network identity, Forge version and process environment hash.",
            "A multi-transaction script may choose destinations, values and call data dynamically at runtime; this approval is scoped to the whole locally managed script execution, not a precomputed list of individual transactions.",
            "Non-Solidity data files read dynamically by scripts and remote state at the selected block can still influence execution; inspect the script and its imports before approving.",
        ],
    }


def _guard_forge_broadcast(root: Path, command: str, args: Sequence[str]) -> tuple[bool, str, dict]:
    """Require identity verification and one intent-bound acknowledgement for local Forge broadcasts."""
    operation = str(command or "").lower()
    values = list(args or [])
    is_script_broadcast = operation == "script" and any(
        str(item) in {"--broadcast", "--resume"} or
        str(item).startswith(("--broadcast=", "--resume="))
        for item in values
    )
    is_create = operation == "create" and "--dry-run" not in values
    if not (is_script_broadcast or is_create):
        return True, "", {}
    try:
        plan = _forge_broadcast_plan(root, operation, values)
    except Exception as error:
        return False, (
            "Forge transaction broadcast blocked: " + str(error) + ". "
            "No Forge transaction was started. Use `lk deploy` for the reviewed local deployment flow."
        ), {}
    impact = operation_safety.classify_operation(
        "deployment" if is_create else "broadcast",
        network=plan["network"],
        execution_boundary="MANAGED_LOCAL_EVM",
        execution_mode="LOCAL_STATE_CHANGE",
        impact_categories=["BLOCKCHAIN_STATE_MUTATION", "ASSET_MOVEMENT", "UNKNOWN_IMPACT"],
        risk_attributes=["PRIVILEGED", "POTENTIALLY_IRREVERSIBLE", "UNKNOWN_IMPACT"],
        irreversible=True,
    ) if operation_safety is not None else {}
    print_message = (
        "LOWKEY / LOCAL FORGE BROADCAST REVIEW\n"
        f"Operation       : forge {operation}\n"
        f"Network session : {plan['network'].get('managed_session_id')}\n"
        f"Chain ID        : {plan['network'].get('chain_id')}\n"
        f"Sender          : {plan['sender']}\n"
        f"Script          : {plan.get('script_path') or 'Forge create'}\n"
        f"Script SHA-256  : {plan.get('script_sha256') or 'not applicable'}\n"
        f"Project inputs  : {plan['source_manifest']['file_count']} file(s), {plan['source_manifest']['bytes_hashed']} bytes\n"
        f"Environment hash: {plan['environment_sha256']}\n"
        f"Forge version   : {plan['forge_version']}\n"
        f"Intent SHA-256  : {plan['intent_sha256']}\n"
        "NOTE            : A script may issue multiple runtime-dependent transactions; inspect the script and imports.\n"
        f"Type exactly    : {plan['confirmation_phrase']}"
    )
    if not sys.stdin.isatty():
        explicit_hash = str(os.environ.get("LOWKEY_NONINTERACTIVE_FORGE_INTENT_SHA256") or "").strip().lower()
        if explicit_hash != plan["intent_sha256"]:
            return False, (
                "Forge broadcast blocked: non-interactive execution requires "
                "LOWKEY_NONINTERACTIVE_FORGE_INTENT_SHA256 to equal the full current intent digest. "
                "--yes does not bypass this guard. No Forge broadcast was started."
            ), {"network_identity": plan["network"], "operation_impact": impact, "intent_sha256": plan["intent_sha256"]}
    else:
        print(print_message)
        try:
            answer = input("Local Forge broadcast confirmation: ").strip()
        except (EOFError, OSError):
            answer = ""
        if answer != plan["confirmation_phrase"]:
            return False, "Local Forge broadcast cancelled. The Forge process was not started.", {
                "network_identity": plan["network"], "operation_impact": impact,
                "intent_sha256": plan["intent_sha256"],
            }
    # Rebuild everything after acknowledgement. Any source/config/environment,
    # sender or endpoint change invalidates the just-entered confirmation.
    try:
        current = _forge_broadcast_plan(root, operation, values)
    except Exception as error:
        return False, f"Forge broadcast blocked after confirmation: intent could not be revalidated ({error}).", {}
    if current.get("intent_sha256") != plan.get("intent_sha256"):
        return False, "Forge broadcast blocked: execution intent changed after confirmation. No Forge process was started.", {
            "network_identity": current.get("network"), "operation_impact": impact,
            "previous_intent_sha256": plan.get("intent_sha256"),
            "current_intent_sha256": current.get("intent_sha256"),
        }
    return True, "", {
        "network_identity": current["network"],
        "operation_impact": impact,
        "intent_sha256": current["intent_sha256"],
        "limitations": current["limitations"],
    }


def main(argv: Iterable[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help", "help"}:
        print("LowkeyForge - native Forge bridge")
        print("  lk forge <forge-command> [args...]")
        print("  lk lint [args...]")
        print("  lk geiger [args...]  (unsafe-cheatcode lint compatibility alias)")
        print("  lk forge audit [--no-checks] [--verbose]")
        return 0

    command, rest = args[0], args[1:]
    if command == "audit":
        return run_audit(rest)
    if command in {"test-audit", "audit-test"}:
        return run_test_audit(rest)
    if command in {"inspect-audit", "recon"}:
        return run_inspect_audit(rest)
    if command == "build":
        try:
            from foundry_build import run_build
        except ImportError:
            from lowkey.foundry_build import run_build
        return run_build(rest, root=_project_root(), fallback_to_native=False)
    if command == "lint":
        return run_forge_diagnostics(["lint", *rest], "lint")
    if command == "geiger":
        command_args = _geiger_command(rest)
        if command_args is None:
            return die("unsafe-cheatcode lint is unavailable in the installed Forge.")
        return run_forge_diagnostics(command_args, "geiger")
    if command in NATIVE_COMMANDS:
        root = _project_root()
        if command == "build" and not (root / "foundry.toml").is_file():
            project_kind = _project_kind(root)
            if project_kind in {"vyper", "vyper-uv", "mixed-foundry-vyper"}:
                return run_vyper_build()
            return die(f"Forge {command} requires foundry.toml in the selected project: {root}")
        if command in {"test", "coverage", "snapshot"} and not (root / "foundry.toml").is_file():
            return die(f"Forge {command} requires foundry.toml in the selected project: {root}")
        if not command_available(command):
            return die(f"Forge command '{command}' is not supported by the installed Forge.")
        if command in {"clean", "install", "remove", "update", "snapshot"} or (command == "cache" and rest and rest[0] in {"clean", "wipe"}):
            package_mutation = command in {"install", "remove", "update"}
            record_operation_impact(
                root,
                "lk forge " + " ".join([command, *rest[:2]]),
                "configuration-write" if package_mutation else "filesystem-write",
                boundary="EXTERNAL_SERVICE" if package_mutation else "LOCAL_FILESYSTEM",
                mode="ADMINISTRATIVE_ACTION" if package_mutation else "LOCAL_STATE_CHANGE",
                impacts=(
                    ["FILESYSTEM_MUTATION", "REMOTE_SERVICE_MUTATION"]
                    if package_mutation else ["FILESYSTEM_MUTATION"]
                ),
                risks=["PRIVILEGED"] if package_mutation else [],
                irreversible=False,
            )
        allowed, reason, _evidence = _guard_forge_broadcast(root, command, rest)
        if not allowed:
            audit_context.emit(
                "forge-broadcast-blocked",
                root,
                tool="forge",
                status="blocked",
                summary=f"forge {command}",
                data={"operation": command, "rpc_url": _forge_option_value(rest, "--rpc-url"), "reason": reason},
            )
            audit_context.record_tool(
                "forge-broadcast-blocked",
                root,
                status="blocked",
                summary=f"forge {command}",
                data={"operation": command, "reason": reason},
            )
            return die(reason, 2)
        return run_forge(args)
    return die(f"unknown Forge command '{command}'. Use 'lk forge --help'.")


if __name__ == "__main__":
    raise SystemExit(main())
