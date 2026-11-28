"""Optional composite-audit providers kept separate from native test engines.

MIESC orchestrates overlapping third-party analyzers. Lowkey therefore exposes
it as an explicitly invoked composite provider, never as an automatically
selected member of a normal verification campaign.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any


MIESC_MODES = ("scan", "quick", "full")
MIESC_OVERLAP = (
    "MIESC may run analyzers already available through Lowkey (including Slither, "
    "Foundry/Echidna or other optional tools). Run it instead of, not alongside, "
    "a native campaign unless duplicate execution is intentional."
)
MAX_CAPTURE_BYTES = 48_000
MAX_REPORT_INSPECTION_BYTES = 2_000_000


def _process_group_rss_bytes(process_group_id: int) -> int | None:
    """Sum Linux resident memory for all visible members of one process group."""
    proc_root = Path("/proc")
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        entries = list(proc_root.iterdir())
    except (OSError, ValueError, AttributeError):
        return None
    total_pages = 0
    found = False
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            stat_text = (entry / "stat").read_text(encoding="utf-8")
            close_paren = stat_text.rfind(")")
            if close_paren < 0:
                continue
            fields = stat_text[close_paren + 2:].split()
            if len(fields) < 22 or int(fields[2]) != process_group_id:
                continue
            resident_pages = int((entry / "statm").read_text(encoding="ascii").split()[1])
            total_pages += resident_pages
            found = True
        except (OSError, ValueError, IndexError, PermissionError):
            continue
    return total_pages * page_size if found else None


def _read_tail(stream: Any, limit: int = MAX_CAPTURE_BYTES) -> str:
    try:
        stream.seek(0, 2)
        size = stream.tell()
        stream.seek(max(0, size - limit))
        payload = stream.read(limit)
    except (OSError, ValueError):
        return ""
    text = payload.decode("utf-8", errors="replace")
    if size > limit:
        return "[earlier output omitted; retained last bytes]\n" + text
    return text


class MiescCompositeAdapter:
    """Safe, opt-in subprocess bridge for MIESC's composite audit CLI."""

    name = "miesc"
    category = "composite-audit"
    license = "AGPL-3.0-only"

    def __init__(self, executable: str = "miesc") -> None:
        self.executable = executable

    def available(self) -> bool:
        return shutil.which(self.executable) is not None

    def inventory(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "command": self.executable,
            "available": self.available(),
            "supported_modes": list(MIESC_MODES),
            "license": self.license,
            "installation": "external optional dependency; Lowkey does not install it",
            "execution_policy": "explicit opt-in; excluded from native verification campaigns",
            "overlap_warning": MIESC_OVERLAP,
            "notes": (
                "Composite results are parent evidence. Child-tool outputs and conclusions "
                "must be checked in the native MIESC report; a successful run is not a security verdict."
            ),
        }

    @staticmethod
    def _resolve_target(root: Path, target: str, mode: str) -> tuple[Path | None, str]:
        if not isinstance(target, str) or not target.strip():
            return None, "a project-relative target path is required"
        raw = Path(target.strip())
        if raw.is_absolute() or ".." in raw.parts:
            return None, "target must be project-relative and must not contain '..'"
        try:
            resolved = (root / raw).resolve(strict=True)
        except OSError:
            return None, f"target does not exist: {target}"
        if not resolved.is_relative_to(root):
            return None, "target resolves outside the selected project"
        if mode == "scan" and resolved.is_dir():
            return resolved, ""
        if not resolved.is_file():
            return None, "target must be an existing Solidity/Vyper source file (or a directory for scan mode)"
        if resolved.suffix.lower() not in {".sol", ".vy"}:
            return None, "MIESC target must be a Solidity (.sol) or Vyper (.vy) file"
        return resolved, ""

    def plan(
        self,
        project_root: str | Path,
        *,
        mode: str,
        target: str,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        if mode not in MIESC_MODES:
            raise ValueError(f"mode must be one of: {', '.join(MIESC_MODES)}")
        root = Path(project_root).expanduser().resolve()
        if not root.is_dir():
            raise ValueError(f"project root is not a directory: {root}")
        resolved, reason = self._resolve_target(root, target, mode)
        if resolved is None:
            raise ValueError(reason)
        target_rel = resolved.relative_to(root).as_posix()
        job_id = job_id or uuid.uuid4().hex[:12]
        if not isinstance(job_id, str) or not job_id.isalnum() or len(job_id) > 32:
            raise ValueError("job_id must be an alphanumeric identifier of at most 32 characters")
        report_rel = Path(".audit") / "composite" / f"miesc-{mode}-{job_id}.json"
        report_path = (root / report_rel).resolve()
        if not report_path.is_relative_to(root):
            raise ValueError("MIESC report path resolves outside the selected project")
        if mode == "scan":
            argv = [self.executable, "scan", target_rel, "-o", report_rel.as_posix()]
        else:
            argv = [self.executable, "audit", mode, target_rel, "-o", report_rel.as_posix()]
        return {
            "provider": self.name,
            "category": self.category,
            "mode": mode,
            "project_root": str(root),
            "target": target_rel,
            "argv": argv,
            "report_path": str(report_path),
            "report_relative_path": report_rel.as_posix(),
            "available": self.available(),
            "requires_overlap_acknowledgement": True,
            "requires_full_audit_confirmation": mode == "full",
            "overlap_warning": MIESC_OVERLAP,
            "automatic_install": False,
            "automatic_remediation": False,
        }

    def run(
        self,
        project_root: str | Path,
        *,
        mode: str,
        target: str,
        timeout_seconds: int = 300,
        acknowledge_overlap: bool = False,
        confirm_full: bool = False,
        max_memory_mb: int | None = None,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        plan = self.plan(project_root, mode=mode, target=target, job_id=job_id)
        if not acknowledge_overlap:
            return {
                "provider": self.name,
                "status": "blocked",
                "summary": "MIESC was not launched because possible duplicate child-tool execution was not acknowledged.",
                "plan": plan,
                "raw_evidence": {"execution_started": False, "block_reason": "overlap_acknowledgement_required"},
            }
        if mode == "full" and not confirm_full:
            return {
                "provider": self.name,
                "status": "blocked",
                "summary": "Full MIESC audit was not launched; explicit confirmation is required for its heavier multi-layer workload.",
                "plan": plan,
                "raw_evidence": {"execution_started": False, "block_reason": "full_audit_confirmation_required"},
            }
        if not plan["available"]:
            return {
                "provider": self.name,
                "status": "unavailable",
                "summary": "MIESC is not installed or not on PATH. Lowkey did not install it.",
                "plan": plan,
                "raw_evidence": {"execution_started": False, "executable": self.executable},
            }
        try:
            timeout_seconds = int(timeout_seconds)
        except (TypeError, ValueError):
            raise ValueError("timeout_seconds must be a positive integer")
        if not 1 <= timeout_seconds <= 7200:
            raise ValueError("timeout_seconds must be between 1 and 7200")
        defaults = {"scan": 1024, "quick": 2048, "full": 3072}
        if max_memory_mb is None:
            max_memory_mb = defaults[mode]
        try:
            max_memory_mb = int(max_memory_mb)
        except (TypeError, ValueError):
            raise ValueError("max_memory_mb must be a positive integer")
        if not 256 <= max_memory_mb <= 8192:
            raise ValueError("max_memory_mb must be between 256 and 8192")
        if os.name != "posix" or not Path("/proc").is_dir():
            return {
                "provider": self.name,
                "status": "unsupported",
                "summary": "Lowkey cannot enforce a process-group memory budget on this platform; MIESC was not launched.",
                "plan": plan,
                "raw_evidence": {"execution_started": False, "block_reason": "process_group_memory_accounting_unavailable"},
            }

        root = Path(plan["project_root"])
        output_path = Path(plan["report_path"])
        output_path.parent.mkdir(parents=True, exist_ok=True)
        started_report = output_path.exists()
        if started_report:
            # The job id is unique by default; explicit caller-supplied collisions
            # must never silently overwrite earlier audit evidence.
            raise FileExistsError(f"MIESC report already exists: {output_path}")

        timed_out = False
        resource_limit_exceeded = False
        peak_process_group_rss_bytes = 0
        return_code: int | None = None
        try:
            with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
                process = subprocess.Popen(
                    plan["argv"],
                    cwd=root,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    start_new_session=True,
                )
                deadline = time.monotonic() + timeout_seconds
                while process.poll() is None:
                    rss_bytes = _process_group_rss_bytes(process.pid)
                    if rss_bytes is not None:
                        peak_process_group_rss_bytes = max(peak_process_group_rss_bytes, rss_bytes)
                        if rss_bytes > max_memory_mb * 1024 * 1024:
                            resource_limit_exceeded = True
                            break
                    if time.monotonic() >= deadline:
                        timed_out = True
                        break
                    time.sleep(0.1)
                if timed_out or resource_limit_exceeded:
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except OSError:
                        pass
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except OSError:
                            pass
                        process.wait()
                    return_code = 124 if timed_out else 137
                else:
                    return_code = int(process.wait())
                stdout = _read_tail(stdout_file)
                stderr = _read_tail(stderr_file)
        except OSError as exc:
            return {
                "provider": self.name,
                "status": "error",
                "summary": f"MIESC could not be launched: {type(exc).__name__}: {exc}",
                "plan": plan,
                "raw_stdout": "",
                "raw_stderr": "",
                "raw_evidence": {"execution_started": False, "exception_type": type(exc).__name__},
            }

        report_exists = output_path.is_file()
        report_bytes = output_path.stat().st_size if report_exists else 0
        report_sha256 = None
        report_valid_json = False
        report_top_level_type = None
        report_top_level_keys: list[str] = []
        report_error = None
        if report_exists:
            digest = hashlib.sha256()
            with output_path.open("rb") as report_file:
                for chunk in iter(lambda: report_file.read(65536), b""):
                    digest.update(chunk)
            report_sha256 = digest.hexdigest()
            if report_bytes <= MAX_REPORT_INSPECTION_BYTES:
                try:
                    parsed = json.loads(output_path.read_text(encoding="utf-8"))
                    report_valid_json = True
                    report_top_level_type = type(parsed).__name__
                    if isinstance(parsed, dict):
                        report_top_level_keys = sorted(str(key) for key in parsed)[:100]
                except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                    report_error = f"{type(exc).__name__}: {exc}"
            else:
                report_error = "report exceeds Lowkey's bounded JSON inspection limit; hash and size retained"

        if resource_limit_exceeded:
            status = "resource_limit"
            summary = f"MIESC exceeded the {max_memory_mb} MiB process-group memory budget; partial reports are incomplete evidence."
        elif timed_out:
            status = "timeout"
            summary = f"MIESC exceeded the {timeout_seconds}s time budget; any partial report is retained as incomplete evidence."
        elif return_code != 0:
            status = "error"
            summary = f"MIESC exited with code {return_code}; this is an execution status, not a vulnerability verdict."
        elif not report_exists or not report_valid_json:
            status = "inconclusive"
            summary = "MIESC exited successfully, but Lowkey could not validate the requested JSON report artifact."
        else:
            status = "completed"
            summary = "MIESC completed and produced a parseable report artifact; findings still require independent review."

        return {
            "provider": self.name,
            "status": status,
            "summary": summary,
            "plan": plan,
            "exit_code": return_code,
            "timed_out": timed_out,
            "raw_stdout": stdout,
            "raw_stderr": stderr,
            "raw_evidence": {
                "execution_started": True,
                "argv": plan["argv"],
                "cwd": str(root),
                "timeout_seconds": timeout_seconds,
                "max_memory_mb": max_memory_mb,
                "peak_process_group_rss_bytes": peak_process_group_rss_bytes,
                "resource_limit_exceeded": resource_limit_exceeded,
                "report_path": str(output_path),
                "report_exists": report_exists,
                "report_bytes": report_bytes,
                "report_sha256": report_sha256,
                "report_valid_json": report_valid_json,
                "report_top_level_type": report_top_level_type,
                "report_top_level_keys": report_top_level_keys,
                "report_inspection_note": report_error,
                "parent_provider": "miesc",
                "child_tool_execution": "delegated_to_miesc_native_report",
                "potential_duplicate_execution": True,
                "overlap_acknowledged": True,
                "automatic_remediation": False,
            },
        }


def _help() -> None:
    print("""Optional composite audit provider (separate from native verification engines)

Usage:
  lk verification composite status [--json]
  lk verification composite plan --mode scan|quick|full --target <file-or-scan-dir> [--workspace <dir>] [--json]
  lk verification composite run --mode scan|quick|full --target <file-or-scan-dir>
      --acknowledge-overlap [--confirm-full] [--workspace <dir>] [--timeout <seconds>] [--json]

Safety:
  - MIESC is optional and is never installed by Lowkey.
  - A run requires --acknowledge-overlap because MIESC may repeat native tool work.
  - Full mode additionally requires --confirm-full; it is the heaviest workload.
  - Only scan/audit commands are exposed. MIESC fix/remediate are never invoked.
  - Reports are written under .audit/composite/ and hashed as evidence.
  - Process-group memory is bounded (scan 1024 MiB, quick 2048 MiB, full 3072 MiB by default).
""")


def run_cli(args: list[str], *, project_root: str | Path = ".") -> int:
    if not args or any(str(item).lower() in {"-h", "--help", "help"} for item in args):
        _help()
        return 0 if args else 2
    parser = argparse.ArgumentParser(prog="lk verification composite", add_help=False)
    sub = parser.add_subparsers(dest="action", required=True)
    status = sub.add_parser("status", add_help=False)
    status.add_argument("--json", action="store_true")
    for action in ("plan", "run"):
        item = sub.add_parser(action, add_help=False)
        item.add_argument("--mode", required=True, choices=MIESC_MODES)
        item.add_argument("--target", required=True)
        item.add_argument("--workspace", default=str(project_root))
        item.add_argument("--json", action="store_true")
        if action == "run":
            item.add_argument("--acknowledge-overlap", action="store_true")
            item.add_argument("--confirm-full", action="store_true")
            item.add_argument("--timeout", type=int, default=300)
            item.add_argument("--max-memory", type=int, default=None)

    try:
        options = parser.parse_args(args)
        adapter = MiescCompositeAdapter()
        if options.action == "status":
            result = adapter.inventory()
        elif options.action == "plan":
            result = adapter.plan(options.workspace, mode=options.mode, target=options.target)
        else:
            result = adapter.run(
                options.workspace,
                mode=options.mode,
                target=options.target,
                timeout_seconds=options.timeout,
                acknowledge_overlap=options.acknowledge_overlap,
                confirm_full=options.confirm_full,
                max_memory_mb=options.max_memory,
            )
    except SystemExit as exc:
        return int(exc.code or 0)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if getattr(options, "json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("MIESC COMPOSITE AUDIT")
        print("=" * 72)
        print(f"Status   : {result.get('status', 'available' if result.get('available') else 'not installed')}")
        if result.get("category"):
            print(f"Category : {result['category']}")
        if result.get("mode"):
            print(f"Mode     : {result['mode']}")
        if result.get("target"):
            print(f"Target   : {result['target']}")
        if result.get("summary"):
            print(f"Summary  : {result['summary']}")
        if result.get("license"):
            print(f"License  : {result['license']}")
        if result.get("overlap_warning"):
            print(f"Warning  : {result['overlap_warning']}")
        if result.get("argv"):
            print(f"Command  : {' '.join(result['argv'])}")
        elif result.get("plan", {}).get("argv"):
            print(f"Command  : {' '.join(result['plan']['argv'])}")
        if result.get("plan", {}).get("report_path"):
            print(f"Report   : {result['plan']['report_path']}")
    if options.action in {"status", "plan"}:
        return 0
    return 0 if result.get("status") == "completed" else 1


__all__ = ["MIESC_MODES", "MiescCompositeAdapter", "run_cli"]
