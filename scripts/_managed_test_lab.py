"""Own a disposable Lowkey Anvil network for executable integration fixtures.

This helper deliberately never adopts an externally started Anvil process.
Every network is created, identity-checked and stopped by Lowkey in the
fixture's own temporary Foundry project root.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
import re
import subprocess
from pathlib import Path
from typing import Iterator


@dataclass(frozen=True)
class ManagedTestLab:
    name: str
    session_id: str
    rpc_url: str
    accounts: tuple[str, ...]
    env: dict[str, str]

    @property
    def deployer(self) -> str:
        return self.accounts[0]

    @property
    def attacker(self) -> str:
        if len(self.accounts) < 2:
            raise RuntimeError("Managed Anvil session exposed fewer than two accounts.")
        return self.accounts[1]


def _run(argv: list[str], root: Path, env: dict[str, str], timeout: int = 45) -> str:
    result = subprocess.run(
        argv, cwd=root, env=env, text=True, capture_output=True,
        timeout=timeout, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Managed test-lab command failed ({result.returncode}): {argv!r}\n"
            f"stdout:\n{result.stdout[-8000:]}\nstderr:\n{result.stderr[-8000:]}"
        )
    return result.stdout


@contextmanager
def managed_test_lab(
    lk: str,
    cast: str,
    root: Path,
    base_env: dict[str, str],
    name: str,
) -> Iterator[ManagedTestLab]:
    """Create, verify, expose and stop one Lowkey-owned local test network."""
    if not (root / "foundry.toml").is_file():
        raise RuntimeError(f"Managed test network requires a Foundry project: {root}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name):
        raise ValueError(f"Invalid managed test network name: {name!r}")

    env = dict(base_env)
    # Never inherit a caller-selected RPC into the managed network bootstrap.
    env.pop("LOWKEY_RPC_URL", None)
    env.pop("FOUNDRY_ETH_RPC_URL", None)

    created = False
    try:
        output = _run([lk, "lab", "network", "create", "--name", name], root, env)
        rpc_match = re.search(r"^RPC\s*:\s*(http://127\.0\.0\.1:\d+)\s*$", output, re.MULTILINE)
        id_match = re.search(r"^Session ID\s*:\s*([0-9a-fA-F-]{36})\s*$", output, re.MULTILINE)
        if not rpc_match or not id_match:
            raise RuntimeError(f"Lowkey network create returned no parseable RPC/session identity:\n{output}")
        rpc_url = rpc_match.group(1)
        session_id = id_match.group(1)
        created = True

        status = _run([lk, "lab", "network", "status", name], root, env)
        required = ("Process owned : yes", "RPC healthy   : yes", "Genesis match : yes")
        if any(marker not in status for marker in required):
            raise RuntimeError(
                "Lowkey-managed fixture network failed process/RPC/genesis identity verification.\n"
                + status
            )
        if f"RPC           : {rpc_url}" not in status:
            raise RuntimeError("Managed network status RPC does not match the create response.")

        chain = _run([cast, "chain-id", "--rpc-url", rpc_url], root, env).strip()
        if chain not in {"31337", "0x7a69"}:
            raise RuntimeError(f"Fixture network chain ID is {chain!r}, expected 31337.")
        accounts_raw = _run([cast, "rpc", "eth_accounts", "--rpc-url", rpc_url], root, env)
        accounts = json.loads(accounts_raw)
        if not isinstance(accounts, list) or len(accounts) < 2:
            raise RuntimeError("Managed Anvil returned fewer than two usable fixture accounts.")
        if any(not re.fullmatch(r"0x[0-9a-fA-F]{40}", str(item)) for item in accounts):
            raise RuntimeError("Managed Anvil returned a malformed account address.")

        scoped_env = dict(env)
        scoped_env["LOWKEY_RPC_URL"] = rpc_url
        scoped_env["FOUNDRY_ETH_RPC_URL"] = rpc_url
        scoped_env["ETH_FROM"] = str(accounts[0]).lower()
        yield ManagedTestLab(
            name=name,
            session_id=session_id,
            rpc_url=rpc_url,
            accounts=tuple(str(item).lower() for item in accounts),
            env=scoped_env,
        )
    finally:
        if created:
            stopped = subprocess.run(
                [lk, "lab", "network", "stop", name],
                cwd=root, env=env, text=True, capture_output=True,
                timeout=45, check=False,
            )
            if stopped.returncode != 0:
                raise RuntimeError(
                    f"Could not stop the exact disposable Lowkey session {name!r}: "
                    f"exit={stopped.returncode}\n{stopped.stdout[-4000:]}\n{stopped.stderr[-4000:]}"
                )
            if session_id not in stopped.stdout:
                raise RuntimeError(
                    "Lowkey stopped a session without reporting the created session ID; "
                    "refusing to count cleanup as verified."
                )
