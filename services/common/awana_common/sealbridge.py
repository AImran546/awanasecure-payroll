"""Python client for the Microsoft SEAL worker in services/sealbridge.

The worker is a long-lived Node process speaking line-delimited JSON on stdio.
Capability flags are passed at spawn time and cannot be changed afterwards, so
a bridge created by the HE processing engine is structurally unable to accept
secret key material even if a caller asks it to.
"""

from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

from awana_common.errors import AwanaError


class SealBridgeError(AwanaError):
    status_code = 502
    code = "seal_bridge_error"


class SealBridgeTimeout(SealBridgeError):
    code = "seal_bridge_timeout"


def default_worker_path() -> Path:
    configured = os.environ.get("SEALBRIDGE_WORKER")
    if configured:
        return Path(configured)
    # services/common/awana_common/sealbridge.py -> services/sealbridge/src/worker.mjs
    return (
        Path(__file__).resolve().parents[2] / "sealbridge" / "src" / "worker.mjs"
    )


def _node_executable() -> str:
    configured = os.environ.get("NODE_BINARY")
    if configured:
        return configured
    found = shutil.which("node")
    if not found:
        raise SealBridgeError(
            "Node.js was not found on PATH; the Microsoft SEAL worker cannot start."
        )
    return found


#: Cached across bridges: the probe costs a process spawn and the answer cannot
#: change while this interpreter is alive.
_WASM_FLAGS: list[str] | None = None


def _node_wasm_flags(node: str) -> list[str]:
    """Flags this Node build needs to load the SEAL WebAssembly module.

    node-seal 7 is compiled against the finalised WebAssembly exception-handling
    proposal. Node 22 gates that behind --experimental-wasm-exnref; Node 24 has
    it on by default and Node 20 does not implement it at all, where passing the
    flag is a fatal "bad option" rather than a no-op.

    Rather than pin a Node version and hope every deployment agrees, ask the
    runtime in front of us what it accepts.
    """
    global _WASM_FLAGS
    if _WASM_FLAGS is not None:
        return _WASM_FLAGS

    candidate = ["--experimental-wasm-exnref"]
    try:
        probe = subprocess.run(  # noqa: S603 - fixed argv
            [node, *candidate, "-e", "0"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        _WASM_FLAGS = candidate if probe.returncode == 0 else []
    except (OSError, subprocess.SubprocessError):
        _WASM_FLAGS = []
    return _WASM_FLAGS


class SealBridge:
    """Thread-safe request/response channel to one SEAL worker process."""

    def __init__(
        self,
        *,
        allow_secret_key: bool = False,
        allow_keygen: bool = False,
        worker_path: Path | None = None,
        timeout_seconds: float = 180.0,
        max_output_bytes: int = 256 * 1024 * 1024,
    ) -> None:
        self.allow_secret_key = allow_secret_key
        self.allow_keygen = allow_keygen
        self.worker_path = worker_path or default_worker_path()
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self._process: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()
        self._counter = 0
        self._stderr_tail: queue.Queue[str] = queue.Queue(maxsize=200)

    # -- lifecycle ---------------------------------------------------------

    def _spawn(self) -> subprocess.Popen[str]:
        if not self.worker_path.exists():
            raise SealBridgeError(
                f"SEAL worker not found at {self.worker_path}. "
                "Run `npm install` inside services/sealbridge."
            )
        node = _node_executable()
        argv = [node, *_node_wasm_flags(node), str(self.worker_path)]
        if self.allow_secret_key:
            argv.append("--allow-secret-key")
        if self.allow_keygen:
            argv.append("--allow-keygen")

        process = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            cwd=str(self.worker_path.parent.parent),
        )
        threading.Thread(
            target=self._drain_stderr, args=(process,), daemon=True
        ).start()
        return process

    def _drain_stderr(self, process: subprocess.Popen[str]) -> None:
        assert process.stderr is not None
        for line in process.stderr:
            try:
                self._stderr_tail.put_nowait(line.rstrip())
            except queue.Full:
                try:
                    self._stderr_tail.get_nowait()
                    self._stderr_tail.put_nowait(line.rstrip())
                except queue.Empty:  # pragma: no cover - race on shutdown
                    pass

    def _stderr_snapshot(self) -> str:
        lines: list[str] = []
        while True:
            try:
                lines.append(self._stderr_tail.get_nowait())
            except queue.Empty:
                break
        return " | ".join(lines[-10:])

    def ensure_started(self) -> None:
        with self._lock:
            if self._process is None or self._process.poll() is not None:
                self._process = self._spawn()

    def close(self) -> None:
        with self._lock:
            process = self._process
            self._process = None
        if process is None:
            return
        try:
            if process.stdin and not process.stdin.closed:
                process.stdin.close()
            process.wait(timeout=10)
        except Exception:  # noqa: BLE001 - best effort shutdown
            process.kill()

    # -- protocol ----------------------------------------------------------

    def call(self, op: str, args: dict[str, Any] | None = None) -> Any:
        self.ensure_started()
        with self._lock:
            process = self._process
            if process is None or process.poll() is not None:
                raise SealBridgeError("The Microsoft SEAL worker is not running.")
            self._counter += 1
            request_id = str(self._counter)
            payload = json.dumps({"id": request_id, "op": op, "args": args or {}})

            assert process.stdin is not None and process.stdout is not None
            try:
                process.stdin.write(payload + "\n")
                process.stdin.flush()
            except (BrokenPipeError, ValueError) as exc:
                raise SealBridgeError(
                    f"The Microsoft SEAL worker closed unexpectedly. {self._stderr_snapshot()}"
                ) from exc

            result: dict[str, Any] = {}
            error: Exception | None = None

            def read_line() -> None:
                nonlocal result, error
                try:
                    line = process.stdout.readline()  # type: ignore[union-attr]
                    if not line:
                        error = SealBridgeError(
                            "The Microsoft SEAL worker produced no response. "
                            f"{self._stderr_snapshot()}"
                        )
                        return
                    result = json.loads(line)
                except Exception as exc:  # noqa: BLE001 - reported to caller
                    error = exc

            reader = threading.Thread(target=read_line, daemon=True)
            reader.start()
            reader.join(self.timeout_seconds)
            if reader.is_alive():
                process.kill()
                self._process = None
                raise SealBridgeTimeout(
                    f"The Microsoft SEAL worker did not answer '{op}' within "
                    f"{self.timeout_seconds:.0f}s."
                )
            if error is not None:
                raise SealBridgeError(str(error)) from error

        if result.get("id") != request_id:
            raise SealBridgeError("Out-of-order response from the SEAL worker.")
        if not result.get("ok"):
            detail = result.get("error") or {}
            raise SealBridgeError(
                detail.get("message", "SEAL operation failed."),
                code=detail.get("code", "seal_error"),
            )
        return result.get("result")

    # -- operations --------------------------------------------------------

    def ping(self) -> dict[str, Any]:
        return self.call("ping")

    def keygen(self) -> dict[str, Any]:
        if not self.allow_keygen:
            raise SealBridgeError("This bridge is not permitted to generate keys.")
        return self.call("keygen")

    def load(self, **material: Any) -> dict[str, Any]:
        if material.get("secretKeyB64") and not self.allow_secret_key:
            raise SealBridgeError(
                "This bridge is not permitted to hold CKKS secret key material."
            )
        return self.call("load", material)

    def descriptor(self) -> dict[str, Any]:
        return self.call("descriptor")

    def encrypt_components(self, components: dict[str, float]) -> dict[str, Any]:
        return self.call("encryptComponents", {"components": components})

    def evaluate_net_pay(self, ciphertext_b64: str) -> dict[str, Any]:
        return self.call("evaluateNetPay", {"ciphertextB64": ciphertext_b64})

    def evaluate_batch(self, lines: list[dict[str, Any]]) -> dict[str, Any]:
        return self.call("evaluateBatch", {"lines": lines})

    def add_ciphertexts(self, ciphertexts_b64: list[str]) -> dict[str, Any]:
        return self.call("addCiphertexts", {"ciphertextsB64": ciphertexts_b64})

    def decrypt_slots(self, ciphertext_b64: str, count: int = 16) -> dict[str, Any]:
        return self.call(
            "decryptSlots", {"ciphertextB64": ciphertext_b64, "count": count}
        )

    def decrypt_components(self, ciphertext_b64: str) -> dict[str, Any]:
        return self.call("decryptComponents", {"ciphertextB64": ciphertext_b64})
