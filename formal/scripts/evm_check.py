"""Optional independent exercise of the proved bounds on a local, ephemeral Prague EVM."""

import json
import socket
import subprocess
import time
from pathlib import Path

from support import PROJECT

PACKAGES = PROJECT / ".lake" / "packages"
FIXED = PACKAGES / "lean-sphincs-equivm" / "LeanSphincs"
GEAS = PACKAGES / "leansphincs" / "evm" / "bytecode" / "leansphincs.hex"

# Probe calldata = gas word, target word, then the bytes to forward.
# Return elapsed gas, success word and raw returndata. Subtract the same
# probe around STOP to isolate gas spent inside the callee.
PROBE = bytes.fromhex(
    "604036038060405f37"  # copy payload to memory before taking GAS
    "6020353b50"  # warm target with EXTCODESIZE
    "5a5f5f835f6020355f35fa"  # GAS, STATICCALL with specified gas
    "5a82035f52602052"  # record gas delta and success
    "3d5f60403e60403d015ff3"  # append returndata, RETURN
)


def word(n):
    return n.to_bytes(32, "big")


def dynamic(b):
    return word(len(b)) + b + bytes(-len(b) % 32)


def known_answers():
    # Extract the two 20-byte key components, 32+8 message and 6772-byte
    # signature from well-formed examples for the old fixed ABI.
    for line in (FIXED / "vectors/cases.txt").read_text().splitlines():
        if not line.strip():
            continue
        name, verdict, value, _, *body = line.split()
        if verdict not in ("true", "false") or value != "0":
            continue
        fixed = bytes.fromhex(body[0].removeprefix("0x"))
        if len(fixed) != 6980 or fixed[132:196] != word(160) + word(6772):
            continue
        if any(fixed[24:36] + fixed[56:68] + fixed[108:132] + fixed[6968:]):
            continue
        data = (
            bytes.fromhex("de8f50a1")
            + word(96)
            + word(192)
            + word(288)
            + dynamic(fixed[4:24] + fixed[36:56])
            + dynamic(fixed[68:108])
            + dynamic(fixed[196:6968])
        )
        assert len(data) == 7108
        yield name, fixed, data, (1, word(int(verdict == "true")))


def malformed(data):
    yield "empty", b""
    yield "wrong_selector", bytes(4) + data[4:]
    yield "extra", data + b"\0"
    yield "swapped_offsets", data[:4] + word(192) + word(96) + data[68:]
    for n in [3, 4, 99, 132, 228, 324, *range(7096, 7108)]:
        yield f"truncated_{n}", data[:n]
    for pos in (4, 36, 68, 100, 196, 292):
        w = int.from_bytes(data[pos : pos + 32], "big")
        for value in (0, w - 1, w + 1, 2**256 - 1):
            yield f"word_{pos}_{value}", data[:pos] + word(value) + data[pos + 32 :]
    for i in [*range(172, 196), *range(268, 292), *range(7096, 7108)]:
        yield f"padding_{i}", data[:i] + b"\x01" + data[i + 1 :]


def rpc(path, method, params, *, revert=False):
    request = dict(jsonrpc="2.0", id=1, method=method, params=params)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(str(path))
        client.sendall(json.dumps(request).encode() + b"\n")
        buf = bytearray()
        while chunk := client.recv(65536):
            buf.extend(chunk)
            try:
                reply = json.loads(buf)
                break
            except json.JSONDecodeError:
                continue
        else:
            raise RuntimeError("Anvil disconnected")
    if revert:
        assert reply["error"]["data"] == "0x" and "revert" in reply["error"]["message"], reply
    elif "error" in reply:
        raise RuntimeError(reply["error"])
    else:
        return reply["result"]


def exercise(path, account, tmp, artifacts):
    def addr(n):
        return "0x" + n.to_bytes(20, "big").hex()

    probe, target = 0x9001, 0x9002
    rpc(path, "anvil_setCode", [addr(probe), "0x" + PROBE.hex()])

    def install(code):
        rpc(path, "anvil_setCode", [addr(target), "0x" + code.hex()])

    def call(gas, data):
        payload = word(gas) + word(target) + data
        args = {"to": addr(probe), "gas": hex(3_000_000), "data": "0x" + payload.hex()}
        raw = bytes.fromhex(rpc(path, "eth_call", [args, "latest"])[2:])
        assert len(raw) >= 64
        used = int.from_bytes(raw[:32], "big") - overhead
        return used, (int.from_bytes(raw[32:64], "big"), raw[64:])

    def with_value(data):
        args = {"from": account, "to": addr(target), "value": "0x1", "data": "0x" + data.hex()}
        rpc(path, "eth_call", [args, "latest"], revert=True)

    overhead = 0
    install(b"\x00")
    overhead, _ = call(100000, b"")
    cases = []
    source = (FIXED / "runtime.hex").read_text()
    install(
        bytes.fromhex("".join(s for s in source.splitlines() if not s.startswith("#")).removeprefix("0x"))
    )
    for name, raw, data, result in known_answers():
        assert call(500000, raw)[1] == result, ("Solidity", name)
        cases.append((name, data, result))
    assert len(cases) == 60
    good = cases[0][1]
    cases.extend((name, data, (0, b"")) for name, data in malformed(good))

    def check_runtime(label, limit):
        with_value(good)
        peak = 0
        for name, data, expected in cases:
            used, result = call(limit, data)
            assert result == expected, (label, name, used, result)
            if not result[0]:
                assert used < limit, (label, name, "out of gas instead of revert")
            if used > peak:
                peak, longest = used, data
        print(f"{label}: {len(cases)} calls agree, peak {peak} gas")
        if label != "Geas":
            assert peak == limit
            assert call(limit - 1, longest) == (limit - 1, (0, b""))

    install(bytes.fromhex(GEAS.read_text().strip().removeprefix("0x")))
    check_runtime("Geas", 150000)
    for name, (creation, runtime) in artifacts.items():
        init, bound = map(int, (tmp / f"{name}.bounds").read_text().split())
        install(creation)
        assert call(init, b"") == (init, (1, runtime))
        assert call(init - 1, b"") == (init - 1, (0, b""))
        with_value(b"")
        install(creation + b"tail")
        assert call(init, b"") == (init, (1, runtime))
        install(runtime)
        check_runtime(name, bound)


def run(tmp: Path, artifacts):
    path = tmp / "node.ipc"
    node = subprocess.Popen(
        [
            "anvil",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--hardfork",
            "prague",
            "--quiet",
            "--ipc",
            str(path),
        ]
    )
    try:
        for _ in range(100):
            if node.poll() is not None:
                raise RuntimeError("Anvil exited during startup")
            if path.exists():
                accounts = rpc(path, "eth_accounts", [])
                exercise(path, accounts[0], tmp, artifacts)
                return
            time.sleep(0.05)
        raise RuntimeError("Anvil did not start")
    finally:
        node.terminate()
        node.wait(timeout=15)
