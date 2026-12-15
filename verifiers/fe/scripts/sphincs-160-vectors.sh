#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Extract the embedded Solidity and Lean fixtures from ethereum/lean-sphincs@b8baf1b
# and generate the EIP-8141 32-byte-message fixtures to stdout.
set -euo pipefail
sphincs_repo=${1:?pass the ethereum/lean-sphincs Git repository path}
sphincs_rev=b8baf1bfaf5037632236cad4cb3479dfc36985fb

python3 - "$sphincs_repo" "$sphincs_rev" <<'PY'
import hashlib, re, subprocess, sys, tempfile, os

repo, rev = sys.argv[1], sys.argv[2]

def git_show(path):
    return subprocess.check_output(["git", "-C", repo, "show", f"{rev}:{path}"], text=True)

with tempfile.TemporaryDirectory() as td:
    sphincs_py = os.path.join(td, "sphincs.py")
    with open(sphincs_py, "w") as f:
        f.write(git_show("evm/sphincs.py"))
    sys.path.insert(0, td)
    import sphincs

try:
    from Crypto.Hash import keccak
    def k256(b):
        return keccak.new(digest_bits=256, data=b).digest()
    sphincs.keccak256 = k256
except ImportError:
    k256 = sphincs.keccak256
sphincs.shake256 = lambda data, length: hashlib.shake_256(data).digest(length)

N, K, A, V, W, T, LAYERS = sphincs.N, sphincs.K, sphincs.A, sphincs.V, sphincs.W, sphincs.T, sphincs.LAYERS
assert (N, K, A, V, W, T, LAYERS, sphincs.MSG_LEN, sphincs.SIG) == (20, 17, 10, 40, 16, 375, (5, 5, 20), 40, 6772)

vectors = []

sol = git_show("evm/test/LeanSphincs.t.sol")
for m in re.finditer(r'function test_(python_\w+)\(\)[^\{]*\{(.*?)\n    \}', sol, re.S):
    name, body = m.group(1), m.group(2)
    accepted = 'check("python_' in body
    words = re.findall(r'0x([0-9a-f]{64})', body)
    assert len(words) >= 4
    sig_m = re.search(r'hex"([0-9a-f]+)"', body)
    assert sig_m
    pk = bytes.fromhex(words[0][:40] + words[1][:40])
    msg = bytes.fromhex(words[2] + words[3][:16])
    sig = bytes.fromhex(sig_m.group(1))
    assert len(pk) == 40 and len(msg) == 40 and len(sig) == 6772
    vectors.append((name, pk, msg, sig, accepted))
assert len(vectors) == 37

lean_txt = git_show("formal/Tests/Spec.lean")
def extract_lean_hex(field):
    m = re.search(rf'^def {field} : Bytes := hex (?:"([0-9a-f]+)"|\((.*?)\))', lean_txt, re.M | re.S)
    assert m
    if m.group(1):
        return bytes.fromhex(m.group(1))
    return bytes.fromhex("".join(re.findall(r'"([0-9a-f]+)"', m.group(2))))

lean_msg = bytes(0xa0 + i for i in range(40))
lean_pk = extract_lean_hex("publicKey")
lean_sig = extract_lean_hex("signature")
lean_hpk = extract_lean_hex("highPublicKey")
lean_hsig = extract_lean_hex("highSignature")
lean_sum376 = extract_lean_hex("sum376Wots")
lean_rpk = extract_lean_hex("rootBitPublicKey")
lean_rsig = extract_lean_hex("rootBitSignature")
layer1 = N + K * (A + 1) * N + (4 + V * N + 5 * N)
lean_sum376_sig = lean_hsig[:layer1] + lean_sum376 + lean_hsig[layer1 + 4 + V * N:]
vectors.extend([
    ("lean_standard", lean_pk, lean_msg, lean_sig, True),
    ("lean_high_index", lean_hpk, lean_msg, lean_hsig, True),
    ("lean_sum_376", lean_hpk, lean_msg, lean_sum376_sig, False),
    ("lean_root_bit", lean_rpk, lean_msg, lean_rsig, False),
])

# EIP-8141 32-byte-message vectors (right-padded with 8 zero bytes to 40 bytes).
pk_e, sk_e = sphincs.keygen(bytes([0x81]) * 32, sphincs.STANDARD)
S_e, P_e, prf_e, root_e, b_e, kept_e, surr_e = sk_e
msg32_a = bytes([0x01]) * 32
msg40_a = msg32_a + bytes(8)
msg40_nzpad = msg32_a + bytes(7) + bytes([1])
msg40_zbefore = bytes(8) + msg32_a
sig_valid = sphincs.sign(sk_e, msg40_a)
sig_nzpad = sphincs.sign(sk_e, msg40_nzpad)
sig_zbefore = sphincs.sign(sk_e, msg40_zbefore)
assert sphincs.verify(pk_e, msg40_nzpad, sig_nzpad), "nonzero_padding must verify under its signed message"
assert sphincs.verify(pk_e, msg40_zbefore, sig_zbefore), "zeros_before_msg must verify under its signed message"

msg32_b = k256(b"eip8141:sphincs160:msg1")
msg40_b = msg32_b + bytes(8)
sig_b = sphincs.sign(sk_e, msg40_b)
index_b, indices_b = sphincs.digest(sig_b[:N], P_e, root_e, msg40_b)
at = N + K * (A + 1) * N
M = sphincs.fors_pk_from_sig(P_e, *sphincs.position(index_b, 0), indices_b, sig_b[N:at])

def resign_layer(sig, layer, at_off, M_in, total, c_start):
    tree, leaf = sphincs.position(index_b, layer)
    starts = sphincs.wots_secrets(P_e, S_e, layer, tree, leaf)
    c = c_start
    while sum(x := sphincs.digits(P_e, layer, tree, leaf, M_in, sphincs.be32(c))) != total:
        c += 1
    wots = sphincs.be32(c) + b"".join(sphincs.chain(P_e, layer, tree, leaf, i, starts[i], 0, x[i]) for i in range(V))
    return sig[:at_off] + wots + sig[at_off + len(wots):]

sig_second_counter = resign_layer(sig_b, 0, at, M, T, int.from_bytes(sig_b[at:at+4], "big") + 1)
sig_spread_counter = resign_layer(sig_b, 0, at, M, T, 0xfedcba98)
assert len(set(sig_spread_counter[at:at+4])) == 4 and 0 not in sig_spread_counter[at:at+4]
sig_sum_above_l0 = resign_layer(sig_b, 0, at, M, T + 1, 0)
at_cur, M_cur = at, M
for layer in range(2):
    tree, leaf = sphincs.position(index_b, layer)
    M_cur = sphincs.wots_pk_from_sig(P_e, layer, tree, leaf, M_cur, sig_b[at_cur:at_cur + 4 + V * N])
    at_cur += 4 + V * N
    M_cur = sphincs.climb(M_cur, leaf, sphincs.chunks(sig_b[at_cur:at_cur + LAYERS[layer] * N], N), sphincs.tree_node(P_e, layer, tree))
    at_cur += LAYERS[layer] * N
sig_sum_below_l2 = resign_layer(sig_b, 2, at_cur, M_cur, T - 1, 0)
other_root = (int.from_bytes(root_e, "big") ^ (1 << 159)).to_bytes(N, "big")
sig_root_bit159 = sphincs.sign((S_e, P_e, prf_e, other_root, b_e, kept_e, surr_e), msg40_b)

S_top = bytes([0x82]) * 32
o_top = sphincs.shake256(sphincs.TAG + bytes(N - 12) + bytes([sphincs.AUTOMATED]) + sphincs.adrs(0, 0, sphincs.KEYS) + S_top, N + 32)
P_top, prf_top = o_top[:N], o_top[N:]
surr_top = sphincs.secrets(P_top, S_top, LAYERS[2], sphincs.adrs(2, 0, sphincs.SURROGATE))
target = 0xfffff
msg32_top = k256(b"eip8141:sphincs160:top_fffff")
msg40_top = msg32_top + bytes(8)
root_top = sphincs.climb(sphincs.wots_pk(P_top, S_top, 2, 0, target), target, surr_top, sphincs.tree_node(P_top, 2, 0))
pk_top = P_top + root_top
suffix = P_top + root_top + sphincs.FRAME + msg40_top
R0 = int.from_bytes(k256(prf_top + P_top + sphincs.FRAME + msg40_top)[:N], "big")
mod, mask = 2**(8 * N), (1 << LAYERS[2]) - 1
md, tb = (K * A + 7) // 8, (sum(LAYERS[1:]) + 7) // 8
i = 0
while True:
    R = ((R0 + i) % mod).to_bytes(N, "big")
    if ((int.from_bytes(k256(R + suffix)[md:md + tb], "big") >> LAYERS[1]) & mask) == target:
        break
    i += 1
idx_t, idxs_t = sphincs.digest(R, P_top, root_top, msg40_top)
assert sphincs.position(idx_t, 2) == (0, target)
M_t, fors_t = sphincs.fors_sign(P_top, S_top, *sphincs.position(idx_t, 0), idxs_t)
sig_top = R + fors_t
for layer in range(3):
    tree, leaf = sphincs.position(idx_t, layer)
    sig_top += sphincs.wots_sign(P_top, S_top, layer, tree, leaf, M_t)
    if layer < 2:
        levels = sphincs.merkle([sphincs.wots_pk(P_top, S_top, layer, tree, j) for j in range(2**LAYERS[layer])],
                                sphincs.tree_node(P_top, layer, tree))
        path, M_t = [levels[z][(leaf >> z) ^ 1] for z in range(LAYERS[layer])], levels[-1][0]
    else:
        path = surr_top
    sig_top += b"".join(path)

vectors.extend([
    ("eip8141_valid", pk_e, msg40_a, sig_valid, True),
    ("eip8141_counter", pk_e, msg40_b, sig_spread_counter, True),
    ("eip8141_second_counter", pk_e, msg40_b, sig_second_counter, True),
    ("eip8141_top_leaf_fffff", pk_top, msg40_top, sig_top, True),
    ("eip8141_nonzero_padding", pk_e, msg40_a, sig_nzpad, False),
    ("eip8141_zeros_before_msg", pk_e, msg40_a, sig_zbefore, False),
    ("eip8141_sum_above_layer0", pk_e, msg40_b, sig_sum_above_l0, False),
    ("eip8141_sum_below_layer2", pk_e, msg40_b, sig_sum_below_l2, False),
    ("eip8141_root_bit159", P_e + other_root, msg40_b, sig_root_bit159, False),
])

assert len(vectors) == 50
print("// SPDX-License-Identifier: MIT OR Apache-2.0")
print("// Generated by scripts/sphincs-160-vectors.sh from ethereum/lean-sphincs@b8baf1b")
print("// (37 Python vectors, 4 Lean vectors, and 9 EIP-8141 32-byte-message vectors).")
print("use core::abi::Bytes")
print("use std::text::decode_hex\n")
for name, pk, msg, sig, exp in vectors:
    assert len(pk) == 40 and len(msg) == 40 and len(sig) == 6772, name
    assert sphincs.verify(pk, msg, sig) == exp, name
    print(f"fn {name}() -> (Bytes, Bytes, Bytes, bool) {{")
    print(f'    (decode_hex("{pk.hex()}").unwrap(), decode_hex("{msg.hex()}").unwrap(),')
    print(f'     decode_hex("{sig.hex()}").unwrap(), {"true" if exp else "false"})\n}}\n')
print(f"pub const SPHINCS_160_CASES: usize = {len(vectors)}\n")
print("pub fn sphincs_160_case(index: usize) -> (Bytes, Bytes, Bytes, bool) {")
print("    match index {")
for i, (name, *_) in enumerate(vectors):
    print(f"        {i} => {name}(),")
print("        _ => core::panic(),")
print("    }")
print("}")
PY
