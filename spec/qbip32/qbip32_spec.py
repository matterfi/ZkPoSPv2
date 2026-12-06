"""QBIP-32 written from the spec (gist revision 17), independent of the Rust
and C++ code. witness="spec": NW + TW at every step (the spec today).
witness="zkposp": SHA-256(NW_par || x) at non-hardened steps (the security
change). Ed25519 root also clears bit 253, as the spec vectors do."""
import hashlib, json, sys
from Crypto.Hash import KMAC256

def H768(key, data):
    return KMAC256.new(key=key, data=data, mac_len=96, custom=b"").digest()

# secp256k1 (group order, not the field prime)
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def sadd(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    l = (3*a[0]*a[0]*pow(2*a[1], -1, P) if a == b else (b[1]-a[1])*pow(b[0]-a[0], -1, P)) % P
    x = (l*l - a[0] - b[0]) % P
    return (x, (l*(a[0]-x) - a[1]) % P)
def smul(k, Q=G):
    r = None
    while k:
        if k & 1: r = sadd(r, Q)
        Q = sadd(Q, Q); k >>= 1
    return r
def sser(Pt): return bytes([2 + (Pt[1] & 1)]) + Pt[0].to_bytes(32, "big")

# Ed25519
Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, Q) % Q
def xrec(y):
    xx = (y*y - 1) * pow(D*y*y + 1, -1, Q)
    x = pow(xx, (Q + 3)//8, Q)
    if (x*x - xx) % Q: x = x * pow(2, (Q-1)//4, Q) % Q
    return Q - x if x & 1 else x
By = 4 * pow(5, -1, Q) % Q
B = (xrec(By), By)
def eadd(a, b):
    t = D*a[0]*b[0]*a[1]*b[1]
    return ((a[0]*b[1] + b[0]*a[1]) * pow(1 + t, -1, Q) % Q, (a[1]*b[1] + a[0]*b[0]) * pow(1 - t, -1, Q) % Q)
def emul(k):
    r, q = (0, 1), B
    while k:
        if k & 1: r = eadd(r, q)
        q = eadd(q, q); k >>= 1
    return r
def eser(Pt): return (Pt[1] | ((Pt[0] & 1) << 255)).to_bytes(32, "little")

class Secp:
    tag = b"QBIP-32: secp256k1"; order = "big"
    @staticmethod
    def root_ok(ns): return 0 < ns < N
    @staticmethod
    def clamp(ns): return ns
    @staticmethod
    def pub(ns): return sser(smul(ns))
    @staticmethod
    def child_scalar(ns, ts_bytes, hardened):
        ts = int.from_bytes(ts_bytes, "big")
        if not (0 < ts < N): return None
        c = (ns + ts) % N
        return c if c != 0 else None          # kx > 0 / Px != infinity

class Ed:
    tag = b"QBIP-32: ed25519"; order = "little"
    @staticmethod
    def root_ok(ns): return ns > 0
    @staticmethod
    def clamp(ns):
        ns &= ~7                      # bits 0, 1, 2 of the first byte
        ns &= ~(1 << 255)             # bit 7 of the last byte
        ns |= 1 << 254                # bit 6 of the last byte
        ns &= ~(1 << 253)             # bit 5 of the last byte (spec vectors)
        return ns
    @staticmethod
    def pub(ns): return eser(emul(ns % L))
    @staticmethod
    def child_scalar(ns, ts_bytes, hardened):
        ts = int.from_bytes(ts_bytes[:28], "little")   # first 224 bits
        if ts == 0: return None
        c = ns + 8*ts
        if hardened: return c if c > 0 else None       # kx > 0
        return c if c % L != 0 else None               # Px != identity

def enc(C, v): return v.to_bytes(32, C.order)
def dec(C, b): return int.from_bytes(b, C.order)

def root(C, seed):
    assert len(seed) >= 32
    s = seed
    while True:
        n = H768(s, C.tag)
        ns = C.clamp(dec(C, n[:32]))
        if C.root_ok(ns):
            return (ns, dec(C, n[32:64]), dec(C, n[64:96]))
        s = n                                           # replace S with N

def child(C, node, x, witness):
    ns, nw, nc = node
    hardened = x >= 1 << 31
    data = (enc(C, ns) + enc(C, nw) if hardened else C.pub(ns)) + x.to_bytes(4, "big")
    t = H768(enc(C, nc), data)
    while True:
        c = C.child_scalar(ns, t[:32], hardened)
        if c is not None and any(t[32:64]):
            break
        t = H768(enc(C, nc), t)                         # re-hash
    if hardened or witness == "spec":
        nw2 = (nw + dec(C, t[32:64])) % 2**256
    else:
        nw2 = int.from_bytes(hashlib.sha256(nw.to_bytes(32, "big") + x.to_bytes(4, "big")).digest(), "big")
    return (c, nw2, dec(C, t[64:96]))

def derive(C, seed, path, witness):
    n = root(C, seed)
    for x in path: n = child(C, n, x, witness)
    return n

if __name__ == "__main__":
    v = json.load(open(sys.argv[1]))
    bad = ok = 0
    for name, C in (("secp256k1", Secp), ("ed25519", Ed)):
        for case in v[name]:
            seed = bytes.fromhex(case["seed"])
            for node in case["nodes"]:
                ns, nw, nc = derive(C, seed, node["path"], "spec")
                got = {"scalar": enc(C, ns).hex(), "witness": enc(C, nw).hex(),
                       "chaincode": enc(C, nc).hex(), "public_key": C.pub(ns).hex()}
                for k in got:
                    if got[k] == node[k]: ok += 1
                    else:
                        bad += 1; print("MISMATCH", name, case["seed"][:8], node["path"], k)
    print(f"{ok} values match, {bad} differ")
