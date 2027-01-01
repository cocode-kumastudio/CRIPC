"""Ed25519 签名/验签兼容层：优先使用 cryptography，缺失时回退到 RFC 8032 纯 Python 实现。

纯 Python 实现仅用于无 cryptography 环境的本地测试或应急运行；生产节点使用 cryptography。
"""
import base64
import hashlib

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519 as _crypt_ed
    HAVE_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - depends on local env
    _crypt_ed = None
    serialization = None
    HAVE_CRYPTOGRAPHY = False


# ---- RFC 8032 reference math (fallback) ----
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_B = (_xrecover(4 * pow(5, _Q - 2, _Q) % _Q), 4 * pow(5, _Q - 2, _Q) % _Q)
_IDENTITY = (0, 1)


def _edwards_add(p, q):
    x1, y1 = p
    x2, y2 = q
    denom_x = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    denom_y = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    return ((x1 * y2 + x2 * y1) * denom_x % _Q, (y1 * y2 + x1 * x2) * denom_y % _Q)


def _scalarmult(p, e):
    if e == 0:
        return _IDENTITY
    q = _scalarmult(p, e // 2)
    q = _edwards_add(q, q)
    if e & 1:
        q = _edwards_add(q, p)
    return q


def _encode_point(p):
    x, y = p
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(b):
    s = int.from_bytes(b, "little")
    y = s & ((1 << 255) - 1)
    x = _xrecover(y)
    if x & 1 != (s >> 255) & 1:
        x = _Q - x
    p = (x, y)
    if not _is_on_curve(p):
        raise ValueError("point not on curve")
    return p


def _is_on_curve(p):
    x, y = p
    return (-x * x + y * y - 1 - _D * x * x * y * y) % _Q == 0


def _hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _py_pubkey_from_seed(seed32):
    h = hashlib.sha512(seed32).digest()
    a = 2 ** 254 + (int.from_bytes(h[:32], "little") & ((1 << 254) - 8))
    return _encode_point(_scalarmult(_B, a))


def _py_sign(seed32, msg):
    h = hashlib.sha512(seed32).digest()
    a = 2 ** 254 + (int.from_bytes(h[:32], "little") & ((1 << 254) - 8))
    pub = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:64] + msg)
    r_point = _encode_point(_scalarmult(_B, r))
    k = _hint(r_point + pub + msg)
    s = (r + k * a) % _L
    return r_point + s.to_bytes(32, "little")


def _py_verify(pub32, msg, sig64):
    try:
        a_point = _decode_point(pub32)
        r_point = _decode_point(sig64[:32])
    except Exception:
        return False
    s = int.from_bytes(sig64[32:], "little")
    if s >= _L:
        return False
    k = _hint(sig64[:32] + pub32 + msg)
    return _encode_point(_scalarmult(_B, s)) == _encode_point(_edwards_add(r_point, _scalarmult(a_point, k)))


def generate_private_pem():
    """生成新的 Ed25519 私钥 PEM（PKCS#8），返回 (pem_bytes, pubkey_raw_bytes)。"""
    if HAVE_CRYPTOGRAPHY:
        key = _crypt_ed.Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        return pem, pub
    import os
    seed = os.urandom(32)
    # minimal PKCS#8 DER wrapper for Ed25519 seed: RFC 8410
    prefix = bytes.fromhex("302e020100300506032b657004220420")
    pem = base64.encodebytes(prefix + seed)
    der = base64.b64encode(prefix + seed)
    pem = b"-----BEGIN PRIVATE KEY-----\n" + b"\n".join(der[i:i+64] for i in range(0, len(der), 64)) + b"\n-----END PRIVATE KEY-----\n"
    return pem, _py_pubkey_from_seed(seed)


def load_private_key(pem_bytes):
    """返回 signer 对象，具有 .sign(data)->bytes 与 .public_bytes()->bytes。"""
    if HAVE_CRYPTOGRAPHY:
        k = serialization.load_pem_private_key(pem_bytes, password=None)
        if not isinstance(k, _crypt_ed.Ed25519PrivateKey):
            raise ValueError("not an Ed25519 private key")

        class _CryptoSigner:
            def sign(self, data):
                return k.sign(data)

            def public_bytes(self):
                return k.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )

        return _CryptoSigner()

    # pure python: parse seed from PEM DER tail (last 32 bytes of DER)
    der_b64 = b"".join(line for line in pem_bytes.splitlines() if b"---" not in line)
    der = base64.b64decode(der_b64)
    seed = der[-32:]
    pub = _py_pubkey_from_seed(seed)

    class _PySigner:
        def sign(self, data):
            return _py_sign(seed, data)

        def public_bytes(self):
            return pub

    return _PySigner()


def verify_signature(pub_raw32, data, sig):
    """使用 32 字节原始公钥验签。"""
    if len(pub_raw32) != 32 or len(sig) != 64:
        return False
    if HAVE_CRYPTOGRAPHY:
        try:
            _crypt_ed.Ed25519PublicKey.from_public_bytes(pub_raw32).verify(sig, data)
            return True
        except Exception:
            return False
    return _py_verify(pub_raw32, data, sig)
