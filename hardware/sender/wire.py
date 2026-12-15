"""Fixed Ethernet / IPv6 / UDP. Private AES-256-GCM (12+100+16 bytes)."""
import ctypes as C
from hashlib import sha256
import struct
from plan import need

SPORT, DPORT = 49210, 49211
V6 = bytes.fromhex('20010db8000000000000000000000210' '20010db8000000000000000000000211')
IP = struct.pack('!IHBB', 6 << 28, 136, 17, 1) + V6
UDP6 = struct.pack('!HHH', SPORT, DPORT, 136)
PSEUDO = V6 + struct.pack('!II', 136, 17)
BODY = struct.Struct('!4sIbB90s')
WORDS = struct.Struct('!88H')


def digest(data):
    return sha256(data).hexdigest()


def header(src, dst):
    return bytes.fromhex((dst + src).replace(':', '')) + b'\x86\xdd' + IP + UDP6


def checksum(payload):
    acc = sum(WORDS.unpack(PSEUDO + UDP6 + b'\0\0' + payload))
    while acc >> 16:
        acc = (acc >> 16) + (acc & 65535)
    return (65535 ^ acc) or 65535


def make_frame(prefix, payload):
    need(len(prefix) == 60 and len(payload) == 128, 'wire size')
    return prefix + checksum(payload).to_bytes(2, 'big') + payload


class AES:
    """OpenSSL 3 EVP. One context per record, no fallback on authentication errors."""
    def __init__(self, key):
        need(len(key) == 32, 'AES-256 key')
        self.key = key
        self.lib = lib = C.CDLL('libcrypto.so.3')
        P, I = C.c_void_p, C.c_int
        def signature(name, result, *args):
            f = getattr(lib, 'EVP_' + name)
            f.restype = result
            f.argtypes = args
            return f
        self.new = signature('CIPHER_CTX_new', P)
        self.free = signature('CIPHER_CTX_free', None, P)
        self.ctrl = signature('CIPHER_CTX_ctrl', I, P, I, I, P)
        self.cipher = signature('aes_256_gcm', P)()
        need(self.cipher, 'no AES-256-GCM')
        self.init = signature('CipherInit_ex', I, P, P, P, P, P, I)
        self.update = signature('CipherUpdate', I, P, P, C.POINTER(I), P, I)
        self.final = signature('CipherFinal_ex', I, P, P, C.POINTER(I))

    def crypt(self, iv, data, aad, tag=None):
        enc = tag is None
        need(len(iv) == 12 and (enc or len(tag) == 16), 'GCM format')
        ctx = self.new()
        need(ctx, 'EVP allocation')
        try:
            n = C.c_int()
            size = C.byref(n)
            buf = C.create_string_buffer(len(data) + 32)
            need(self.init(ctx, self.cipher, None, self.key, iv, int(enc)) == 1, 'GCM init')
            if aad:
                need(self.update(ctx, None, size, aad, len(aad)) == 1, 'GCM AAD')
            need(self.update(ctx, buf, size, data, len(data)) == 1 and n.value == len(data),
                 'GCM update')
            if not enc:
                need(self.ctrl(ctx, 0x11, 16, tag) == 1, 'GCM set tag')
            need(self.final(ctx, C.byref(buf, len(data)), size) == 1 and n.value == 0,
                 'GCM authentication')
            if enc:
                out = C.create_string_buffer(16)
                need(self.ctrl(ctx, 0x10, 16, out) == 1, 'GCM get tag')
                return buf.raw[:len(data)] + out.raw
            return buf.raw[:len(data)]
        finally:
            self.free(ctx)

    def packet(self, prefix, pos, slot, source, value, iv):
        body = BODY.pack(b'HW05', pos, source, slot, value)
        return make_frame(prefix, iv + self.crypt(iv, body, prefix))

    def open(self, prefix, frame):
        need(len(frame) == 190 and frame[:60] == prefix, 'ethernet/ipv6/udp header')
        pay = frame[62:]
        need(int.from_bytes(frame[60:62], 'big') == checksum(pay), 'IPv6 UDP checksum')
        body = self.crypt(pay[:12], pay[12:-16], prefix, pay[-16:])
        magic, pos, source, slot, value = BODY.unpack(body)
        need(magic == b'HW05', 'record magic')
        return pos, slot, source, digest(value)

