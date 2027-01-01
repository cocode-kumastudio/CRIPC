"""纯 Python 标准库实现的 MaxMind DB (MMDB) 只读解析器。

零第三方依赖，供无 pip 的服务器离线读取 DB-IP ASN / City 数据库。
遵循 MaxMind-DB 规范：搜索树（24/28/32-bit）、16 字节分隔区、数据区指针与扩展类型。
"""
import ipaddress
import mmap
import struct

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"


class MMDBError(Exception):
    pass


class MMDBReader:
    def __init__(self, path):
        self._fh = open(path, "rb")
        try:
            if __import__("os").fstat(self._fh.fileno()).st_size > 0:
                self._buf = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
            else:
                self._buf = b""
        except Exception:
            self._fh.seek(0)
            self._buf = self._fh.read()
        idx = self._buf.rfind(METADATA_MARKER)
        if idx < 0:
            raise MMDBError("MMDB metadata marker not found")
        meta_pos = idx + len(METADATA_MARKER)
        meta, _ = self._decode(meta_pos)
        if not isinstance(meta, dict):
            raise MMDBError("invalid MMDB metadata")
        self.node_count = int(meta.get("node_count") or 0)
        self.record_size = int(meta.get("record_size") or 0)
        self.ip_version = int(meta.get("ip_version") or 6)
        self.binary_format_major = int(meta.get("binary_format_major_version") or 2)
        self.database_type = str(meta.get("database_type") or "")
        if self.record_size not in (24, 28, 32):
            raise MMDBError("unsupported record_size: %s" % self.record_size)
        self.node_byte_size = (self.record_size * 2) // 8
        self.tree_size = self.node_count * self.node_byte_size
        self.data_section_start = self.tree_size + 16
        self._ipv4_root = None

    def close(self):
        buf = getattr(self, "_buf", None)
        if buf is not None and isinstance(buf, mmap.mmap):
            try:
                buf.close()
            except Exception:
                pass
        fh = getattr(self, "_fh", None)
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def _read_node(self, node_num, bit):
        base = node_num * self.node_byte_size
        b = self._buf
        if self.record_size == 24:
            o = base + (bit * 3)
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if self.record_size == 28:
            if bit == 0:
                return ((b[base + 3] & 0xF0) << 20) | (b[base] << 16) | (b[base + 1] << 8) | b[base + 2]
            return ((b[base + 3] & 0x0F) << 24) | (b[base + 4] << 16) | (b[base + 5] << 8) | b[base + 6]
        o = base + (bit * 4)
        return int.from_bytes(b[o:o + 4], "big")

    def _ipv4_start(self):
        if self._ipv4_root is not None:
            return self._ipv4_root
        node = 0
        if self.ip_version == 6:
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._read_node(node, 0)
        self._ipv4_root = node
        return node

    def lookup(self, ip_str):
        ip = ipaddress.ip_address(str(ip_str).strip())
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.version == 4 and self.ip_version == 6:
            node = self._ipv4_start()
            addr_int = int(ip)
            nbits = 32
        elif ip.version == 4:
            node = 0
            addr_int = int(ip)
            nbits = 32
        else:
            node = 0
            addr_int = int(ip)
            nbits = 128

        found_offset = None
        for i in range(nbits - 1, -1, -1):
            bit = (addr_int >> i) & 1
            if node >= self.node_count:
                break
            node = self._read_node(node, bit)
            if node > self.node_count:
                found_offset = node - self.node_count - 16
                break
        if found_offset is None:
            return None
        pos = self.data_section_start + found_offset
        val, _ = self._decode(pos)
        return val

    def _read_size(self, size, pos):
        b = self._buf
        if size < 29:
            return size, pos
        if size == 29:
            return 29 + b[pos], pos + 1
        if size == 30:
            return 285 + int.from_bytes(b[pos:pos + 2], "big"), pos + 2
        if size == 31:
            return 65821 + int.from_bytes(b[pos:pos + 3], "big"), pos + 3
        raise MMDBError("invalid size field")

    def _decode(self, pos):
        b = self._buf
        if pos >= len(b):
            raise MMDBError("offset out of range")
        c = b[pos]
        pos += 1
        typ = c >> 5
        size = c & 0x1F

        if typ == 1:  # pointer
            psize = (size >> 3) & 0x03
            if psize == 0:
                val = ((c & 0x07) << 8) | b[pos]
                pos += 1
            elif psize == 1:
                val = 2048 + ((c & 0x07) << 16) + int.from_bytes(b[pos:pos + 2], "big")
                pos += 2
            elif psize == 2:
                val = 526336 + ((c & 0x07) << 24) + int.from_bytes(b[pos:pos + 3], "big")
                pos += 3
            else:
                val = int.from_bytes(b[pos:pos + 4], "big")
                pos += 4
            target = self.data_section_start + val
            out, _ = self._decode(target)
            return out, pos

        if typ == 0:  # extended type
            ext = b[pos]
            pos += 1
            typ = ext + 7

        if typ == 14:  # boolean 的 size 位即值本身，无 payload 长度读取
            if size not in (0, 1):
                raise MMDBError("invalid boolean size")
            return bool(size), pos

        length, pos = self._read_size(size, pos)
        if length > 16 * 1024 * 1024:
            raise MMDBError("field too large")

        if typ == 2:  # utf8-string
            raw = b[pos:pos + length]
            return raw.decode("utf-8", "replace"), pos + length
        if typ == 3:  # double
            return struct.unpack(">d", b[pos:pos + 8])[0], pos + 8
        if typ == 15:  # float
            return struct.unpack(">f", b[pos:pos + 4])[0], pos + 4
        if typ == 4:  # bytes
            return b[pos:pos + length], pos + length
        if typ in (5, 6, 9, 10):  # uint16 / uint32 / uint64 / uint128
            return int.from_bytes(b[pos:pos + length], "big"), pos + length
        if typ == 8:  # int32（二进制补码，1~4 字节）
            raw = int.from_bytes(b[pos:pos + length], "big")
            if length and b[pos] & 0x80:
                raw -= 1 << (length * 8)
            return raw, pos + length
        if typ == 7:  # map
            out = {}
            cur = pos
            for _ in range(length):
                k, cur = self._decode(cur)
                v, cur = self._decode(cur)
                out[str(k)] = v
            return out, cur
        if typ == 11:  # array
            arr = []
            cur = pos
            for _ in range(length):
                v, cur = self._decode(cur)
                arr.append(v)
            return arr, cur
        raise MMDBError("unsupported MMDB type: %s" % typ)
