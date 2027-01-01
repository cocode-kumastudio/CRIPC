"""CRIPC IP 地理与 ASN 归属辅助模块（纯标准库，基于 mmdb_reader）。

数据源：
- ASN：DB-IP ASN Lite（https://db-ip.com/db/download/ip-to-asn-lite ，CC BY 4.0，按月缓存本地离线读取）
- 地理：DB-IP City Lite（本地只读读取，不对外发起查询请求）
"""
import datetime
import gzip
import ipaddress
import os
import time
import urllib.request

from mmdb_reader import MMDBReader

DBIP_ASN_ATTRIBUTION_URL = "https://db-ip.com/"
DBIP_ASN_URL = "https://db-ip.com/db/download/ip-to-asn-lite"
ASN_MMDB_MAX_AGE = 25 * 86400


def ensure_asn_mmdb(cache_dir, now_ts=None, fetch_fn=None):
    """确保本地有近期 DB-IP ASN Lite MMDB 文件；失败时回退旧文件，返回路径或 None。

    本函数供 root 流水线调用，写出的文件权限 0644 供 www 只读服务加载。
    """
    path = os.path.join(cache_dir, "dbip-asn-lite.mmdb")
    now_ts = int(now_ts or time.time())
    try:
        if os.path.exists(path) and now_ts - int(os.path.getmtime(path)) < ASN_MMDB_MAX_AGE:
            return path
    except OSError:
        pass

    def default_fetch(url):
        req = urllib.request.Request(url, headers={"User-Agent": "CRIPC-Pipeline/1.0 (+https://cripc.kuma2.cn/)"})
        with urllib.request.urlopen(req, timeout=45) as r:
            return r.read(64 * 1024 * 1024)

    fetcher = fetch_fn or default_fetch
    dt = datetime.datetime.fromtimestamp(now_ts, datetime.timezone.utc)
    candidates = []
    for back in (0, 1):
        y, m = dt.year, dt.month - back
        while m <= 0:
            m += 12
            y -= 1
        candidates.append("https://download.db-ip.com/free/dbip-asn-lite-%04d-%02d.mmdb.gz" % (y, m))

    import sys as _sys
    sys_dir = os.path.dirname(os.path.abspath(__file__))
    if sys_dir not in _sys.path:
        _sys.path.insert(0, sys_dir)
    from aggregate import atomic_write_bytes

    for url in candidates:
        try:
            res = fetcher(url)
            raw_gz = res[0] if isinstance(res, tuple) else res
            if not raw_gz or len(raw_gz) < 100000:
                continue
            raw = gzip.decompress(raw_gz)
            # 简单有效性检查：含 MMDB 魔数标记
            if b"\xab\xcd\xefMaxMind.com" not in raw[-65536:]:
                continue
            tmp = path + ".tmp.%d" % os.getpid()
            with open(tmp, "wb") as f:
                f.write(raw)
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
            return path
        except Exception:
            continue
    if os.path.exists(path):
        return path
    return None


def ensure_city_mmdb(cache_dir, source_paths=None):
    """把 City 库硬链接（或复制）到 CRIPC 可读缓存目录，避免 www 无法穿越 /www/server/kwaf 0700 目录。"""
    import shutil
    path = os.path.join(cache_dir, "dbip-city-lite.mmdb")
    candidates = source_paths or ["/www/server/kwaf/geoip/dbip-city-lite.mmdb"]
    src = next((p for p in candidates if p and os.path.exists(p)), None)
    if src is None:
        return path if os.path.exists(path) else None
    try:
        if os.path.exists(path):
            st_d, st_s = os.stat(path), os.stat(src)
            if st_d.st_ino == st_s.st_ino or (st_d.st_size == st_s.st_size and st_d.st_mtime_ns >= st_s.st_mtime_ns):
                return path
    except OSError:
        pass
    tmp = path + ".tmp.%d" % os.getpid()
    try:
        if os.path.exists(tmp):
            os.unlink(tmp)
        try:
            os.link(src, tmp)
        except OSError:
            shutil.copyfile(src, tmp)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
        return path
    except OSError:
        if os.path.exists(path):
            return path
        return None


class _MMDBLazy(object):
    def __init__(self, path):
        self.path = path or ""
        self._mtime = None
        self._reader = None

    def close(self):
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass
        self._reader = None

    def _get(self):
        p = self.path
        if not p or not os.path.exists(p):
            self.close()
            return None
        try:
            mt = os.stat(p).st_mtime_ns
        except OSError:
            return None
        if mt != self._mtime or self._reader is None:
            self.close()
            try:
                self._reader = MMDBReader(p)
                self._mtime = mt
            except Exception:
                self._reader = None
                self._mtime = mt
        return self._reader

    def lookup(self, ip):
        r = self._get()
        if r is None:
            return None
        try:
            return r.lookup(ip)
        except Exception:
            return None


class ASNStore(object):
    """提供 reporter 源 IP 的 ASN 查询（离线 MMDB；无库时由调用方回退网段键）。"""

    def __init__(self, mmdb_path=""):
        self.mmdb = _MMDBLazy(mmdb_path)

    def close(self):
        self.mmdb.close()

    def lookup_asn(self, ip_str):
        try:
            ip = ipaddress.ip_address(str(ip_str).strip())
            if ip.version == 6 and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
        except ValueError:
            return None
        if not ip.is_global:
            return None
        rec = self.mmdb.lookup(str(ip))
        if not isinstance(rec, dict):
            return None
        asn = rec.get("autonomous_system_number")
        if not asn:
            return None
        try:
            asn_int = int(asn)
        except (TypeError, ValueError):
            return None
        return {
            "asn": asn_int,
            "org": str(rec.get("autonomous_system_organization") or "")[:120],
        }


class GeoStore(object):
    def __init__(self, city_mmdb_path="", asn_store=None):
        self.city = _MMDBLazy(city_mmdb_path)
        self.asn_store = asn_store

    def close(self):
        self.city.close()
        if self.asn_store is not None and hasattr(self.asn_store, "close"):
            self.asn_store.close()

    def lookup_geo(self, ip_str):
        rec = self.city.lookup(ip_str)
        out = {"country_code": "", "country": "", "city": "", "latitude": None, "longitude": None}
        if isinstance(rec, dict):
            country = rec.get("country") or rec.get("registered_country") or {}
            names = country.get("names") or {}
            out["country_code"] = str(country.get("iso_code") or "")
            out["country"] = str(names.get("zh-CN") or names.get("en") or "")
            city_names = (rec.get("city") or {}).get("names") or {}
            out["city"] = str(city_names.get("zh-CN") or city_names.get("en") or "")
            loc = rec.get("location") or {}
            if loc.get("latitude") is not None and loc.get("longitude") is not None:
                out["latitude"] = loc.get("latitude")
                out["longitude"] = loc.get("longitude")
        if self.asn_store is not None:
            a = self.asn_store.lookup_asn(ip_str)
            if a:
                out["asn"] = a["asn"]
                out["asn_org"] = a["org"]
        return out
