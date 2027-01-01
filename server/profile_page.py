"""CRIPC 第三期：公开 IP 信誉档案（HTML + JSON）、信誉曲线与批量查询。"""
import html
import ipaddress
import json
import os
import re
import threading
import time

CATEGORIES_LABEL = {
    "webattack": "Web 攻击",
    "c2": "僵尸网络 C2",
    "scanner": "扫描 / 爆破",
    "drop-cidr": "DROP 网段",
    "tor-exit": "Tor 出口节点",
}

SOURCE_META = {
    "ipsum": ("IPsum 多源投票", "https://github.com/stamparm/ipsum"),
    "blocklist-apache": ("blocklist.de Apache", "https://www.blocklist.de/"),
    "blocklist-ssh": ("blocklist.de SSH", "https://www.blocklist.de/"),
    "sw-threats": ("ShadowWhisperer Threats", "https://github.com/ShadowWhisperer/IPs"),
    "sw-scanners": ("ShadowWhisperer Scanners", "https://github.com/ShadowWhisperer/IPs"),
    "cins-army": ("CINS Army List", "https://www.cinsscore.com/"),
    "spamhaus-drop": ("Spamhaus DROP", "https://www.spamhaus.org/drop/"),
    "tor-project": ("Tor Project 官方出口列表", "https://check.torproject.org/"),
    "tor-exit": ("Tor Project 官方出口列表", "https://check.torproject.org/"),
    "feodo-c2": ("abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch/"),
    "cocode-official": ("CRIPC 官方节点实战蜜饵/拦截源", "https://cripc.kuma2.cn/"),
    "community": ("CRIPC 社区匿名联防（跨 ASN 交叉投票）", "https://github.com/cocode-kumastudio/CRIPC"),
    "community-scanner": ("CRIPC 社区扫描源联防投票", "https://github.com/cocode-kumastudio/CRIPC"),
    "community-xss": ("CRIPC 社区 XSS 源联防投票", "https://github.com/cocode-kumastudio/CRIPC"),
}

CRS_FAM_RANGES = [
    (930100, 930999, "路径穿越/LFI"), (931100, 931199, "远程文件包含/RFI"),
    (932000, 932999, "命令注入/RCE"), (933000, 933999, "代码注入"),
    (934000, 934999, "表达式注入"), (941100, 941999, "XSS 载荷"),
    (942000, 942999, "SQL 注入"), (944000, 944999, "Java 攻击"),
]


def _rule_families_from_evidence(ev_text):
    fams = []
    for m in re.finditer(r"\d{6}", str(ev_text or "")):
        rid = int(m.group(0))
        for lo, hi, label in CRS_FAM_RANGES:
            if lo <= rid <= hi and label not in fams:
                fams.append(label)
    return fams[:6]


def _esc(s):
    return html.escape(str(s if s is not None else ""), quote=True)


def reputation_band(rep):
    if rep >= 70:
        return ("good", "#15803d", "#dcfce7", "#86efac", "信誉良好 · 安全")
    if rep >= 40:
        return ("mid", "#b45309", "#fef3c7", "#fcd34d", "信誉一般 · 存在风险记录")
    return ("bad", "#b91c1c", "#fee2e2", "#fca5a5", "高危风险 · 谨慎/拦截")


class ProfileBuilder(object):
    def __init__(self, store, asn_store=None, geo_store=None, history_path="", community_svc=None, appeal_svc=None, now_fn=None):
        self.store = store
        self.asn_store = asn_store
        self.geo_store = geo_store
        self.history_path = history_path
        self.community_svc = community_svc
        self.appeal_svc = appeal_svc
        self.now_fn = now_fn or time.time
        self._hist_cache = {}
        self._hist_mtime = None
        self._hist_lock = threading.Lock()
        self._day_quota = {}  # cip -> [window_start_ts, ip_count_used]

    def _load_history(self):
        with self._hist_lock:
            try:
                mt = os.stat(self.history_path).st_mtime_ns
            except OSError:
                return {}
            if mt != self._hist_mtime:
                try:
                    with open(self.history_path, "r", encoding="utf-8") as f:
                        self._hist_cache = json.load(f)
                    self._hist_mtime = mt
                except Exception:
                    self._hist_cache = {}
            return self._hist_cache

    def build_profile(self, ip_s):
        now_ts = int(self.now_fn())
        try:
            ip_obj = ipaddress.ip_address(str(ip_s or "").strip())
        except ValueError:
            return None
        if ip_obj.version == 6 and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        ip_s = str(ip_obj)

        lk = self.store.lookup_ip(ip_s)
        found = bool(lk.get("found"))
        max_score = int(lk.get("max_score") or 0)
        rep = max(0, min(100, 100 - max_score)) if found else 100

        geo = self.geo_store.lookup_geo(ip_s) if self.geo_store else {}
        a_rec = self.asn_store.lookup_asn(ip_s) if (self.asn_store and not geo.get("asn")) else None
        network = {
            "asn": geo.get("asn") or (a_rec["asn"] if a_rec else None),
            "org": geo.get("asn_org") or (a_rec.get("org") if a_rec else "") or "",
            "attribution_name": "DB-IP",
            "attribution_url": "https://db-ip.com/",
        }

        enriched = []
        all_fams = []
        for e in lk.get("entries") or []:
            srcs = e.get("sources") or []
            src_detail = []
            for sk in srcs:
                name, url = SOURCE_META.get(sk, (sk, "https://cripc.kuma2.cn/"))
                src_detail.append({"key": sk, "name": name, "url": url})
            fams = list(e.get("families") or []) or _rule_families_from_evidence(e.get("evidence"))
            if not fams:
                if e.get("category") == "tor-exit":
                    fams = ["Tor 出口中继（官方公开节点，非攻击标签）"]
                elif e.get("category") == "scanner":
                    fams = ["扫描/暴力破解行为"]
                elif e.get("category") == "drop-cidr":
                    fams = ["犯罪基础设施网段（CIDR）"]
            for f in fams:
                if f not in all_fams:
                    all_fams.append(f)
            ee = dict(e)
            ee["sources_detail"] = src_detail
            ee["families"] = fams
            ee["category_label"] = CATEGORIES_LABEL.get(e.get("category"), e.get("category"))
            enriched.append(ee)

        comm = self.community_svc.public_stats_for_ip(ip_s, now_ts=now_ts) if self.community_svc else None
        if comm and comm.get("families_24h"):
            for f in comm["families_24h"]:
                if f not in all_fams:
                    all_fams.append(f)

        # 历史曲线：reputation = 100 - score（del 代表移出库回到 100）
        raw_h = self._load_history().get(ip_s) or []
        points = []
        for row in raw_h[-60:]:
            try:
                ts, kind, sc = int(row[0]), str(row[1]), int(row[2])
            except Exception:
                continue
            pr = 100 if kind == "del" else max(0, min(100, 100 - sc))
            lbl = {"add": "入库/首次观测", "change": "评分变化", "del": "移出库（恢复清白）"}.get(kind, kind)
            points.append({"ts": ts, "reputation": pr, "kind": kind, "label": lbl})
        if not points:
            fs = min((int(e.get("first_seen") or now_ts) for e in enriched), default=now_ts)
            points.append({"ts": int(fs), "reputation": 100, "kind": "start", "label": "历史起点（观测前未收录）"})
            points.append({"ts": now_ts, "reputation": rep, "kind": "current", "label": "当前信誉分"})
        else:
            last = points[-1]
            if last["kind"] != "current" and (last["reputation"] != rep or now_ts - last["ts"] > 6 * 3600):
                points.append({"ts": now_ts, "reputation": rep, "kind": "current", "label": "当前信誉分"})

        appeal_sum = self.appeal_svc.public_summary_for_ip(ip_s, now_ts=now_ts) if self.appeal_svc else {"total": 0, "active_quarantine": 0}
        band_key, band_color, band_bg, band_border, band_label = reputation_band(rep)

        return {
            "ok": True, "ip": ip_s, "found": found, "now": now_ts,
            "reputation_score": rep, "max_score": max_score,
            "verdict": band_key, "verdict_label": band_label,
            "block_in_balanced": bool(lk.get("block_in_balanced")) if "block_in_balanced" in lk else any(e.get("block_in_balanced") for e in enriched),
            "categories": lk.get("categories") or [],
            "geo": {k: geo.get(k) for k in ("country_code", "country", "city", "latitude", "longitude")},
            "network": network,
            "families": all_fams[:12],
            "entries": enriched,
            "history": points,
            "community": comm,
            "appeals": appeal_sum,
            "portal_url": "https://cripc.kuma2.cn/ip/" + ip_s,
        }

    def batch_lookup(self, payload, cip, rate_check):
        ok, retry = rate_check("batch_req", cip, 15, 60)
        if not ok:
            return 429, {"ok": False, "error": "rate_limited", "retry_after": retry, "hint": "批量查询每 IP 每分钟最多 15 次请求"}
        now_ts = int(self.now_fn())
        with self._hist_lock:
            wstart, used = self._day_quota.get(cip, (now_ts, 0))
            if now_ts - wstart >= 86400:
                wstart, used = now_ts, 0
            self._day_quota[cip] = [wstart, used]

        if not isinstance(payload, dict):
            return 400, {"ok": False, "error": "JSON body must be an object: {\"ips\": [...]}"}
        ips = payload.get("ips")
        if not isinstance(ips, list) or not (1 <= len(ips) <= 50):
            return 400, {"ok": False, "error": "ips 必须为 1~50 个 IP 组成的数组"}

        results = []
        valid_count = 0
        for raw in ips:
            s = str(raw or "").strip()
            try:
                o = ipaddress.ip_address(s)
            except ValueError:
                results.append({"ip": s[:45], "error": "invalid_ip"})
                continue
            if o.version == 6 and o.ipv4_mapped is not None:
                o = o.ipv4_mapped
            cs = str(o)
            valid_count += 1
            lk = self.store.lookup_ip(cs)
            found = bool(lk.get("found"))
            ms = int(lk.get("max_score") or 0)
            rep = max(0, min(100, 100 - ms)) if found else 100
            bk, _, _, _, blbl = reputation_band(rep)
            results.append({
                "ip": cs, "found": found, "reputation_score": rep, "max_score": ms,
                "band": bk, "band_label": blbl,
                "block_in_balanced": any(e.get("block_in_balanced") for e in (lk.get("entries") or [])),
                "categories": lk.get("categories") or [],
                "portal_url": "https://cripc.kuma2.cn/ip/" + cs,
            })

        with self._hist_lock:
            wstart, used = self._day_quota.get(cip, (now_ts, 0))
            new_used = used + valid_count
            if new_used > 600:
                return 429, {"ok": False, "error": "daily_ip_quota_exceeded", "retry_after": int(wstart + 86400 - now_ts), "day_used": used, "day_limit": 600, "hint": "免费批量查询单 IP 每日上限 600 个地址，明日自动重置"}
            self._day_quota[cip] = [wstart, new_used]

        return 200, {
            "ok": True, "count": len(results), "results": results,
            "quota": {"minute_req_limit": 15, "day_ip_used": new_used, "day_ip_limit": 600, "resets_in_sec": int(wstart + 86400 - now_ts)},
            "note": "免费公开批量查询永久开放，请按配额公平调用",
        }

    # ---------------- HTML 渲染（SEO 直出，含内联 SVG 曲线与自包含申诉交互） ----------------
    def render_html(self, prof):
        ip = _esc(prof["ip"])
        rep = int(prof["reputation_score"])
        bk, color, bg, border, blbl = reputation_band(rep)
        title = ("%s IP 信誉档案 - CRIPC 风险 IP 情报中心" % prof["ip"])
        desc = "查询 %s 的 CRIPC 信誉分（%d/100，%s）、实时风险情报来源、脱敏规则族、ASN 归属与信誉历史曲线。" % (prof["ip"], rep, blbl)
        canonical = "https://cripc.kuma2.cn/ip/" + prof["ip"]

        svg = self._render_svg_curve(prof["history"], color)

        badges = []
        for e in prof["entries"]:
            if e.get("block_in_balanced"):
                badges.append('<span class="pill bad">均衡档默认拦截</span>')
            elif e.get("category") == "tor-exit":
                badges.append('<span class="pill neutral">Tor 出口（仅标签）</span>')
            else:
                badges.append('<span class="pill mid">标签/收紧 CC 层（均衡档不硬拦）</span>')
            break

        geo = prof["geo"]
        loc_text = " · ".join(x for x in (geo.get("country"), geo.get("city")) if x) or "未知地区"
        net = prof["network"]
        asn_text = ("AS%s · %s" % (net["asn"], net["org"])) if net.get("asn") else "未查询到 ASN 归属记录"

        ev_html = []
        if not prof["entries"]:
            ev_html.append('<div class="card clean-box"><h3>当前已发布快照未收录该 IP</h3><p class="muted">所有公开源与社区联防投票当前均未将该 IP 列入生效名单（未收录不等于永久安全，历史曲线与近期变化见上方）。</p></div>')
        for e in prof["entries"]:
            src_links = "".join(
                '<li><a href="%s" target="_blank" rel="noopener nofollow">%s</a></li>' % (_esc(sd["url"]), _esc(sd["name"]))
                for sd in e["sources_detail"]
            )
            fam_tags = "".join('<span class="tag">%s</span>' % _esc(f) for f in e["families"])
            ev_html.append(
                '<div class="card ev-card">' +
                '<div class="ev-head"><h3>%s</h3><span class="score-chip">风险值 %d/100</span></div>' % (_esc(e["category_label"]), int(e.get("score") or 0)) +
                '<div class="fams">脱敏规则族/信号：%s</div>' % (fam_tags or '<span class="muted">综合风险观测</span>') +
                '<p class="ev-text">证据说明：%s</p>' % _esc(e.get("evidence")) +
                '<p class="muted">首次观测：%s ｜ 最近活跃：%s ｜ 预计失效参考：%s ｜ 均衡档策略：%s</p>' % (
                    _esc(_fmt_ts(e.get("first_seen"))), _esc(_fmt_ts(e.get("last_seen"))), _esc(_fmt_ts(e.get("expires_at"))),
                    "默认硬拦截" if e.get("block_in_balanced") else "标签/收紧频率层",
                ) +
                ('<div class="src-box"><strong>情报来源与上游归因（可跳转核验）：</strong><ul>%s</ul></div>' % src_links if src_links else "") +
                '</div>'
            )

        fam_summary = "".join('<span class="tag">%s</span>' % _esc(f) for f in prof["families"]) or '<span class="muted">无活跃风险规则族</span>'
        comm = prof["community"] or {}
        appeal_sum = prof["appeals"]
        appeal_active_html = ""
        if appeal_sum.get("active_quarantine", 0) > 0:
            appeal_active_html = '<div class="notice good-bg">当前存在已生效的误判申诉隔离保护（%d 项），隔离期内本库不对其执行默认拦截分发。</div>' % int(appeal_sum["active_quarantine"])

        return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<meta name="description" content="__DESC__">
<meta property="og:title" content="__TITLE__">
<meta property="og:description" content="__DESC__">
<meta property="og:type" content="article">
<meta property="og:url" content="__CANON__">
<link rel="canonical" href="__CANON__">
<link rel="icon" href="/assets/favicon.png">
<style>
:root{--ink:#0f172a;--text:#475569;--line:#e2e8f0;--sky:#f8fafc;--blue:#1d4ed8}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color:var(--ink);background:#f4f7fb;line-height:1.6}
a{color:var(--blue);text-decoration:none}
a:hover{text-decoration:underline}
.wrap{max-width:920px;margin:0 auto;padding:1.5rem 1rem 3rem}
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:1.2rem;flex-wrap:wrap;gap:.6rem}
.brand{font-weight:800;font-size:1.1rem;color:var(--ink)}
.hero{background:#fff;border:1px solid var(--line);border-radius:.85rem;padding:1.5rem;margin-bottom:1rem}
.ip-line{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap}
.ip{font-size:1.75rem;font-weight:800;font-family:Consolas,Menlo,monospace;word-break:break-all}
.muted{color:var(--text);font-size:.86rem}
.meter{margin-top:1.1rem;background:#fff;border:1px solid __BORDER__;border-radius:.7rem;padding:1rem 1.2rem}
.meter-head{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem}
.meter-val{font-size:2.3rem;font-weight:800;color:__COLOR__;line-height:1.1}
.bar{height:12px;border-radius:99px;background:#e5e7eb;overflow:hidden;margin:.7rem 0 .35rem}
.bar-i{height:100%;background:__COLOR__;border-radius:99px}
.pill{display:inline-block;padding:.2rem .6rem;border-radius:99px;font-size:.78rem;font-weight:700;margin:2px}
.pill.good,.good{background:#dcfce7;color:#166534}
.good-bg{background:#f0fdf4;border:1px solid #86efac;color:#166534;padding:.7rem 1rem;border-radius:.5rem;margin:.6rem 0}
.pill.mid{background:#fef3c7;color:#92400e}
.pill.bad{background:#fee2e2;color:#991b1b}
.pill.neutral{background:#e2e8f0;color:#334155}
.badge-row{margin-top:.6rem}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:1rem}
@media(max-width:680px){.grid2{grid-template-columns:1fr}}
.card{background:#fff;border:1px solid var(--line);border-radius:.75rem;padding:1.15rem 1.25rem;margin-bottom:1rem}
.card h2,.card h3{margin:.1rem 0 .6rem}
.card h2{font-size:1.15rem}
.card h3{font-size:1.02rem}
.tag{display:inline-block;background:#eff6ff;color:#1d4ed8;border:1px solid #dbeafe;font-size:.78rem;font-weight:600;border-radius:.35rem;padding:.1rem .5rem;margin:2px 4px 2px 0}
.score-chip{background:#f1f5f9;padding:.2rem .6rem;border-radius:.4rem;font-size:.85rem;font-weight:700}
.ev-head{display:flex;justify-content:space-between;align-items:center;gap:.5rem;flex-wrap:wrap}
.fams{margin:.3rem 0 .4rem;font-size:.88rem}
.ev-text{font-size:.9rem;margin:.4rem 0}
.src-box{background:var(--sky);border-radius:.45rem;padding:.5rem .8rem;font-size:.86rem}
.src-box ul{margin:.3rem 0 .2rem;padding-left:1.2rem}
.btn{display:inline-block;border:0;background:var(--blue);color:#fff;font-weight:700;font-size:.9rem;padding:.6rem 1.1rem;border-radius:.45rem;cursor:pointer}
.btn.sec{background:#f1f5f9;color:#0f172a;border:1px solid var(--line)}
.btn:hover{opacity:.92;text-decoration:none}
input,select,textarea{width:100%;padding:.55rem .7rem;border:1px solid #cbd5e1;border-radius:.4rem;font-size:.88rem;margin-top:.25rem;background:#fff;color:var(--ink)}
label{display:block;font-size:.84rem;font-weight:600;margin:.55rem 0;color:#334155}
.notice{padding:.6rem .8rem;border-radius:.45rem;font-size:.86rem;margin:.6rem 0;background:#f8fafc;border:1px solid var(--line)}
footer{margin-top:1.5rem;text-align:center;font-size:.8rem;color:var(--text)}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar"><a class="brand" href="/">CRIPC · Cocode Risk IP Center</a><a href="/">返回门户首页与批量查询 →</a></div>
  <div class="hero">
    <div class="ip-line">
      <div>
        <div class="ip">__IP__</div>
        <div class="badge-row">__BADGES__</div>
        <div class="muted" style="margin-top:.4rem">归属地：__LOC__ ｜ 网络归属：__ASN__</div>
      </div>
    </div>
    <div class="meter">
      <div class="meter-head">
        <div><span class="meter-val">__REP__</span><span class="muted"> / 100</span></div>
        <span class="pill __BK__">__BLLBL__</span>
      </div>
      <div class="bar"><div class="bar-i" style="width:__REP__%"></div></div>
      <div class="muted">CRIPC 综合信誉分（满分 100 为绿色最安全，分数越低风险越高） · 原始最高风险值 __MAXS__/100 · 生成时间 __NOWISO__</div>
    </div>
  </div>

  <div class="card">
    <h2>近 30 天信誉历史曲线</h2>
    <div class="muted">曲线展示综合信誉分变化（越高越安全，满分 100 为绿色基准）；入库、评分变化与移出库事件均记录于时间轴。</div>
    __SVG__
  </div>

  <div class="grid2">
    <div class="card">
      <h2>脱敏风险规则族汇总</h2>
      <div>__FAMS__</div>
      <p class="muted" style="margin-top:.6rem">仅公开攻击家族类型（如 SQL 注入、命令注入），不公开具体攻击载荷、目标域名或受害者 URI。</p>
    </div>
    <div class="card">
      <h2>社区联防 24h 投票概览</h2>
      <div>24h 窗口内上报样本：<strong>__CVOTES__</strong> 次 ｜ 独立来源 ASN 数：<strong>__CASNS__</strong> 个</div>
      <div class="muted" style="margin-top:.4rem">需 ≥3 个互不关联的 ASN 在 24 小时内报告同类高危攻击才会晋升社区高分池；节点身份经不可逆加盐散列，不公开节点身份。</div>
    </div>
  </div>

  __APPEAL_ACTIVE__
  <h2 style="font-size:1.2rem;margin:1.2rem 0 .7rem">证据链与情报来源明细</h2>
  __EVCARDS__

  <div class="card" id="appealBox">
    <h2>误判申诉与信誉恢复</h2>
    <p class="muted">如果你是该 IP 的负责人，可通过以下方式提交误判申诉。<strong>自动核验通过</strong>（目标 IP 令牌文件、绑定域名 TXT 令牌、官方爬虫 FCrDNS）将立即进入隔离降权，并自动发布签名 <code>delete</code> 增量同步移除。</p>
    <div style="background:#f8fafc;border:1px solid var(--line);border-radius:.5rem;padding:.8rem;font-size:.84rem">
      <strong>准备自动核验材料（可选，推荐）：</strong>
      <div style="margin-top:.4rem">令牌校验码（本 IP 专属）：<code id="vCode">点击「获取核验令牌」显示</code> <button type="button" class="btn sec" style="padding:.2rem .6rem;font-size:.78rem" onclick="loadToken()">获取核验令牌</button></div>
      <div class="muted" style="margin-top:.35rem">方式 A（推荐）：在目标 IP 网站根目录放置 <code>/.well-known/cripc-appeal.txt</code>，文件内容包含下方文件内容，核验方式选「IP 令牌文件」。</div>
      <div class="muted">方式 B：为域名添加 TXT 记录且域名 A 记录解析到本 IP，核验方式选「域名 TXT 令牌」。</div>
      <div class="muted">方式 C：官方搜索引擎爬虫自动尝试 FCrDNS 双向解析核验（类型选「搜索引擎爬虫」即可）。</div>
    </div>
    <form id="appealForm" onsubmit="submitAppeal(event)">
      <label>申诉类型
        <select name="type">
          <option value="business_egress">企业业务出口/自有服务器</option>
          <option value="cdn_proxy">CDN 回源/反向代理节点</option>
          <option value="search_crawler">搜索引擎爬虫</option>
          <option value="shared_hosting">共享主机/多租户同 IP</option>
          <option value="false_positive" selected>规则误判/正常业务请求</option>
          <option value="other">其它</option>
        </select>
      </label>
      <label>自动核验方式
        <select name="verify_method">
          <option value="http_token_on_ip">IP 令牌文件（自动直连本 IP 核验，最快）</option>
          <option value="dns_txt">域名 TXT 令牌（需域名解析到本 IP）</option>
          <option value="fcrdns_crawler">爬虫 FCrDNS 自动核验</option>
          <option value="manual">暂不自动核验（进入人工复核）</option>
        </select>
      </label>
      <label>关联域名（选令牌方式时必填，例如 example.com）
        <input type="text" name="domain" placeholder="example.com" maxlength="253">
      </label>
      <label>误判原因与业务说明（至少 10 字，不会公开展示原文）
        <textarea name="reason" rows="3" minlength="10" maxlength="1200" required placeholder="例如：本服务器为内部业务定时同步节点，请求参数为固定 API 签名格式，非注入攻击……"></textarea>
      </label>
      <label>公开证据链接（可选，仅人工审核参考，不会公开展示）
        <input type="url" name="proof_url" placeholder="https://example.com/docs/api" maxlength="500">
      </label>
      <label>联系邮箱（可选，仅复核沟通，绝不公开）
        <input type="email" name="contact" placeholder="ops@example.com" maxlength="120">
      </label>
      <button type="submit" class="btn">提交误判申诉</button>
    </form>
    <div id="appealMsg" style="margin-top:.8rem"></div>
    <div style="border-top:1px solid var(--line);margin-top:1rem;padding-top:.8rem">
      <label style="margin-top:0">查询申诉进度（输入申诉单号，持回执 Token 可查看完整提交信息）
        <div style="display:flex;gap:.5rem"><input type="text" id="qAid" placeholder="例如 A1B2C3D4E5F6" style="margin-top:0"><input type="text" id="qTok" placeholder="回执 Token（可选）" style="margin-top:0"><button type="button" class="btn sec" onclick="queryAppeal()">查询</button></div>
      </label>
      <div id="qResult" class="muted" style="margin-top:.5rem"></div>
    </div>
  </div>

  <footer>数据来源：CRIPC 合规公开源 + 官方节点实战源 + Opt-in 社区联防 · IP/ASN 地理归属数据来自 <a href="https://db-ip.com/" target="_blank" rel="noopener">DB-IP</a>（CC BY 4.0） · Tor 出口数据来自 <a href="https://www.torproject.org/" target="_blank" rel="noopener">Tor Project</a><br><a href="https://github.com/cocode-kumastudio/CRIPC" target="_blank" rel="noopener">开源仓库与协议文档</a> · 永久免费公开</footer>
</div>
<script>
var CUR_IP = "__RAW_IP__";
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function loadToken(){
  fetch('/api/appeal/preflight?ip='+encodeURIComponent(CUR_IP)).then(function(r){return r.json();}).then(function(d){
    if(!d.ok){document.getElementById('vCode').textContent=d.error||'获取失败';return;}
    document.getElementById('vCode').textContent=d.http_file_content;
  }).catch(function(e){document.getElementById('vCode').textContent='获取失败：'+e.message;});
}
function submitAppeal(ev){
  ev.preventDefault();
  var f=ev.target;
  var payload={ip:CUR_IP,type:f.type.value,verify_method:f.verify_method.value,domain:f.domain.value.trim(),reason:f.reason.value,proof_url:f.proof_url.value.trim(),contact:f.contact.value.trim()};
  var box=document.getElementById('appealMsg');
  box.innerHTML='<div class="notice">正在提交并进行自动核验，请稍候（约 2~10 秒）...</div>';
  fetch('/api/appeal',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}).then(function(r){return r.json();}).then(function(d){
    if(!d.ok){box.innerHTML='<div class="notice">'+esc(d.error||'提交失败')+(d.appeal&&d.appeal.id?('（相关单号 '+esc(d.appeal.id)+'）'):'')+'</div>';return;}
    var html='<div class="notice" style="background:#f0fdf4;border-color:#86efac"><strong>已受理，申诉单号：'+esc(d.id)+'</strong>（请妥善保存回执 Token，只显示一次）：<br><code>'+esc(d.query_token)+'</code><br>状态：<strong>'+esc(d.status)+'</strong> ｜ '+esc(d.verify_detail)+'<br>'+esc(d.delta_note||'')+'</div>';
    box.innerHTML=html;
    document.getElementById('qAid').value=d.id;
    document.getElementById('qTok').value=d.query_token;
  }).catch(function(e){box.innerHTML='<div class="notice">网络错误：'+esc(e.message)+'</div>';});
}
function queryAppeal(){
  var id=document.getElementById('qAid').value.trim(), tk=document.getElementById('qTok').value.trim();
  fetch('/api/appeal/status?id='+encodeURIComponent(id)+(tk?('&token='+encodeURIComponent(tk)):'')).then(function(r){return r.json();}).then(function(d){
    if(!d.ok){document.getElementById('qResult').textContent=d.error||'未找到';return;}
    var a=d.appeal;
    document.getElementById('qResult').innerHTML='单号 '+esc(a.id)+' 当前状态：<strong>'+esc(a.status)+'</strong>（'+esc(a.verify_detail)+'）｜ 是否已生效隔离：<b>'+(a.effective?'是':'否')+'</b>'+(a.expires_at?(' ｜ 隔离有效期至 '+new Date(a.expires_at*1000).toISOString()):'');
  });
}
</script>
</body>
</html>""".replace("__TITLE__", _esc(title)).replace("__DESC__", _esc(desc)).replace("__CANON__", _esc(canonical)) \
    .replace("__IP__", ip).replace("__BADGES__", "".join(badges)).replace("__LOC__", _esc(loc_text)).replace("__ASN__", _esc(asn_text)) \
    .replace("__BORDER__", border).replace("__COLOR__", color).replace("__BK__", bk).replace("__BLLBL__", _esc(blbl)) \
    .replace("__REP__", str(rep)).replace("__MAXS__", str(int(prof["max_score"]))).replace("__NOWISO__", _esc(time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(prof["now"]))))) \
    .replace("__SVG__", svg).replace("__FAMS__", fam_summary) \
    .replace("__CVOTES__", str(int(comm.get("reports_24h_window") or 0))).replace("__CASNS__", str(int(comm.get("distinct_asn_24h") or 0))) \
    .replace("__APPEAL_ACTIVE__", appeal_active_html).replace("__EVCARDS__", "".join(ev_html)).replace("__RAW_IP__", ip)

    def _render_svg_curve(self, history, stroke_color):
        w, h, pad_l, pad_r, pad_t, pad_b = 820, 230, 46, 18, 18, 36
        if not history:
            return '<p class="muted">暂无历史曲线数据</p>'
        ts_list = [int(p["ts"]) for p in history]
        t_min, t_max = min(ts_list), max(ts_list)
        if t_max - t_min < 3600:
            t_min = t_max - 86400
            t_min = min(t_min, ts_list[0])

        def xy(ts, rep):
            x = pad_l + (w - pad_l - pad_r) * ((ts - t_min) / max(1, t_max - t_min))
            y = pad_t + (h - pad_t - pad_b) * (1 - max(0, min(100, rep)) / 100.0)
            return round(x, 1), round(y, 1)

        pts = " ".join("%s,%s" % xy(p["ts"], p["reputation"]) for p in history)
        grids = []
        for gy, lbl in ((0, "100"), (40, "60"), (60, "40"), (100, "0")):
            y = pad_t + (h - pad_t - pad_b) * (gy / 100.0)
            grids.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#e2e8f0" stroke-dasharray="3,3"/><text x="8" y="%.1f" font-size="11" fill="#64748b">%s</text>' % (pad_l, y, w - pad_r, y, y + 4, lbl))
        # 黄色/红色分界虚线参考（信誉 70 与 40）
        for rep_line, col in ((70, "#16a34a"), (40, "#dc2626")):
            y = pad_t + (h - pad_t - pad_b) * (1 - rep_line / 100.0)
            grids.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-opacity="0.25"/>' % (pad_l, y, w - pad_r, y, col))

        circles = []
        for p in history[-30:]:
            cx, cy = xy(p["ts"], p["reputation"])
            circles.append('<circle cx="%.1f" cy="%.1f" r="3" fill="%s"><title>%s 信誉 %d（%s）</title></circle>' % (cx, cy, stroke_color, _esc(time.strftime("%m-%d %H:%M", time.gmtime(int(p["ts"])))), int(p["reputation"]), _esc(p["label"])))
        d1 = time.strftime("%m-%d", time.gmtime(t_min))
        d2 = time.strftime("%m-%d", time.gmtime(t_max))
        return ('<svg viewBox="0 0 %d %d" width="100%%" height="auto" role="img" aria-label="信誉历史曲线" style="margin-top:.6rem;background:#fbfdff;border:1px solid #e2e8f0;border-radius:.5rem">'
                '%s<polyline fill="none" stroke="%s" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round" points="%s"/>%s'
                '<text x="%d" y="%d" font-size="11" fill="#64748b">%s</text><text x="%d" y="%d" font-size="11" fill="#64748b" text-anchor="end">%s</text></svg>'
                ) % (w, h, "".join(grids), stroke_color, pts, "".join(circles), pad_l, h - 10, d1, w - pad_r, h - 10, d2)


def _fmt_ts(ts):
    try:
        ts = int(ts or 0)
        if ts <= 0:
            return "-"
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))
    except Exception:
        return "-"
