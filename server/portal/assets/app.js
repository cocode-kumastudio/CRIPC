(function () {
  'use strict';

  var CAT_META = [
    { key: 'webattack', title: 'Web 攻击源', file: 'webattack.json', desc: 'SQLi/RCE/LFI/XSS 等 Web 攻击源及多源交叉验证 IP。均衡档仅拦截 ≥85 分。' },
    { key: 'c2', title: '僵尸网络 C2', file: 'c2.json', desc: '僵尸网络控制端地址（需配置认证上游或新鲜源，绝不拿过期数据冒充）。' },
    { key: 'scanner', title: '扫描与爆破', file: 'scanner.json', desc: '端口扫描与 SSH 暴力破解 IP。均衡档不硬拦，仅打标签与 CC 频率加权。' },
    { key: 'drop-cidr', title: 'DROP 网段', file: 'drop-cidr.json', desc: 'Spamhaus DROP 犯罪组织控制网段 CIDR，高置信整段信誉。' },
    { key: 'tor-exit', title: 'Tor 出口节点', file: 'tor-exit.json', desc: 'Tor Project 官方出口节点列表。所有档位默认只打标签、绝不硬拦。' }
  ];

  function fmtNum(n) {
    if (n === null || n === undefined || isNaN(n)) return '--';
    return Number(n).toLocaleString('en-US');
  }

  function fmtTime(ts) {
    if (!ts) return '未知';
    var d = new Date(ts * 1000);
    if (isNaN(d.getTime())) return '未知';
    return d.toLocaleString('zh-CN', { hour12: false });
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }

  function fetchJSON(url) {
    return fetch(url, { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }

  function renderFeedCards(manifest) {
    var wrap = document.getElementById('feedCards');
    var html = '';
    for (var i = 0; i < CAT_META.length; i++) {
      var m = CAT_META[i];
      var f = manifest && manifest.files ? manifest.files[m.key] : null;
      var cnt = f ? fmtNum(f.count) : '--';
      var sha = f && f.sha256 ? f.sha256.slice(0, 20) + '…' : '待生成';
      html += '<div class="feed-card">' +
        '<h3>' + m.title + '</h3>' +
        '<div class="fc-key">' + m.file + '</div>' +
        '<div class="fc-count">' + cnt + '</div>' +
        '<div class="fc-desc">' + m.desc + '</div>' +
        '<a class="btn btn-outline btn-sm" href="/feed/v1/' + m.file + '" target="_blank">下载 JSON</a>' +
        '<div class="fc-sha" title="SHA-256 前缀">SHA-256: ' + escapeHtml(sha) + '</div>' +
        '</div>';
    }
    wrap.innerHTML = html;
  }

  function loadOverview() {
    Promise.all([
      fetchJSON('/api/stats'),
      fetch('/feed/v1/manifest.json', { cache: 'no-store' }).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; })
    ]).then(function (res) {
      var st = res[0];
      var manifest = res[1];
      document.getElementById('mTotalIps').textContent = fmtNum(st.total_unique_ips);
      document.getElementById('mBlockPool').textContent = fmtNum(st.default_block_pool);
      document.getElementById('mSeq').textContent = String(st.seq || 0);
      var cats = st.categories || {};
      for (var i = 0; i < CAT_META.length; i++) {
        var k = CAT_META[i].key;
        var el = document.getElementById('cnt-' + k);
        if (el) el.textContent = fmtNum(cats[k]);
      }
      var t = st.updated_at ? new Date(st.updated_at).toLocaleString('zh-CN', { hour12: false }) : '未知';
      document.getElementById('statsUpdated').textContent = '快照时间：' + t + '（每 2 分钟增量同步）';
      document.getElementById('statsDot').style.background = '#22c55e';

      if (manifest && manifest.pubkey_id) {
        document.getElementById('pubkeyId').textContent = manifest.pubkey_id.slice(0, 16) + '…';
      }
      renderFeedCards(manifest);

      var rows = '';
      var srcs = st.sources || [];
      for (var j = 0; j < srcs.length; j++) {
        var s = srcs[j];
        var statusHtml = '';
        if (s.stale && !s.included) {
          statusHtml = '<span class="pill pill-amber">停滞/禁用剔除</span>';
        } else if (s.included && s.ok) {
          statusHtml = '<span class="pill pill-green">已采用</span>';
        } else if (s.included) {
          statusHtml = '<span class="pill">本地缓存兜底</span>';
        } else {
          statusHtml = '<span class="pill">未纳入</span>';
        }
        var link = s.attribution_url || s.url || '#';
        var reason = s.reason ? '<div class="muted" style="font-size:.78rem;margin-top:3px">' + escapeHtml(s.reason) + '</div>' : '';
        rows += '<tr><td><strong>' + escapeHtml(s.name) + '</strong></td>' +
          '<td>' + escapeHtml(s.category || '-') + '</td>' +
          '<td>' + fmtNum(s.count) + '</td>' +
          '<td>' + statusHtml + reason + '</td>' +
          '<td><a href="' + escapeHtml(link) + '" target="_blank" rel="noopener">' + escapeHtml(link) + ' ↗</a></td></tr>';
      }
      // 固定展示 cocode-official 官方源卡片说明行
      rows = '<tr><td><strong>cocode-official</strong>（官方实战源）</td><td>webattack</td><td>实时汇总</td>' +
        '<td><span class="pill pill-blue">自有节点交叉验证</span><div class="muted" style="font-size:.78rem;margin-top:3px">仅高置信攻击规则与蜜饵信号，跨节点复现进高分拦截池</div></td>' +
        '<td>酷码工作室自有服务器</td></tr>' + rows;
      document.getElementById('sourcesBody').innerHTML = rows;
    }).catch(function (err) {
      document.getElementById('statsUpdated').textContent = '统计接口暂不可达：' + err.message;
      document.getElementById('statsDot').style.background = '#f59e0b';
      renderFeedCards(null);
    });
  }

  function catLabel(c) {
    var map = { webattack: 'Web 攻击', c2: 'C2', scanner: '扫描/爆破', 'drop-cidr': 'DROP 网段', 'tor-exit': 'Tor 出口' };
    return map[c] || c;
  }

  function renderCleanResult(ip) {
    return '<div class="lr-clean">' +
      '<div class="lr-clean-icon">' +
        '<svg viewBox="0 0 80 80" width="76" height="76" aria-hidden="true">' +
          '<circle class="lc-halo" cx="40" cy="40" r="36" fill="none" stroke="#22c55e" stroke-width="2"/>' +
          '<circle class="lc-bg" cx="40" cy="40" r="32" fill="#dcfce7"/>' +
          '<circle class="lc-ring" cx="40" cy="40" r="32" fill="none" stroke="#16a34a" stroke-width="3.5" stroke-linecap="round" transform="rotate(-90 40 40)"/>' +
          '<path class="lc-check" d="M26 41.5 L36.5 52 L55 30.5" fill="none" stroke="#15803d" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>' +
        '</svg>' +
      '</div>' +
      '<div class="lr-clean-body">' +
        '<div class="lr-clean-ip">' + escapeHtml(ip) + '</div>' +
        '<div class="lr-clean-pill"><span class="lc-dot"></span>未收录 · 当前 CRIPC 库内无风险记录</div>' +
        '<p class="lr-clean-note">该 IP 未出现在已发布的任何风险分类中。未收录不等于绝对安全，也不排除曾命中或即将入库。</p>' +
        '<div class="lr-actions"><a class="btn btn-primary btn-sm" href="/ip/' + encodeURIComponent(ip) + '">打开独立信誉档案页 ↗</a>' +
        '<a class="btn btn-outline btn-sm" href="/ip/' + encodeURIComponent(ip) + '#appealBox">误判申诉</a></div>' +
      '</div>' +
    '</div>';
  }

  function renderScoreMeter(rep, risk) {
    rep = Math.max(0, Math.min(100, parseInt(rep, 10) || 0));
    var color, bg, border, label;
    if (rep >= 70) {
      color = '#15803d'; bg = '#dcfce7'; border = '#86efac'; label = '信誉良好 · 安全';
    } else if (rep >= 40) {
      color = '#b45309'; bg = '#fef3c7'; border = '#fcd34d'; label = '信誉一般 · 存在风险记录';
    } else {
      color = '#b91c1c'; bg = '#fee2e2'; border = '#fca5a5'; label = '高危风险 · 谨慎/拦截';
    }
    var riskText = risk === null ? '未命中已发布情报库' : ('原始最高风险值 ' + risk + '/100（风险值越高越危险）');
    return '<div class="lr-meter" title="信誉分 = 100 - 最高风险值；分数越高越安全，满分 100 为绿色">' +
      '<div class="lr-meter-head"><div><span class="lr-meter-val" style="color:' + color + '">' + rep + '</span>' +
      '<span class="lr-meter-max"> / 100</span></div>' +
      '<span class="lr-meter-pill" style="color:' + color + ';background:' + bg + ';border-color:' + border + '">' + label + '</span></div>' +
      '<div class="lr-bar"><div class="lr-bar-fill" style="width:' + rep + '%;background:' + color + '"></div></div>' +
      '<div class="lr-meter-scale"><span>0 高危</span><span>40</span><span>70</span><span>100 安全</span></div>' +
      '<small class="lr-meter-sub">CRIPC 综合信誉分（满分绿色最安全，越低越危险）<br>' + escapeHtml(riskText) + '</small>' +
      '</div>';
  }

  function doLookup(ip) {
    var resultBox = document.getElementById('lookupResult');
    var btn = document.getElementById('lookupBtn');
    ip = String(ip || '').trim();
    if (!ip) {
      resultBox.hidden = false;
      resultBox.innerHTML = '<div class="muted">请输入要查询的 IP 地址。</div>';
      return;
    }
    btn.disabled = true;
    btn.textContent = '查询中...';
    resultBox.hidden = false;
    resultBox.innerHTML = '<div class="muted">正在查询 ' + escapeHtml(ip) + ' ...</div>';
    fetchJSON('/api/lookup?ip=' + encodeURIComponent(ip)).then(function (data) {
      btn.disabled = false;
      btn.textContent = '查询信誉';
      if (!data.found) {
        resultBox.innerHTML = renderCleanResult(data.ip);
        return;
      }
      var first = data.entries[0] || {};
      var badges = '';
      if (first.block_in_balanced) {
        badges += '<span class="pill pill-red">均衡档默认拦截</span> ';
      } else {
        badges += '<span class="pill pill-amber">默认仅标签/加权（均衡档不直接硬拦）</span> ';
      }
      if (data.is_tor_exit) badges += '<span class="pill">Tor 出口</span>';

      var itemsHtml = '';
      for (var i = 0; i < data.entries.length; i++) {
        var e = data.entries[i];
        var srcTags = (e.sources || []).map(function (s) { return '<span class="tag">' + escapeHtml(s) + '</span>'; }).join('');
        itemsHtml += '<div class="ev-item">' +
          '<div class="ev-head"><span>' + escapeHtml(catLabel(e.category)) + ' · 风险值 ' + e.score + '/100</span><span>' + (e.block_in_balanced ? '默认拦截' : '标签/观察层') + '</span></div>' +
          '<div style="margin-top:.4rem">' + srcTags + '</div>' +
          '<div class="ev-meta">证据说明：' + escapeHtml(e.evidence || '-') + '</div>' +
          '<div class="ev-meta">最近活跃：' + fmtTime(e.last_seen) + ' · TTL 到期参考：' + fmtTime(e.expires_at) + '</div>' +
          '</div>';
      }

      resultBox.innerHTML = '<div class="lr-top">' +
        '<div><div class="lr-ip">' + escapeHtml(data.ip) + '</div><div style="margin-top:.55rem">' + badges + '</div>' +
        '<div class="lr-actions"><a class="btn btn-primary btn-sm" href="/ip/' + encodeURIComponent(data.ip) + '">完整信誉档案 / 历史曲线 ↗</a>' +
        '<a class="btn btn-outline btn-sm" href="/ip/' + encodeURIComponent(data.ip) + '#appealBox">误判申诉</a></div></div>' +
        renderScoreMeter(Math.max(0, Math.min(100, 100 - (data.max_score || 0))), data.max_score || 0) +
        '</div><div class="ev-list">' + itemsHtml + '</div>';
    }).catch(function (err) {
      btn.disabled = false;
      btn.textContent = '查询信誉';
      resultBox.innerHTML = '<div class="muted">查询失败：' + escapeHtml(err.message) + '（若触发查询频率限制，请稍候再试）</div>';
    });
  }

  document.getElementById('lookupForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var ip = document.getElementById('lookupInput').value;
    try {
      var u = new URL(window.location.href);
      u.searchParams.set('ip', ip);
      window.history.replaceState({}, '', u.toString());
    } catch (e) { /* ignore history errors */ }
    doLookup(ip);
  });

  // 批量查询
  var batchForm = document.getElementById('batchForm');
  if (batchForm) {
    batchForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var raw = document.getElementById('batchInput').value || '';
      var parts = raw.split(/[\s,，;；]+/).map(function (s) { return s.trim(); }).filter(Boolean);
      var box = document.getElementById('batchResult');
      var btn = document.getElementById('batchBtn');
      box.hidden = false;
      if (!parts.length) {
        box.innerHTML = '<div class="muted">请输入至少 1 个 IP 地址。</div>';
        return;
      }
      if (parts.length > 50) {
        box.innerHTML = '<div class="muted">单次最多查询 50 个 IP（本次输入 ' + parts.length + ' 个）。</div>';
        return;
      }
      btn.disabled = true;
      btn.textContent = '查询中...';
      fetch('/api/lookup/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ips: parts })
      }).then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); }).then(function (res) {
        btn.disabled = false;
        btn.textContent = '批量查询';
        var d = res.body || {};
        if (d.quota) {
          document.getElementById('batchQuota').textContent = '今日已用配额：' + d.quota.day_ip_used + '/' + d.quota.day_ip_limit + ' IP';
        }
        if (!d.ok) {
          box.innerHTML = '<div class="muted">查询失败：' + escapeHtml(d.hint || d.error || ('HTTP ' + res.status)) + '</div>';
          return;
        }
        var rows = '';
        for (var i = 0; i < d.results.length; i++) {
          var it = d.results[i];
          if (it.error) {
            rows += '<tr><td><code>' + escapeHtml(it.ip) + '</code></td><td colspan="4" class="muted">IP 格式无效</td></tr>';
            continue;
          }
          var rep = it.reputation_score;
          var color = rep >= 70 ? '#15803d' : (rep >= 40 ? '#b45309' : '#b91c1c');
          var bg = rep >= 70 ? '#dcfce7' : (rep >= 40 ? '#fef3c7' : '#fee2e2');
          rows += '<tr><td><a href="' + escapeHtml(it.portal_url) + '" target="_blank" rel="noopener"><code>' + escapeHtml(it.ip) + '</code> ↗</a></td>' +
            '<td><span class="b-pill" style="color:' + color + ';background:' + bg + '">' + rep + '/100</span></td>' +
            '<td>' + escapeHtml(it.band_label) + '</td>' +
            '<td>' + (it.block_in_balanced ? '<span class="pill pill-red">均衡档拦截</span>' : '<span class="muted">' + (it.found ? '标签/观察层' : '未收录') + '</span>') + '</td>' +
            '<td>' + escapeHtml((it.categories || []).join(', ') || '-') + '</td></tr>';
        }
        box.innerHTML = '<div class="table-wrap"><table class="src-table"><thead><tr><th>IP（点击看完整档案）</th><th>信誉分</th><th>评估结论</th><th>处置参考</th><th>命中分类</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
      }).catch(function (err) {
        btn.disabled = false;
        btn.textContent = '批量查询';
        box.innerHTML = '<div class="muted">网络错误：' + escapeHtml(err.message) + '</div>';
      });
    });
  }

  var appealJumpForm = document.getElementById('appealJumpForm');
  if (appealJumpForm) {
    appealJumpForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var ip = document.getElementById('appealJumpIp').value.trim();
      if (!ip) {
        document.getElementById('appealJumpIp').focus();
        return;
      }
      window.location.href = '/ip/' + encodeURIComponent(ip) + '#appealBox';
    });
  }

  // tabs
  var tabs = document.querySelectorAll('.tab');
  for (var t = 0; t < tabs.length; t++) {
    tabs[t].addEventListener('click', function () {
      for (var k = 0; k < tabs.length; k++) tabs[k].classList.remove('active');
      this.classList.add('active');
      var target = this.getAttribute('data-tab');
      var panels = ['kwaf', 'curl', 'ipset'];
      for (var p = 0; p < panels.length; p++) {
        document.getElementById('tab-' + panels[p]).hidden = panels[p] !== target;
      }
    });
  }

  // copy buttons
  var copyBtns = document.querySelectorAll('.copy-btn');
  for (var c = 0; c < copyBtns.length; c++) {
    copyBtns[c].addEventListener('click', function () {
      var btn = this;
      var pre = document.getElementById(btn.getAttribute('data-copy'));
      if (!pre) return;
      var txt = pre.textContent;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(function () {
          btn.textContent = '已复制';
          setTimeout(function () { btn.textContent = '复制'; }, 1800);
        }).catch(function () { btn.textContent = '请手动选择复制'; });
      }
    });
  }

  loadOverview();
  setInterval(loadOverview, 60000);

  var params = new URLSearchParams(window.location.search);
  var initialIp = params.get('ip');
  if (initialIp) {
    document.getElementById('lookupInput').value = initialIp;
    doLookup(initialIp);
  }
})();
