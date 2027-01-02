(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const state = { overview: null, scanning: false };
  const esc = (v) => String(v === null || v === undefined ? '' : v);

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined) continue;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = v;
        else node.setAttribute(k, v);
      }
    }
    for (const child of children || []) {
      if (child === null || child === undefined) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function tag(text, cls) { return el('span', { class: 'edr-tag ' + (cls || 'unknown'), text: esc(text) }); }
  function rowKV(label, value) {
    return el('div', { class: 'kv-row' }, [el('b', { text: label }), el('span', { text: esc(value) })]);
  }
  function fmtBytes(n) {
    if (n === null || n === undefined || !Number.isFinite(Number(n))) return '—';
    let v = Number(n); const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0; while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toFixed(i ? 1 : 0) + ' ' + units[i];
  }
  function fmtDuration(sec) {
    if (sec === null || sec === undefined || !Number.isFinite(Number(sec))) return '—';
    let s = Math.max(0, Math.floor(Number(sec))); const d = Math.floor(s / 86400); s %= 86400;
    const h = Math.floor(s / 3600); s %= 3600; const m = Math.floor(s / 60);
    return (d ? d + ' 天 ' : '') + (h ? h + ' 小时 ' : '') + (m ? m + ' 分' : (d || h ? '' : s + ' 秒'));
  }
  function fmtTime(v) {
    if (!v) return '—';
    return typeof v === 'number' ? new Date(v * 1000).toLocaleString('zh-CN', { hour12: false }) : String(v);
  }
  function banner(text) {
    const b = $('edr-banner'); if (!text) { b.hidden = true; b.textContent = ''; return; }
    b.textContent = text; b.hidden = false;
  }
  async function api(path, options) {
    const res = await fetch(path, Object.assign({ credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'application/json' } }, options || {}));
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
      let msg = (data && (data.message || (data.error && data.error.message))) || ('HTTP ' + res.status);
      if (res.status === 401) msg = '登录状态已失效，请返回控制台重新登录（网关登录过期时刷新网关登录页）。';
      const err = new Error(msg); err.status = res.status; throw err;
    }
    return data;
  }
  function errorText(err) { return (err && err.message) || '加载失败'; }

  function renderOverview(d) {
    const h = d.host || {}, mem = d.memory || {}, disk = d.disk || {}, fw = d.firewall || {}, fl = d.failed_logins || {}, weak = d.weak || {}, sig = d.signatures || {};
    $('card-host').textContent = esc(h.hostname || '—');
    $('card-host-sub').textContent = 'kernel ' + esc(h.kernel || '—') + ' · up ' + fmtDuration(h.uptime_seconds);
    $('card-mem').textContent = (mem.used_percent !== null && mem.used_percent !== undefined) ? mem.used_percent + '%' : '—';
    $('card-mem-sub').textContent = fmtBytes(mem.used_bytes) + ' / ' + fmtBytes(mem.total_bytes);
    const loads = Array.isArray(h.loadavg) ? h.loadavg : [];
    $('card-load').textContent = loads.length ? String(loads[0]) : '—';
    $('card-load-sub').textContent = 'CPU ' + esc(h.cpu_count || '—') + ' 核 · 1/5/15m ' + loads.join(' / ');
    $('card-disk').textContent = (disk.used_percent !== null && disk.used_percent !== undefined) ? disk.used_percent + '%' : '—';
    $('card-disk-sub').textContent = fmtBytes(disk.used_bytes) + ' / ' + fmtBytes(disk.total_bytes);
    const pub = Array.isArray(d.public_ports) ? d.public_ports : [];
    $('card-ports').textContent = String(pub.length);
    $('card-ports-sub').textContent = '监听总数 ' + String((d.ports || []).length) + ' · 只读';
    const failed = Number(fl.failed_password || 0) + Number(fl.invalid_user || 0);
    $('card-failed').textContent = String(failed);
    $('card-failed-sub').textContent = fl.available === false ? 'journal 不可用' : '唯一来源 ' + String(fl.unique_sources || 0);
    $('edr-generated').textContent = '采集于 ' + esc(d.generated_at || '—') + ' · 只读 EDR-lite（无 root 深度能力）';

    // memory
    const memPct = Number(mem.used_percent || 0);
    $('mem-bar').style.width = Math.max(0, Math.min(100, memPct)) + '%';
    clear($('mem-detail'));
    [rowKV('已用 / 总计', fmtBytes(mem.used_bytes) + ' / ' + fmtBytes(mem.total_bytes)),
     rowKV('可用', fmtBytes(mem.available_bytes)),
     rowKV('Swap', fmtBytes(mem.swap_used_bytes) + ' / ' + fmtBytes(mem.swap_total_bytes))].forEach((x) => $('mem-detail').appendChild(x));

    // firewall
    clear($('firewall-box')); clear($('firewall-rules'));
    if (!fw.available) {
      $('firewall-box').appendChild(rowKV('UFW', '不可用 / 无法读取'));
    } else {
      $('firewall-box').appendChild(rowKV('UFW 状态', fw.status || 'unknown'));
      $('firewall-box').appendChild(rowKV('规则数', String((fw.rules || []).length)));
      (fw.rules || []).slice(0, 18).forEach((line) => $('firewall-rules').appendChild(el('li', { text: esc(line) })));
      if (!(fw.rules || []).length) $('firewall-rules').appendChild(el('li', { text: '无规则/防火墙未启用' }));
    }

    // ports
    clear($('ports-body'));
    const ports = Array.isArray(d.ports) ? d.ports : [];
    if (!ports.length) $('ports-body').appendChild(el('tr', null, [el('td', { colspan: '6', text: '未读取到监听端口（可能权限/ss 不可用）' })]));
    ports.forEach((p) => {
      const proc = (p.process || '—') + (p.pid ? ' / ' + p.pid : '');
      const unitText = p.unit || '—';
      const actionCell = (p.controllable && p.unit)
        ? el('td', null, [actionButton(p.unit, 'stop', '关闭', p.unit)])
        : el('td', null, [tag(p.unit ? '受保护' : '不可控', 'info')]);
      $('ports-body').appendChild(el('tr', null, [
        el('td', { text: String(p.port) }), el('td', { text: esc(p.address) }), el('td', { text: esc(proc) }),
        el('td', { text: esc(unitText) }),
        el('td', null, [tag(p.public ? '公网' : '回环', p.public ? 'warn' : 'ok')]), actionCell,
      ]));
    });
    renderControlled(d.controlled_services || []);
    renderOutbound(d.outbound || {});

    // failed logins
    clear($('failed-detail'));
    $('failed-detail').appendChild(rowKV('窗口', fl.available === false ? '不可用' : (fl.window_hours || 24) + ' 小时'));
    $('failed-detail').appendChild(rowKV('Failed password', String(fl.failed_password || 0)));
    $('failed-detail').appendChild(rowKV('Invalid user', String(fl.invalid_user || 0)));
    $('failed-detail').appendChild(rowKV('唯一来源', String(fl.unique_sources || 0)));
    (fl.recent || []).slice(-3).forEach((line) => $('failed-detail').appendChild(el('div', { class: 'edr-muted', text: esc(line) })));

    // processes
    clear($('processes-body'));
    const procs = Array.isArray(d.processes_top) ? d.processes_top : [];
    if (!procs.length) $('processes-body').appendChild(el('tr', null, [el('td', { colspan: '5', text: '未读取到进程列表' })]));
    procs.forEach((p) => $('processes-body').appendChild(el('tr', null, [
      el('td', { text: String(p.pid) }), el('td', { text: esc(p.user) }), el('td', { text: String(p.cpu_percent) }),
      el('td', { text: String(p.memory_percent) }), el('td', { text: esc((p.command || '') + ' ' + (p.args || '')).slice(0, 240) }),
    ])));

    // behavior chart
    const samples = ((d.behavior || {}).samples) || [];
    const chart = $('behavior-chart'); clear(chart);
    if (!samples.length) chart.appendChild(el('div', { class: 'edr-chart-empty', text: '暂无采样，稍后刷新。' }));
    else {
      const recent = samples.slice(-48);
      recent.forEach((s) => {
        const bar = el('div', { class: 'bar mem', title: fmtTime(s.t) + ' 内存 ' + esc(s.memory_percent) + '% / 负载 ' + esc(s.load1) + ' / 进程 ' + esc(s.process_count) });
        bar.style.height = Math.max(2, Math.min(100, Number(s.memory_percent || 0))) + '%';
        chart.appendChild(bar);
      });
    }
    clear($('behavior-summary'));
    const last = samples.length ? samples[samples.length - 1] : null;
    $('behavior-summary').appendChild(rowKV('采样数', String(samples.length) + ' / 最多 ' + String((d.behavior || {}).retention_samples || 120)));
    $('behavior-summary').appendChild(rowKV('最新样本', last ? (fmtTime(last.t) + ' · load ' + esc(last.load1) + ' · mem ' + esc(last.memory_percent) + '% · 进程 ' + esc(last.process_count)) : '—'));
    $('behavior-summary').appendChild(rowKV('进程总数', String(d.process_count === null || d.process_count === undefined ? '—' : d.process_count)));
    $('behavior-summary').appendChild(rowKV('运行服务数', String((d.services_running || []).length)));

    // signatures status
    clear($('sig-status'));
    $('sig-status').appendChild(rowKV('加载状态', sig.loaded ? '已加载' : '未加载'));
    $('sig-status').appendChild(rowKV('总特征数', String(sig.total_patterns || 0)));
    $('sig-status').appendChild(rowKV('算法', sig.algorithm || '—'));
    const sb = sig.signature_base || {};
    $('sig-status').appendChild(rowKV('特征库', (sb.repo || '—') + ' · ' + (sb.license || '—')));
    const src = sig.by_source || {};
    $('sig-status').appendChild(rowKV('来源分布', Object.entries(src).map(([k, v]) => k + '=' + v).join(' · ') || '—'));

    // YARA / MalwareBazaar feed status
    clear($('file-sig-status'));
    const yara = d.yara || {}; const hi = d.hash_ioc || {};
    $('file-sig-status').appendChild(rowKV('YARA 引擎', yara.available ? (yara.engine || 'yara-python') + ' · 规则文件 ' + String(yara.rule_files || 0) : ('不可用' + (yara.error ? ' · ' + yara.error : ''))));
    $('file-sig-status').appendChild(rowKV('MalwareBazaar hash IOC', hi.available ? (hi.count || 0) + ' 条' + (hi.fetched_at ? ' · 抓取 ' + hi.fetched_at : '') : '未加载（运行 scripts/edr/fetch_malwarebazaar.py 获取元数据）'));

    // weak
    renderWeak(weak);
  }

  function renderWeak(weak) {
    const checks = (weak && weak.checks) || [];
    const summary = (weak && weak.summary) || {};
    const pill = $('weak-summary');
    pill.textContent = '失败 ' + (summary.fail || 0) + ' · 警告 ' + (summary.warn || 0) + ' · 通过 ' + (summary.pass || 0) + ' · 未知 ' + (summary.unknown || 0);
    pill.className = 'edr-pill' + (summary.fail ? ' bad' : summary.warn ? ' warn' : '');
    const body = $('weak-body'); clear(body);
    if (!checks.length) { body.appendChild(el('tr', null, [el('td', { colspan: '5', text: '无检查结果' })])); return; }
    checks.forEach((c) => body.appendChild(el('tr', null, [
      el('td', { text: esc(c.title) }), el('td', null, [tag(c.status, c.status)]), el('td', null, [tag(c.severity || '—', c.severity || 'info')]),
      el('td', { text: esc(c.detail) }), el('td', { text: esc(c.recommendation) }),
    ])));
  }

  function actionButton(unit, action, label, title) {
    const btn = el('button', { class: 'edr-btn' + (action === 'stop' ? ' danger' : ''), type: 'button', title: title || ('对 ' + unit + ' 执行 ' + action) }, [label]);
    btn.addEventListener('click', () => void portAction(unit, action));
    return btn;
  }

  function renderControlled(list) {
    const body = $('controlled-body'); clear(body);
    if (!list.length) { body.appendChild(el('tr', null, [el('td', { colspan: '4', text: '没有可控服务' })])); return; }
    list.forEach((s) => {
      const active = s.active_state === 'active';
      const action = active ? 'stop' : 'start';
      const ports = (s.ports || []).length ? s.ports.join(', ') : '—';
      body.appendChild(el('tr', null, [
        el('td', null, [el('div', { text: esc(s.label || s.unit) }), el('div', { class: 'edr-muted', text: esc(s.unit) })]),
        el('td', { text: ports }),
        el('td', null, [tag(active ? '运行中' : (s.active_state || '已停止'), active ? 'ok' : 'warn'), el('div', { class: 'edr-muted', text: esc((s.warning || '').slice(0, 100)) })]),
        el('td', null, [actionButton(s.unit, action, active ? '关闭' : '开启', s.warning || s.unit)]),
      ]));
    });
  }

  function renderOutbound(out) {
    const body = $('outbound-body'); clear(body);
    const conns = out.connections || [];
    $('outbound-count').textContent = '活跃外联 ' + (out.count !== undefined ? out.count : conns.length) + ' 条';
    if (out.note) $('outbound-hint').textContent = out.note;
    if (!conns.length) { body.appendChild(el('tr', null, [el('td', { colspan: '7', text: '当前未发现活跃外联 TCP/UDP 连接（仅当前快照；历史外联需 root agent）。' })])); return; }
    conns.forEach((c) => {
      const proc = (c.process || '—') + (c.pid ? ' / ' + c.pid : '');
      const exe = (c.exe || '') + (c.args ? ' ' + c.args : '');
      body.appendChild(el('tr', null, [
        el('td', { text: esc(c.proto + ' / ' + c.state) }), el('td', { text: esc(c.local) }), el('td', { text: esc(c.remote) }),
        el('td', { text: esc(proc) }), el('td', { text: esc(c.user || '—') }), el('td', { text: esc(c.unit || '—') }),
        el('td', { text: esc(exe || c.command || '—').slice(0, 320) }),
      ]));
    });
  }

  async function portAction(unit, action) {
    const verb = action === 'stop' ? '关闭' : '开启';
    if (!window.confirm('确认对 ' + unit + ' 执行「' + verb + '」？\n这会立即改变该服务对应端口的可用性，并写入审计。')) return;
    try {
      const data = await api('/admin/api/edr/ports/action', {
        method: 'POST', headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ unit, action }),
      });
      banner(data.notice || (verb + '操作完成'));
      setTimeout(() => void refresh(), 900);
    } catch (err) {
      banner('操作失败：' + errorText(err));
    }
  }

  function renderSignatures(result) {
    const box = $('sig-results'); clear(box);
    box.appendChild(rowKV('扫描时间', esc(result.generated_at || '—')));
    const scanned = result.scanned || {};
    box.appendChild(rowKV('已扫描', '进程 ' + String(scanned.processes || 0) + ' · SSH 日志行 ' + String(scanned.ssh_log_lines || 0)));
    box.appendChild(rowKV('命中数', String((result.matches || []).length)));
    (result.matches || []).forEach((m) => {
      const node = el('div', { class: 'edr-sig-match' }, [
        el('div', null, [el('b', { text: '[' + esc(m.source) + '] ' + esc(m.category || 'unknown') + ' · ' + esc(m.severity || '') }), el('span', { class: 'edr-muted', text: ' ' + esc(m.source || '') + ' / ' + esc(m.id || '') })]),
        el('div', { class: 'edr-sig-pattern', text: esc(m.pattern) }),
        el('div', { class: 'edr-muted', text: esc(m.description || '') }),
        el('div', { class: 'edr-muted', text: esc(m.context || '') }),
      ]);
      box.appendChild(node);
    });
    if (!(result.matches || []).length) box.appendChild(el('div', { class: 'edr-muted', text: '未命中特征码（不代表绝对安全；无 root 仅扫描进程命令行与 SSH 日志）。' }));
    box.appendChild(el('div', { class: 'edr-hint', text: esc(result.note || '') }));
  }

  async function refresh() {
    banner('');
    const btn = $('edr-refresh'); if (btn) btn.disabled = true;
    try {
      const data = await api('/admin/api/edr/overview');
      state.overview = data;
      renderOverview(data);
    } catch (err) {
      banner(errorText(err));
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function scan() {
    if (state.scanning) return;
    state.scanning = true; const btn = $('scan-btn'); if (btn) btn.disabled = true;
    const box = $('sig-results'); clear(box); box.appendChild(el('div', { class: 'edr-muted', text: '正在扫描进程命令行与 SSH 日志…' }));
    try {
      const data = await api('/admin/api/edr/scan-signatures', { method: 'POST', headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' }, body: '{}' });
      renderSignatures(data);
    } catch (err) {
      clear(box); box.appendChild(el('div', { class: 'edr-muted', text: '扫描失败：' + errorText(err) }));
    } finally {
      state.scanning = false; if (btn) btn.disabled = false;
    }
  }

  async function scanFiles() {
    const btn = $('file-scan-btn'); if (btn) btn.disabled = true;
    const box = $('file-scan-results'); clear(box); box.appendChild(el('div', { class: 'edr-muted', text: '正在扫描可读文件（YARA + hash IOC + AC）…' }));
    try {
      const data = await api('/admin/api/edr/scan-files', { method: 'POST', headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' }, body: '{}' });
      clear(box);
      box.appendChild(rowKV('扫描时间', esc(data.generated_at || '—')));
      box.appendChild(rowKV('扫描文件数', String(data.scanned_files || 0) + ' · 跳过 ' + String(data.skipped_count || 0) + ' · ' + fmtBytes(data.scanned_bytes)));
      box.appendChild(rowKV('YARA / hash IOC', (data.yara && data.yara.available ? 'YARA 已加载 ' + (data.yara.rule_files || 0) + ' 规则' : 'YARA 不可用') + ' · hash IOC ' + ((data.hash_ioc || {}).count || 0)));
      box.appendChild(rowKV('命中', String((data.findings || []).length)));
      if (!(data.findings || []).length) box.appendChild(el('div', { class: 'edr-muted', text: '未命中（仅覆盖可读目录；不代表系统无恶意文件）。' }));
      (data.findings || []).forEach((f) => {
        box.appendChild(el('div', { class: 'edr-sig-match' }, [
          el('div', null, [el('b', { text: '[' + esc(f.source) + '] ' + esc(f.severity || '') + ' · ' + esc(f.rule || '') })]),
          el('div', { class: 'edr-muted', text: esc(f.path || '') }),
          el('div', { class: 'edr-muted', text: 'sha256 ' + esc(f.sha256 || '') + ' · ' + fmtBytes(f.size) }),
          el('div', { class: 'edr-sig-pattern', text: esc(f.pattern || f.detail || '') }),
        ]));
      });
      if (data.note) box.appendChild(el('div', { class: 'edr-hint', text: data.note }));
    } catch (err) {
      clear(box); box.appendChild(el('div', { class: 'edr-muted', text: '文件扫描失败：' + errorText(err) }));
    } finally { if (btn) btn.disabled = false; }
  }

  $('edr-refresh').addEventListener('click', () => void refresh());
  $('scan-btn').addEventListener('click', () => void scan());
  $('file-scan-btn').addEventListener('click', () => void scanFiles());
  void refresh();
})();
