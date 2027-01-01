'use strict';

/* ==========================================================================
 * 观澜 · 行为风险引擎 —— 管理控制台逻辑
 *
 * 设计约定：
 * 1. 所有接口数据一律通过 DOM API + textContent 渲染，禁止拼 innerHTML；
 * 2. 不含任何内联事件/内联样式，满足严格 CSP（style-src 'self' / script-src 'self'）；
 *    动态进度条宽度通过 CSSOM（element.style.width）设置，不写入 style 属性文本；
 * 3. 统一错误模型：展示 error.message / user_action / request_id；
 *    401 回登录遮罩，429 显示等待秒数并禁用重试；
 * 4. 路由使用 location.hash（#overview / #decisions / #appeals / #policy / #audit），支持刷新直达。
 * ========================================================================== */
(function () {
  /* ======================================================================
   * 一、常量与文案映射
   * ==================================================================== */
  const VIEW_META = {
    overview: { title: '概览', subtitle: '服务运行态势与最近动态' },
    decisions: { title: '判定记录', subtitle: '每一次自动判定都可追溯、可人工干预' },
    appeals: { title: '申诉工单', subtitle: '人工复核用户申诉，维护正常访问体验' },
    policy: { title: '策略与模型', subtitle: '阈值、动作 TTL 与失败策略；保存后即时生效' },
    audit: { title: '审计日志', subtitle: '管理操作的完整留痕，便于回溯与追责' },
  };
  const ORDERED_VIEWS = ['overview', 'decisions', 'appeals', 'policy', 'audit'];

  const ACTIONS = ['allow', 'challenge', 'throttle', 'block'];
  const ACTION_META = {
    allow: { label: '放行', tone: 'allow' },
    challenge: { label: '挑战', tone: 'challenge' },
    throttle: { label: '限流', tone: 'throttle' },
    block: { label: '拦截', tone: 'block' },
  };

  const REASON_LABELS = {
    high_frequency: '高频访问',
    behavior_anomaly: '行为异常',
    path_sequence_anomaly: '路径序列异常',
    fingerprint_inconsistency: '指纹不一致',
    high_failure_rate: '失败率偏高',
    proxy_signals: '代理/网络环境风险',
    automation_detected: '自动化特征',
    model_anomaly: '模型异常分',
    dos_flood: 'DoS 洪泛',
    cc_attack: 'CC 攻击',
    nping_attack: 'NPING/网络攻击',
    shield_mode: '坚盾守护：可疑流量拒绝',
    manual_allow: '人工放行',
    degraded_allow: '降级放行',
    degraded_throttle: '降级限流',
  };

  const APPEAL_STATUS_META = {
    pending: { label: '待处理', tone: 'pending', desc: '申诉已提交，等待安全团队审核。预计 1–2 个工作日内处理。' },
    escalated: { label: '升级人工', tone: 'escalated', desc: '申诉已升级至人工复核，处理时间可能稍长，请耐心等待。' },
    released: { label: '已放行', tone: 'released', desc: '申诉已通过，相关访问限制已解除。请稍后重新尝试。' },
    upheld: { label: '维持原判', tone: 'upheld', desc: '经复核，原判定维持不变。如仍有疑问，可通过工单中的联系方式联系我们。' },
  };

  const AUDIT_ACTION_META = {
    'admin.login': { label: '登录', tone: 'teal' },
    'admin.login_failed': { label: '登录失败', tone: 'rose' },
    'admin.logout': { label: '退出登录', tone: 'slate' },
    'appeal.review': { label: '审核申诉', tone: 'indigo' },
    'appeal.submitted': { label: '提交申诉', tone: 'blue' },
    'decision.manual_release': { label: '手动放行', tone: 'teal' },
    'policy.reload': { label: '重载策略', tone: 'amber' },
    'policy.update': { label: '调整策略', tone: 'violet' },
    'emergency.enable': { label: '紧急关停', tone: 'rose' },
    'emergency.disable': { label: '恢复业务', tone: 'teal' },
    'shield.enable': { label: '开启坚盾守护', tone: 'blue' },
    'shield.disable': { label: '退出坚盾守护', tone: 'teal' },
  };

  const REVIEW_ACTIONS = {
    release: { label: '放行', busyLabel: '正在放行…', icon: 'check' },
    uphold: { label: '维持原判', busyLabel: '正在处理…', icon: 'shield' },
    escalate: { label: '升级人工', busyLabel: '正在处理…', icon: 'clock' },
  };

  /** 分项信号展示顺序与中文名（与策略权重键一致）。 */
  const SIGNAL_LIST = [
    ['ip_frequency', 'IP 访问频率'],
    ['ua_frequency', 'UA 访问频率'],
    ['request_interval', '请求间隔异常'],
    ['behavior_anomaly', '行为异常'],
    ['path_sequence', '路径序列异常'],
    ['fingerprint_consistency', '指纹一致性'],
    ['failure_rate', '失败率'],
    ['proxy_signals', '代理 / 网络信号'],
    ['automation', '自动化特征'],
    ['dos_flood', 'DoS 洪泛'],
    ['cc_attack', 'CC 攻击'],
    ['nping_attack', 'NPING / 网络层攻击'],
  ];
  const SIGNAL_LABELS = Object.fromEntries(SIGNAL_LIST);

  const SCENE_LABELS = { browse: '浏览', login: '登录', payment: '支付' };
  const FAIL_MODE_LABELS = { fail_open: '故障时放行（fail_open）', fail_closed: '故障时拒绝（fail_closed）' };
  const MODEL_MODE_LABELS = { rules_only: '仅规则引擎', hybrid: '规则 + 模型', model: '模型参与', disabled: '未启用' };
  const TARGET_TYPE_LABELS = { policy: '策略', appeal: '申诉工单', decision: '判定记录', admin: '管理端', session: '会话', system: '系统', service: '服务' };
  const THRESHOLD_LABELS = { challenge: '挑战', throttle: '限流', block: '拦截' };
  const THRESHOLD_BOUNDS = { challenge: [0.01, 0.98], throttle: [0.02, 0.99], block: [0.03, 0.99] };
  const TTL_LABELS = { allow: '放行', challenge: '挑战', throttle: '限流', block: '拦截' };
  const POLICY_FIELD_LABELS = {
    thresholds: '判定阈值',
    action_ttl_seconds: '动作 TTL',
    fail_mode: '失败策略',
    weights: '权重',
  };

  /* ======================================================================
   * 二、DOM 与格式化工具
   * ==================================================================== */
  const SVG_NS = 'http://www.w3.org/2000/svg';

  /** 图标定义：字符串为 path d，对象为其他 SVG 元素。全部为自绘/通用几何线条。 */
  const ICON_DEFS = {
    refresh: ['M20.5 12a8.5 8.5 0 1 1-2.6-6.1', 'M20.5 4.5v5h-5'],
    shield: ['M12 3 4.8 5.9v5.4c0 4.5 3 7.8 7.2 9.5 4.2-1.7 7.2-5 7.2-9.5V5.9L12 3Z', 'm9 11.8 2.2 2.2 3.9-4.2'],
    user: [{ tag: 'circle', cx: 12, cy: 8, r: 4 }, 'M4.5 20.5a7.5 7.5 0 0 1 15 0'],
    activity: ['M3 12h4l2.6-7 4.8 14 2.6-7h4'],
    check: ['m5 12.5 4.4 4.4L19 7'],
    inbox: ['M4 13.2h4.2l1.4 2.8h4.8l1.4-2.8H20', 'M6 4.5h12l2 8.7v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-5l2-8.7Z'],
    clock: [{ tag: 'circle', cx: 12, cy: 12, r: 8.5 }, 'M12 7.2V12l3.2 2.2'],
    ban: [{ tag: 'circle', cx: 12, cy: 12, r: 8.5 }, 'm6 6 12 12'],
    alert: ['M12 3.2 2.7 20h18.6L12 3.2Z', 'M12 9.2v5.2', 'M12 17.4h.01'],
    info: [{ tag: 'circle', cx: 12, cy: 12, r: 9 }, 'M12 11v5.2', 'M12 7.8h.01'],
    copy: [{ tag: 'rect', x: 9, y: 9, width: 11, height: 11, rx: 2.5 }, 'M5.5 15V6a2.5 2.5 0 0 1 2.5-2.5h9'],
    close: ['M6 6l12 12', 'M18 6 6 18'],
    search: [{ tag: 'circle', cx: 11, cy: 11, r: 7 }, 'm20 20-3.8-3.8'],
    chevronDown: ['m6 9.2 6 6 6-6'],
    chevronLeft: ['m14.8 6-6 6 6 6'],
    chevronRight: ['m9.2 6 6 6-6 6'],
    arrowRight: ['M4.5 12h14.5', 'm13.5 6.2 6 5.8-6 5.8'],
    external: ['M14 4h6v6', 'M20 4 10.5 13.5', 'M18 14v4.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10'],
    download: ['M12 3.5v11', 'm7.5 10 4.5 4.5 4.5-4.5', 'M4.5 20h15'],
    file: ['M14 3.5H7.2A2.2 2.2 0 0 0 5 5.7v12.6a2.2 2.2 0 0 0 2.2 2.2h9.6a2.2 2.2 0 0 0 2.2-2.2V8.5l-5-5Z', 'M14 3.5v5h5'],
    trash: ['M4 7h16', 'M9.5 7V4.5h5V7', 'm6.5 7 .8 12.2h9.4L17.5 7', 'M10 11v5', 'M14 11v5'],
    upload: ['M12 16V4.5', 'm7.5 9 4.5-4.5L16.5 9', 'M4.5 20h15'],
    lock: [{ tag: 'rect', x: 5, y: 10.5, width: 14, height: 9.5, rx: 2.2 }, 'M8.2 10.5V8a3.8 3.8 0 0 1 7.6 0v2.5', 'M12 14.5v2.2'],
    sliders: ['M4 7h9', 'M17 7h3', 'M4 12h3', 'M11 12h9', 'M4 17h11', 'M19 17h1', { tag: 'circle', cx: 15, cy: 7, r: 2 }, { tag: 'circle', cx: 9, cy: 12, r: 2 }, { tag: 'circle', cx: 17, cy: 17, r: 2 }],
    book: ['M5 4.5h9.5A3.5 3.5 0 0 1 18 8v12H8a3 3 0 0 1-3-3V4.5Z', 'M5 17a3 3 0 0 1 3-3h10', 'M8.5 8.5h6'],
    tag: ['M20 12.5 12.5 20a2 2 0 0 1-2.8 0L4 14.3V4h10.3l5.7 5.7a2 2 0 0 1 0 2.8Z', { tag: 'circle', cx: 8.5, cy: 8.5, r: 1.3 }],
    eye: ['M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z', { tag: 'circle', cx: 12, cy: 12, r: 3 }],
    eyeOff: ['M4 4l16 16', 'M9.9 5.9A9.7 9.7 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a16.4 16.4 0 0 1-3.3 4.1', 'M6.2 6.8A16 16 0 0 0 2.5 12S6 18.5 12 18.5c1.4 0 2.7-.3 3.9-.8', 'M9.9 9.9a3 3 0 0 0 4.2 4.2'],
    cpu: [{ tag: 'rect', x: 6, y: 6, width: 12, height: 12, rx: 2.5 }, { tag: 'rect', x: 9.5, y: 9.5, width: 5, height: 5, rx: 1 }, 'M9 3v3', 'M15 3v3', 'M9 18v3', 'M15 18v3', 'M3 9h3', 'M3 15h3', 'M18 9h3', 'M18 15h3'],
    database: [{ tag: 'ellipse', cx: 12, cy: 6, rx: 7.5, ry: 3 }, 'M4.5 6v6c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V6', 'M4.5 12v6c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3v-6'],
    layers: ['m12 3 8.5 4.5L12 12 3.5 7.5 12 3Z', 'm3.5 12 8.5 4.5 8.5-4.5', 'm3.5 16.5 8.5 4.5 8.5-4.5'],
  };

  function svgIcon(name, size = 18) {
    const defs = ICON_DEFS[name] || ICON_DEFS.info;
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    for (const def of defs) {
      if (typeof def === 'string') {
        const path = document.createElementNS(SVG_NS, 'path');
        path.setAttribute('d', def);
        svg.appendChild(path);
      } else {
        const node = document.createElementNS(SVG_NS, def.tag || 'path');
        for (const key of Object.keys(def)) {
          if (key !== 'tag') node.setAttribute(key, String(def[key]));
        }
        svg.appendChild(node);
      }
    }
    return svg;
  }

  function appendChildren(parent, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false || child === true) continue;
      if (Array.isArray(child)) {
        appendChildren(parent, child);
      } else if (child instanceof Node) {
        parent.appendChild(child);
      } else {
        parent.appendChild(document.createTextNode(String(child)));
      }
    }
  }

  /**
   * 轻量 DOM 构建器。字符串子节点一律走 textContent（不经 HTML 解析），
   * 因此所有接口数据天然被转义，杜绝 XSS。
   */
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        const value = attrs[key];
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') {
          el.className = value;
        } else if (key === 'dataset') {
          for (const dk of Object.keys(value)) {
            if (value[dk] !== null && value[dk] !== undefined) el.dataset[dk] = String(value[dk]);
          }
        } else if (key === 'on') {
          for (const evt of Object.keys(value)) {
            if (typeof value[evt] === 'function') el.addEventListener(evt, value[evt]);
          }
        } else if (key === 'text') {
          el.textContent = value;
        } else if (value === true) {
          el.setAttribute(key, '');
        } else {
          el.setAttribute(key, String(value));
        }
      }
    }
    appendChildren(el, children);
    return el;
  }

  /** 数值格式化（千分位）。 */
  const intFormatter = new Intl.NumberFormat('zh-CN');
  function fmtInt(value) {
    const n = Number(value);
    return Number.isFinite(n) ? intFormatter.format(Math.trunc(n)) : '—';
  }
  function toNum(value, fallback = 0) {
    const n = Number(value);
    return Number.isFinite(n) ? n : fallback;
  }
  function clamp(n, min, max) {
    return Math.min(max, Math.max(min, n));
  }
  function fmtPct(part, total) {
    const p = Number(part);
    const t = Number(total);
    if (!Number.isFinite(p) || !Number.isFinite(t) || t <= 0) return '0%';
    const s = ((p / t) * 100).toFixed(1);
    return `${s.endsWith('.0') ? s.slice(0, -2) : s}%`;
  }
  function fmtScore(value) {
    const n = Number(value);
    return Number.isFinite(n) ? n.toFixed(2) : '—';
  }
  function fmtWeight(value) {
    const n = Number(value);
    return Number.isFinite(n) ? n.toFixed(2) : '—';
  }
  function fmtBytes(value) {
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0) return '—';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  }
  function fmtTtl(seconds) {
    const n = Number(seconds);
    if (!Number.isFinite(n)) return '—';
    const s = Math.trunc(n);
    if (s >= 60) return `${fmtInt(s)} 秒（约 ${Math.round(s / 60)} 分钟）`;
    return `${fmtInt(s)} 秒`;
  }

  /* ---- 时间：后端为 ISO 8601 UTC，统一用 Intl.DateTimeFormat('zh-CN') 转本地时间 ---- */
  const dateFormatter = new Intl.DateTimeFormat('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' });
  const clockFormatter = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  function parseDate(value) {
    if (!value) return null;
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  function fmtDateTime(value) {
    const d = parseDate(value);
    if (!d) return typeof value === 'string' && value ? value : '—';
    return `${dateFormatter.format(d)} ${clockFormatter.format(d)}`;
  }
  function timeCell(value) {
    const d = parseDate(value);
    if (!d) return h('span', { class: 'muted-dash' }, '—');
    return h(
      'time',
      { class: 'time-cell', datetime: String(value), title: fmtDateTime(value) },
      h('span', { class: 'time-date' }, dateFormatter.format(d)),
      h('span', { class: 'time-clock' }, clockFormatter.format(d)),
    );
  }

  /* ---- 安全链接：只允许站内路径或 http(s) 绝对地址，杜绝 javascript: 注入 ---- */
  function safeHref(url) {
    if (typeof url !== 'string') return null;
    const raw = url.trim();
    if (!raw) return null;
    if (raw.startsWith('/') && !raw.startsWith('//') && !raw.startsWith('/\\')) return raw;
    try {
      const parsed = new URL(raw, window.location.origin);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        if (parsed.origin === window.location.origin) return parsed.pathname + parsed.search + parsed.hash;
        return parsed.href;
      }
    } catch (err) {
      /* 非法 URL 一律拒绝 */
    }
    return null;
  }

  /* ======================================================================
   * 三、状态
   * ==================================================================== */
  const state = {
    session: null,
    gateVisible: false,
    view: 'overview',
    modalLocked: false,
    modalOnClose: null,
    modalReturnFocus: null,
    drawerReturnFocus: null,
    refreshBusy: false,
    loginBusy: false,
    loginRevealed: false,

    overview: null,
    overviewLoading: false,
    overviewError: null,
    overviewSeq: 0,

    decisions: {
      filters: { page: 1, pageSize: 20, action: '', q: '' },
      searchDraft: '',
      data: null,
      loading: false,
      error: null,
      expanded: new Set(),
    },
    decisionsSeq: 0,

    appeals: {
      filters: { page: 1, pageSize: 20, status: '' },
      data: null,
      loading: false,
      error: null,
    },
    appealsSeq: 0,

    drawer: null,
    drawerSeq: 0,

    policy: {
      data: null,
      loading: false,
      error: null,
      form: null,
      baseline: null,
      dirty: false,
      saving: null,
      cooldown: { save: 0, reload: 0 },
    },
    policySeq: 0,

    audit: {
      filters: { page: 1, pageSize: 20 },
      data: null,
      loading: false,
      error: null,
      expanded: new Set(),
    },
    auditSeq: 0,

    release: null,
    emergency: { enabled: false, message: '', loaded: false, busy: false },
    shield: { enabled: false, message: '', loaded: false, busy: false, activated_by: null, reason: '' },
  };

  /* ======================================================================
   * 四、DOM 引用
   * ==================================================================== */
  const els = {
    bootScreen: document.getElementById('boot-screen'),
    bootText: document.getElementById('boot-text'),
    bootSpinner: document.getElementById('boot-spinner'),
    bootError: document.getElementById('boot-error'),
    loginGate: document.getElementById('login-gate'),
    loginForm: document.getElementById('login-form'),
    loginToken: document.getElementById('login-token'),
    loginTokenToggle: document.getElementById('login-token-toggle'),
    loginTokenError: document.getElementById('login-token-error'),
    loginSubmit: document.getElementById('login-submit'),
    loginError: document.getElementById('login-error'),
    loginNotice: document.getElementById('login-notice'),
    app: document.getElementById('admin-app'),
    nav: document.querySelector('.nav'),
    navItems: Array.from(document.querySelectorAll('.nav-item')),
    pageTitle: document.getElementById('page-title'),
    pageSubtitle: document.getElementById('page-subtitle'),
    envPill: document.getElementById('env-pill'),
    svcPill: document.getElementById('svc-pill'),
    svcText: document.getElementById('svc-text'),
    policyPill: document.getElementById('policy-pill'),
    policyVersion: document.getElementById('policy-version'),
    emergencyBtn: document.getElementById('emergency-btn'),
    emergencyBtnLabel: document.getElementById('emergency-btn-label'),
    emergencyBanner: document.getElementById('emergency-banner'),
    emergencyBannerText: document.getElementById('emergency-banner-text'),
    shieldBtn: document.getElementById('shield-btn'),
    shieldBtnLabel: document.getElementById('shield-btn-label'),
    shieldBanner: document.getElementById('shield-banner'),
    shieldBannerText: document.getElementById('shield-banner-text'),
    refreshBtn: document.getElementById('refresh-btn'),
    logoutBtn: document.getElementById('logout-btn'),
    viewRoot: document.getElementById('view-root'),
    toastRoot: document.getElementById('toast-root'),
    modalRoot: document.getElementById('modal-root'),
    drawerRoot: document.getElementById('drawer-root'),
  };

  /* ======================================================================
   * 五、统一 API 层与错误模型
   * ==================================================================== */
  class ApiError extends Error {
    constructor(info) {
      super((info && info.message) || '请求未成功');
      this.name = 'ApiError';
      this.status = info && Number.isFinite(Number(info.status)) ? Number(info.status) : 0;
      this.code = (info && info.code) || 'UNKNOWN';
      this.user_action = (info && info.user_action) || '';
      this.retry_after = info && info.retry_after !== null && info.retry_after !== undefined && Number.isFinite(Number(info.retry_after)) ? Number(info.retry_after) : null;
      this.appeal_url = (info && info.appeal_url) || null;
      this.request_id = (info && info.request_id) || null;
    }
  }

  function defaultErrorMessage(status) {
    switch (status) {
      case 400:
        return '请求参数有误，请检查后重试。';
      case 401:
        return '登录状态已失效，请重新登录。';
      case 403:
        return '当前账号无权执行此操作。';
      case 404:
        return '请求的资源不存在或已被删除。';
      case 409:
        return '当前状态已发生变化，请刷新后重试。';
      case 413:
        return '提交内容过大，请压缩后重试。';
      case 415:
        return '不支持的请求格式。';
      case 429:
        return '请求过于频繁，请稍后再试。';
      case 500:
        return '服务内部错误，请稍后重试。';
      case 503:
        return '服务暂时不可用，请稍后重试。';
      default:
        return `请求未能完成（HTTP ${status || '—'}），请稍后重试。`;
    }
  }

  /**
   * 统一 fetch 封装：
   * - 同源 + credentials: same-origin；JSON 请求自动序列化；
   * - 非 2xx 一律解析统一错误格式；非 JSON 响应只展示通用文案 + X-Request-ID；
   * - 401（非登录接口）自动切回登录遮罩；429 抛出 retry_after 供上层倒计时。
   */
  async function api(path, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const hasBody = options.body !== undefined;
    const headers = { Accept: 'application/json' };
    if (hasBody) headers['Content-Type'] = 'application/json';
    let response;
    try {
      response = await fetch(path, {
        method,
        credentials: 'same-origin',
        cache: 'no-store',
        headers,
        body: hasBody ? JSON.stringify(options.body) : undefined,
      });
    } catch (err) {
      throw new ApiError({
        status: 0,
        code: 'NETWORK_ERROR',
        message: '无法连接到风险引擎服务。',
        user_action: '请确认服务正在运行、网络连接正常后重试。',
        request_id: null,
      });
    }

    let payload = null;
    const contentType = (response.headers.get('content-type') || '').toLowerCase();
    if (contentType.includes('application/json')) {
      try {
        payload = await response.json();
      } catch (err) {
        payload = null;
      }
    }

    if (!response.ok) {
      const rawError = payload && typeof payload === 'object' && payload.error && typeof payload.error === 'object' ? payload.error : {};
      const rid = (payload && typeof payload === 'object' && payload.request_id) || response.headers.get('x-request-id') || null;
      const errorInfo = new ApiError({
        status: response.status,
        code: typeof rawError.code === 'string' && rawError.code ? rawError.code : `HTTP_${response.status}`,
        message: typeof rawError.message === 'string' && rawError.message ? rawError.message : defaultErrorMessage(response.status),
        user_action: typeof rawError.user_action === 'string' ? rawError.user_action : '',
        retry_after: rawError.retry_after,
        appeal_url: rawError.appeal_url,
        request_id: rid,
      });
      if (response.status === 401 && options.auth !== false && path !== '/admin/login') {
        handleSessionExpired(errorInfo);
      }
      throw errorInfo;
    }

    if (!payload || typeof payload !== 'object') {
      throw new ApiError({
        status: response.status,
        code: 'INVALID_RESPONSE',
        message: '服务返回了无法解析的响应。',
        user_action: '请稍后重试；若问题持续，请联系服务运维。',
        request_id: response.headers.get('x-request-id') || null,
      });
    }
    return payload;
  }

  /* ======================================================================
   * 六、通用反馈组件：toast / 复制 / 倒计时 / 错误面板 / 模态框 / 抽屉
   * ==================================================================== */
  function toast(message, type = 'success', options = {}) {
    if (!els.toastRoot) return;
    const text = typeof message === 'string' && message ? message : '操作已完成';
    const iconName = type === 'success' ? 'check' : type === 'error' ? 'alert' : type === 'info' ? 'info' : 'info';
    const node = h(
      'div',
      { class: `toast toast-${type}`, role: type === 'error' ? 'alert' : 'status' },
      h('span', { class: 'toast-icon', 'aria-hidden': 'true' }, svgIcon(iconName, 16)),
      h('span', { class: 'toast-msg' }, text),
      h('button', { type: 'button', class: 'toast-close', 'aria-label': '关闭提示', on: { click: () => remove() } }, svgIcon('close', 14)),
    );
    let timer = null;
    function remove() {
      if (timer) clearTimeout(timer);
      node.classList.add('is-leaving');
      setTimeout(() => node.remove(), 180);
    }
    els.toastRoot.appendChild(node);
    while (els.toastRoot.childElementCount > 4) els.toastRoot.firstElementChild.remove();
    timer = setTimeout(remove, Number.isFinite(options.duration) ? options.duration : type === 'error' ? 6500 : 4200);
    node.addEventListener('mouseenter', () => {
      if (timer) clearTimeout(timer);
    });
  }

  async function copyText(text, label = '内容') {
    const value = text === null || text === undefined ? '' : String(text);
    if (!value) {
      toast('没有可复制的内容。', 'info');
      return;
    }
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value);
      } else {
        const proxy = document.createElement('textarea');
        proxy.value = value;
        proxy.setAttribute('readonly', '');
        proxy.className = 'clipboard-proxy';
        document.body.appendChild(proxy);
        proxy.select();
        const ok = document.execCommand('copy');
        proxy.remove();
        if (!ok) throw new Error('copy-failed');
      }
      toast(`${label}已复制到剪贴板。`, 'success', { duration: 2000 });
    } catch (err) {
      toast('复制失败，请手动选中文本后复制。', 'error');
    }
  }

  function copyBtn(text, label = '内容', options = {}) {
    const value = text === null || text === undefined ? '' : String(text);
    return h(
      'button',
      {
        type: 'button',
        class: `icon-btn${options.className ? ` ${options.className}` : ''}`,
        'aria-label': `复制${label}`,
        title: `复制${label}`,
        on: {
          click: (event) => {
            event.stopPropagation();
            void copyText(value, label);
          },
        },
      },
      svgIcon('copy', options.size || 14),
    );
  }

  function iconBtn(icon, ariaLabel, onClick, options = {}) {
    return h(
      'button',
      {
        type: 'button',
        class: `icon-btn${options.className ? ` ${options.className}` : ''}`,
        id: options.id || null,
        'aria-label': ariaLabel,
        title: options.title || ariaLabel,
        on: { click: onClick },
      },
      svgIcon(icon, options.size || 16),
    );
  }

  /** 统一按钮构建：label 放在 .btn-label 中，便于 loading / 倒计时时切换文案。 */
  function btn(label, options = {}) {
    const variant = options.variant || 'secondary';
    const size = options.size === 'sm' ? ' btn-sm' : options.size === 'lg' ? ' btn-lg' : '';
    return h(
      'button',
      {
        type: options.type || 'button',
        id: options.id || null,
        class: `btn btn-${variant}${size}${options.className ? ` ${options.className}` : ''}`,
        title: options.title || null,
        'aria-label': options.ariaLabel || null,
        disabled: options.disabled === true,
        on: options.onClick ? { click: options.onClick } : null,
      },
      options.icon ? h('span', { class: 'btn-icon', 'aria-hidden': 'true' }, svgIcon(options.icon, options.iconSize || 15)) : null,
      h('span', { class: 'btn-label' }, label),
    );
  }

  function setBtnBusy(button, busy, busyLabel, idleLabel) {
    if (!button) return;
    button.disabled = Boolean(busy);
    button.classList.toggle('is-loading', Boolean(busy));
    const labelEl = button.querySelector('.btn-label');
    if (labelEl) labelEl.textContent = busy ? busyLabel : idleLabel;
  }

  /** 429 后让主操作按钮进入倒计时禁用态；倒计时结束自动恢复。 */
  function cooldownButton(button, seconds, idleLabel) {
    if (!button || !(Number(seconds) > 0)) return;
    let remain = Math.ceil(Number(seconds));
    const labelEl = button.querySelector('.btn-label');
    button.disabled = true;
    button.classList.add('is-cooling');
    if (labelEl) labelEl.textContent = `请等待 ${remain} 秒`;
    const timer = setInterval(() => {
      if (!button.isConnected) {
        clearInterval(timer);
        return;
      }
      remain -= 1;
      if (remain <= 0) {
        clearInterval(timer);
        button.disabled = false;
        button.classList.remove('is-cooling');
        if (labelEl) labelEl.textContent = idleLabel;
      } else if (labelEl) {
        labelEl.textContent = `请等待 ${remain} 秒`;
      }
    }, 1000);
  }

  /**
   * 统一错误面板：
   * - 展示 error.message / user_action / request_id（可复制）/ error.code；
   * - 429 显示等待秒数，重试按钮进入倒计时；
   * - 支持传入 onRetry 重试当前操作。
   */
  function errorPanel(err, options = {}) {
    const info = err || {};
    const message = typeof info.message === 'string' && info.message ? info.message : '操作未能完成。';
    const userAction = typeof info.user_action === 'string' ? info.user_action : '';
    const retryAfter = Number.isFinite(Number(info.retry_after)) && Number(info.retry_after) > 0 ? Math.ceil(Number(info.retry_after)) : 0;
    const requestId = info.request_id ? String(info.request_id) : '';
    const code = info.code ? String(info.code) : '';

    const actions = [];
    if (typeof options.onRetry === 'function') {
      const retryBtn = h(
        'button',
        { type: 'button', class: 'btn btn-secondary btn-sm error-retry', on: { click: () => options.onRetry() } },
        h('span', { class: 'btn-icon', 'aria-hidden': 'true' }, svgIcon('refresh', 14)),
        h('span', { class: 'btn-label' }, options.retryLabel || '重试'),
      );
      actions.push(retryBtn);
      if (retryAfter > 0) {
        const labelEl = retryBtn.querySelector('.btn-label');
        let remain = retryAfter;
        retryBtn.disabled = true;
        labelEl.textContent = `请等待 ${remain} 秒`;
        const timer = setInterval(() => {
          if (!retryBtn.isConnected) {
            clearInterval(timer);
            return;
          }
          remain -= 1;
          if (remain <= 0) {
            clearInterval(timer);
            retryBtn.disabled = false;
            labelEl.textContent = options.retryLabel || '重试';
            if (typeof options.onCooldownEnd === 'function') options.onCooldownEnd();
          } else {
            labelEl.textContent = `请等待 ${remain} 秒`;
          }
        }, 1000);
      }
    }

    const meta = [];
    if (requestId) {
      meta.push(
        h(
          'span',
          { class: 'error-rid' },
          h('span', { class: 'error-rid-label' }, 'request_id'),
          h('code', { class: 'error-rid-value' }, requestId),
          copyBtn(requestId, ' request_id', { className: 'icon-btn-xs' }),
        ),
      );
    }
    if (code) meta.push(h('span', { class: 'error-code' }, code));
    let appealLink = null;
    if (info.appeal_url) {
      const href = safeHref(info.appeal_url);
      if (href) {
        appealLink = h(
          'a',
          { class: 'text-link error-link', href, target: '_blank', rel: 'noopener' },
          '前往申诉页',
          svgIcon('external', 12),
        );
      }
    }

    return h(
      'div',
      {
        class: `error-panel${options.compact ? ' is-compact' : ''}${options.className ? ` ${options.className}` : ''}`,
        role: 'alert',
        tabindex: '-1',
      },
      h('div', { class: 'error-panel-icon', 'aria-hidden': 'true' }, svgIcon('alert', 20)),
      h(
        'div',
        { class: 'error-panel-main' },
        h('p', { class: 'error-panel-title' }, message),
        userAction ? h('p', { class: 'error-panel-action' }, userAction) : null,
        retryAfter > 0 ? h('p', { class: 'error-panel-wait' }, `已触发频率限制：请等待 ${retryAfter} 秒后重试。`) : null,
        options.extra ? h('p', { class: 'error-panel-extra' }, options.extra) : null,
        meta.length || appealLink ? h('div', { class: 'error-panel-meta' }, meta, appealLink) : null,
      ),
      actions.length ? h('div', { class: 'error-panel-actions' }, actions) : null,
    );
  }

  /* ---- 滚动锁定 & 焦点管理 ---- */
  function updateScrollLock() {
    const open = els.modalRoot.childElementCount > 0 || els.drawerRoot.childElementCount > 0;
    document.documentElement.classList.toggle('overlay-open', open);
  }

  function getFocusable(container) {
    if (!container) return [];
    return Array.from(
      container.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'),
    ).filter((el) => el.getClientRects().length > 0);
  }

  function trapFocus(container, event) {
    const nodes = getFocusable(container);
    if (!nodes.length) {
      event.preventDefault();
      return;
    }
    const first = nodes[0];
    const last = nodes[nodes.length - 1];
    const active = document.activeElement;
    if (event.shiftKey) {
      if (active === first || !container.contains(active)) {
        event.preventDefault();
        last.focus();
      }
    } else if (active === last || !container.contains(active)) {
      event.preventDefault();
      first.focus();
    }
  }

  function openModal(content, options = {}) {
    state.modalReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    state.modalOnClose = typeof options.onClose === 'function' ? options.onClose : null;
    state.modalLocked = false;
    const dialog = h(
      'div',
      { class: `modal${options.size === 'sm' ? ' modal-sm' : ''}`, role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': options.labelledBy || null, tabindex: '-1' },
      content,
    );
    const layer = h(
      'div',
      {
        class: 'modal-layer',
        on: {
          mousedown: (event) => {
            if (event.target === event.currentTarget) closeModal();
          },
        },
      },
      dialog,
    );
    els.modalRoot.replaceChildren(layer);
    updateScrollLock();
    requestAnimationFrame(() => {
      if (!dialog.isConnected) return;
      if (options.initialFocus) {
        const target = dialog.querySelector(options.initialFocus);
        if (target && typeof target.focus === 'function') {
          target.focus({ preventScroll: true });
          return;
        }
      }
      const auto = dialog.querySelector('[data-autofocus]');
      if (auto && typeof auto.focus === 'function') {
        auto.focus({ preventScroll: true });
        return;
      }
      const focusable = getFocusable(dialog);
      if (focusable.length) focusable[0].focus({ preventScroll: true });
      else dialog.focus({ preventScroll: true });
    });
  }

  function closeModal(force = false) {
    if (!force && state.modalLocked) return;
    const wasOpen = els.modalRoot.childElementCount > 0;
    const callback = state.modalOnClose;
    state.modalOnClose = null;
    state.modalLocked = false;
    state.release = null;
    els.modalRoot.replaceChildren();
    updateScrollLock();
    if (wasOpen) {
      const back = state.modalReturnFocus;
      state.modalReturnFocus = null;
      if (back && back.isConnected && typeof back.focus === 'function') {
        try {
          back.focus({ preventScroll: true });
        } catch (err) {
          /* 忽略：原触发元素可能已被重渲染移除 */
        }
      }
      if (typeof callback === 'function') {
        try {
          callback();
        } catch (err) {
          /* 关闭回调异常不应阻断 UI */
        }
      }
    }
  }

  /** 页面内确认框（不使用 window.confirm）。返回 Promise<boolean>。 */
  function confirmDialog(options = {}) {
    return new Promise((resolve) => {
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        closeModal(true);
        resolve(value);
      };
      const tone = options.tone || 'primary';
      const icon = options.icon || 'alert';
      const card = h(
        'div',
        { class: 'modal-card confirm-card' },
        h(
          'div',
          { class: 'confirm-head' },
          h('span', { class: `confirm-icon tone-${tone}`, 'aria-hidden': 'true' }, svgIcon(icon, 20)),
          h('h2', { class: 'modal-title', id: 'confirm-title' }, options.title || '请确认'),
        ),
        h('p', { class: 'confirm-message' }, options.message || ''),
        h(
          'div',
          { class: 'modal-actions' },
          h(
            'button',
            { type: 'button', class: 'btn btn-ghost', id: 'confirm-cancel', 'data-autofocus': '', on: { click: () => finish(false) } },
            options.cancelText || '取消',
          ),
          h(
            'button',
            { type: 'button', class: `btn ${tone === 'danger' ? 'btn-danger' : 'btn-primary'}`, id: 'confirm-ok', on: { click: () => finish(true) } },
            options.confirmText || '确认',
          ),
        ),
      );
      openModal(card, {
        labelledBy: 'confirm-title',
        initialFocus: '#confirm-cancel',
        onClose: () => {
          if (!settled) {
            settled = true;
            resolve(false);
          }
        },
      });
    });
  }

  /* ======================================================================
   * 七、会话与登录
   * ==================================================================== */
  function viewFromHash() {
    const raw = (window.location.hash || '').replace(/^#/, '').trim();
    return VIEW_META[raw] ? raw : 'overview';
  }

  function setHash(view) {
    try {
      window.history.replaceState(null, '', `#${view}`);
    } catch (err) {
      /* 某些受限环境下 replaceState 不可用，忽略即可 */
    }
  }

  function setBootLoading(text) {
    els.bootScreen.hidden = false;
    els.bootText.textContent = text || '正在确认管理会话…';
    els.bootSpinner.hidden = false;
    els.bootError.hidden = true;
    els.bootError.replaceChildren();
  }

  function showBootError(err) {
    els.bootSpinner.hidden = true;
    els.bootText.textContent = '暂时无法确认管理会话';
    const panel = errorPanel(err, { onRetry: () => void reloadSession(), retryLabel: '重试' });
    els.bootError.replaceChildren(panel);
    els.bootError.hidden = false;
  }

  function hideBoot() {
    els.bootScreen.hidden = true;
  }

  function clearLoginFieldError() {
    els.loginTokenError.hidden = true;
    els.loginTokenError.textContent = '';
    els.loginToken.removeAttribute('aria-invalid');
  }

  function showLoginFieldError(message) {
    els.loginTokenError.textContent = message;
    els.loginTokenError.hidden = false;
    els.loginToken.setAttribute('aria-invalid', 'true');
  }

  function hideLoginError() {
    els.loginError.hidden = true;
    els.loginError.replaceChildren();
  }

  function showLoginError(err) {
    els.loginError.replaceChildren(errorPanel(err));
    els.loginError.hidden = false;
  }

  function hideLoginGate() {
    els.loginGate.hidden = true;
    els.loginNotice.hidden = true;
    els.loginNotice.textContent = '';
    hideLoginError();
    clearLoginFieldError();
  }

  function hideApp() {
    els.app.hidden = true;
  }

  function resetAdminData() {
    state.overview = null;
    state.overviewLoading = false;
    state.overviewError = null;
    state.overviewSeq += 1;

    state.decisions = {
      filters: { page: 1, pageSize: 20, action: '', q: '' },
      searchDraft: '',
      data: null,
      loading: false,
      error: null,
      expanded: new Set(),
    };
    state.decisionsSeq += 1;

    state.appeals = { filters: { page: 1, pageSize: 20, status: '' }, data: null, loading: false, error: null };
    state.appealsSeq += 1;

    state.policy = {
      data: null,
      loading: false,
      error: null,
      form: null,
      baseline: null,
      dirty: false,
      saving: null,
      cooldown: { save: 0, reload: 0 },
    };
    state.policySeq += 1;

    state.audit = { filters: { page: 1, pageSize: 20 }, data: null, loading: false, error: null, expanded: new Set() };
    state.auditSeq += 1;

    state.drawer = null;
    state.drawerSeq += 1;
    state.release = null;
    state.refreshBusy = false;
    state.loginBusy = false;
  }

  /** 登录态失效（任意管理 API 返回 401）时统一切回登录遮罩，并清空敏感数据。 */
  function handleSessionExpired(err) {
    if (state.gateVisible) return;
    state.session = null;
    closeDrawer();
    closeModal(true);
    showLoginGate({
      notice: '登录状态已失效，请重新输入管理令牌。',
      error: err || null,
    });
  }

  /** 显示登录遮罩：清空列表缓存、关闭浮层、聚焦令牌输入框。 */
  function showLoginGate(options = {}) {
    state.gateVisible = true;
    hideBoot();
    closeDrawer();
    closeModal(true);
    resetAdminData();
    hideApp();
    els.loginGate.hidden = false;
    els.loginToken.value = '';
    els.loginToken.type = 'password';
    state.loginRevealed = false;
    els.loginTokenToggle.setAttribute('aria-pressed', 'false');
    els.loginTokenToggle.setAttribute('aria-label', '显示管理令牌');
    els.loginTokenToggle.replaceChildren(svgIcon('eye', 17));
    clearLoginFieldError();
    hideLoginError();
    setBtnBusy(els.loginSubmit, false, '正在登录…', '登录');
    if (options.error) showLoginError(options.error);
    if (options.notice) {
      els.loginNotice.textContent = options.notice;
      els.loginNotice.hidden = false;
    } else {
      els.loginNotice.hidden = true;
      els.loginNotice.textContent = '';
    }
    requestAnimationFrame(() => {
      try {
        els.loginToken.focus({ preventScroll: true });
      } catch (err) {
        /* 忽略 */
      }
    });
  }

  async function submitLogin(event) {
    if (event) event.preventDefault();
    if (state.loginBusy) return;
    const token = els.loginToken.value.trim();
    clearLoginFieldError();
    hideLoginError();
    if (!token) {
      showLoginFieldError('请输入管理令牌后再登录。');
      els.loginToken.focus();
      return;
    }
    state.loginBusy = true;
    setBtnBusy(els.loginSubmit, true, '正在登录…', '登录');
    try {
      const res = await api('/admin/login', { method: 'POST', body: { token }, auth: false });
      state.loginBusy = false;
      setBtnBusy(els.loginSubmit, false, '正在登录…', '登录');
      state.session = {
        authenticated: true,
        login_required: true,
        actor: (res && typeof res.actor === 'string' && res.actor) || 'admin',
        admin_local_only: state.session ? state.session.admin_local_only !== false : true,
      };
      els.loginToken.value = '';
      await enterApp();
      toast('登录成功，欢迎回来。', 'success', { duration: 3200 });
    } catch (err) {
      state.loginBusy = false;
      setBtnBusy(els.loginSubmit, false, '正在登录…', '登录');
      showLoginError(err);
      if (err && err.retry_after) cooldownButton(els.loginSubmit, Number(err.retry_after), '登录');
      if (err && err.status === 401) {
        showLoginFieldError('令牌不正确，请检查后重试。');
      }
      try {
        els.loginToken.focus({ preventScroll: true });
      } catch (e) {
        /* 忽略 */
      }
    }
  }

  async function logout() {
    if (state.refreshBusy) return;
    if (state.view === 'policy' && state.policy.dirty) {
      const ok = await confirmDialog({
        title: '退出登录？',
        message: '策略表单中有尚未保存的修改，退出后这些修改将丢失。',
        confirmText: '放弃并退出',
        cancelText: '继续编辑',
        tone: 'danger',
        icon: 'logout',
      });
      if (!ok) return;
      state.policy.dirty = false;
    }
    setBtnBusy(els.logoutBtn, true, '退出中…', '退出');
    try {
      const res = await api('/admin/logout', { method: 'POST' });
      setBtnBusy(els.logoutBtn, false, '退出中…', '退出');
      state.session = null;
      showLoginGate({ notice: (res && typeof res.message === 'string' && res.message) || '已退出登录。' });
      toast('已退出登录。', 'info', { duration: 2600 });
    } catch (err) {
      setBtnBusy(els.logoutBtn, false, '退出中…', '退出');
      if (err && err.status === 401) return;
      toast((err && err.message) || '退出失败，请稍后重试。', 'error');
    }
  }

  async function reloadSession() {
    setBootLoading();
    hideLoginGate();
    hideApp();
    state.gateVisible = false;
    try {
      const data = await api('/admin/api/session', { auth: false });
      state.session = {
        authenticated: Boolean(data.authenticated),
        login_required: data.login_required !== false,
        actor: typeof data.actor === 'string' ? data.actor : null,
        admin_local_only: data.admin_local_only !== false,
      };
      hideBoot();
      if (state.session.authenticated) {
        await enterApp();
      } else {
        showLoginGate();
      }
    } catch (err) {
      if (err && err.status === 401) {
        state.session = { authenticated: false, login_required: true, actor: null, admin_local_only: true };
        hideBoot();
        showLoginGate({ error: err });
        return;
      }
      showBootError(err);
    }
  }

  async function enterApp() {
    state.gateVisible = false;
    hideLoginGate();
    hideBoot();
    resetAdminData();
    els.app.hidden = false;
    updateIdentityUI();
    updateTopbarMeta();
    await loadEmergency();
    await loadShield();
    const view = viewFromHash();
    await activateView(view, { initial: true, guard: false });
    if (view !== 'overview') void ensureTopbarMeta();
  }

  /* ---- 紧急关停 / 维护模式 ------------------------------------------------ */
  function updateEmergencyUI() {
    const e = state.emergency;
    if (!els.emergencyBtn || !els.emergencyBanner) return;
    els.emergencyBtn.hidden = false;
    els.emergencyBtn.disabled = Boolean(e.busy);
    els.emergencyBtn.classList.toggle('is-active', Boolean(e.enabled));
    if (els.emergencyBtnLabel) {
      els.emergencyBtnLabel.textContent = e.busy ? '处理中…' : e.enabled ? '恢复业务' : '紧急关停';
    }
    els.emergencyBtn.title = e.enabled
      ? '当前处于紧急维护模式，点击恢复业务'
      : '紧急关停：停止全部业务入口，仅保留维护页与管理窗口';
    els.emergencyBanner.hidden = !e.enabled;
    if (els.emergencyBannerText) {
      els.emergencyBannerText.textContent = e.enabled
        ? `${e.message || '全部站点与业务接口已切换维护页'}（管理控制台保持可用，可随时恢复）`
        : '';
    }
  }

  async function loadEmergency() {
    try {
      const data = await api('/admin/api/emergency', { auth: false });
      state.emergency.enabled = Boolean(data.enabled);
      state.emergency.message = typeof data.message === 'string' ? data.message : '';
      state.emergency.loaded = true;
    } catch (err) {
      state.emergency.loaded = false;
      if (err && err.status === 401) return;
      /* 紧急状态加载失败不阻塞控制台；按钮仍可使用并在点击时重试 */
    }
    updateEmergencyUI();
  }

  async function toggleEmergency() {
    const e = state.emergency;
    if (e.busy) return;
    const enabling = !e.enabled;
    const ok = await confirmDialog({
      title: enabling ? '进入紧急关停？' : '恢复业务运行？',
      message: enabling
        ? '所有业务接口将立即停止并返回维护信息，浏览器访问业务页面会跳转到维护页；管理控制台保持可用，可随时恢复。确认继续？'
        : '将立即恢复全部业务接口与页面访问，并退出紧急维护模式。确认继续？',
      confirmText: enabling ? '确认紧急关停' : '确认恢复业务',
      cancelText: '取消',
      tone: enabling ? 'danger' : 'primary',
      icon: enabling ? 'alert' : 'check',
    });
    if (!ok) return;
    e.busy = true;
    updateEmergencyUI();
    try {
      const data = await api('/admin/api/emergency', {
        method: 'POST',
        body: {
          enabled: enabling,
          message: enabling ? '系统正在维护升级，业务暂时不可用，请稍后重试。' : e.message || '',
        },
      });
      e.enabled = Boolean(data.enabled);
      e.message = typeof data.message === 'string' ? data.message : '';
      toast(data.notice || (enabling ? '已进入紧急维护模式。' : '已恢复业务运行。'), enabling ? 'info' : 'success', { duration: 4200 });
      if (enabling) {
        await loadEmergency();
      }
    } catch (err) {
      toast((err && err.message) || '操作失败，请稍后重试。', 'error');
    } finally {
      e.busy = false;
      updateEmergencyUI();
    }
  }

  /* ---- 坚盾守护模式 ------------------------------------------------------ */
  function updateShieldUI() {
    const s = state.shield;
    if (!els.shieldBtn || !els.shieldBanner) return;
    els.shieldBtn.hidden = false;
    els.shieldBtn.disabled = Boolean(s.busy);
    els.shieldBtn.classList.toggle('is-active', Boolean(s.enabled));
    if (els.shieldBtnLabel) {
      els.shieldBtnLabel.textContent = s.busy ? '处理中…' : s.enabled ? '退出坚盾' : '坚盾守护';
    }
    els.shieldBtn.title = s.enabled
      ? '坚盾守护运行中，点击退出并恢复正常业务'
      : '坚盾守护：高风险攻击环境下启用只读/拒绝可疑流量/阈值降级/强制 HTTPS';
    els.shieldBanner.hidden = !s.enabled;
    if (els.shieldBannerText) {
      const src = s.activated_by === 'auto' ? '自动触发' : '管理员开启';
      els.shieldBannerText.textContent = s.enabled
        ? `${s.message || '可疑流量全部拒绝，爆破阈值已收紧，业务站点只读，强制 HTTPS'}（${src}${s.reason ? ' · ' + s.reason : ''}；管理台保持可用，可随时退出）`
        : '';
    }
  }

  async function loadShield() {
    try {
      const data = await api('/admin/api/shield', { auth: false });
      state.shield.enabled = Boolean(data.enabled);
      state.shield.message = typeof data.message === 'string' ? data.message : '';
      state.shield.activated_by = data.activated_by || null;
      state.shield.reason = data.reason || '';
      state.shield.loaded = true;
    } catch (err) {
      state.shield.loaded = false;
      if (err && err.status === 401) return;
    }
    updateShieldUI();
  }

  async function toggleShield() {
    const s = state.shield;
    if (s.busy) return;
    const enabling = !s.enabled;
    const ok = await confirmDialog({
      title: enabling ? '开启坚盾守护模式？' : '退出坚盾守护模式？',
      message: enabling
        ? '将提高 Risk Engine 判定阈值：可疑流量全部拒绝、爆破/失败阈值收紧；业务站点进入只读并强制 HTTPS，暂停账户/许可签发与登录等写入。管理控制台保持可用。确认开启？'
        : '将恢复常规阈值，并还原全部站点的边缘规则（只读/可疑流量拦截解除）。确认退出？',
      confirmText: enabling ? '确认开启坚盾' : '确认退出坚盾',
      cancelText: '取消',
      tone: enabling ? 'danger' : 'primary',
      icon: enabling ? 'shield' : 'check',
    });
    if (!ok) return;
    s.busy = true;
    updateShieldUI();
    try {
      const data = await api('/admin/api/shield', {
        method: 'POST',
        body: { enabled: enabling, message: enabling ? '系统正处于高风险攻击环境：坚盾守护模式已开启。' : undefined },
      });
      s.enabled = Boolean(data.enabled);
      s.message = typeof data.message === 'string' ? data.message : '';
      s.activated_by = data.activated_by || null;
      s.reason = data.reason || '';
      toast(data.notice || (enabling ? '已开启坚盾守护模式。' : '已退出坚盾守护模式。'), enabling ? 'info' : 'success', { duration: 5200 });
      if (enabling || s.enabled) await loadShield();
    } catch (err) {
      toast((err && err.message) || '操作失败，请稍后重试。', 'error');
    } finally {
      s.busy = false;
      updateShieldUI();
    }
  }

  /* ======================================================================
   * 八、顶部栏、导航与视图切换
   * ==================================================================== */
  function updateIdentityUI() {
    const session = state.session || {};
    const localMode = session.authenticated === true && session.login_required === false;
    els.envPill.hidden = false;
    if (localMode) {
      els.envPill.className = 'env-pill is-local';
      els.envPill.replaceChildren(svgIcon('shield', 13), h('span', null, '本机免密模式'));
      els.envPill.title = '未配置 ADMIN_TOKEN，本机访问免密进入控制台';
    } else {
      els.envPill.className = 'env-pill is-actor';
      els.envPill.replaceChildren(svgIcon('user', 13), h('span', null, `管理员 ${session.actor || 'admin'}`));
      els.envPill.title = '当前登录管理员';
    }
    els.logoutBtn.hidden = !(session.login_required === true);
  }

  function updateTopbarMeta() {
    const service = state.overview && state.overview.service && typeof state.overview.service === 'object' ? state.overview.service : null;
    const status = service && typeof service.status === 'string' ? service.status : '';
    const statusMeta = { ok: ['服务正常', 'ok'], degraded: ['服务降级', 'degraded'], error: ['服务异常', 'error'] }[status] || ['状态检测中', 'unknown'];
    els.svcPill.className = `svc-pill is-${statusMeta[1]}`;
    els.svcText.textContent = statusMeta[0];
    els.svcPill.title = service ? `服务状态：${statusMeta[0]}` : '等待概览数据以确认服务状态';
    const overviewVersion = service && service.policy && typeof service.policy.version === 'string' ? service.policy.version : '';
    const policyDataVersion = state.policy && state.policy.data && state.policy.data.policy && state.policy.data.policy.version ? String(state.policy.data.policy.version) : '';
    const version = policyDataVersion || overviewVersion;
    if (version) {
      els.policyVersion.textContent = version;
      els.policyPill.hidden = false;
    } else {
      els.policyPill.hidden = true;
    }
  }

  function syncTopbarPolicy(version) {
    if (version) {
      if (state.overview && state.overview.service && state.overview.service.policy && typeof state.overview.service.policy === 'object') {
        state.overview.service.policy.version = String(version);
      }
      els.policyVersion.textContent = String(version);
      els.policyPill.hidden = false;
    }
    updateTopbarMeta();
  }

  function updateNav(view) {
    for (const item of els.navItems) {
      const active = item.dataset.view === view;
      item.classList.toggle('is-active', active);
      if (active) item.setAttribute('aria-current', 'page');
      else item.removeAttribute('aria-current');
    }
  }

  function updatePageHeading(view) {
    const meta = VIEW_META[view] || VIEW_META.overview;
    els.pageTitle.textContent = meta.title;
    els.pageSubtitle.textContent = meta.subtitle;
    document.title = `${meta.title} · 观澜行为风险引擎`;
    els.viewRoot.setAttribute('aria-label', meta.title);
  }

  function isViewLoading() {
    switch (state.view) {
      case 'overview':
        return state.overviewLoading || !state.overview;
      case 'decisions':
        return state.decisions.loading;
      case 'appeals':
        return state.appeals.loading;
      case 'policy':
        return state.policy.loading || !state.policy.data;
      case 'audit':
        return state.audit.loading;
      default:
        return false;
    }
  }

  /** 重渲染当前视图；保留正在操作的控件焦点（通过元素 id 恢复）。 */
  function renderCurrentView() {
    const active = document.activeElement;
    const activeId = active && active.id ? active.id : null;
    let node;
    switch (state.view) {
      case 'overview':
        node = renderOverview();
        break;
      case 'decisions':
        node = renderDecisions();
        break;
      case 'appeals':
        node = renderAppeals();
        break;
      case 'policy':
        node = renderPolicy();
        break;
      case 'audit':
        node = renderAudit();
        break;
      default:
        node = renderOverview();
    }
    els.viewRoot.replaceChildren(node);
    els.viewRoot.setAttribute('aria-busy', isViewLoading() ? 'true' : 'false');
    if (state.view === 'policy' && state.policy.form && state.policy.data && !state.policy.loading) {
      updatePolicyControls();
      updateThresholdPreview();
    }
    if (activeId) {
      try {
        const el = document.getElementById(activeId);
        if (el && el !== document.activeElement && typeof el.focus === 'function' && el.getClientRects().length > 0) {
          el.focus({ preventScroll: true });
        }
      } catch (err) {
        /* 忽略 */
      }
    }
  }

  async function loadCurrentView() {
    switch (state.view) {
      case 'overview':
        await loadOverview();
        break;
      case 'decisions':
        await loadDecisions();
        break;
      case 'appeals':
        await loadAppeals();
        break;
      case 'policy':
        await loadPolicy();
        break;
      case 'audit':
        await loadAudit();
        break;
      default:
        await loadOverview();
    }
  }

  /**
   * 切换视图。若离开策略页且存在未保存修改，先弹确认框；
   * 数据每次进入都重新拉取，保证展示最新状态。
   */
  async function activateView(view, options = {}) {
    if (!VIEW_META[view]) view = 'overview';
    const guard = options.guard !== false;
    if (guard && state.view === 'policy' && view !== 'policy' && state.policy.dirty) {
      const ok = await confirmDialog({
        title: '放弃未保存的修改？',
        message: '策略表单中有尚未保存的修改，切换页面后这些修改将丢失。',
        confirmText: '放弃并离开',
        cancelText: '继续编辑',
        tone: 'danger',
        icon: 'alert',
      });
      if (!ok) return false;
      state.policy.dirty = false;
    }
    state.view = view;
    setHash(view);
    updateNav(view);
    updatePageHeading(view);
    try {
      window.scrollTo(0, 0);
    } catch (err) {
      /* 忽略 */
    }
    renderCurrentView();
    await loadCurrentView();
    return true;
  }

  async function refreshCurrentView() {
    if (state.refreshBusy) return;
    if (state.view === 'policy' && state.policy.dirty) {
      const ok = await confirmDialog({
        title: '放弃未保存的修改并刷新？',
        message: '刷新将从服务端重新加载策略，当前表单中未保存的修改将丢失。',
        confirmText: '放弃并刷新',
        cancelText: '取消',
        tone: 'danger',
        icon: 'refresh',
      });
      if (!ok) return;
      state.policy.dirty = false;
    }
    state.refreshBusy = true;
    const icon = els.refreshBtn.querySelector('.btn-icon');
    els.refreshBtn.disabled = true;
    if (icon) icon.classList.add('is-spinning');
    const labelEl = els.refreshBtn.querySelector('.btn-label');
    if (labelEl) labelEl.textContent = '刷新中…';
    try {
      await loadCurrentView();
    } finally {
      state.refreshBusy = false;
      els.refreshBtn.disabled = false;
      if (icon) icon.classList.remove('is-spinning');
      if (labelEl) labelEl.textContent = '刷新';
    }
  }

  /** 非概览页启动时，静默获取一次概览以点亮顶部服务状态与策略版本（失败不阻塞）。 */
  async function ensureTopbarMeta() {
    if (state.overview || state.overviewLoading) {
      updateTopbarMeta();
      return;
    }
    state.overviewLoading = true;
    try {
      const data = await api('/admin/api/overview');
      if (!state.overview) state.overview = data;
    } catch (err) {
      /* 顶部状态保持“检测中”；401 已由 api 统一处理 */
    } finally {
      state.overviewLoading = false;
      updateTopbarMeta();
    }
  }

  /* ======================================================================
   * 九、通用小块：徽章、空状态、分页、骨架
   * ==================================================================== */
  function actionBadge(action) {
    const meta = ACTION_META[action] || { label: action ? String(action) : '未知', tone: 'neutral' };
    return h('span', { class: `badge badge-action tone-${meta.tone}` }, h('span', { class: 'badge-dot', 'aria-hidden': 'true' }), meta.label);
  }

  function statusBadge(status, label) {
    const meta = APPEAL_STATUS_META[status] || { label: label || status || '未知', tone: 'neutral' };
    return h('span', { class: `badge badge-status tone-${meta.tone}` }, h('span', { class: 'badge-dot', 'aria-hidden': 'true' }), label || meta.label);
  }

  function reasonTags(reasons) {
    const list = Array.isArray(reasons) ? reasons : [];
    if (!list.length) return h('span', { class: 'muted-dash' }, '—');
    return h(
      'span',
      { class: 'tag-list' },
      list.map((code) => h('span', { class: 'tag tag-reason', title: String(code) }, REASON_LABELS[code] || String(code))),
    );
  }

  function auditActionMeta(action) {
    return AUDIT_ACTION_META[action] || { label: action ? String(action) : '未知操作', tone: 'neutral' };
  }

  function auditActionBadge(action) {
    const meta = auditActionMeta(action);
    return h('span', { class: `badge badge-audit tone-${meta.tone}`, title: String(action || '') }, h('span', { class: 'badge-dot', 'aria-hidden': 'true' }), meta.label);
  }

  function emptyState(options = {}) {
    return h(
      'div',
      { class: 'empty-state' },
      h('span', { class: 'empty-icon', 'aria-hidden': 'true' }, svgIcon(options.icon || 'inbox', 26)),
      h('p', { class: 'empty-title' }, options.title || '暂无数据'),
      options.description ? h('p', { class: 'empty-desc' }, options.description) : null,
      options.actionLabel && typeof options.onAction === 'function'
        ? h('button', { type: 'button', class: 'btn btn-secondary btn-sm', on: { click: options.onAction } }, svgIcon('refresh', 14), h('span', { class: 'btn-label' }, options.actionLabel))
        : null,
    );
  }

  /** 分页条：上一页 / 下一页 + 总数与页码。 */
  function buildPagination(options) {
    const page = Math.max(1, toNum(options.page, 1));
    const totalPages = Math.max(1, toNum(options.totalPages, 1));
    const total = toNum(options.total, 0);
    const loading = Boolean(options.loading);
    const prevId = `${options.prefix}-prev`;
    const nextId = `${options.prefix}-next`;
    return h(
      'div',
      { class: 'pagination' },
      h(
        'p',
        { class: 'pagination-info' },
        '共 ',
        h('strong', { class: 'tabular' }, fmtInt(total)),
        ' 条',
        h('span', { class: 'pagination-sep', 'aria-hidden': 'true' }, '·'),
        '第 ',
        h('strong', { class: 'tabular' }, fmtInt(page)),
        ' / ',
        h('strong', { class: 'tabular' }, fmtInt(totalPages)),
        ' 页',
      ),
      h(
        'div',
        { class: 'pagination-actions' },
        h(
          'button',
          {
            type: 'button',
            id: prevId,
            class: 'btn btn-ghost btn-sm',
            disabled: loading || page <= 1,
            on: { click: () => options.onPrev && options.onPrev() },
          },
          svgIcon('chevronLeft', 14),
          h('span', { class: 'btn-label' }, '上一页'),
        ),
        h(
          'button',
          {
            type: 'button',
            id: nextId,
            class: 'btn btn-ghost btn-sm',
            disabled: loading || page >= totalPages || total === 0,
            on: { click: () => options.onNext && options.onNext() },
          },
          h('span', { class: 'btn-label' }, '下一页'),
          svgIcon('chevronRight', 14),
        ),
      ),
    );
  }

  /** 表头 + 骨架行（加载态）。 */
  function skeletonTable(columns, rowCount) {
    const rows = [];
    for (let i = 0; i < rowCount; i += 1) {
      rows.push(
        h(
          'tr',
          { class: 'skeleton-row', 'aria-hidden': 'true' },
          columns.map((col, idx) =>
            h(
              'td',
              { class: col.className || null },
              h('span', { class: `skeleton skeleton-line ${idx === 0 ? 'w-70' : idx === 1 ? 'w-80' : idx === columns.length - 1 ? 'w-50' : 'w-60'}` }),
            ),
          ),
        ),
      );
    }
    return h(
      'div',
      { class: 'table-wrap' },
      h(
        'table',
        { class: 'data-table', 'aria-hidden': 'true' },
        h('thead', null, h('tr', null, columns.map((col) => h('th', { class: col.className || null, scope: 'col' }, col.label)))),
        h('tbody', null, rows),
      ),
    );
  }

  function metaItem(label, value, options = {}) {
    const content = options.copy ? [h('span', { class: options.mono ? 'mono' : null }, value), copyBtn(value, label, { className: 'icon-btn-xs' })] : h('span', { class: options.mono ? 'mono' : null }, value);
    return h(
      'div',
      { class: 'meta-item' },
      h('span', { class: 'meta-label' }, label),
      h('span', { class: 'meta-value' }, content),
    );
  }

  /* ======================================================================
   * 十、概览
   * ==================================================================== */
  function last24Text(counts, action) {
    if (!counts || typeof counts !== 'object') return '';
    const raw = counts.last_24h;
    let value = null;
    if (typeof raw === 'number' && Number.isFinite(raw)) {
      value = raw;
    } else if (raw && typeof raw === 'object') {
      const candidate = action ? raw[action] : raw.total !== undefined ? raw.total : raw.count;
      if (typeof candidate === 'number' && Number.isFinite(candidate)) value = candidate;
    }
    return value === null ? '' : `最近 24 小时 +${fmtInt(value)}`;
  }

  function serviceStatusMeta(status) {
    return (
      {
        ok: { label: '服务正常', tone: 'ok', desc: '核心链路运行正常' },
        degraded: { label: '服务降级', tone: 'degraded', desc: '部分依赖降级，核心能力可用' },
        error: { label: '服务异常', tone: 'error', desc: '服务处于异常状态，请检查日志' },
      }[status] || { label: '状态未知', tone: 'unknown', desc: '尚未获取到服务状态' }
    );
  }

  function redisStatusMeta(redis) {
    if (!redis || typeof redis !== 'object' || !Object.keys(redis).length) {
      return { label: '未知', tone: 'unknown', detail: '未获取到 Redis 状态' };
    }
    const enabled = redis.enabled !== false;
    const status = String(redis.status || '').toLowerCase();
    const backend = String(redis.backend || '').toLowerCase();
    if (!enabled) return { label: '未启用', tone: 'neutral', detail: '未启用 Redis，使用进程内存储' };
    if (status === 'degraded') return { label: '降级运行', tone: 'degraded', detail: backend === 'memory' ? 'Redis 不可用，已回退到内存存储' : 'Redis 状态异常，已降级' };
    if (status === 'error' || status === 'down' || status === 'failed') return { label: '连接异常', tone: 'error', detail: 'Redis 连接异常，请检查服务' };
    if (backend === 'memory') return { label: '内存模式', tone: 'info', detail: '未连接 Redis，使用进程内存储' };
    if (backend === 'redis' || backend === '') return { label: '已连接', tone: 'ok', detail: 'Redis 后端运行正常' };
    return { label: String(redis.status || '正常'), tone: 'ok', detail: `后端：${backend}` };
  }

  function modelStatusMeta(model) {
    const m = model && typeof model === 'object' ? model : {};
    const status = String(m.status || '').toLowerCase();
    const mode = String(m.mode || '').toLowerCase();
    const name = m.name ? String(m.name) : '';
    const version = m.version ? String(m.version) : '';
    const detail = name ? `${name}${version ? ` · ${version}` : ''}` : `未加载模型${version ? `（${version}）` : ''}`;
    const modeText = MODEL_MODE_LABELS[mode] || mode || '—';
    if (m.enabled === false) return { label: '未启用', tone: 'neutral', detail, mode: modeText };
    /* 推理异常时后端返回 loaded=true + status=degraded；优先展示降级，避免误以为模型正常参与 */
    if (status === 'degraded') return { label: '降级运行', tone: 'degraded', detail, mode: modeText };
    if (status === 'loaded' || m.loaded === true) return { label: '已加载', tone: 'ok', detail, mode: modeText };
    if (status === 'rules_only' || mode === 'rules_only' || m.loaded === false) return { label: '规则引擎模式', tone: 'info', detail, mode: modeText };
    return { label: status || '未知', tone: 'unknown', detail, mode: modeText };
  }

  function databaseStatusMeta(database) {
    const db = database && typeof database === 'object' ? database : {};
    const status = String(db.status || '').toLowerCase();
    if (!status) return { label: '未知', tone: 'unknown', detail: '未获取到数据库状态' };
    if (status === 'ok' || status === 'healthy') return { label: '正常', tone: 'ok', detail: db.backend ? `存储后端：${db.backend}` : '判定与申诉数据读写正常' };
    return { label: '异常', tone: 'error', detail: '数据库状态异常，请检查服务日志' };
  }

  function statusPill(label, tone) {
    return h('span', { class: `status-pill tone-${tone || 'neutral'}` }, h('span', { class: 'status-dot', 'aria-hidden': 'true' }), label);
  }

  function renderOverviewSkeleton() {
    return h(
      'div',
      { class: 'view view-overview' },
      h(
        'div',
        { class: 'metric-grid' },
        Array.from({ length: 6 }, () =>
          h(
            'div',
            { class: 'metric-card is-skeleton' },
            h('span', { class: 'skeleton sk-icon' }),
            h('span', { class: 'skeleton sk-line w-50' }),
            h('span', { class: 'skeleton sk-line sk-big w-70' }),
            h('span', { class: 'skeleton sk-line w-40' }),
          ),
        ),
      ),
      h(
        'div',
        { class: 'overview-grid' },
        h('section', { class: 'card skeleton-card' }, h('span', { class: 'skeleton sk-line w-40' }), h('span', { class: 'skeleton sk-block' }), h('span', { class: 'skeleton sk-block' })),
        h('section', { class: 'card skeleton-card' }, h('span', { class: 'skeleton sk-line w-40' }), h('span', { class: 'skeleton sk-block' }), h('span', { class: 'skeleton sk-block' })),
      ),
      h(
        'div',
        { class: 'overview-grid' },
        h('section', { class: 'card skeleton-card' }, h('span', { class: 'skeleton sk-line w-40' }), h('span', { class: 'skeleton sk-block' }), h('span', { class: 'skeleton sk-block' })),
        h('section', { class: 'card skeleton-card' }, h('span', { class: 'skeleton sk-line w-40' }), h('span', { class: 'skeleton sk-block' }), h('span', { class: 'skeleton sk-block' })),
      ),
    );
  }

  function renderOverview() {
    if (state.overviewError) {
      return h(
        'div',
        { class: 'view view-overview' },
        errorPanel(state.overviewError, { onRetry: () => void loadOverview(), retryLabel: '重新加载概览' }),
      );
    }
    if (state.overviewLoading || !state.overview) return renderOverviewSkeleton();
    const data = state.overview;
    const counts = data.counts && typeof data.counts === 'object' ? data.counts : {};
    const service = data.service && typeof data.service === 'object' ? data.service : {};
    const total = toNum(counts.total, 0);
    const pending = toNum(counts.appeals_pending, 0);
    const appealsTotal = toNum(counts.appeals_total, 0);
    const appealsReleased = toNum(counts.appeals_released, 0);
    const appealsUpheld = toNum(counts.appeals_upheld, 0);
    const appealsEscalated = toNum(counts.appeals_escalated, 0);

    /* ---- 指标卡 ---- */
    const metricDefs = [
      {
        key: 'total',
        label: '判定总量',
        value: total,
        tone: 'neutral',
        icon: 'activity',
        foot: last24Text(counts, '') || '全部判定记录',
        jump: { view: 'decisions', action: '', q: '' },
      },
      {
        key: 'allow',
        label: '放行',
        value: toNum(counts.allow, 0),
        tone: 'allow',
        icon: 'check',
        foot: `占比 ${fmtPct(counts.allow, total)}`,
        jump: { view: 'decisions', action: 'allow', q: '' },
      },
      {
        key: 'challenge',
        label: '挑战',
        value: toNum(counts.challenge, 0),
        tone: 'challenge',
        icon: 'shield',
        foot: `占比 ${fmtPct(counts.challenge, total)}`,
        jump: { view: 'decisions', action: 'challenge', q: '' },
      },
      {
        key: 'throttle',
        label: '限流',
        value: toNum(counts.throttle, 0),
        tone: 'throttle',
        icon: 'clock',
        foot: `占比 ${fmtPct(counts.throttle, total)}`,
        jump: { view: 'decisions', action: 'throttle', q: '' },
      },
      {
        key: 'block',
        label: '拦截',
        value: toNum(counts.block, 0),
        tone: 'block',
        icon: 'ban',
        foot: `占比 ${fmtPct(counts.block, total)}`,
        jump: { view: 'decisions', action: 'block', q: '' },
      },
      {
        key: 'appeals_pending',
        label: '待处理申诉',
        value: pending,
        tone: 'violet',
        icon: 'inbox',
        foot: `申诉共 ${fmtInt(appealsTotal)} 件 · 已处理 ${fmtInt(appealsReleased + appealsUpheld)} 件`,
        jump: { view: 'appeals', status: 'pending' },
      },
    ];

    const metricCards = metricDefs.map((def) =>
      h(
        'button',
        {
          type: 'button',
          class: `metric-card tone-${def.tone}`,
          'aria-label': `${def.label} ${fmtInt(def.value)}，${def.foot}，查看详情`,
          on: {
            click: () => {
              if (def.jump.view === 'appeals') {
                state.appeals.filters.status = def.jump.status || '';
                state.appeals.filters.page = 1;
                void activateView('appeals');
              } else {
                state.decisions.filters.action = def.jump.action || '';
                state.decisions.filters.q = def.jump.q || '';
                state.decisions.filters.page = 1;
                state.decisions.searchDraft = def.jump.q || '';
                void activateView('decisions');
              }
            },
          },
        },
        h(
          'span',
          { class: 'metric-top' },
          h('span', { class: 'metric-icon', 'aria-hidden': 'true' }, svgIcon(def.icon, 18)),
          h('span', { class: 'metric-label' }, def.label),
          h('span', { class: 'metric-arrow', 'aria-hidden': 'true' }, svgIcon('arrowRight', 14)),
        ),
        h('span', { class: 'metric-value tabular' }, fmtInt(def.value)),
        h('span', { class: 'metric-foot' }, def.foot),
      ),
    );

    /* ---- 动作分布 ---- */
    let dist = Array.isArray(data.action_distribution) ? data.action_distribution : [];
    if (!dist.length) {
      dist = ACTIONS.map((action) => ({ action, label: ACTION_META[action].label, count: toNum(counts[action], 0) }));
    }
    const distTotal = dist.reduce((sum, item) => sum + toNum(item && item.count, 0), 0);
    const distStack = h('div', { class: 'dist-stack', role: 'img', 'aria-label': `动作分布：${dist.map((d) => `${(ACTION_META[d.action] || {}).label || d.label || d.action} ${fmtInt(d.count)}`).join('，')}` });
    if (distTotal > 0) {
      for (const item of dist) {
        const tone = (ACTION_META[item && item.action] || {}).tone || 'neutral';
        const pct = (toNum(item && item.count, 0) / distTotal) * 100;
        if (pct <= 0) continue;
        const seg = h('span', { class: `dist-seg tone-${tone}`, title: `${(ACTION_META[item.action] || {}).label || item.label || item.action}：${fmtInt(item.count)}（${fmtPct(item.count, distTotal)}）` });
        seg.style.width = `${pct.toFixed(2)}%`;
        distStack.appendChild(seg);
      }
    }
    const distRows = dist.map((item) => {
      const action = item && item.action;
      const meta = ACTION_META[action] || { label: item && item.label ? String(item.label) : String(action || '未知'), tone: 'neutral' };
      const count = toNum(item && item.count, 0);
      const pct = distTotal > 0 ? (count / distTotal) * 100 : 0;
      const fill = h('span', { class: `bar-fill tone-${meta.tone}` });
      fill.style.width = `${clamp(pct, 0, 100).toFixed(1)}%`;
      return h(
        'div',
        { class: 'dist-row' },
        h('span', { class: 'dist-name' }, h('span', { class: `dist-dot tone-${meta.tone}`, 'aria-hidden': 'true' }), meta.label),
        h('span', { class: 'dist-bar' }, h('span', { class: 'bar-track' }, fill)),
        h('span', { class: 'dist-count tabular' }, fmtInt(count)),
        h('span', { class: 'dist-pct tabular' }, fmtPct(count, distTotal)),
      );
    });

    const distCard = h(
      'section',
      { class: 'card dist-card', 'aria-labelledby': 'ov-dist-title' },
      h(
        'header',
        { class: 'card-head' },
        h('div', null, h('p', { class: 'eyebrow' }, 'ACTION MIX'), h('h2', { class: 'card-title', id: 'ov-dist-title' }, '动作分布')),
        h('span', { class: 'card-note' }, '按累计判定统计'),
      ),
      distTotal > 0
        ? h('div', { class: 'dist-body' }, distStack, h('div', { class: 'dist-legend' }, distRows))
        : h('div', { class: 'card-empty' }, svgIcon('activity', 22), h('p', null, '暂无判定数据，动作分布将在产生判定后展示。')),
    );

    /* ---- 系统状态 ---- */
    const svcInfo = serviceStatusMeta(String(service.status || ''));
    const redisInfo = redisStatusMeta(service.redis);
    const modelInfo = modelStatusMeta(service.model);
    const dbInfo = databaseStatusMeta(service.database);
    const policyInfo = service.policy && typeof service.policy === 'object' ? service.policy : {};
    const redisWarning = service.redis && typeof service.redis === 'object' && typeof service.redis.warning === 'string' && service.redis.warning ? service.redis.warning : '';
    const modelRaw = service.model && typeof service.model === 'object' ? service.model : {};

    const statusRow = (icon, label, valueNode, pillLabel, pillTone, note) =>
      h(
        'div',
        { class: 'status-row' },
        h('span', { class: 'status-icon', 'aria-hidden': 'true' }, svgIcon(icon, 18)),
        h(
          'div',
          { class: 'status-main' },
          h('p', { class: 'status-label' }, label),
          h('p', { class: 'status-value' }, valueNode),
          note ? h('p', { class: 'status-warning' }, note) : null,
        ),
        statusPill(pillLabel, pillTone),
      );

    const sysCard = h(
      'section',
      { class: 'card system-card', 'aria-labelledby': 'ov-sys-title' },
      h(
        'header',
        { class: 'card-head' },
        h('div', null, h('p', { class: 'eyebrow' }, 'SYSTEM HEALTH'), h('h2', { class: 'card-title', id: 'ov-sys-title' }, '系统状态')),
        h('span', { class: 'card-note' }, `生成于 ${fmtDateTime(data.generated_at)}`),
      ),
      h(
        'div',
        { class: 'status-list' },
        statusRow(
          'activity',
          '服务状态',
          service.version ? `运行版本 ${String(service.version)}` : svcInfo.desc,
          svcInfo.label,
          svcInfo.tone,
        ),
        statusRow(
          'tag',
          '策略版本',
          policyInfo.version
            ? `规则 ${String(policyInfo.rule_version || policyInfo.version || '—')} · 模型 ${String(policyInfo.model_version || '—')}`
            : '尚未获取到策略版本',
          policyInfo.version ? '已生效' : '未知',
          policyInfo.version ? 'ok' : 'unknown',
        ),
        statusRow('layers', 'Redis 模式', redisInfo.detail, redisInfo.label, redisInfo.tone, redisWarning ? `注意：${redisWarning}` : null),
        statusRow(
          'cpu',
          '模型状态',
          `${modelInfo.detail}${modelInfo.mode ? ` · ${modelInfo.mode}` : ''}`,
          modelInfo.label,
          modelInfo.tone,
          modelRaw.enabled === false ? '模型能力未启用，当前完全由规则引擎决策。' : null,
        ),
        statusRow('database', '数据库', dbInfo.detail, dbInfo.label, dbInfo.tone),
      ),
    );

    /* ---- 最近判定 / 最近申诉 ---- */
    const recentDecisions = Array.isArray(data.recent_decisions) ? data.recent_decisions : [];
    const recentAppeals = Array.isArray(data.recent_appeals) ? data.recent_appeals : [];

    const decisionRows = recentDecisions.map((d) => {
      const rid = d && d.request_id ? String(d.request_id) : '';
      const pathText = d && (d.method || d.path) ? `${d.method || '—'} ${d.path || '—'}` : '—';
      return h(
        'button',
        {
          type: 'button',
          class: 'recent-row',
          title: rid ? `在判定记录中查看 ${rid}` : '查看判定记录',
          on: {
            click: () => {
              state.decisions.filters.action = '';
              state.decisions.filters.q = rid;
              state.decisions.filters.page = 1;
              state.decisions.searchDraft = rid;
              void activateView('decisions');
            },
          },
        },
        h('span', { class: 'recent-time' }, timeCell(d && d.created_at)),
        h(
          'span',
          { class: 'recent-main' },
          h('span', { class: 'recent-rid mono' }, rid || '—'),
          h('span', { class: 'recent-sub' }, pathText),
        ),
        actionBadge(d && d.action),
        h('span', { class: 'recent-score tabular' }, fmtScore(d && d.score)),
      );
    });

    const appealRows = recentAppeals.map((a) => {
      const ticket = a && a.ticket_id ? String(a.ticket_id) : '';
      const contact = a && a.contact ? String(a.contact) : '—';
      return h(
        'button',
        {
          type: 'button',
          class: 'recent-row recent-appeal-row',
          title: ticket ? `打开工单 ${ticket}` : '查看申诉工单',
          on: {
            click: () => {
              void activateView('appeals');
              if (ticket) openAppealDrawer(ticket);
            },
          },
        },
        h('span', { class: 'recent-time' }, timeCell(a && a.created_at)),
        h(
          'span',
          { class: 'recent-main' },
          h('span', { class: 'recent-rid mono' }, ticket || '—'),
          h('span', { class: 'recent-sub recent-contact' }, contact),
        ),
        statusBadge(a && a.status, a && a.status_label),
      );
    });

    const recentDecisionsCard = h(
      'section',
      { class: 'card recent-card', 'aria-labelledby': 'ov-recent-dec-title' },
      h(
        'header',
        { class: 'card-head' },
        h('div', null, h('p', { class: 'eyebrow' }, 'LATEST DECISIONS'), h('h2', { class: 'card-title', id: 'ov-recent-dec-title' }, '最近判定')),
        h(
          'button',
          {
            type: 'button',
            class: 'link-btn',
            on: {
              click: () => {
                state.decisions.filters = { page: 1, pageSize: state.decisions.filters.pageSize, action: '', q: '' };
                state.decisions.searchDraft = '';
                void activateView('decisions');
              },
            },
          },
          '查看全部',
          svgIcon('arrowRight', 14),
        ),
      ),
      decisionRows.length ? h('div', { class: 'recent-list' }, decisionRows) : h('div', { class: 'recent-empty' }, svgIcon('activity', 22), h('p', null, '暂无判定记录')),
    );

    const recentAppealsCard = h(
      'section',
      { class: 'card recent-card', 'aria-labelledby': 'ov-recent-app-title' },
      h(
        'header',
        { class: 'card-head' },
        h('div', null, h('p', { class: 'eyebrow' }, 'LATEST APPEALS'), h('h2', { class: 'card-title', id: 'ov-recent-app-title' }, '最近申诉')),
        h(
          'button',
          {
            type: 'button',
            class: 'link-btn',
            on: {
              click: () => {
                state.appeals.filters.status = '';
                state.appeals.filters.page = 1;
                void activateView('appeals');
              },
            },
          },
          '查看全部',
          svgIcon('arrowRight', 14),
        ),
      ),
      appealRows.length ? h('div', { class: 'recent-list' }, appealRows) : h('div', { class: 'recent-empty' }, svgIcon('inbox', 22), h('p', null, '暂无申诉工单')),
    );

    return h(
      'div',
      { class: 'view view-overview' },
      h(
        'div',
        { class: 'overview-head' },
        h(
          'div',
          null,
          h('p', { class: 'eyebrow' }, 'OVERVIEW'),
          h('h2', { class: 'section-title' }, '运行态势'),
          h('p', { class: 'section-sub' }, `数据生成于 ${fmtDateTime(data.generated_at)}（本地时间）`),
        ),
        h('p', { class: 'overview-hint' }, svgIcon('info', 14), '点击指标卡或最近记录可快速跳转到对应明细'),
      ),
      h('div', { class: 'metric-grid' }, metricCards),
      h('div', { class: 'overview-grid' }, distCard, sysCard),
      h('div', { class: 'overview-grid' }, recentDecisionsCard, recentAppealsCard),
    );
  }

  async function loadOverview() {
    const seq = ++state.overviewSeq;
    state.overviewLoading = true;
    state.overviewError = null;
    if (state.view === 'overview') renderCurrentView();
    try {
      const data = await api('/admin/api/overview');
      if (seq !== state.overviewSeq) return;
      state.overview = data;
      state.overviewError = null;
    } catch (err) {
      if (seq !== state.overviewSeq) return;
      if (err && err.status === 401) return;
      state.overviewError = err;
    } finally {
      if (seq === state.overviewSeq) {
        state.overviewLoading = false;
        updateTopbarMeta();
        if (state.view === 'overview' && !state.gateVisible) renderCurrentView();
      }
    }
  }

  /* ======================================================================
   * 十一、判定记录
   * ==================================================================== */
  function scoreCell(score) {
    const n = Number(score);
    const valid = Number.isFinite(n);
    const value = valid ? clamp(n, 0, 1) : 0;
    const tone = !valid ? 'neutral' : n >= 0.85 ? 'block' : n >= 0.65 ? 'throttle' : n >= 0.35 ? 'challenge' : 'allow';
    const fill = h('span', { class: `score-fill tone-${tone}` });
    fill.style.width = `${(value * 100).toFixed(1)}%`;
    return h(
      'div',
      { class: 'score-cell', title: valid ? `风险分 ${n.toFixed(4)}` : '无风险分' },
      h('span', { class: `score-num tabular tone-${tone}` }, valid ? n.toFixed(2) : '—'),
      h('span', { class: 'score-bar' }, fill),
    );
  }

  function decisionDetailRow(d, index) {
    const summary = d && d.behavior_summary && typeof d.behavior_summary === 'object' ? d.behavior_summary : null;
    const signals = d && d.signals && typeof d.signals === 'object' ? d.signals : null;
    const pathSequence = summary && Array.isArray(summary.path_sequence) ? summary.path_sequence : [];
    const behaviorItems = [];
    const pushBehavior = (label, value) => {
      if (value === null || value === undefined || value === '') return;
      behaviorItems.push(
        h('div', { class: 'behavior-item' }, h('span', { class: 'behavior-label' }, label), h('span', { class: 'behavior-value mono' }, String(value))),
      );
    };
    if (summary) {
      pushBehavior('鼠标采样点', summary.mouse_points);
      pushBehavior('平均移动速度', summary.avg_speed !== undefined && summary.avg_speed !== null ? `${summary.avg_speed} px/ms` : null);
      pushBehavior('点击次数', summary.click_count);
      pushBehavior('滚动事件', summary.scroll_events);
      pushBehavior('请求间隔', summary.request_interval_ms !== undefined && summary.request_interval_ms !== null ? `${summary.request_interval_ms} ms` : null);
      pushBehavior('总请求数', summary.total_requests);
      pushBehavior('失败请求数', summary.failed_requests);
      pushBehavior('失败率', summary.error_rate !== undefined && summary.error_rate !== null ? fmtPct(summary.error_rate, 1) : null);
      pushBehavior('页面停留', summary.page_dwell_ms !== undefined && summary.page_dwell_ms !== null ? `${summary.page_dwell_ms} ms` : null);
      pushBehavior('按键次数', summary.keystrokes);
      pushBehavior('触摸事件', summary.touch_events);
      if (summary.webdriver === true) pushBehavior('WebDriver', '检测到');
      if (summary.headless === true) pushBehavior('无头浏览器', '检测到');
    }

    const behaviorBlock = h(
      'div',
      { class: 'detail-block' },
      h('h4', { class: 'detail-block-title' }, svgIcon('activity', 15), '行为摘要'),
      summary
        ? [
            behaviorItems.length ? h('div', { class: 'behavior-grid' }, behaviorItems) : h('p', { class: 'detail-muted' }, '行为摘要为空。'),
            h(
              'div',
              { class: 'path-seq' },
              h('span', { class: 'behavior-label' }, '路径序列'),
              pathSequence.length
                ? h('span', { class: 'path-seq-list' }, pathSequence.map((p, i) => [i > 0 ? h('span', { class: 'path-seq-arrow', 'aria-hidden': 'true' }, '→') : null, h('code', { class: 'path-chip', title: String(p) }, String(p))]))
                : h('span', { class: 'detail-muted' }, '未记录路径序列'),
            ),
          ]
        : h('p', { class: 'detail-muted' }, '暂无行为摘要数据。'),
    );

    const signalKeys = SIGNAL_LIST.map(([key]) => key);
    if (signals) {
      for (const key of Object.keys(signals)) {
        if (!signalKeys.includes(key)) signalKeys.push(key);
      }
    }
    const signalRows = signals
      ? signalKeys.map((key) => {
          const raw = signals[key];
          const n = Number(raw);
          const valid = raw !== null && raw !== undefined && Number.isFinite(n);
          const value = valid ? clamp(n, 0, 1) : 0;
          const tone = valid ? (n >= 0.75 ? 'block' : n >= 0.5 ? 'throttle' : n >= 0.25 ? 'challenge' : 'allow') : 'neutral';
          const fill = h('span', { class: `signal-fill tone-${tone}` });
          fill.style.width = `${(value * 100).toFixed(1)}%`;
          return h(
            'div',
            { class: 'signal-row' },
            h('span', { class: 'signal-name' }, SIGNAL_LABELS[key] || String(key)),
            h('span', { class: 'signal-track' }, fill),
            h('span', { class: 'signal-value tabular' }, valid ? n.toFixed(2) : '—'),
          );
        })
      : [];
    const signalBlock = h(
      'div',
      { class: 'detail-block' },
      h('h4', { class: 'detail-block-title' }, svgIcon('sliders', 15), '规则信号'),
      signals ? h('div', { class: 'signal-list' }, signalRows) : h('p', { class: 'detail-muted' }, '暂无规则信号数据。'),
    );

    const metaChips = [
      ['Session', d.session_id],
      ['UA', d.ua_family],
      ['指纹哈希', d.fingerprint_hash],
      ['场景', SCENE_LABELS[d.scene] || d.scene],
      ['耗时', d.latency_ms !== undefined && d.latency_ms !== null ? `${d.latency_ms} ms` : null],
      ['策略版本', d.policy_version],
      ['规则版本', d.rule_version],
      ['模型版本', d.model_version],
      ['判定时间', d.created_at ? fmtDateTime(d.created_at) : null],
    ].filter(([, value]) => value !== null && value !== undefined && value !== '');

    const flags = [];
    if (d.degraded === true) flags.push(h('span', { class: 'mini-flag is-warn' }, '降级判定'));
    if (d.allowlisted === true) flags.push(h('span', { class: 'mini-flag' }, '人工白名单放行'));

    return h(
      'tr',
      { class: 'detail-row', id: `dec-detail-${index}` },
      h(
        'td',
        { colspan: '8', class: 'detail-cell' },
        h(
          'div',
          { class: 'decision-detail' },
          h('div', { class: 'detail-blocks' }, behaviorBlock, signalBlock),
          h(
            'div',
            { class: 'detail-meta' },
            h(
              'div',
              { class: 'detail-meta-items' },
              metaChips.map(([label, value]) =>
                h('span', { class: 'detail-chip' }, h('span', { class: 'detail-chip-label' }, label), h('span', { class: 'detail-chip-value mono', title: String(value) }, String(value))),
              ),
            ),
            flags.length ? h('div', { class: 'detail-flags' }, flags) : null,
          ),
        ),
      ),
    );
  }

  function buildDecisionsTable(items) {
    const tbody = h('tbody');
    items.forEach((d, index) => {
      const safe = d && typeof d === 'object' ? d : {};
      const requestId = safe.request_id ? String(safe.request_id) : '';
      const expanded = state.decisions.expanded.has(index);
      const pathText = safe.path ? String(safe.path) : '';
      const methodText = safe.method ? String(safe.method) : '';
      const row = h(
        'tr',
        { class: `data-row${expanded ? ' is-expanded' : ''}` },
        h('td', { class: 'cell-time' }, timeCell(safe.created_at)),
        h(
          'td',
          { class: 'cell-rid' },
          h(
            'div',
            { class: 'rid-cell' },
            h('code', { class: 'rid mono', title: requestId || '无 request_id' }, requestId || '—'),
            requestId ? copyBtn(requestId, ' request_id', { className: 'icon-btn-xs' }) : null,
          ),
        ),
        h(
          'td',
          { class: 'cell-path' },
          h(
            'div',
            { class: 'path-cell' },
            h('span', { class: 'method-badge' }, methodText || '—'),
            h('span', { class: 'path mono', title: pathText || '无路径' }, pathText || '—'),
          ),
        ),
        h('td', { class: 'cell-score' }, scoreCell(safe.score)),
        h(
          'td',
          { class: 'cell-action' },
          h(
            'span',
            { class: 'action-cell' },
            actionBadge(safe.action),
            safe.allowlisted === true ? h('span', { class: 'mini-flag' }, '白名单') : null,
            safe.degraded === true ? h('span', { class: 'mini-flag is-warn' }, '降级') : null,
          ),
        ),
        h('td', { class: 'cell-reasons' }, reasonTags(safe.reasons)),
        h('td', { class: 'cell-ip' }, h('span', { class: 'mono ip-text', title: safe.ip_masked ? String(safe.ip_masked) : '' }, safe.ip_masked || '—')),
        h(
          'td',
          { class: 'cell-actions' },
          h(
            'div',
            { class: 'row-actions' },
            h(
              'button',
              {
                type: 'button',
                id: `dec-toggle-${index}`,
                class: `icon-btn expand-btn${expanded ? ' is-open' : ''}`,
                'aria-expanded': expanded ? 'true' : 'false',
                'aria-controls': `dec-detail-${index}`,
                'aria-label': expanded ? '收起行为摘要与规则信号' : '展开行为摘要与规则信号',
                title: expanded ? '收起详情' : '展开行为摘要与规则信号',
                on: { click: () => toggleDecision(index) },
              },
              svgIcon('chevronDown', 16),
            ),
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-primary btn-sm',
                title: `对 ${requestId || '该判定'} 手动放行`,
                on: { click: () => openReleaseModal(safe) },
              },
              svgIcon('shield', 14),
              h('span', { class: 'btn-label' }, '手动放行'),
            ),
          ),
        ),
      );
      tbody.appendChild(row);
      if (expanded) tbody.appendChild(decisionDetailRow(safe, index));
    });
    return tbody;
  }

  function renderDecisions() {
    if (state.decisions.error) {
      return h(
        'div',
        { class: 'view view-decisions' },
        errorPanel(state.decisions.error, { onRetry: () => void loadDecisions(), retryLabel: '重新加载判定记录' }),
      );
    }
    const { filters, loading, data } = state.decisions;
    const actionFilters = [
      ['', '全部'],
      ['allow', '放行'],
      ['challenge', '挑战'],
      ['throttle', '限流'],
      ['block', '拦截'],
    ];

    const toolbar = h(
      'div',
      { class: 'toolbar' },
      h(
        'div',
        { class: 'segmented', role: 'group', 'aria-label': '按动作筛选' },
        actionFilters.map(([value, label]) =>
          h(
            'button',
            {
              type: 'button',
              id: `dec-filter-${value || 'all'}`,
              class: `seg-btn${filters.action === value ? ' is-active' : ''}`,
              'aria-pressed': filters.action === value ? 'true' : 'false',
              on: { click: () => setDecisionAction(value) },
            },
            label,
          ),
        ),
      ),
      h(
        'form',
        { class: 'search-form', id: 'dec-search-form', role: 'search', on: { submit: (event) => submitDecisionSearch(event) } },
        h(
          'div',
          { class: 'search-field' },
          h('span', { class: 'search-icon', 'aria-hidden': 'true' }, svgIcon('search', 15)),
          h('input', {
            class: 'input input-sm search-input',
            id: 'dec-search',
            type: 'search',
            placeholder: '搜索 request_id / session_id / 路径',
            value: state.decisions.searchDraft || '',
            maxlength: '64',
            autocomplete: 'off',
            spellcheck: 'false',
            'aria-label': '搜索判定记录',
            on: {
              input: (event) => {
                state.decisions.searchDraft = event.target.value;
              },
            },
          }),
        ),
        h('button', { type: 'submit', class: 'btn btn-secondary btn-sm', id: 'dec-search-submit' }, svgIcon('search', 14), h('span', { class: 'btn-label' }, '搜索')),
        state.decisions.searchDraft || filters.q
          ? h(
              'button',
              {
                type: 'button',
                class: 'btn btn-ghost btn-sm',
                id: 'dec-search-clear',
                on: {
                  click: () => {
                    state.decisions.searchDraft = '';
                    state.decisions.filters.q = '';
                    state.decisions.filters.page = 1;
                    void loadDecisions();
                  },
                },
              },
              h('span', { class: 'btn-label' }, '清除'),
            )
          : null,
      ),
      h(
        'label',
        { class: 'select-wrap', for: 'dec-pagesize' },
        h('span', { class: 'select-label' }, '每页'),
        h(
          'select',
          { class: 'select select-sm', id: 'dec-pagesize', on: { change: (event) => setDecisionPageSize(Number(event.target.value)) } },
          [20, 50].map((n) => h('option', { value: String(n), selected: filters.pageSize === n ? true : null }, `${n} 条`)),
        ),
      ),
    );

    const columns = [
      { label: '时间', className: 'cell-time' },
      { label: 'Request ID', className: 'cell-rid' },
      { label: '请求', className: 'cell-path' },
      { label: '风险分', className: 'cell-score' },
      { label: '动作', className: 'cell-action' },
      { label: '命中原因', className: 'cell-reasons' },
      { label: 'IP', className: 'cell-ip' },
      { label: '操作', className: 'cell-actions' },
    ];

    let body;
    if (loading) {
      body = skeletonTable(columns, 6);
    } else if (!data || !data.items.length) {
      const filtered = Boolean(filters.action || filters.q);
      body = emptyState({
        icon: 'activity',
        title: filtered ? '没有符合条件的判定记录' : '暂无判定记录',
        description: filtered
          ? '可以尝试调整动作筛选，或清空搜索关键词后重新查看。'
          : '服务收到并评估访问请求后，判定记录会显示在这里。',
        actionLabel: filtered ? '清除筛选' : '刷新列表',
        onAction: filtered ? () => clearDecisionFilters() : () => void loadDecisions(),
      });
    } else {
      body = h(
        'div',
        { class: 'table-wrap' },
        h(
          'table',
          { class: 'data-table decisions-table', 'aria-label': '判定记录列表' },
          h('thead', null, h('tr', null, columns.map((col) => h('th', { class: col.className, scope: 'col' }, col.label)))),
          buildDecisionsTable(data.items),
        ),
      );
    }

    const total = data ? data.total : 0;
    const totalPages = data ? Math.max(1, data.totalPages) : 1;
    const page = data ? data.page : filters.page;
    const pagination =
      !loading && data && total > 0
        ? buildPagination({
            prefix: 'dec',
            page,
            totalPages,
            total,
            loading,
            onPrev: () => setDecisionPage(page - 1),
            onNext: () => setDecisionPage(page + 1),
          })
        : null;

    const metaText = loading
      ? '正在加载判定记录…'
      : data
        ? `共 ${fmtInt(data.total)} 条记录 · 第 ${fmtInt(page)} / ${fmtInt(totalPages)} 页${filters.q ? ` · 搜索“${filters.q}”` : ''}`
        : '';

    return h(
      'div',
      { class: 'view view-decisions' },
      h(
        'section',
        { class: 'card table-card' },
        toolbar,
        h('div', { class: 'table-meta' }, h('span', { class: 'table-meta-text' }, metaText)),
        body,
        pagination,
      ),
      h('p', { class: 'view-footnote' }, svgIcon('shield', 14), '手动放行会为关联会话 / 指纹写入短时白名单，并在 TTL 到期后自动失效；该操作会写入审计日志。'),
    );
  }

  function commitDecisionSearch() {
    state.decisions.filters.q = String(state.decisions.searchDraft || '').trim().slice(0, 64);
  }

  function setDecisionAction(action) {
    commitDecisionSearch();
    state.decisions.filters.action = ACTIONS.includes(action) ? action : '';
    state.decisions.filters.page = 1;
    void loadDecisions();
  }

  function submitDecisionSearch(event) {
    if (event) event.preventDefault();
    commitDecisionSearch();
    state.decisions.filters.page = 1;
    void loadDecisions();
  }

  function setDecisionPage(page) {
    const data = state.decisions.data;
    const maxPage = data ? Math.max(1, data.totalPages) : 1;
    const next = clamp(Math.trunc(toNum(page, 1)), 1, maxPage);
    if (next === state.decisions.filters.page) return;
    commitDecisionSearch();
    state.decisions.filters.page = next;
    void loadDecisions();
  }

  function setDecisionPageSize(size) {
    if (size !== 20 && size !== 50) return;
    if (state.decisions.filters.pageSize === size) return;
    commitDecisionSearch();
    state.decisions.filters.pageSize = size;
    state.decisions.filters.page = 1;
    void loadDecisions();
  }

  function clearDecisionFilters() {
    state.decisions.filters.action = '';
    state.decisions.filters.q = '';
    state.decisions.filters.page = 1;
    state.decisions.searchDraft = '';
    void loadDecisions();
  }

  function toggleDecision(index) {
    if (state.decisions.expanded.has(index)) state.decisions.expanded.delete(index);
    else state.decisions.expanded.add(index);
    renderCurrentView();
  }

  async function loadDecisions() {
    const seq = ++state.decisionsSeq;
    state.decisions.loading = true;
    state.decisions.error = null;
    state.decisions.expanded = new Set();
    if (state.view === 'decisions') renderCurrentView();
    const filters = state.decisions.filters;
    const params = new URLSearchParams();
    params.set('page', String(filters.page));
    params.set('page_size', String(filters.pageSize));
    if (filters.action) params.set('action', filters.action);
    if (filters.q) params.set('q', filters.q);
    try {
      const payload = await api(`/admin/api/decisions?${params.toString()}`);
      if (seq !== state.decisionsSeq) return;
      const norm = normalizeList(payload, filters.pageSize);
      if (norm.total > 0 && filters.page > norm.totalPages) {
        state.decisions.filters.page = norm.totalPages;
        await loadDecisions();
        return;
      }
      state.decisions.data = norm;
      state.decisions.filters.page = norm.page;
    } catch (err) {
      if (seq !== state.decisionsSeq) return;
      if (err && err.status === 401) return;
      state.decisions.error = err;
    } finally {
      if (seq === state.decisionsSeq) {
        state.decisions.loading = false;
        if (state.view === 'decisions' && !state.gateVisible) renderCurrentView();
      }
    }
  }

  /* ---- 手动放行模态框 ---- */
  function openReleaseModal(decision) {
    const target = decision && typeof decision === 'object' ? decision : {};
    state.release = {
      target,
      note: '',
      ttl: '',
      busy: false,
      error: null,
      fieldError: null,
      cardEl: null,
    };
    state.modalLocked = false;
    const card = h('div', { class: 'modal-card release-card' });
    state.release.cardEl = card;
    openModal(card, { labelledBy: 'release-title', initialFocus: '#release-note' });
    renderReleaseModal();
  }

  function renderReleaseModal() {
    const st = state.release;
    if (!st || !st.cardEl || !st.cardEl.isConnected) return;
    const target = st.target || {};
    const rid = target.request_id ? String(target.request_id) : '';
    const noteValue = String(st.note || '');
    const ttlValue = String(st.ttl || '');

    const noteInput = h('textarea', {
      class: 'input textarea',
      id: 'release-note',
      rows: '3',
      maxlength: '300',
      placeholder: '可选：记录放行依据，例如“已电话核实为正常用户”。',
      disabled: st.busy,
      on: {
        input: (event) => {
          st.note = event.target.value;
          const counter = st.cardEl ? st.cardEl.querySelector('#release-note-count') : null;
          if (counter) counter.textContent = `${event.target.value.length} / 300`;
        },
      },
    });
    noteInput.value = noteValue;

    const ttlInput = h('input', {
      class: 'input',
      id: 'release-ttl',
      type: 'number',
      min: '60',
      max: '86400',
      step: '1',
      inputmode: 'numeric',
      placeholder: '留空使用服务端默认（1800 秒）',
      disabled: st.busy,
      'aria-describedby': 'release-ttl-help',
      on: {
        input: (event) => {
          st.ttl = event.target.value;
          st.fieldError = null;
          const errEl = st.cardEl ? st.cardEl.querySelector('#release-ttl-error') : null;
          if (errEl) {
            errEl.hidden = true;
            errEl.textContent = '';
          }
          const input = event.target;
          input.removeAttribute('aria-invalid');
        },
      },
    });
    ttlInput.value = ttlValue;
    if (st.fieldError) ttlInput.setAttribute('aria-invalid', 'true');

    const submitBtn = h(
      'button',
      {
        type: 'button',
        class: `btn btn-primary${st.busy ? ' is-loading' : ''}`,
        id: 'release-submit',
        disabled: st.busy || !rid,
        on: { click: () => void submitRelease() },
      },
      st.busy ? null : h('span', { class: 'btn-icon', 'aria-hidden': 'true' }, svgIcon('shield', 15)),
      h('span', { class: 'btn-label' }, st.busy ? '正在放行…' : '确认放行'),
    );
    const cancelBtn = h(
      'button',
      { type: 'button', class: 'btn btn-ghost', id: 'release-cancel', disabled: st.busy, on: { click: () => closeModal() } },
      st.busy ? '请稍候…' : '取消',
    );

    const nodes = [];
    nodes.push(
      h(
        'div',
        { class: 'modal-head' },
        h('div', null, h('p', { class: 'eyebrow' }, 'MANUAL RELEASE'), h('h2', { class: 'modal-title', id: 'release-title' }, '手动放行')),
        iconBtn('close', '关闭放行弹窗', () => closeModal(), { id: 'release-close', className: 'modal-close' }),
      ),
    );
    if (st.error) {
      nodes.push(
        errorPanel(st.error, {
          compact: true,
          onRetry: () => void submitRelease(),
          retryLabel: '重试放行',
          onCooldownEnd: () => {
            const btn = st.cardEl ? st.cardEl.querySelector('#release-submit') : null;
            if (btn) btn.disabled = false;
          },
        }),
      );
    }
    nodes.push(
      h(
        'div',
        { class: 'release-target' },
        h(
          'div',
          { class: 'release-target-top' },
          h('span', { class: 'release-target-label' }, '目标判定'),
          actionBadge(target.action),
          target.allowlisted === true ? h('span', { class: 'mini-flag' }, '已在白名单') : null,
        ),
        h(
          'div',
          { class: 'release-target-grid' },
          metaItem('Request ID', rid || '—', { mono: true, copy: rid }),
          metaItem('请求', `${target.method || '—'} ${target.path || '—'}`, { mono: true }),
          metaItem('风险分', fmtScore(target.score)),
          metaItem('判定时间', fmtDateTime(target.created_at)),
        ),
      ),
    );
    nodes.push(
      h(
        'div',
        { class: 'callout callout-info' },
        h('span', { class: 'callout-icon', 'aria-hidden': 'true' }, svgIcon('info', 16)),
        h('p', null, '放行后，该会话 / 指纹在 TTL 内将直接通过，无需再次挑战；到期后自动失效。操作会写入审计日志。'),
      ),
    );
    nodes.push(
      h(
        'div',
        { class: 'field' },
        h('div', { class: 'field-label-row' }, h('label', { class: 'field-label', for: 'release-note' }, '放行备注 ', h('span', { class: 'field-optional' }, '可选')), h('span', { class: 'counter', id: 'release-note-count', 'aria-hidden': 'true' }, `${noteValue.length} / 300`)),
        noteInput,
        h('p', { class: 'help' }, '备注会随本次操作写入审计日志，便于后续追溯。'),
      ),
    );
    nodes.push(
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'release-ttl' }, '放行时长 TTL ', h('span', { class: 'field-optional' }, '可选')),
        h('div', { class: 'input-unit' }, ttlInput, h('span', { class: 'input-unit-label' }, '秒')),
        h('p', { class: 'help', id: 'release-ttl-help' }, '范围 60–86400 秒；留空则使用服务端默认值（1800 秒，即 30 分钟）。'),
        h('p', { class: 'field-error', id: 'release-ttl-error', hidden: !st.fieldError }, st.fieldError || ''),
      ),
    );
    nodes.push(h('div', { class: 'modal-actions' }, cancelBtn, submitBtn));

    st.cardEl.replaceChildren(...nodes);

    /* 429 冷却：主按钮与错误面板重试按钮同步进入倒计时 */
    if (st.error && st.error.retry_after && !st.busy) {
      const remainingMs = Number(st.error.retry_after) * 1000;
      cooldownButton(submitBtn, Math.ceil(remainingMs / 1000), '确认放行');
    }
  }

  async function submitRelease() {
    const st = state.release;
    if (!st || st.busy) return;
    const target = st.target || {};
    const rid = target.request_id ? String(target.request_id).trim() : '';
    if (!rid) {
      st.error = new ApiError({
        status: 0,
        code: 'INVALID_TARGET',
        message: '该判定缺少 request_id，无法手动放行。',
        user_action: '请关闭弹窗并刷新判定列表后重试。',
      });
      st.error.retry_after = null;
      renderReleaseModal();
      return;
    }
    const ttlRaw = String(st.ttl || '').trim();
    if (ttlRaw !== '') {
      const ttlNum = Number(ttlRaw);
      if (!/^\d+$/.test(ttlRaw) || !Number.isFinite(ttlNum) || ttlNum < 60 || ttlNum > 86400) {
        st.fieldError = 'TTL 需为 60–86400 之间的整数秒；留空则使用服务端默认值 1800 秒。';
        st.error = null;
        renderReleaseModal();
        const ttlEl = st.cardEl ? st.cardEl.querySelector('#release-ttl') : null;
        if (ttlEl) ttlEl.focus();
        return;
      }
    }
    const body = {};
    const note = String(st.note || '').trim();
    if (note) body.note = note.slice(0, 300);
    if (ttlRaw !== '') body.ttl_seconds = Number(ttlRaw);

    st.busy = true;
    st.error = null;
    st.fieldError = null;
    state.modalLocked = true;
    renderReleaseModal();

    try {
      const res = await api(`/admin/api/decisions/${encodeURIComponent(rid)}/release`, { method: 'POST', body });
      if (state.release !== st) return;
      st.busy = false;
      state.modalLocked = false;
      const allowlist = res && res.allowlist && typeof res.allowlist === 'object' ? res.allowlist : null;
      const expiresAt = allowlist && allowlist.expires_at ? fmtDateTime(allowlist.expires_at) : '';
      const ttlSeconds = allowlist && allowlist.ttl_seconds ? Number(allowlist.ttl_seconds) : null;
      const message = res && typeof res.message === 'string' && res.message ? res.message : '已手动放行，关联会话/指纹在有效期内将直接通过。';
      closeModal(true);
      toast(`${message}${expiresAt ? ` 有效期至 ${expiresAt}${ttlSeconds ? `（${ttlSeconds} 秒）` : ''}。` : ''}`, 'success', { duration: 6500 });
      void loadDecisions();
    } catch (err) {
      if (state.release !== st) return;
      st.busy = false;
      state.modalLocked = false;
      if (err && err.status === 401) return;
      st.error = err;
      renderReleaseModal();
      const panel = st.cardEl ? st.cardEl.querySelector('.error-panel') : null;
      if (panel) {
        try {
          panel.focus({ preventScroll: true });
        } catch (e) {
          /* 忽略 */
        }
      }
      if (err && err.retry_after) {
        const submitEl = st.cardEl ? st.cardEl.querySelector('#release-submit') : null;
        if (submitEl) cooldownButton(submitEl, Number(err.retry_after), '确认放行');
      }
      if (err && err.status === 404) void loadDecisions();
    }
  }

  /* ======================================================================
   * 十二、申诉工单与详情抽屉
   * ==================================================================== */
  function renderAppeals() {
    if (state.appeals.error) {
      return h(
        'div',
        { class: 'view view-appeals' },
        errorPanel(state.appeals.error, { onRetry: () => void loadAppeals(), retryLabel: '重新加载申诉工单' }),
      );
    }
    const { filters, loading, data } = state.appeals;
    const statusFilters = [
      ['', '全部'],
      ['pending', '待处理'],
      ['released', '已放行'],
      ['upheld', '维持原判'],
      ['escalated', '升级人工'],
    ];

    const toolbar = h(
      'div',
      { class: 'toolbar' },
      h(
        'div',
        { class: 'segmented', role: 'group', 'aria-label': '按状态筛选' },
        statusFilters.map(([value, label]) =>
          h(
            'button',
            {
              type: 'button',
              id: `appeal-filter-${value || 'all'}`,
              class: `seg-btn${filters.status === value ? ' is-active' : ''}`,
              'aria-pressed': filters.status === value ? 'true' : 'false',
              on: { click: () => setAppealStatus(value) },
            },
            label,
          ),
        ),
      ),
      h(
        'div',
        { class: 'toolbar-right' },
        h('span', { class: 'toolbar-note', title: '放行会为关联会话 / 指纹写入短时白名单' }, svgIcon('shield', 14), '放行将写入短时白名单（默认 1800 秒）'),
        h(
          'label',
          { class: 'select-wrap', for: 'appeal-pagesize' },
          h('span', { class: 'select-label' }, '每页'),
          h(
            'select',
            { class: 'select select-sm', id: 'appeal-pagesize', on: { change: (event) => setAppealPageSize(Number(event.target.value)) } },
            [20, 50].map((n) => h('option', { value: String(n), selected: filters.pageSize === n ? true : null }, `${n} 条`)),
          ),
        ),
      ),
    );

    const columns = [
      { label: '工单号', className: 'cell-ticket' },
      { label: '关联 Request ID', className: 'cell-rid' },
      { label: '联系方式', className: 'cell-contact' },
      { label: '状态', className: 'cell-status' },
      { label: '提交时间', className: 'cell-time' },
      { label: '操作', className: 'cell-actions' },
    ];

    let body;
    if (loading) {
      body = skeletonTable(columns, 6);
    } else if (!data || !data.items.length) {
      const filtered = Boolean(filters.status);
      body = emptyState({
        icon: 'inbox',
        title: filtered ? '当前状态下没有申诉工单' : '暂无申诉工单',
        description: filtered
          ? '可以切换到其他状态，或查看全部工单。'
          : '用户提交申诉后，工单会出现在这里；放行、维持原判与升级人工都在详情中处理。',
        actionLabel: filtered ? '查看全部工单' : '刷新列表',
        onAction: filtered
          ? () => {
              state.appeals.filters.status = '';
              state.appeals.filters.page = 1;
              void loadAppeals();
            }
          : () => void loadAppeals(),
      });
    } else {
      const rows = data.items.map((a, index) => {
        const safe = a && typeof a === 'object' ? a : {};
        const ticket = safe.ticket_id ? String(safe.ticket_id) : '';
        const evidenceCount = Array.isArray(safe.evidence) ? safe.evidence.length : 0;
        return h(
          'tr',
          {
            class: 'data-row is-clickable',
            on: {
              click: (event) => {
                const interactive = event.target && event.target.closest ? event.target.closest('button, a') : null;
                if (interactive) return;
                if (ticket) openAppealDrawer(ticket);
              },
            },
          },
          h(
            'td',
            { class: 'cell-ticket' },
            h(
              'div',
              { class: 'ticket-cell' },
              h('code', { class: 'rid mono', title: ticket }, ticket || '—'),
              ticket ? copyBtn(ticket, '工单号', { className: 'icon-btn-xs' }) : null,
              evidenceCount > 0 ? h('span', { class: 'mini-flag', title: `用户上传了 ${evidenceCount} 个证据文件` }, `证据 ${evidenceCount}`) : null,
            ),
          ),
          h(
            'td',
            { class: 'cell-rid' },
            h('span', { class: 'mono ellipsis', title: safe.appealed_request_id ? String(safe.appealed_request_id) : '' }, safe.appealed_request_id ? String(safe.appealed_request_id) : '—'),
          ),
          h(
            'td',
            { class: 'cell-contact' },
            h('span', { class: 'contact-text ellipsis', title: safe.contact ? String(safe.contact) : '' }, safe.contact ? String(safe.contact) : '—'),
          ),
          h('td', { class: 'cell-status' }, statusBadge(safe.status, safe.status_label)),
          h('td', { class: 'cell-time' }, timeCell(safe.created_at)),
          h(
            'td',
            { class: 'cell-actions' },
            h(
              'button',
              {
                type: 'button',
                id: `appeal-view-${index}`,
                class: 'btn btn-secondary btn-sm',
                disabled: !ticket,
                'aria-label': ticket ? `查看工单 ${ticket} 详情` : '查看工单详情',
                on: {
                  click: (event) => {
                    event.stopPropagation();
                    if (ticket) openAppealDrawer(ticket);
                  },
                },
              },
              h('span', { class: 'btn-label' }, '查看'),
              svgIcon('chevronRight', 14),
            ),
          ),
        );
      });
      body = h(
        'div',
        { class: 'table-wrap' },
        h(
          'table',
          { class: 'data-table appeals-table', 'aria-label': '申诉工单列表' },
          h('thead', null, h('tr', null, columns.map((col) => h('th', { class: col.className, scope: 'col' }, col.label)))),
          h('tbody', null, rows),
        ),
      );
    }

    const total = data ? data.total : 0;
    const totalPages = data ? Math.max(1, data.totalPages) : 1;
    const page = data ? data.page : filters.page;
    const pagination =
      !loading && data && total > 0
        ? buildPagination({
            prefix: 'appeal',
            page,
            totalPages,
            total,
            loading,
            onPrev: () => setAppealPage(page - 1),
            onNext: () => setAppealPage(page + 1),
          })
        : null;

    const metaText = loading
      ? '正在加载申诉工单…'
      : data
        ? `共 ${fmtInt(data.total)} 条工单 · 第 ${fmtInt(page)} / ${fmtInt(totalPages)} 页`
        : '';

    return h(
      'div',
      { class: 'view view-appeals' },
      h(
        'section',
        { class: 'card table-card' },
        toolbar,
        h('div', { class: 'table-meta' }, h('span', { class: 'table-meta-text' }, metaText)),
        body,
        pagination,
      ),
      h(
        'p',
        { class: 'view-footnote' },
        svgIcon('info', 14),
        '审核说明：放行会为关联会话 / 指纹写入短时白名单（默认 1800 秒）；维持原判与放行为终态，升级人工后仍可继续处理。',
      ),
    );
  }

  function setAppealStatus(status) {
    const allowed = ['', 'pending', 'released', 'upheld', 'escalated'];
    state.appeals.filters.status = allowed.includes(status) ? status : '';
    state.appeals.filters.page = 1;
    void loadAppeals();
  }

  function setAppealPage(page) {
    const data = state.appeals.data;
    const maxPage = data ? Math.max(1, data.totalPages) : 1;
    const next = clamp(Math.trunc(toNum(page, 1)), 1, maxPage);
    if (next === state.appeals.filters.page) return;
    state.appeals.filters.page = next;
    void loadAppeals();
  }

  function setAppealPageSize(size) {
    if (size !== 20 && size !== 50) return;
    if (state.appeals.filters.pageSize === size) return;
    state.appeals.filters.pageSize = size;
    state.appeals.filters.page = 1;
    void loadAppeals();
  }

  async function loadAppeals() {
    const seq = ++state.appealsSeq;
    state.appeals.loading = true;
    state.appeals.error = null;
    if (state.view === 'appeals') renderCurrentView();
    const filters = state.appeals.filters;
    const params = new URLSearchParams();
    params.set('page', String(filters.page));
    params.set('page_size', String(filters.pageSize));
    if (filters.status) params.set('status', filters.status);
    try {
      const payload = await api(`/admin/api/appeals?${params.toString()}`);
      if (seq !== state.appealsSeq) return;
      const norm = normalizeList(payload, filters.pageSize);
      if (norm.total > 0 && filters.page > norm.totalPages) {
        state.appeals.filters.page = norm.totalPages;
        await loadAppeals();
        return;
      }
      state.appeals.data = norm;
      state.appeals.filters.page = norm.page;
    } catch (err) {
      if (seq !== state.appealsSeq) return;
      if (err && err.status === 401) return;
      state.appeals.error = err;
    } finally {
      if (seq === state.appealsSeq) {
        state.appeals.loading = false;
        if (state.view === 'appeals' && !state.gateVisible) renderCurrentView();
      }
    }
  }

  /* ---- 申诉详情抽屉 ---- */
  function openAppealDrawer(ticketId) {
    const ticket = typeof ticketId === 'string' ? ticketId.trim() : '';
    if (!ticket) {
      toast('缺少工单号，无法打开详情。', 'error');
      return;
    }
    if (state.drawer && state.drawer.ticketId === ticket) {
      renderDrawer();
      return;
    }
    const items = state.appeals.data && Array.isArray(state.appeals.data.items) ? state.appeals.data.items : [];
    const cached = items.find((item) => item && item.ticket_id === ticket) || null;
    state.drawerReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    state.drawer = {
      ticketId: ticket,
      loading: true,
      appeal: cached,
      loadError: null,
      error: null,
      note: '',
      busy: null,
      result: null,
      lastAction: null,
    };
    state.drawerSeq += 1;
    els.drawerRoot.replaceChildren(
      h(
        'div',
        { class: 'drawer-layer' },
        h('div', { class: 'drawer-backdrop', on: { click: () => closeDrawer() } }),
        h(
          'aside',
          { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'appeal-drawer-title' },
          h('div', { class: 'drawer-body', id: 'appeal-drawer-body' }),
        ),
      ),
    );
    updateScrollLock();
    renderDrawer();
    requestAnimationFrame(() => {
      const closeEl = document.getElementById('drawer-close');
      if (closeEl && typeof closeEl.focus === 'function') {
        try {
          closeEl.focus({ preventScroll: true });
        } catch (err) {
          /* 忽略 */
        }
      }
    });
    void loadDrawerDetail(ticket);
  }

  function closeDrawer() {
    const wasOpen = els.drawerRoot.childElementCount > 0;
    els.drawerRoot.replaceChildren();
    state.drawer = null;
    state.drawerSeq += 1;
    updateScrollLock();
    if (wasOpen) {
      const back = state.drawerReturnFocus;
      state.drawerReturnFocus = null;
      if (back && back.isConnected && typeof back.focus === 'function') {
        try {
          back.focus({ preventScroll: true });
        } catch (err) {
          /* 忽略 */
        }
      }
    }
  }

  async function loadDrawerDetail(ticket) {
    const d = state.drawer;
    if (!d || d.ticketId !== ticket) return;
    const seq = ++state.drawerSeq;
    d.loading = true;
    d.loadError = null;
    renderDrawer();
    try {
      const res = await api(`/admin/api/appeals/${encodeURIComponent(ticket)}`);
      if (seq !== state.drawerSeq || !state.drawer || state.drawer.ticketId !== ticket) return;
      const appeal = res && res.appeal && typeof res.appeal === 'object' ? res.appeal : null;
      if (!appeal) {
        throw new ApiError({
          status: 500,
          code: 'INVALID_RESPONSE',
          message: '工单详情数据格式异常。',
          user_action: '请稍后重试；若问题持续，请联系服务运维。',
          request_id: res && res.request_id ? res.request_id : null,
        });
      }
      state.drawer.appeal = appeal;
      state.drawer.loading = false;
      state.drawer.loadError = null;
    } catch (err) {
      if (seq !== state.drawerSeq || !state.drawer || state.drawer.ticketId !== ticket) return;
      state.drawer.loading = false;
      if (err && err.status === 401) return;
      state.drawer.loadError = err;
    }
    renderDrawer();
    if (state.drawer && state.drawer.loadError) {
      const bodyEl = document.getElementById('appeal-drawer-body');
      const ep = bodyEl ? bodyEl.querySelector('.error-panel') : null;
      if (ep) {
        try {
          ep.focus({ preventScroll: true });
        } catch (e) {
          /* 忽略 */
        }
      }
    }
  }

  function buildReviewResult(options = {}) {
    const status = options.status;
    const meta = APPEAL_STATUS_META[status] || { label: options.statusLabel || status || '已处理', tone: 'neutral', desc: options.message || '' };
    const label = options.statusLabel || meta.label;
    const tone = status === 'released' ? 'release' : status === 'upheld' ? 'uphold' : 'escalate';
    const icon = status === 'released' ? 'check' : status === 'upheld' ? 'shield' : 'clock';
    const appeal = options.appeal && typeof options.appeal === 'object' ? options.appeal : null;
    const allowlist = options.allowlist && typeof options.allowlist === 'object' ? options.allowlist : null;
    const reviewer = appeal && appeal.reviewer ? String(appeal.reviewer) : '';
    const reviewedAt = appeal && appeal.reviewed_at ? fmtDateTime(appeal.reviewed_at) : '';
    const note = appeal && appeal.review_note ? String(appeal.review_note) : '';
    const message = options.message || meta.desc || '';
    const allowParts = [];
    if (allowlist) {
      const scopes = Array.isArray(allowlist.scopes) ? allowlist.scopes.map((s) => (s === 'session' ? '会话' : s === 'fingerprint' ? '指纹' : String(s))) : [];
      if (scopes.length) allowParts.push(`白名单范围：${scopes.join('、')}`);
      if (allowlist.ttl_seconds) allowParts.push(`有效期：${fmtTtl(allowlist.ttl_seconds)}`);
      if (allowlist.expires_at) allowParts.push(`到期时间：${fmtDateTime(allowlist.expires_at)}`);
    }
    return h(
      'div',
      { class: `review-result tone-${tone}`, tabindex: '-1', role: 'status' },
      h(
        'div',
        { class: 'review-result-head' },
        h('span', { class: 'review-result-icon', 'aria-hidden': 'true' }, svgIcon(icon, 18)),
        h(
          'div',
          null,
          h('p', { class: 'review-result-title' }, label),
          reviewer || reviewedAt
            ? h('p', { class: 'review-result-meta' }, [reviewer ? `审核人 ${reviewer}` : null, reviewedAt ? `审核时间 ${reviewedAt}` : null].filter(Boolean).join(' · '))
            : null,
        ),
      ),
      message ? h('p', { class: 'review-result-msg' }, message) : null,
      allowParts.length ? h('p', { class: 'review-result-extra' }, svgIcon('shield', 13), allowParts.join(' · ')) : null,
      note ? h('p', { class: 'review-result-note' }, h('span', { class: 'review-result-note-label' }, '审核备注'), h('span', null, note)) : null,
    );
  }

  function buildAppealDecision(decision) {
    if (!decision || typeof decision !== 'object') {
      return h(
        'div',
        { class: 'null-note' },
        svgIcon('info', 16),
        h('p', null, '未找到关联判定记录（可能该请求编号不在判定记录中或已过期）。请结合申诉说明与证据人工核实。'),
      );
    }
    return h(
      'div',
      { class: 'decision-snapshot' },
      h(
        'div',
        { class: 'snapshot-head' },
        h('div', { class: 'snapshot-head-left' }, actionBadge(decision.action), h('span', { class: 'snapshot-score' }, '风险分 ', h('strong', { class: 'tabular' }, fmtScore(decision.score)))),
        h('span', { class: 'snapshot-time' }, timeCell(decision.created_at)),
      ),
      h(
        'div',
        { class: 'snapshot-grid' },
        metaItem('Request ID', decision.request_id ? String(decision.request_id) : '—', { mono: true }),
        metaItem('请求', `${decision.method || '—'} ${decision.path || '—'}`, { mono: true }),
        metaItem('IP（脱敏）', decision.ip_masked ? String(decision.ip_masked) : '—', { mono: true }),
        metaItem('命中原因', decision.reasons && decision.reasons.length ? '见下方标签' : '—'),
      ),
      h('div', { class: 'snapshot-reasons' }, reasonTags(decision.reasons)),
    );
  }

  function buildAppealEvidence(evidence) {
    const list = Array.isArray(evidence) ? evidence : [];
    if (!list.length) {
      return h('div', { class: 'null-note' }, svgIcon('file', 16), h('p', null, '用户未上传证据文件。'));
    }
    return h(
      'ul',
      { class: 'evidence-list' },
      list.map((item) => {
        const safe = item && typeof item === 'object' ? item : {};
        const href = safeHref(safe.download_url);
        const filename = safe.filename ? String(safe.filename) : '未命名文件';
        return h(
          'li',
          { class: 'evidence-item' },
          h('span', { class: 'evidence-file-icon', 'aria-hidden': 'true' }, svgIcon('file', 18)),
          h(
            'div',
            { class: 'evidence-info' },
            h('p', { class: 'evidence-name', title: filename }, filename),
            h('p', { class: 'evidence-meta' }, `${fmtBytes(safe.size)}${safe.content_type ? ` · ${String(safe.content_type)}` : ''}`),
          ),
          href
            ? h(
                'a',
                { class: 'btn btn-secondary btn-sm evidence-link', href, target: '_blank', rel: 'noopener' },
                svgIcon('download', 14),
                h('span', { class: 'btn-label' }, '下载'),
              )
            : h('span', { class: 'evidence-unavailable' }, '链接不可用'),
        );
      }),
    );
  }

  function buildReviewSection(appeal, d) {
    const status = appeal.status;
    const terminal = status === 'released' || status === 'upheld';
    const escalated = status === 'escalated';
    const busy = Boolean(d.busy);
    const noteValue = String(d.note || '');

    const section = h('section', { class: 'detail-section review-section', 'aria-labelledby': 'review-section-title' });
    section.appendChild(
      h(
        'div',
        { class: 'detail-section-head' },
        h('h3', { class: 'detail-title', id: 'review-section-title' }, '审核处理'),
        terminal ? h('span', { class: 'mini-flag' }, '终态 · 不可再次审核') : escalated ? h('span', { class: 'mini-flag is-warn' }, '已升级人工') : h('span', { class: 'mini-flag is-pending' }, '待审核'),
      ),
    );

    if (d.result) {
      section.appendChild(
        buildReviewResult({
          status: d.result.status || status,
          statusLabel: d.result.statusLabel,
          message: d.result.message,
          allowlist: d.result.allowlist,
          appeal: d.result.appeal || appeal,
        }),
      );
    } else if (terminal) {
      section.appendChild(
        buildReviewResult({
          status,
          statusLabel: appeal.status_label,
          message: APPEAL_STATUS_META[status] ? APPEAL_STATUS_META[status].desc : '',
          appeal,
        }),
      );
    } else if (escalated) {
      section.appendChild(
        h(
          'div',
          { class: 'callout callout-warn' },
          h('span', { class: 'callout-icon', 'aria-hidden': 'true' }, svgIcon('clock', 16)),
          h('p', null, '该工单已升级人工复核，可继续审核处理。放行将为关联会话 / 指纹写入短时白名单（默认 1800 秒）。'),
        ),
      );
    } else {
      section.appendChild(
        h(
          'div',
          { class: 'callout callout-info' },
          h('span', { class: 'callout-icon', 'aria-hidden': 'true' }, svgIcon('shield', 16)),
          h('p', null, '放行会为关联会话 / 指纹写入短时白名单（TTL 默认 1800 秒，到期自动失效）。请确认已核实用户身份；所有审核动作都会写入审计日志。'),
        ),
      );
    }

    if (d.error) {
      section.appendChild(
        errorPanel(d.error, {
          compact: false,
          onRetry: () => {
            if (d.error && d.error.status === 409) {
              d.error = null;
              d.result = null;
              void loadDrawerDetail(d.ticketId);
            } else if (d.lastAction) {
              void submitReview(d.lastAction);
            }
          },
          retryLabel: d.error && d.error.status === 409 ? '刷新详情' : '重试',
        }),
      );
    }

    const noteInput = h('textarea', {
      class: 'input textarea',
      id: 'review-note',
      rows: '3',
      maxlength: '1000',
      placeholder: '可选：记录核实依据与处理说明，便于后续追溯。',
      disabled: busy || terminal,
      'aria-describedby': 'review-note-help',
      on: {
        input: (event) => {
          d.note = event.target.value;
          const counter = document.getElementById('review-note-count');
          if (counter) counter.textContent = `${event.target.value.length} / 1000`;
        },
      },
    });
    noteInput.value = noteValue;

    section.appendChild(
      h(
        'div',
        { class: 'field review-note-field' },
        h(
          'div',
          { class: 'field-label-row' },
          h('label', { class: 'field-label', for: 'review-note' }, '审核备注 ', h('span', { class: 'field-optional' }, '可选')),
          h('span', { class: 'counter', id: 'review-note-count', 'aria-hidden': 'true' }, `${noteValue.length} / 1000`),
        ),
        noteInput,
        h('p', { class: 'help', id: 'review-note-help' }, terminal ? '工单已进入终态，审核备注不可再修改。' : '最多 1000 字；备注会随审核动作写入审计日志。'),
      ),
    );

    const actionButtons = {};
    const actionRow = h(
      'div',
      { class: 'review-actions' },
      ['release', 'uphold', 'escalate'].map((action) => {
        const meta = REVIEW_ACTIONS[action];
        const variant = action === 'release' ? 'primary' : action === 'uphold' ? 'rose' : 'amber';
        const isBusy = d.busy === action;
        const button = h(
          'button',
          {
            type: 'button',
            id: `review-${action}`,
            class: `btn btn-${variant}${isBusy ? ' is-loading' : ''}`,
            disabled: busy || terminal,
            on: { click: () => void submitReview(action) },
          },
          isBusy ? null : h('span', { class: 'btn-icon', 'aria-hidden': 'true' }, svgIcon(meta.icon, 15)),
          h('span', { class: 'btn-label' }, isBusy ? meta.busyLabel : meta.label),
        );
        actionButtons[action] = button;
        return button;
      }),
    );
    section.appendChild(actionRow);
    section.appendChild(
      h(
        'p',
        { class: 'review-footnote' },
        terminal
          ? '该工单已处理完成：放行与维持原判为终态，不可再次审核；如需调整，请联系系统管理员。'
          : '放行为终态并写入白名单；维持原判为终态；升级人工后仍可继续审核。',
      ),
    );

    /* 429 冷却：操作按钮 + 错误面板重试按钮同时倒计时 */
    if (d.error && d.error.retry_after) {
      const secs = Number(d.error.retry_after);
      for (const action of ['release', 'uphold', 'escalate']) {
        const button = actionButtons[action];
        if (button && !terminal) cooldownButton(button, secs, REVIEW_ACTIONS[action].label);
      }
    }
    return section;
  }

  function buildAppealDetail(appeal, d) {
    const safe = appeal && typeof appeal === 'object' ? appeal : {};
    const evidence = Array.isArray(safe.evidence) ? safe.evidence : [];
    const contact = safe.contact ? String(safe.contact) : '—';
    const description = safe.description ? String(safe.description) : '';
    const reviewer = safe.reviewer ? String(safe.reviewer) : '';
    const reviewedAt = safe.reviewed_at ? fmtDateTime(safe.reviewed_at) : '';
    const reviewNote = safe.review_note ? String(safe.review_note) : '';

    const wrap = h('div', { class: 'drawer-content' });

    if (d.loading) {
      wrap.appendChild(
        h('div', { class: 'drawer-refreshing', role: 'status' }, h('span', { class: 'mini-spinner', 'aria-hidden': 'true' }), '正在刷新工单详情…'),
      );
    }

    wrap.appendChild(
      h(
        'div',
        { class: 'drawer-meta' },
        h(
          'div',
          { class: 'dm-item' },
          h('span', { class: 'dm-label' }, '联系方式'),
          h('span', { class: 'dm-value' }, h('span', { class: 'dm-contact', title: contact }, contact), safe.contact ? copyBtn(contact, '联系方式', { className: 'icon-btn-xs' }) : null),
        ),
        h('div', { class: 'dm-item' }, h('span', { class: 'dm-label' }, '提交时间'), h('span', { class: 'dm-value' }, h('time', { datetime: String(safe.created_at || '') }, fmtDateTime(safe.created_at)))),
        h('div', { class: 'dm-item' }, h('span', { class: 'dm-label' }, '最近更新'), h('span', { class: 'dm-value' }, h('time', { datetime: String(safe.updated_at || '') }, fmtDateTime(safe.updated_at)))),
        h('div', { class: 'dm-item' }, h('span', { class: 'dm-label' }, '关联请求编号'), h('span', { class: 'dm-value' }, h('span', { class: 'mono dm-rid', title: safe.appealed_request_id ? String(safe.appealed_request_id) : '' }, safe.appealed_request_id ? String(safe.appealed_request_id) : '—'), safe.appealed_request_id ? copyBtn(safe.appealed_request_id, '关联请求编号', { className: 'icon-btn-xs' }) : null)),
      ),
    );

    wrap.appendChild(
      h(
        'section',
        { class: 'detail-section' },
        h('div', { class: 'detail-section-head' }, h('h3', { class: 'detail-title' }, '申诉说明')),
        description
          ? h('p', { class: 'appeal-desc' }, description)
          : h('p', { class: 'detail-muted' }, '用户未填写申诉说明。'),
      ),
    );

    wrap.appendChild(
      h(
        'section',
        { class: 'detail-section' },
        h('div', { class: 'detail-section-head' }, h('h3', { class: 'detail-title' }, '关联判定')),
        buildAppealDecision(safe.decision),
      ),
    );

    wrap.appendChild(
      h(
        'section',
        { class: 'detail-section' },
        h('div', { class: 'detail-section-head' }, h('h3', { class: 'detail-title' }, '证据材料'), h('span', { class: 'detail-count' }, `${evidence.length} 个文件`)),
        buildAppealEvidence(evidence),
      ),
    );

    if (reviewer || reviewedAt || reviewNote) {
      wrap.appendChild(
        h(
          'section',
          { class: 'detail-section' },
          h('div', { class: 'detail-section-head' }, h('h3', { class: 'detail-title' }, '审核记录')),
          h(
            'div',
            { class: 'review-record' },
            h('div', { class: 'review-record-meta' }, [reviewer ? `审核人 ${reviewer}` : null, reviewedAt ? `审核时间 ${reviewedAt}` : null].filter(Boolean).join(' · ') || '—'),
            reviewNote ? h('p', { class: 'review-record-note' }, reviewNote) : h('p', { class: 'detail-muted' }, '未填写审核备注。'),
          ),
        ),
      );
    }

    wrap.appendChild(buildReviewSection(safe, d));
    return wrap;
  }

  function renderDrawer() {
    const body = document.getElementById('appeal-drawer-body');
    const d = state.drawer;
    if (!body || !d) return;
    const appeal = d.appeal && typeof d.appeal === 'object' ? d.appeal : null;
    const ticket = String(d.ticketId || (appeal && appeal.ticket_id) || '');
    const header = h(
      'header',
      { class: 'drawer-head' },
      h(
        'div',
        { class: 'drawer-head-main' },
        h('p', { class: 'eyebrow' }, 'APPEAL TICKET'),
        h(
          'div',
          { class: 'drawer-title-row' },
          h('h2', { class: 'drawer-title mono', id: 'appeal-drawer-title' }, ticket || '申诉工单'),
          ticket ? copyBtn(ticket, '工单号') : null,
          appeal ? statusBadge(appeal.status, appeal.status_label) : d.loading ? h('span', { class: 'mini-flag' }, '加载中…') : null,
        ),
      ),
      iconBtn('close', '关闭工单详情', () => closeDrawer(), { id: 'drawer-close', className: 'drawer-close' }),
    );

    if (d.loading && !appeal) {
      body.replaceChildren(
        header,
        h(
          'div',
          { class: 'drawer-content' },
          h('div', { class: 'drawer-refreshing', role: 'status' }, h('span', { class: 'mini-spinner', 'aria-hidden': 'true' }), '正在加载工单详情…'),
          h('div', { class: 'skeleton sk-block' }),
          h('div', { class: 'skeleton sk-block' }),
          h('div', { class: 'skeleton sk-block' }),
        ),
      );
      return;
    }

    if (d.loadError) {
      body.replaceChildren(
        header,
        h(
          'div',
          { class: 'drawer-content' },
          errorPanel(d.loadError, { onRetry: () => void loadDrawerDetail(d.ticketId), retryLabel: '重新加载详情' }),
        ),
      );
      return;
    }

    if (!appeal) {
      body.replaceChildren(
        header,
        h('div', { class: 'drawer-content' }, errorPanel(new ApiError({ status: 500, code: 'INVALID_RESPONSE', message: '未能加载工单详情。', user_action: '请关闭后重试。' }), { onRetry: () => void loadDrawerDetail(d.ticketId), retryLabel: '重新加载详情' })),
      );
      return;
    }

    const content = buildAppealDetail(appeal, d);
    body.replaceChildren(header, content);
  }

  async function submitReview(action) {
    const d = state.drawer;
    if (!d || d.busy) return;
    const meta = REVIEW_ACTIONS[action];
    if (!meta) return;
    const appeal = d.appeal && typeof d.appeal === 'object' ? d.appeal : null;
    const ticket = String(d.ticketId || (appeal && appeal.ticket_id) || '');
    if (!ticket) return;
    if (appeal && (appeal.status === 'released' || appeal.status === 'upheld')) return;
    const note = String(d.note || '').trim();
    if (note.length > 1000) {
      d.error = new ApiError({
        status: 400,
        code: 'INVALID_REQUEST',
        message: '审核备注不能超过 1000 个字符。',
        user_action: '请精简审核备注后重试。',
      });
      d.lastAction = action;
      renderDrawer();
      return;
    }
    d.busy = action;
    d.error = null;
    d.lastAction = action;
    renderDrawer();
    const body = { action };
    if (note) body.note = note;
    try {
      const res = await api(`/admin/review/${encodeURIComponent(ticket)}`, { method: 'POST', body });
      if (state.drawer !== d) return;
      d.busy = null;
      d.error = null;
      d.note = '';
      if (res && res.appeal && typeof res.appeal === 'object') d.appeal = res.appeal;
      d.result = {
        status: (res && res.status) || (d.appeal && d.appeal.status) || '',
        statusLabel: (res && res.status_label) || (d.appeal && d.appeal.status_label) || '',
        message: (res && typeof res.message === 'string' && res.message) || '',
        allowlist: res && res.allowlist ? res.allowlist : null,
        appeal: d.appeal,
      };
      renderDrawer();
      const msg = (res && typeof res.message === 'string' && res.message) || '审核已提交。';
      toast(msg, 'success', { duration: 5200 });
      const resultEl = document.querySelector('#appeal-drawer-body .review-result');
      if (resultEl) {
        try {
          resultEl.focus({ preventScroll: true });
        } catch (e) {
          /* 忽略 */
        }
      }
      void loadAppeals();
      if (!res || !res.appeal) void loadDrawerDetail(ticket);
    } catch (err) {
      if (state.drawer !== d) return;
      d.busy = null;
      if (err && err.status === 401) return;
      d.error = err;
      renderDrawer();
      const bodyEl = document.getElementById('appeal-drawer-body');
      const ep = bodyEl ? bodyEl.querySelector('.error-panel') : null;
      if (ep) {
        try {
          ep.focus({ preventScroll: true });
        } catch (e) {
          /* 忽略 */
        }
      }
      if (err && err.status === 409) void loadAppeals();
    }
  }

  /* ======================================================================
   * 十三、策略与模型
   * ==================================================================== */
  function normalizeList(payload, fallbackSize) {
    const items = payload && Array.isArray(payload.items) ? payload.items : [];
    const totalRaw = Number(payload && payload.total);
    const total = Number.isFinite(totalRaw) && totalRaw >= 0 ? Math.trunc(totalRaw) : items.length;
    const pageRaw = Number(payload && payload.page);
    const page = Number.isFinite(pageRaw) && pageRaw >= 1 ? Math.trunc(pageRaw) : 1;
    const sizeRaw = Number(payload && payload.page_size);
    const pageSize = Number.isFinite(sizeRaw) && sizeRaw >= 1 ? Math.trunc(sizeRaw) : fallbackSize || 20;
    const pagesRaw = Number(payload && payload.total_pages);
    let totalPages;
    if (Number.isFinite(pagesRaw) && pagesRaw >= 0) totalPages = Math.trunc(pagesRaw);
    else totalPages = total > 0 ? Math.ceil(total / pageSize) : 0;
    if (total > 0 && totalPages < 1) totalPages = 1;
    return { items, page, pageSize, total, totalPages };
  }

  function normalizePolicyPayload(data) {
    const src = data && typeof data === 'object' ? data : {};
    if (!src.policy || typeof src.policy !== 'object') {
      throw new ApiError({
        status: 500,
        code: 'INVALID_RESPONSE',
        message: '策略数据格式异常，无法展示策略表单。',
        user_action: '请稍后重试；若问题持续，请检查后端服务。',
        request_id: src.request_id || null,
      });
    }
    return {
      policy: src.policy,
      model: src.model && typeof src.model === 'object' ? src.model : {},
      model_candidates: Array.isArray(src.model_candidates) ? src.model_candidates : [],
      last_loaded_at: src.last_loaded_at || null,
      updated: Boolean(src.updated),
      message: typeof src.message === 'string' ? src.message : '',
      request_id: src.request_id || null,
    };
  }

  function stringifyField(value) {
    return value === null || value === undefined ? '' : String(value);
  }

  function policyFormFromPolicy(policy) {
    const p = policy && typeof policy === 'object' ? policy : {};
    const th = p.thresholds && typeof p.thresholds === 'object' ? p.thresholds : {};
    const ttl = p.action_ttl_seconds && typeof p.action_ttl_seconds === 'object' ? p.action_ttl_seconds : {};
    const fm = p.fail_mode && typeof p.fail_mode === 'object' ? p.fail_mode : {};
    return {
      thresholds: {
        challenge: stringifyField(th.challenge),
        throttle: stringifyField(th.throttle),
        block: stringifyField(th.block),
      },
      ttl: {
        allow: stringifyField(ttl.allow),
        challenge: stringifyField(ttl.challenge),
        throttle: stringifyField(ttl.throttle),
        block: stringifyField(ttl.block),
      },
      fail_mode: {
        browse: stringifyField(fm.browse),
        login: stringifyField(fm.login),
        payment: stringifyField(fm.payment),
      },
      note: '',
    };
  }

  function clonePolicyForm(form) {
    return {
      thresholds: { ...(form.thresholds || {}) },
      ttl: { ...(form.ttl || {}) },
      fail_mode: { ...(form.fail_mode || {}) },
      note: form.note || '',
    };
  }

  function sameNumberInput(a, b) {
    const sa = String(a === null || a === undefined ? '' : a).trim();
    const sb = String(b === null || b === undefined ? '' : b).trim();
    if (sa === sb) return true;
    if (sa === '' || sb === '') return false;
    const na = Number(sa);
    const nb = Number(sb);
    return Number.isFinite(na) && Number.isFinite(nb) && na === nb;
  }

  function isPolicyDirty() {
    const p = state.policy;
    if (!p || !p.form || !p.baseline) return false;
    const f = p.form;
    const b = p.baseline;
    for (const key of ['challenge', 'throttle', 'block']) {
      if (!sameNumberInput(f.thresholds[key], b.thresholds[key])) return true;
    }
    for (const key of ['allow', 'challenge', 'throttle', 'block']) {
      if (!sameNumberInput(f.ttl[key], b.ttl[key])) return true;
    }
    for (const key of ['browse', 'login', 'payment']) {
      if (String(f.fail_mode[key] ?? '').trim() !== String(b.fail_mode[key] ?? '').trim()) return true;
    }
    if (String(f.note || '').trim() !== '') return true;
    return false;
  }

  /** 计算需要 PUT 的策略字段（仅提交发生变化的字段组；仅备注不算有效变更）。 */
  function collectPolicyChanges() {
    const f = state.policy.form || {};
    const b = state.policy.baseline || {};
    const patch = {};
    const changed = [];
    let thresholdChanged = false;
    for (const key of ['challenge', 'throttle', 'block']) {
      if (!sameNumberInput(f.thresholds[key], b.thresholds[key])) thresholdChanged = true;
    }
    if (thresholdChanged) {
      patch.thresholds = {
        challenge: Number(String(f.thresholds.challenge).trim()),
        throttle: Number(String(f.thresholds.throttle).trim()),
        block: Number(String(f.thresholds.block).trim()),
      };
      changed.push('thresholds');
    }
    let ttlChanged = false;
    for (const key of ['allow', 'challenge', 'throttle', 'block']) {
      if (!sameNumberInput(f.ttl[key], b.ttl[key])) ttlChanged = true;
    }
    if (ttlChanged) {
      patch.action_ttl_seconds = {
        allow: Number(String(f.ttl.allow).trim()),
        challenge: Number(String(f.ttl.challenge).trim()),
        throttle: Number(String(f.ttl.throttle).trim()),
        block: Number(String(f.ttl.block).trim()),
      };
      changed.push('action_ttl_seconds');
    }
    let failChanged = false;
    for (const key of ['browse', 'login', 'payment']) {
      if (String(f.fail_mode[key] ?? '').trim() !== String(b.fail_mode[key] ?? '').trim()) failChanged = true;
    }
    if (failChanged) {
      patch.fail_mode = {
        browse: String(f.fail_mode.browse || '').trim(),
        login: String(f.fail_mode.login || '').trim(),
        payment: String(f.fail_mode.payment || '').trim(),
      };
      changed.push('fail_mode');
    }
    return { patch, changed };
  }

  function validatePolicyForm() {
    const f = state.policy.form || {};
    const errors = [];
    const invalid = [];
    const thresholds = {};
    for (const key of ['challenge', 'throttle', 'block']) {
      const raw = String(f.thresholds[key] ?? '').trim();
      const num = Number(raw);
      const [low, high] = THRESHOLD_BOUNDS[key];
      if (raw === '' || !Number.isFinite(num)) {
        errors.push(`${THRESHOLD_LABELS[key]}阈值不能为空，请填写 ${low}–${high} 之间的小数。`);
        invalid.push(`policy-threshold-${key}`);
      } else if (num < low || num > high) {
        errors.push(`${THRESHOLD_LABELS[key]}阈值需在 ${low}–${high} 之间（当前 ${raw}）。`);
        invalid.push(`policy-threshold-${key}`);
      } else {
        thresholds[key] = num;
      }
    }
    if (invalid.length === 0 && !(thresholds.challenge < thresholds.throttle && thresholds.throttle < thresholds.block)) {
      errors.push('阈值需满足 0 < 挑战 < 限流 < 拦截 < 1，请调整三者的先后顺序。');
      invalid.push('policy-threshold-challenge', 'policy-threshold-throttle', 'policy-threshold-block');
    }
    for (const key of ['allow', 'challenge', 'throttle', 'block']) {
      const raw = String(f.ttl[key] ?? '').trim();
      const num = Number(raw);
      if (raw === '' || !/^\d+$/.test(raw) || !Number.isFinite(num) || num < 0 || num > 86400) {
        errors.push(`${TTL_LABELS[key]} TTL 需为 0–86400 之间的整数秒（当前${raw === '' ? '为空' : ` ${raw}`}）。`);
        invalid.push(`policy-ttl-${key}`);
      }
    }
    for (const key of ['browse', 'login', 'payment']) {
      if (!['fail_open', 'fail_closed'].includes(String(f.fail_mode[key] || '').trim())) {
        errors.push(`${SCENE_LABELS[key]}场景的失败策略不合法，请重新选择。`);
        invalid.push(`policy-fail-${key}`);
      }
    }
    return { errors, invalid };
  }

  function clearPolicyErrorSlot() {
    const slot = document.getElementById('policy-error');
    if (slot) slot.replaceChildren();
    const form = document.getElementById('policy-form');
    if (form) {
      for (const el of form.querySelectorAll('[aria-invalid="true"]')) el.removeAttribute('aria-invalid');
    }
  }

  function showPolicyFormErrors(errors, invalidIds) {
    const slot = document.getElementById('policy-error');
    if (!slot) return;
    for (const id of invalidIds || []) {
      const input = document.getElementById(id);
      if (input) input.setAttribute('aria-invalid', 'true');
    }
    const box = h(
      'div',
      { class: 'form-error-box', role: 'alert', tabindex: '-1' },
      h('div', { class: 'form-error-head' }, svgIcon('alert', 16), h('strong', null, '请检查以下填写：')),
      h('ul', { class: 'form-error-list' }, (errors || []).map((msg) => h('li', null, msg))),
    );
    slot.replaceChildren(box);
    try {
      box.focus({ preventScroll: true });
      box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    } catch (err) {
      /* 忽略 */
    }
    const first = invalidIds && invalidIds.length ? document.getElementById(invalidIds[0]) : null;
    if (first && typeof first.focus === 'function') {
      try {
        first.focus({ preventScroll: true });
      } catch (err) {
        /* 忽略 */
      }
    }
  }

  function showPolicyError(err, action) {
    const slot = document.getElementById('policy-error');
    if (!slot) return;
    const panel = errorPanel(err, {
      onRetry: action === 'reload' ? () => void submitReload() : () => void submitPolicy(),
      retryLabel: action === 'reload' ? '重试重载' : '重试保存',
    });
    slot.replaceChildren(panel);
    try {
      panel.focus({ preventScroll: true });
      panel.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    } catch (e) {
      /* 忽略 */
    }
    if (err && err.retry_after) {
      const secs = Number(err.retry_after);
      if (state.policy && state.policy.cooldown) state.policy.cooldown[action] = Date.now() + secs * 1000 + 500;
      cooldownButton(document.getElementById(action === 'reload' ? 'policy-reload' : 'policy-save'), secs, action === 'reload' ? '从文件重载' : '保存并应用');
    }
  }

  function updateThresholdPreview() {
    const form = state.policy.form;
    const readout = document.getElementById('tp-readout');
    if (!form || !readout) return;
    const parts = [];
    let valid = true;
    for (const key of ['challenge', 'throttle', 'block']) {
      const raw = String(form.thresholds[key] ?? '').trim();
      const num = Number(raw);
      const marker = document.querySelector(`.tp-marker[data-marker="${key}"]`);
      const ok = raw !== '' && Number.isFinite(num) && num > 0 && num < 1;
      if (marker) {
        if (ok) {
          marker.style.left = `${(num * 100).toFixed(1)}%`;
          marker.style.visibility = 'visible';
        } else {
          marker.style.visibility = 'hidden';
        }
      }
      if (ok) parts.push(`${THRESHOLD_LABELS[key]} ${num.toFixed(2)}`);
      else valid = false;
    }
    readout.textContent = valid && parts.length === 3 ? parts.join('  ·  ') : '请填写 0–1 之间的阈值以预览风险分区间';
    readout.classList.toggle('is-invalid', !valid);
  }

  function updatePolicyControls() {
    const p = state.policy;
    if (!p || !p.form || !p.baseline) return;
    const dirty = isPolicyDirty();
    p.dirty = dirty;
    const saving = Boolean(p.saving);
    const now = Date.now();
    const coolingSave = p.cooldown && p.cooldown.save && p.cooldown.save > now;
    const coolingReload = p.cooldown && p.cooldown.reload && p.cooldown.reload > now;
    const dirtyEl = document.getElementById('policy-dirty');
    if (dirtyEl) {
      dirtyEl.textContent = saving
        ? p.saving === 'reload'
          ? '正在从文件重载策略…'
          : '正在保存策略…'
        : dirty
          ? '有未保存的修改'
          : '已与当前生效策略同步';
      dirtyEl.classList.toggle('is-dirty', dirty && !saving);
      dirtyEl.classList.toggle('is-synced', !dirty && !saving);
    }
    const saveBtn = document.getElementById('policy-save');
    const resetBtn = document.getElementById('policy-reset');
    const reloadBtn = document.getElementById('policy-reload');
    if (saveBtn && !saveBtn.classList.contains('is-loading')) saveBtn.disabled = saving || !dirty || Boolean(coolingSave);
    if (resetBtn) resetBtn.disabled = saving || !dirty;
    if (reloadBtn && !reloadBtn.classList.contains('is-loading')) reloadBtn.disabled = saving || Boolean(coolingReload);
  }

  function onPolicyFieldChange(event) {
    const el = event.target;
    if (!(el instanceof HTMLElement)) return;
    const group = el.dataset ? el.dataset.group : '';
    const key = el.dataset ? el.dataset.key : '';
    const p = state.policy;
    if (!p || !p.form || !group || !key) return;
    if (group === 'thresholds') p.form.thresholds[key] = el.value;
    else if (group === 'ttl') p.form.ttl[key] = el.value;
    else if (group === 'fail_mode') p.form.fail_mode[key] = el.value;
    else if (group === 'note') p.form.note = el.value;
    else return;
    if (group === 'note') {
      const counter = document.getElementById('policy-note-count');
      if (counter) counter.textContent = `${el.value.length} / 300`;
    }
    el.removeAttribute('aria-invalid');
    clearPolicyErrorSlot();
    updatePolicyControls();
    updateThresholdPreview();
  }

  function renderPolicySkeleton() {
    return h(
      'div',
      { class: 'view view-policy' },
      h(
        'div',
        { class: 'policy-meta-grid' },
        Array.from({ length: 4 }, () => h('div', { class: 'policy-meta-card is-skeleton' }, h('span', { class: 'skeleton sk-line w-40' }), h('span', { class: 'skeleton sk-line sk-big w-70' }), h('span', { class: 'skeleton sk-line w-50' }))),
      ),
      h(
        'div',
        { class: 'policy-layout' },
        h('section', { class: 'card skeleton-card' }, h('span', { class: 'skeleton sk-line w-30' }), h('span', { class: 'skeleton sk-block' }), h('span', { class: 'skeleton sk-block' }), h('span', { class: 'skeleton sk-block' })),
        h('div', { class: 'policy-side' }, h('section', { class: 'card skeleton-card' }, h('span', { class: 'skeleton sk-line w-40' }), h('span', { class: 'skeleton sk-block' })), h('section', { class: 'card skeleton-card' }, h('span', { class: 'skeleton sk-line w-40' }), h('span', { class: 'skeleton sk-block' }))),
      ),
    );
  }

  function renderPolicy() {
    if (state.policy.error) {
      return h('div', { class: 'view view-policy' }, errorPanel(state.policy.error, { onRetry: () => void loadPolicy(), retryLabel: '重新加载策略' }));
    }
    if (state.policy.loading || !state.policy.data || !state.policy.form) return renderPolicySkeleton();

    const data = state.policy.data;
    const policy = data.policy && typeof data.policy === 'object' ? data.policy : {};
    const form = state.policy.form;
    const model = data.model && typeof data.model === 'object' ? data.model : {};
    const modelInfo = modelStatusMeta(model);
    const candidates = Array.isArray(data.model_candidates) ? data.model_candidates : [];
    const redisAvailable = state.overview && state.overview.service ? redisStatusMeta(state.overview.service.redis) : null;
    const redisInfo = redisAvailable || { label: '未知', tone: 'unknown', detail: 'Redis 状态由概览接口提供，暂未获取' };

    /* ---- 顶部元信息卡 ---- */
    const metaCards = [
      {
        label: '当前策略版本',
        value: policy.version ? String(policy.version) : '—',
        mono: true,
        foot: policy.rule_version ? `规则版本 ${String(policy.rule_version)} · 模型版本 ${String(policy.model_version || '—')}` : '保存后版本号自动递增',
      },
      {
        label: '模型状态',
        value: modelInfo.label,
        tone: modelInfo.tone,
        foot: `${modelInfo.detail}${modelInfo.mode ? ` · ${modelInfo.mode}` : ''}`,
      },
      {
        label: 'Redis 模式',
        value: redisInfo.label,
        tone: redisInfo.tone,
        foot: redisInfo.detail,
      },
      {
        label: '最近加载时间',
        value: data.last_loaded_at ? fmtDateTime(data.last_loaded_at) : '—',
        foot: '从策略文件加载的时间（本地时间）',
      },
    ];
    const metaGrid = h(
      'div',
      { class: 'policy-meta-grid' },
      metaCards.map((card) =>
        h(
          'div',
          { class: `policy-meta-card${card.tone ? ` tone-${card.tone}` : ''}` },
          h('p', { class: 'pm-label' }, card.label),
          h('p', { class: `pm-value${card.mono ? ' mono' : ''}` }, card.value),
          h('p', { class: 'pm-foot' }, card.foot),
        ),
      ),
    );

    /* ---- 阈值输入 + 预览 ---- */
    const thresholdInputs = ['challenge', 'throttle', 'block'].map((key) => {
      const [low, high] = THRESHOLD_BOUNDS[key];
      return h(
        'div',
        { class: 'threshold-field' },
        h('label', { class: 'field-label', for: `policy-threshold-${key}` }, THRESHOLD_LABELS[key], h('span', { class: 'field-sub' }, key)),
        h(
          'div',
          { class: 'input-unit' },
          h('input', {
            class: 'input',
            id: `policy-threshold-${key}`,
            type: 'number',
            inputmode: 'decimal',
            min: String(low),
            max: String(high),
            step: '0.01',
            value: form.thresholds[key],
            autocomplete: 'off',
            dataset: { group: 'thresholds', key },
            on: { input: onPolicyFieldChange, change: onPolicyFieldChange },
          }),
          h('span', { class: 'input-unit-label' }, '分'),
        ),
        h('p', { class: 'help' }, `范围 ${low}–${high}`),
      );
    });

    const thresholdPreview = h(
      'div',
      { class: 'threshold-preview', 'aria-hidden': 'true' },
      h(
        'div',
        { class: 'tp-track' },
        h('span', { class: 'tp-marker tp-challenge', dataset: { marker: 'challenge' } }, h('i', null)),
        h('span', { class: 'tp-marker tp-throttle', dataset: { marker: 'throttle' } }, h('i', null)),
        h('span', { class: 'tp-marker tp-block', dataset: { marker: 'block' } }, h('i', null)),
      ),
      h(
        'div',
        { class: 'tp-legend' },
        h('span', { class: 'tp-zone tp-zone-allow' }, '放行区'),
        h('span', { class: 'tp-zone tp-zone-challenge' }, '挑战区'),
        h('span', { class: 'tp-zone tp-zone-throttle' }, '限流区'),
        h('span', { class: 'tp-zone tp-zone-block' }, '拦截区'),
      ),
      h('p', { class: 'tp-readout', id: 'tp-readout' }, '请填写 0–1 之间的阈值以预览风险分区间'),
    );

    /* ---- TTL 输入 ---- */
    const ttlInputs = ['allow', 'challenge', 'throttle', 'block'].map((key) =>
      h(
        'div',
        { class: 'ttl-field' },
        h('label', { class: 'field-label', for: `policy-ttl-${key}` }, `${TTL_LABELS[key]} TTL`),
        h(
          'div',
          { class: 'input-unit' },
          h('input', {
            class: 'input',
            id: `policy-ttl-${key}`,
            type: 'number',
            inputmode: 'numeric',
            min: '0',
            max: '86400',
            step: '1',
            value: form.ttl[key],
            autocomplete: 'off',
            dataset: { group: 'ttl', key },
            on: { input: onPolicyFieldChange, change: onPolicyFieldChange },
          }),
          h('span', { class: 'input-unit-label' }, '秒'),
        ),
      ),
    );

    /* ---- 失败策略 ---- */
    const failModeSelects = ['browse', 'login', 'payment'].map((key) => {
      const options = [
        ['fail_open', '故障时放行（fail_open）'],
        ['fail_closed', '故障时拒绝（fail_closed）'],
      ];
      const current = String(form.fail_mode[key] || '').trim();
      if (current && !options.some(([value]) => value === current)) options.unshift([current, current]);
      if (!current) options.unshift(['', '请选择失败策略']);
      return h(
        'div',
        { class: 'fail-field' },
        h('label', { class: 'field-label', for: `policy-fail-${key}` }, `${SCENE_LABELS[key]}场景`, h('span', { class: 'field-sub' }, key)),
        h(
          'select',
          {
            class: 'select',
            id: `policy-fail-${key}`,
            dataset: { group: 'fail_mode', key },
            on: { change: onPolicyFieldChange },
          },
          options.map(([value, label]) => h('option', { value, selected: current === value ? true : null }, label)),
        ),
        h('p', { class: 'help' }, key === 'payment' ? '支付场景建议 fail_closed，避免异常时放行高风险交易。' : key === 'login' ? '登录场景建议 fail_closed，防止暴力尝试绕过。' : '浏览场景可宽松一些；请结合业务容忍度选择。'),
      );
    });

    const noteValue = String(form.note || '');
    const policyForm = h(
      'form',
      { class: 'policy-form', id: 'policy-form', novalidate: true, on: { submit: (event) => { event.preventDefault(); void submitPolicy(); } } },
      h('div', { class: 'form-error-slot', id: 'policy-error', 'aria-live': 'assertive' }),
      h(
        'fieldset',
        { class: 'form-section' },
        h(
          'legend',
          { class: 'form-section-title' },
          h('span', { class: 'form-section-num' }, '01'),
          '判定阈值',
          h('span', { class: 'form-section-hint' }, '风险分达到阈值时触发对应动作'),
        ),
        h('div', { class: 'threshold-fields' }, thresholdInputs),
        thresholdPreview,
        h('p', { class: 'help form-section-help' }, '必须满足 0 < 挑战 < 限流 < 拦截 < 1；保存时后端会再次校验，校验失败则原策略保持生效。'),
      ),
      h(
        'fieldset',
        { class: 'form-section' },
        h(
          'legend',
          { class: 'form-section-title' },
          h('span', { class: 'form-section-num' }, '02'),
          '动作 TTL',
          h('span', { class: 'form-section-hint' }, '各动作判定的有效时长（秒）'),
        ),
        h('div', { class: 'ttl-fields' }, ttlInputs),
        h('p', { class: 'help form-section-help' }, '范围 0–86400 秒；allow 默认 0。TTL 用于控制对应动作判定的有效时长。'),
      ),
      h(
        'fieldset',
        { class: 'form-section' },
        h(
          'legend',
          { class: 'form-section-title' },
          h('span', { class: 'form-section-num' }, '03'),
          '失败策略',
          h('span', { class: 'form-section-hint' }, '依赖组件异常时的兜底行为'),
        ),
        h('div', { class: 'fail-fields' }, failModeSelects),
        h('p', { class: 'help form-section-help' }, 'fail_open 表示依赖异常时放行（可能漏判），fail_closed 表示拒绝（可能误伤）；请按场景风险选择。'),
      ),
      h(
        'fieldset',
        { class: 'form-section' },
        h(
          'legend',
          { class: 'form-section-title' },
          h('span', { class: 'form-section-num' }, '04'),
          '变更备注',
          h('span', { class: 'form-section-hint' }, '随本次保存写入审计日志'),
        ),
        h(
          'div',
          { class: 'note-field' },
          h(
            'div',
            { class: 'field-label-row' },
            h('label', { class: 'field-label', for: 'policy-note' }, '调整原因 ', h('span', { class: 'field-optional' }, '可选')),
            h('span', { class: 'counter', id: 'policy-note-count', 'aria-hidden': 'true' }, `${noteValue.length} / 300`),
          ),
          h('textarea', {
            class: 'input textarea',
            id: 'policy-note',
            rows: '2',
            maxlength: '300',
            placeholder: '例如：提高挑战阈值，降低正常用户误伤。',
            dataset: { group: 'note', key: 'note' },
            on: { input: onPolicyFieldChange },
          }),
          h('p', { class: 'help' }, '备注上限 300 字；仅修改备注不会触发保存，请至少调整一项策略字段。'),
        ),
      ),
      h(
        'div',
        { class: 'policy-actions' },
        h(
          'div',
          { class: 'policy-actions-left' },
          h('button', { type: 'submit', class: 'btn btn-primary', id: 'policy-save' }, h('span', { class: 'btn-icon', 'aria-hidden': 'true' }, svgIcon('check', 15)), h('span', { class: 'btn-label' }, '保存并应用')),
          h('button', { type: 'button', class: 'btn btn-ghost', id: 'policy-reset', on: { click: () => resetPolicyForm() } }, h('span', { class: 'btn-label' }, '还原修改')),
          h('button', { type: 'button', class: 'btn btn-secondary', id: 'policy-reload', on: { click: () => void submitReload() } }, h('span', { class: 'btn-icon', 'aria-hidden': 'true' }, svgIcon('refresh', 15)), h('span', { class: 'btn-label' }, '从文件重载')),
        ),
        h('p', { class: 'policy-dirty is-synced', id: 'policy-dirty', role: 'status' }, '已与当前生效策略同步'),
      ),
    );
    /* textarea 的初始值通过属性写入后再同步 value，避免受 HTML 解析影响 */
    const noteEl = policyForm.querySelector('#policy-note');
    if (noteEl) noteEl.value = noteValue;

    const formCard = h(
      'section',
      { class: 'card policy-form-card', 'aria-labelledby': 'policy-form-title' },
      h(
        'header',
        { class: 'card-head' },
        h('div', null, h('p', { class: 'eyebrow' }, 'POLICY & THRESHOLDS'), h('h2', { class: 'card-title', id: 'policy-form-title' }, '策略参数')),
        h('span', { class: 'card-note' }, '保存后热生效 · 版本号自动递增'),
      ),
      policyForm,
    );

    /* ---- 模型卡 ---- */
    const candidateRows = candidates.length
      ? candidates.map((cand) => {
          const safe = cand && typeof cand === 'object' ? cand : {};
          const present = safe.present === true;
          return h(
            'li',
            { class: 'candidate-row' },
            h(
              'div',
              { class: 'candidate-main' },
              h('p', { class: 'candidate-name' }, safe.name ? String(safe.name) : '未命名模型', safe.version ? h('span', { class: 'candidate-version mono' }, String(safe.version)) : null),
              h('p', { class: 'candidate-file mono', title: safe.file ? String(safe.file) : '' }, safe.file ? String(safe.file) : '—'),
            ),
            h('span', { class: `status-pill tone-${present ? 'ok' : 'neutral'}` }, h('span', { class: 'status-dot', 'aria-hidden': 'true' }), present ? '文件就绪' : '未找到'),
          );
        })
      : [h('li', { class: 'candidate-row' }, h('p', { class: 'detail-muted' }, '未配置模型候选列表。'))];

    const modelCard = h(
      'section',
      { class: 'card side-card', 'aria-labelledby': 'policy-model-title' },
      h(
        'header',
        { class: 'card-head' },
        h('div', null, h('p', { class: 'eyebrow' }, 'MODEL'), h('h2', { class: 'card-title', id: 'policy-model-title' }, '模型状态')),
        statusPill(modelInfo.label, modelInfo.tone),
      ),
      h(
        'div',
        { class: 'model-summary' },
        h('div', { class: 'model-row' }, h('span', { class: 'model-label' }, '模型名称'), h('span', { class: 'model-value mono' }, model.name ? String(model.name) : '未加载')),
        h('div', { class: 'model-row' }, h('span', { class: 'model-label' }, '模型版本'), h('span', { class: 'model-value mono' }, model.version ? String(model.version) : '—')),
        h('div', { class: 'model-row' }, h('span', { class: 'model-label' }, '运行模式'), h('span', { class: 'model-value' }, modelInfo.mode)),
        h('div', { class: 'model-row' }, h('span', { class: 'model-label' }, '启用状态'), h('span', { class: 'model-value' }, model.enabled === false ? '未启用' : '已启用')),
      ),
      h('p', { class: 'side-subtitle' }, '模型候选文件'),
      h('ul', { class: 'candidate-list' }, candidateRows),
      h(
        'div',
        { class: 'callout callout-info side-callout' },
        h('span', { class: 'callout-icon', 'aria-hidden': 'true' }, svgIcon('info', 16)),
        h('p', null, '模型文件由运维放入模型目录后，通过「从文件重载」生效；控制台内不支持上传或切换模型。'),
      ),
    );

    /* ---- 权重（只读） ---- */
    const weights = policy.weights && typeof policy.weights === 'object' ? policy.weights : {};
    const weightKeys = SIGNAL_LIST.map(([key]) => key);
    for (const key of Object.keys(weights)) {
      if (!weightKeys.includes(key)) weightKeys.push(key);
    }
    const weightValues = weightKeys.map((key) => toNum(weights[key], 0));
    const maxWeight = Math.max(0.01, ...weightValues);
    const weightRows = weightKeys.map((key) => {
      const value = toNum(weights[key], 0);
      const fill = h('span', { class: 'bar-fill tone-teal' });
      fill.style.width = `${clamp((value / maxWeight) * 100, 0, 100).toFixed(1)}%`;
      return h(
        'div',
        { class: 'weight-row' },
        h('span', { class: 'weight-name' }, SIGNAL_LABELS[key] || String(key), h('span', { class: 'weight-code mono' }, String(key))),
        h('span', { class: 'weight-bar' }, h('span', { class: 'bar-track' }, fill)),
        h('span', { class: 'weight-value tabular' }, fmtWeight(value)),
      );
    });
    const modelWeight = toNum(policy.model_weight, 0);
    const rateLimit = policy.degraded_fallback && policy.degraded_fallback.rate_limit && typeof policy.degraded_fallback.rate_limit === 'object' ? policy.degraded_fallback.rate_limit : null;
    const weightsCard = h(
      'section',
      { class: 'card side-card', 'aria-labelledby': 'policy-weights-title' },
      h(
        'header',
        { class: 'card-head' },
        h('div', null, h('p', { class: 'eyebrow' }, 'WEIGHTS · READ ONLY'), h('h2', { class: 'card-title', id: 'policy-weights-title' }, '权重表')),
        h('span', { class: 'readonly-badge' }, svgIcon('lock', 12), '只读'),
      ),
      h('div', { class: 'weight-list' }, weightRows),
      h(
        'div',
        { class: 'weight-extra' },
        h(
          'div',
          { class: 'weight-extra-row' },
          h('span', { class: 'weight-extra-label' }, '模型异常分权重', h('span', { class: 'weight-code mono' }, 'model_weight')),
          h('span', { class: 'weight-extra-value tabular' }, fmtWeight(modelWeight)),
        ),
        h(
          'div',
          { class: 'weight-extra-row' },
          h('span', { class: 'weight-extra-label' }, '降级兜底限流'),
          h('span', { class: 'weight-extra-value tabular' }, rateLimit ? `${fmtInt(rateLimit.max_requests)} 次 / ${fmtInt(rateLimit.window_seconds)} 秒` : '—'),
        ),
      ),
      h('p', { class: 'side-footnote' }, '权重为只读展示；如需调整，请修改策略文件后使用「从文件重载」。'),
    );

    /* ---- 规则说明 ---- */
    const rulesCard = h(
      'section',
      { class: 'card side-card rules-card', 'aria-labelledby': 'policy-rules-title' },
      h(
        'header',
        { class: 'card-head' },
        h('div', null, h('p', { class: 'eyebrow' }, 'HOW IT WORKS'), h('h2', { class: 'card-title', id: 'policy-rules-title' }, '规则说明')),
      ),
      h(
        'ul',
        { class: 'rule-list' },
        h('li', null, h('strong', null, '评分方式'), '：各分项信号（0–1）按权重加权，并结合模型异常分（权重 model_weight）得到风险分。'),
        h('li', null, h('strong', null, '动作映射'), '：风险分低于挑战阈值 → 放行；达到挑战 → 挑战；达到限流 → 限流；达到拦截 → 拦截。'),
        h('li', null, h('strong', null, '失败策略'), '：依赖组件异常时按场景执行 fail_open（放行）或 fail_closed（拒绝），并在判定中标记“降级”。'),
        h('li', null, h('strong', null, '降级限流'), '：降级期间对访问频率做兜底限制，防止异常流量击穿服务。'),
        h('li', null, h('strong', null, '可追溯'), '：每条判定记录都会保存策略版本、规则版本与模型版本，便于回溯当时生效的配置。'),
      ),
    );

    return h(
      'div',
      { class: 'view view-policy' },
      metaGrid,
      h(
        'div',
        { class: 'policy-layout' },
        formCard,
        h('div', { class: 'policy-side' }, modelCard, weightsCard, rulesCard),
      ),
    );
  }

  function resetPolicyForm() {
    const p = state.policy;
    if (!p || !p.baseline || p.saving) return;
    p.form = clonePolicyForm(p.baseline);
    p.dirty = false;
    p.cooldown = { save: 0, reload: 0 };
    renderCurrentView();
    toast('已还原为当前生效策略。', 'info', { duration: 2400 });
  }

  async function submitPolicy() {
    const p = state.policy;
    if (!p || p.saving || !p.data || !p.form) return;
    clearPolicyErrorSlot();
    const { errors, invalid } = validatePolicyForm();
    if (errors.length) {
      showPolicyFormErrors(errors, invalid);
      return;
    }
    const { patch, changed } = collectPolicyChanges();
    const note = String(p.form.note || '').trim().slice(0, 300);
    if (changed.length === 0) {
      if (note) {
        showPolicyFormErrors(['策略字段没有变化：备注需随策略变更一并提交，请至少调整一项阈值、动作 TTL 或失败策略。'], []);
      } else {
        toast('策略没有任何修改，无需保存。', 'info');
      }
      return;
    }
    if (note) patch.note = note;
    p.saving = 'save';
    p.cooldown = { save: 0, reload: 0 };
    updatePolicyControls();
    const saveBtn = document.getElementById('policy-save');
    setBtnBusy(saveBtn, true, '保存中…', '保存并应用');
    try {
      const res = await api('/admin/api/policy', { method: 'PUT', body: patch });
      if (state.view !== 'policy') return;
      const normalized = normalizePolicyPayload(res);
      state.policy.data = normalized;
      state.policy.form = policyFormFromPolicy(normalized.policy);
      state.policy.baseline = clonePolicyForm(state.policy.form);
      state.policy.dirty = false;
      state.policy.saving = null;
      state.policy.error = null;
      state.policy.cooldown = { save: 0, reload: 0 };
      syncTopbarPolicy(normalized.policy.version);
      renderCurrentView();
      const message = (res && typeof res.message === 'string' && res.message) || '策略已更新并生效';
      toast(`${message}${normalized.policy.version ? ` · 当前版本 ${normalized.policy.version}` : ''}`, 'success', { duration: 5200 });
    } catch (err) {
      if (state.view !== 'policy') return;
      p.saving = null;
      setBtnBusy(document.getElementById('policy-save'), false, '保存中…', '保存并应用');
      if (err && err.status === 401) return;
      updatePolicyControls();
      showPolicyError(err, 'save');
    }
  }

  async function submitReload() {
    const p = state.policy;
    if (!p || p.saving) return;
    const ok = await confirmDialog({
      title: '从文件重载策略？',
      message: p.dirty
        ? '将从策略文件重新加载策略与模型配置，当前未保存的修改（包括备注）将被丢弃。是否继续？'
        : '将从策略文件重新加载策略与模型配置，并刷新模型状态。是否继续？',
      confirmText: '确认重载',
      cancelText: '取消',
      tone: 'primary',
      icon: 'refresh',
    });
    if (!ok) return;
    p.saving = 'reload';
    p.cooldown = { save: 0, reload: 0 };
    clearPolicyErrorSlot();
    updatePolicyControls();
    const reloadBtn = document.getElementById('policy-reload');
    setBtnBusy(reloadBtn, true, '重载中…', '从文件重载');
    try {
      const res = await api('/admin/policy/reload', { method: 'POST' });
      if (state.view !== 'policy') return;
      p.saving = null;
      p.dirty = false;
      if (res && res.policy_version) syncTopbarPolicy(res.policy_version);
      toast((res && typeof res.message === 'string' && res.message) || '策略与模型已重新加载', 'success', { duration: 4800 });
      await loadPolicy();
    } catch (err) {
      if (state.view !== 'policy') return;
      p.saving = null;
      setBtnBusy(document.getElementById('policy-reload'), false, '重载中…', '从文件重载');
      if (err && err.status === 401) return;
      updatePolicyControls();
      showPolicyError(err, 'reload');
    }
  }

  async function loadPolicy() {
    const seq = ++state.policySeq;
    state.policy.loading = true;
    state.policy.error = null;
    if (state.view === 'policy') renderCurrentView();
    try {
      const tasks = [api('/admin/api/policy')];
      if (!state.overview) tasks.push(api('/admin/api/overview').catch(() => null));
      const results = await Promise.all(tasks);
      if (seq !== state.policySeq) return;
      const data = normalizePolicyPayload(results[0]);
      state.policy.data = data;
      state.policy.form = policyFormFromPolicy(data.policy);
      state.policy.baseline = clonePolicyForm(state.policy.form);
      state.policy.dirty = false;
      state.policy.cooldown = { save: 0, reload: 0 };
      if (results[1] && typeof results[1] === 'object') {
        state.overview = results[1];
        updateTopbarMeta();
      }
    } catch (err) {
      if (seq !== state.policySeq) return;
      if (err && err.status === 401) return;
      state.policy.error = err;
    } finally {
      if (seq === state.policySeq) {
        state.policy.loading = false;
        updateTopbarMeta();
        if (state.view === 'policy' && !state.gateVisible) renderCurrentView();
      }
    }
  }

  /* ======================================================================
   * 十四、审计日志
   * ==================================================================== */
  function auditTargetText(item) {
    const safe = item && typeof item === 'object' ? item : {};
    const typeLabel = safe.target_type ? TARGET_TYPE_LABELS[safe.target_type] || String(safe.target_type) : '';
    const id = safe.target_id ? String(safe.target_id) : '';
    if (!typeLabel && !id) return '—';
    return [typeLabel, id].filter(Boolean).join(' · ');
  }

  function summarizeAudit(item) {
    const safe = item && typeof item === 'object' ? item : {};
    const detail = safe.detail;
    const action = safe.action || '';
    if (detail === null || detail === undefined || detail === '') return '无附加详情';
    if (typeof detail === 'string') return detail;
    if (typeof detail !== 'object' || Array.isArray(detail)) {
      try {
        return JSON.stringify(detail);
      } catch (err) {
        return '详情无法展示';
      }
    }
    const parts = [];
    if (action === 'policy.update' || action === 'policy.reload') {
      if (detail.old_version || detail.new_version) parts.push(`${detail.old_version || '—'} → ${detail.new_version || '—'}`);
      if (Array.isArray(detail.changed) && detail.changed.length) {
        parts.push(`变更：${detail.changed.map((k) => POLICY_FIELD_LABELS[k] || String(k)).join('、')}`);
      }
      if (detail.note) parts.push(`备注：${detail.note}`);
      if (detail.model && typeof detail.model === 'object' && detail.model.status) parts.push(`模型：${detail.model.status}`);
    } else if (action === 'appeal.review') {
      const act = detail.action ? (REVIEW_ACTIONS[detail.action] || {}).label || String(detail.action) : '';
      if (act) parts.push(`动作：${act}`);
      if (detail.old_status || detail.new_status) parts.push(`${detail.old_status || '—'} → ${detail.new_status || '—'}`);
      if (detail.note) parts.push(`备注：${detail.note}`);
    } else if (action === 'decision.manual_release') {
      if (detail.target_request_id) parts.push(`目标：${detail.target_request_id}`);
      if (detail.allowlist && detail.allowlist.ttl_seconds) parts.push(`TTL ${detail.allowlist.ttl_seconds} 秒`);
      if (detail.note) parts.push(`备注：${detail.note}`);
    } else if (action === 'appeal.submitted') {
      if (detail.appealed_request_id) parts.push(`请求：${detail.appealed_request_id}`);
      if (detail.evidence_count !== undefined && detail.evidence_count !== null) parts.push(`证据 ${detail.evidence_count} 个`);
    } else if (action === 'admin.login' || action === 'admin.login_failed' || action === 'admin.logout') {
      if (detail.ip) parts.push(`IP ${detail.ip}`);
      if (detail.reason) parts.push(`原因：${detail.reason}`);
    }
    if (!parts.length) {
      for (const [key, value] of Object.entries(detail).slice(0, 4)) {
        if (value === null || value === undefined || value === '') continue;
        parts.push(`${key}=${typeof value === 'object' ? JSON.stringify(value) : String(value)}`);
      }
    }
    return parts.length ? parts.join(' · ') : '无附加详情';
  }

  function auditDetailRow(item, index) {
    const safe = item && typeof item === 'object' ? item : {};
    let jsonText = '';
    try {
      jsonText = JSON.stringify(safe.detail === undefined ? null : safe.detail, null, 2);
    } catch (err) {
      jsonText = '（详情无法序列化）';
    }
    const rid = safe.request_id ? String(safe.request_id) : '';
    return h(
      'tr',
      { class: 'detail-row', id: `audit-detail-${index}` },
      h(
        'td',
        { colspan: '6', class: 'detail-cell' },
        h(
          'div',
          { class: 'audit-detail' },
          h(
            'div',
            { class: 'audit-detail-meta' },
            h('span', { class: 'detail-chip' }, h('span', { class: 'detail-chip-label' }, '操作者'), h('span', { class: 'detail-chip-value mono' }, safe.actor ? String(safe.actor) : '—')),
            h('span', { class: 'detail-chip' }, h('span', { class: 'detail-chip-label' }, '动作'), h('span', { class: 'detail-chip-value mono' }, safe.action ? String(safe.action) : '—')),
            h('span', { class: 'detail-chip' }, h('span', { class: 'detail-chip-label' }, '对象'), h('span', { class: 'detail-chip-value mono' }, auditTargetText(safe))),
            h('span', { class: 'detail-chip' }, h('span', { class: 'detail-chip-label' }, '时间'), h('span', { class: 'detail-chip-value mono' }, fmtDateTime(safe.created_at))),
            h(
              'span',
              { class: 'detail-chip' },
              h('span', { class: 'detail-chip-label' }, '请求追踪号'),
              rid ? h('code', { class: 'detail-chip-value mono' }, rid) : h('span', { class: 'detail-chip-value' }, '—'),
              rid ? copyBtn(rid, '请求追踪号', { className: 'icon-btn-xs' }) : null,
            ),
          ),
          h(
            'div',
            { class: 'json-block-wrap' },
            h('div', { class: 'json-block-head' }, h('span', null, 'detail JSON'), h('span', { class: 'json-block-hint' }, '仅作只读展示，已按文本转义')),
            h('pre', { class: 'json-block', tabindex: '0', 'aria-label': '审计详情 JSON' }, jsonText),
          ),
        ),
      ),
    );
  }

  function buildAuditTable(items) {
    const tbody = h('tbody');
    items.forEach((item, index) => {
      const safe = item && typeof item === 'object' ? item : {};
      const summary = summarizeAudit(safe);
      const expanded = state.audit.expanded.has(index);
      const row = h(
        'tr',
        { class: `data-row${expanded ? ' is-expanded' : ''}` },
        h('td', { class: 'cell-time' }, timeCell(safe.created_at)),
        h('td', { class: 'cell-actor' }, h('span', { class: 'actor-chip' }, safe.actor ? String(safe.actor) : '—')),
        h('td', { class: 'cell-audit-action' }, auditActionBadge(safe.action)),
        h('td', { class: 'cell-target' }, h('span', { class: 'mono target-text', title: auditTargetText(safe) }, auditTargetText(safe))),
        h(
          'td',
          { class: 'cell-summary' },
          h('span', { class: 'audit-summary-text', title: summary }, summary),
        ),
        h(
          'td',
          { class: 'cell-actions' },
          h(
            'button',
            {
              type: 'button',
              id: `audit-toggle-${index}`,
              class: `btn btn-ghost btn-sm audit-toggle${expanded ? ' is-open' : ''}`,
              'aria-expanded': expanded ? 'true' : 'false',
              'aria-controls': `audit-detail-${index}`,
              on: { click: () => toggleAudit(index) },
            },
            h('span', { class: 'btn-label' }, expanded ? '收起 detail' : '查看 detail'),
            svgIcon('chevronDown', 14),
          ),
        ),
      );
      tbody.appendChild(row);
      if (expanded) tbody.appendChild(auditDetailRow(safe, index));
    });
    return tbody;
  }

  function renderAudit() {
    if (state.audit.error) {
      return h('div', { class: 'view view-audit' }, errorPanel(state.audit.error, { onRetry: () => void loadAudit(), retryLabel: '重新加载审计日志' }));
    }
    const { filters, loading, data } = state.audit;
    const columns = [
      { label: '时间', className: 'cell-time' },
      { label: '操作者', className: 'cell-actor' },
      { label: '动作', className: 'cell-audit-action' },
      { label: '对象', className: 'cell-target' },
      { label: '详情摘要', className: 'cell-summary' },
      { label: '操作', className: 'cell-actions' },
    ];

    const toolbar = h(
      'div',
      { class: 'toolbar' },
      h(
        'p',
        { class: 'toolbar-hint' },
        svgIcon('book', 15),
        '记录登录、审核、放行、策略变更等管理操作；展开可查看原始 detail JSON 与请求追踪号。',
      ),
      h(
        'div',
        { class: 'toolbar-right' },
        h(
          'label',
          { class: 'select-wrap', for: 'audit-pagesize' },
          h('span', { class: 'select-label' }, '每页'),
          h(
            'select',
            { class: 'select select-sm', id: 'audit-pagesize', on: { change: (event) => setAuditPageSize(Number(event.target.value)) } },
            [20, 50].map((n) => h('option', { value: String(n), selected: filters.pageSize === n ? true : null }, `${n} 条`)),
          ),
        ),
      ),
    );

    let body;
    if (loading) {
      body = skeletonTable(columns, 7);
    } else if (!data || !data.items.length) {
      body = emptyState({
        icon: 'book',
        title: '暂无审计日志',
        description: '登录、审核申诉、手动放行或调整策略后，操作记录会显示在这里。',
        actionLabel: '刷新列表',
        onAction: () => void loadAudit(),
      });
    } else {
      body = h(
        'div',
        { class: 'table-wrap' },
        h(
          'table',
          { class: 'data-table audit-table', 'aria-label': '审计日志列表' },
          h('thead', null, h('tr', null, columns.map((col) => h('th', { class: col.className, scope: 'col' }, col.label)))),
          buildAuditTable(data.items),
        ),
      );
    }

    const total = data ? data.total : 0;
    const totalPages = data ? Math.max(1, data.totalPages) : 1;
    const page = data ? data.page : filters.page;
    const pagination =
      !loading && data && total > 0
        ? buildPagination({
            prefix: 'audit',
            page,
            totalPages,
            total,
            loading,
            onPrev: () => setAuditPage(page - 1),
            onNext: () => setAuditPage(page + 1),
          })
        : null;

    const metaText = loading ? '正在加载审计日志…' : data ? `共 ${fmtInt(data.total)} 条操作记录 · 第 ${fmtInt(page)} / ${fmtInt(totalPages)} 页` : '';

    return h(
      'div',
      { class: 'view view-audit' },
      h(
        'section',
        { class: 'card table-card' },
        toolbar,
        h('div', { class: 'table-meta' }, h('span', { class: 'table-meta-text' }, metaText)),
        body,
        pagination,
      ),
    );
  }

  function toggleAudit(index) {
    if (state.audit.expanded.has(index)) state.audit.expanded.delete(index);
    else state.audit.expanded.add(index);
    renderCurrentView();
  }

  function setAuditPage(page) {
    const data = state.audit.data;
    const maxPage = data ? Math.max(1, data.totalPages) : 1;
    const next = clamp(Math.trunc(toNum(page, 1)), 1, maxPage);
    if (next === state.audit.filters.page) return;
    state.audit.filters.page = next;
    void loadAudit();
  }

  function setAuditPageSize(size) {
    if (size !== 20 && size !== 50) return;
    if (state.audit.filters.pageSize === size) return;
    state.audit.filters.pageSize = size;
    state.audit.filters.page = 1;
    void loadAudit();
  }

  async function loadAudit() {
    const seq = ++state.auditSeq;
    state.audit.loading = true;
    state.audit.error = null;
    state.audit.expanded = new Set();
    if (state.view === 'audit') renderCurrentView();
    const filters = state.audit.filters;
    const params = new URLSearchParams();
    params.set('page', String(filters.page));
    params.set('page_size', String(filters.pageSize));
    try {
      const payload = await api(`/admin/api/audit?${params.toString()}`);
      if (seq !== state.auditSeq) return;
      const norm = normalizeList(payload, filters.pageSize);
      if (norm.total > 0 && filters.page > norm.totalPages) {
        state.audit.filters.page = norm.totalPages;
        await loadAudit();
        return;
      }
      state.audit.data = norm;
      state.audit.filters.page = norm.page;
    } catch (err) {
      if (seq !== state.auditSeq) return;
      if (err && err.status === 401) return;
      state.audit.error = err;
    } finally {
      if (seq === state.auditSeq) {
        state.audit.loading = false;
        if (state.view === 'audit' && !state.gateVisible) renderCurrentView();
      }
    }
  }

  /* ======================================================================
   * 十五、全局事件与初始化
   * ==================================================================== */
  function onGlobalKeydown(event) {
    if (event.key === 'Escape') {
      if (els.modalRoot.childElementCount > 0) {
        event.preventDefault();
        closeModal();
        return;
      }
      if (els.drawerRoot.childElementCount > 0) {
        event.preventDefault();
        closeDrawer();
        return;
      }
    }
    if (event.key === 'Tab') {
      const modal = els.modalRoot.querySelector('.modal');
      const drawer = els.drawerRoot.querySelector('.drawer');
      const container = modal || drawer;
      if (container) trapFocus(container, event);
    }
  }

  function toggleTokenVisibility() {
    state.loginRevealed = !state.loginRevealed;
    els.loginToken.type = state.loginRevealed ? 'text' : 'password';
    els.loginTokenToggle.setAttribute('aria-pressed', state.loginRevealed ? 'true' : 'false');
    els.loginTokenToggle.setAttribute('aria-label', state.loginRevealed ? '隐藏管理令牌' : '显示管理令牌');
    els.loginTokenToggle.replaceChildren(svgIcon(state.loginRevealed ? 'eyeOff' : 'eye', 17));
    try {
      els.loginToken.focus({ preventScroll: true });
    } catch (err) {
      /* 忽略 */
    }
  }

  function bindEvents() {
    /* 登录 */
    els.loginForm.addEventListener('submit', (event) => void submitLogin(event));
    els.loginToken.addEventListener('input', () => {
      clearLoginFieldError();
    });
    els.loginTokenToggle.addEventListener('click', toggleTokenVisibility);

    /* 导航 */
    if (els.nav) {
      els.nav.addEventListener('click', (event) => {
        const target = event.target && event.target.closest ? event.target.closest('button[data-view]') : null;
        if (!target) return;
        void activateView(target.dataset.view);
      });
    }

    /* 顶部操作 */
    if (els.shieldBtn) els.shieldBtn.addEventListener('click', () => void toggleShield());
    if (els.emergencyBtn) els.emergencyBtn.addEventListener('click', () => void toggleEmergency());
    els.refreshBtn.addEventListener('click', () => void refreshCurrentView());
    els.logoutBtn.addEventListener('click', () => void logout());

    /* 键盘与焦点陷阱 */
    document.addEventListener('keydown', onGlobalKeydown);

    /* 手动修改 hash（或浏览器前进/后退）时同步视图 */
    window.addEventListener('hashchange', () => {
      if (els.app.hidden || state.gateVisible) return;
      const next = viewFromHash();
      if (next !== state.view) void activateView(next);
    });

    /* 策略页未保存修改：离开/刷新页面前提醒 */
    window.addEventListener('beforeunload', (event) => {
      if (!els.app.hidden && state.view === 'policy' && state.policy.dirty) {
        event.preventDefault();
        event.returnValue = '';
      }
    });
  }

  function init() {
    bindEvents();
    void reloadSession();
  }

  init();
})();
