'use strict';

/* ==========================================================================
 * 观澜 · 访问安全中心 —— 申诉提交与进度查询逻辑
 *
 * 设计约定：
 * 1. 所有接口数据通过 DOM API + textContent 渲染，绝不拼 innerHTML；
 * 2. 无内联事件/内联样式，满足严格 CSP；
 * 3. 提交申诉使用 multipart/form-data（含可选的 evidence 文件与蜜罐字段 website）；
 * 4. 人机校验获取失败时不阻塞提交；提交失败后自动刷新题目；
 * 5. 404 / 400 / 429 等错误按统一格式展示 message / user_action / request_id。
 * ========================================================================== */
(function () {
  /* ======================================================================
   * 一、常量
   * ==================================================================== */
  const APPEAL_STATUS_META = {
    pending: {
      label: '待处理',
      tone: 'pending',
      desc: '申诉已提交，等待安全团队审核。预计 1–2 个工作日内处理。',
      foot: '审核完成后，本页面会展示最新状态与处理结果。',
    },
    escalated: {
      label: '升级人工',
      tone: 'escalated',
      desc: '申诉已升级至人工复核，处理时间可能稍长，请耐心等待。',
      foot: '工单已进入人工复核队列，请耐心等待，无需重复提交。',
    },
    released: {
      label: '已放行',
      tone: 'released',
      desc: '申诉已通过，相关访问限制已解除。请稍后重新尝试。',
      foot: '相关访问限制已解除，请稍后重新尝试访问；如仍受限，可再次联系我们。',
    },
    upheld: {
      label: '维持原判',
      tone: 'upheld',
      desc: '经复核，原判定维持不变。如仍有疑问，可通过工单中的联系方式联系我们。',
      foot: '如仍有疑问，可通过您预留的联系方式与安全团队进一步沟通。',
    },
  };

  const NOTICE_STEPS = ['已提交', '审核中', '人工复核', '已处理'];

  const FIELD_MAP = {
    request_id: { input: 'request-id', error: 'request-id-error' },
    contact: { input: 'contact', error: 'contact-error' },
    description: { input: 'description', error: 'description-error' },
    evidence: { input: 'evidence-pick', error: 'evidence-error' },
    challenge: { input: 'challenge-answer', error: 'challenge-answer-error' },
    ticket: { input: 'ticket-input', error: 'ticket-error' },
  };

  const MAX_FILES = 3;
  const MAX_FILE_BYTES = 5 * 1024 * 1024;
  const ALLOWED_MIME = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'application/pdf']);
  const ALLOWED_EXT = ['.png', '.jpg', '.jpeg', '.webp', '.gif', '.pdf'];

  /* ======================================================================
   * 二、DOM 工具与格式化
   * ==================================================================== */
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const ICON_DEFS = {
    close: ['M6 6l12 12', 'M18 6 6 18'],
    copy: [{ tag: 'rect', x: 9, y: 9, width: 11, height: 11, rx: 2.5 }, 'M5.5 15V6a2.5 2.5 0 0 1 2.5-2.5h9'],
    check: ['m5 12.5 4.4 4.4L19 7'],
    alert: ['M12 3.2 2.7 20h18.6L12 3.2Z', 'M12 9.2v5.2', 'M12 17.4h.01'],
    info: [{ tag: 'circle', cx: 12, cy: 12, r: 9 }, 'M12 11v5.2', 'M12 7.8h.01'],
    refresh: ['M20.5 12a8.5 8.5 0 1 1-2.6-6.1', 'M20.5 4.5v5h-5'],
    arrowRight: ['M4.5 12h14.5', 'm13.5 6.2 6 5.8-6 5.8'],
    shield: ['M12 3 4.8 5.9v5.4c0 4.5 3 7.8 7.2 9.5 4.2-1.7 7.2-5 7.2-9.5V5.9L12 3Z', 'm9 11.8 2.2 2.2 3.9-4.2'],
    clock: [{ tag: 'circle', cx: 12, cy: 12, r: 8.5 }, 'M12 7.2V12l3.2 2.2'],
    lock: [{ tag: 'rect', x: 5, y: 10.5, width: 14, height: 9.5, rx: 2.2 }, 'M8.2 10.5V8a3.8 3.8 0 0 1 7.6 0v2.5', 'M12 14.5v2.2'],
    file: ['M14 3.5H7.2A2.2 2.2 0 0 0 5 5.7v12.6a2.2 2.2 0 0 0 2.2 2.2h9.6a2.2 2.2 0 0 0 2.2-2.2V8.5l-5-5Z', 'M14 3.5v5h5'],
    trash: ['M4 7h16', 'M9.5 7V4.5h5V7', 'm6.5 7 .8 12.2h9.4L17.5 7', 'M10 11v5', 'M14 11v5'],
    inbox: ['M4 13.2h4.2l1.4 2.8h4.8l1.4-2.8H20', 'M6 4.5h12l2 8.7v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-5l2-8.7Z'],
    search: [{ tag: 'circle', cx: 11, cy: 11, r: 7 }, 'm20 20-3.8-3.8'],
    upload: ['M12 16V4.5', 'm7.5 9 4.5-4.5L16.5 9', 'M4.5 20h15'],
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
      if (Array.isArray(child)) appendChildren(parent, child);
      else if (child instanceof Node) parent.appendChild(child);
      else parent.appendChild(document.createTextNode(String(child)));
    }
  }

  /** 安全 DOM 构建器：文本子节点一律 textContent（不解析 HTML）。 */
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        const value = attrs[key];
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') el.className = value;
        else if (key === 'dataset') {
          for (const dk of Object.keys(value)) {
            if (value[dk] !== null && value[dk] !== undefined) el.dataset[dk] = String(value[dk]);
          }
        } else if (key === 'on') {
          for (const evt of Object.keys(value)) {
            if (typeof value[evt] === 'function') el.addEventListener(evt, value[evt]);
          }
        } else if (key === 'text') el.textContent = value;
        else if (value === true) el.setAttribute(key, '');
        else el.setAttribute(key, String(value));
      }
    }
    appendChildren(el, children);
    return el;
  }

  const intFormatter = new Intl.NumberFormat('zh-CN');
  function fmtInt(value) {
    const n = Number(value);
    return Number.isFinite(n) ? intFormatter.format(Math.trunc(n)) : '—';
  }
  function fmtBytes(value) {
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0) return '—';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  }
  function truncateText(value, max) {
    const s = value === null || value === undefined ? '' : String(value);
    return s.length > max ? `${s.slice(0, Math.max(1, max - 1))}…` : s;
  }

  /* ---- 本地时间：Intl.DateTimeFormat('zh-CN') ---- */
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
  function fmtTimeOnly(value) {
    const d = parseDate(value);
    if (!d) return '—';
    return clockFormatter.format(d);
  }
  function fmtDateOnly(value) {
    const d = parseDate(value);
    if (!d) return '—';
    return dateFormatter.format(d);
  }

  function copyBtn(text, label, options = {}) {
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
            event.preventDefault();
            event.stopPropagation();
            void copyText(value, label);
          },
        },
      },
      svgIcon('copy', options.size || 15),
    );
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
      toast(`${label}已复制到剪贴板。`, 'success', { duration: 2200 });
    } catch (err) {
      toast('复制失败，请手动选中文本后复制。', 'error');
    }
  }

  function toast(message, type = 'success', options = {}) {
    const root = document.getElementById('toast-root');
    if (!root) return;
    const text = typeof message === 'string' && message ? message : '操作已完成';
    const iconName = type === 'success' ? 'check' : type === 'error' ? 'alert' : 'info';
    let timer = null;
    const node = h(
      'div',
      { class: `toast toast-${type}`, role: type === 'error' ? 'alert' : 'status' },
      h('span', { class: 'toast-icon', 'aria-hidden': 'true' }, svgIcon(iconName, 16)),
      h('span', { class: 'toast-msg' }, text),
      h(
        'button',
        {
          type: 'button',
          class: 'toast-close',
          'aria-label': '关闭提示',
          on: {
            click: () => {
              if (timer) clearTimeout(timer);
              node.classList.add('is-leaving');
              setTimeout(() => node.remove(), 180);
            },
          },
        },
        svgIcon('close', 14),
      ),
    );
    root.appendChild(node);
    while (root.childElementCount > 3) root.firstElementChild.remove();
    timer = setTimeout(() => {
      node.classList.add('is-leaving');
      setTimeout(() => node.remove(), 180);
    }, Number.isFinite(options.duration) ? options.duration : type === 'error' ? 6000 : 4200);
  }

  function setBtnBusy(button, busy, busyLabel, idleLabel) {
    if (!button) return;
    button.disabled = Boolean(busy);
    button.classList.toggle('is-loading', Boolean(busy));
    const labelEl = button.querySelector('.btn-label');
    if (labelEl) labelEl.textContent = busy ? busyLabel : idleLabel;
  }

  /** 429 冷却：按钮禁用并显示剩余秒数。 */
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

  /* ======================================================================
   * 三、HTTP 层与统一错误
   * ==================================================================== */
  class AppealError extends Error {
    constructor(info) {
      super((info && info.message) || '请求未能完成');
      this.name = 'AppealError';
      this.status = info && Number.isFinite(Number(info.status)) ? Number(info.status) : 0;
      this.code = (info && info.code) || 'UNKNOWN';
      this.user_action = (info && info.user_action) || '';
      this.retry_after = info && info.retry_after !== null && info.retry_after !== undefined && Number.isFinite(Number(info.retry_after)) ? Number(info.retry_after) : null;
      this.request_id = (info && info.request_id) || null;
    }
  }

  function defaultErrorMessage(status) {
    switch (status) {
      case 400:
        return '提交的信息有误，请检查后重试。';
      case 404:
        return '未找到该工单，请检查工单号是否正确。';
      case 413:
        return '提交内容过大，请压缩或减少附件后重试。';
      case 415:
        return '不支持的提交格式，请刷新页面后重试。';
      case 429:
        return '操作过于频繁，请稍后再试。';
      case 503:
        return '服务暂时不可用，请稍后重试。';
      default:
        return `请求未能完成（HTTP ${status || '—'}），请稍后重试。`;
    }
  }

  /**
   * 统一请求封装：
   * - multipart 提交时不手动设置 Content-Type，由浏览器生成 boundary；
   * - 非 2xx 解析统一错误格式；非 JSON 响应只展示通用文案 + request_id；
   * - 将 429 的 retry_after、404 的 code 等交给上层做差异化展示。
   */
  async function httpJson(path, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const headers = { Accept: 'application/json' };
    let body;
    if (options.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(options.json);
    } else if (options.formData !== undefined) {
      body = options.formData;
    }
    let response;
    try {
      response = await fetch(path, {
        method,
        credentials: 'same-origin',
        cache: 'no-store',
        headers,
        body,
      });
    } catch (err) {
      throw new AppealError({
        status: 0,
        code: 'NETWORK_ERROR',
        message: '网络连接似乎出了点问题。',
        user_action: '请检查网络后重试；若持续失败，请稍后再试或通过页脚邮箱联系我们。',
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
      const raw = payload && typeof payload === 'object' && payload.error && typeof payload.error === 'object' ? payload.error : {};
      const rid = (payload && typeof payload === 'object' && payload.request_id) || response.headers.get('x-request-id') || null;
      throw new AppealError({
        status: response.status,
        code: typeof raw.code === 'string' && raw.code ? raw.code : `HTTP_${response.status}`,
        message: typeof raw.message === 'string' && raw.message ? raw.message : defaultErrorMessage(response.status),
        user_action: typeof raw.user_action === 'string' ? raw.user_action : '',
        retry_after: raw.retry_after,
        request_id: rid,
      });
    }

    if (!payload || typeof payload !== 'object') {
      throw new AppealError({
        status: response.status,
        code: 'INVALID_RESPONSE',
        message: '服务返回了无法解析的响应。',
        user_action: '请稍后重试；若问题持续，请通过页脚邮箱联系我们。',
        request_id: response.headers.get('x-request-id') || null,
      });
    }
    return payload;
  }

  /* ======================================================================
   * 四、状态与 DOM 引用
   * ==================================================================== */
  const state = {
    tab: 'submit',
    challenge: null,
    challengeLoading: false,
    challengeError: null,
    files: [],
    fileSeq: 0,
    submitting: false,
    querying: false,
    lastQueryTicket: '',
    submission: null,
  };

  const els = {
    notice: document.getElementById('notice'),
    tabSubmit: document.getElementById('tab-submit'),
    tabQuery: document.getElementById('tab-query'),
    panelSubmit: document.getElementById('panel-submit'),
    panelQuery: document.getElementById('panel-query'),
    tabs: document.querySelector('.tabs'),
    serviceCard: document.querySelector('.service-card'),

    submitFormWrap: document.getElementById('submit-form-wrap'),
    submitError: document.getElementById('submit-error'),
    submitSuccess: document.getElementById('submit-success'),
    form: document.getElementById('appeal-form'),
    requestId: document.getElementById('request-id'),
    requestIdError: document.getElementById('request-id-error'),
    contact: document.getElementById('contact'),
    contactError: document.getElementById('contact-error'),
    description: document.getElementById('description'),
    descriptionError: document.getElementById('description-error'),
    descriptionCount: document.getElementById('description-count'),
    evidenceInput: document.getElementById('evidence-input'),
    evidencePick: document.getElementById('evidence-pick'),
    evidenceCount: document.getElementById('evidence-count'),
    evidenceError: document.getElementById('evidence-error'),
    evidenceList: document.getElementById('evidence-list'),
    website: document.getElementById('website'),
    challengeRefresh: document.getElementById('challenge-refresh'),
    challengeSlot: document.getElementById('challenge-slot'),
    submitBtn: document.getElementById('submit-btn'),

    queryForm: document.getElementById('query-form'),
    ticketInput: document.getElementById('ticket-input'),
    ticketError: document.getElementById('ticket-error'),
    queryBtn: document.getElementById('query-btn'),
    queryError: document.getElementById('query-error'),
    queryResult: document.getElementById('query-result'),
    queryHint: document.getElementById('query-hint'),
    toastRoot: document.getElementById('toast-root'),
  };

  /* ======================================================================
   * 五、字段错误与证据文件
   * ==================================================================== */
  function clearFieldError(field) {
    const map = FIELD_MAP[field];
    if (!map) return;
    const input = document.getElementById(map.input);
    const errorEl = document.getElementById(map.error);
    if (errorEl) {
      errorEl.hidden = true;
      errorEl.textContent = '';
    }
    if (input) input.removeAttribute('aria-invalid');
  }

  function setFieldError(field, message) {
    const map = FIELD_MAP[field];
    if (!map) return;
    const input = document.getElementById(map.input);
    const errorEl = document.getElementById(map.error);
    if (errorEl) {
      errorEl.textContent = message;
      errorEl.hidden = false;
    }
    if (input) input.setAttribute('aria-invalid', 'true');
  }

  function clearAllFieldErrors() {
    for (const field of Object.keys(FIELD_MAP)) clearFieldError(field);
  }

  function updateDescriptionCount() {
    const len = els.description ? els.description.value.length : 0;
    if (els.descriptionCount) {
      els.descriptionCount.textContent = `${len} / 2000`;
      els.descriptionCount.classList.toggle('is-near', len >= 1800);
    }
  }

  function renderEvidenceList() {
    const count = state.files.length;
    if (els.evidenceCount) els.evidenceCount.textContent = `已选择 ${count} / ${MAX_FILES}`;
    if (els.evidencePick) {
      els.evidencePick.disabled = count >= MAX_FILES;
      els.evidencePick.classList.toggle('is-full', count >= MAX_FILES);
    }
    if (!els.evidenceList) return;
    if (!count) {
      els.evidenceList.replaceChildren();
      return;
    }
    els.evidenceList.replaceChildren(
      ...state.files.map((item) => {
        const file = item.file;
        const name = file.name || '未命名文件';
        return h(
          'li',
          { class: 'file-item' },
          h('span', { class: 'file-item-icon', 'aria-hidden': 'true' }, svgIcon('file', 18)),
          h(
            'span',
            { class: 'file-item-info' },
            h('span', { class: 'file-item-name', title: name }, name),
            h('span', { class: 'file-item-meta' }, `${fmtBytes(file.size)}${file.type ? ` · ${file.type}` : ''}`),
          ),
          h(
            'button',
            {
              type: 'button',
              class: 'file-item-remove',
              'aria-label': `移除文件 ${name}`,
              title: '移除文件',
              on: {
                click: () => {
                  state.files = state.files.filter((f) => f.id !== item.id);
                  renderEvidenceList();
                  clearFieldError('evidence');
                },
              },
            },
            svgIcon('trash', 16),
          ),
        );
      }),
    );
  }

  function handleEvidencePick(fileList) {
    const incoming = Array.from(fileList || []);
    if (!incoming.length) return;
    const errors = [];
    for (const file of incoming) {
      const rawName = file && file.name ? String(file.name) : '未命名文件';
      const displayName = truncateText(rawName, 36);
      if (state.files.length >= MAX_FILES) {
        errors.push(`最多上传 ${MAX_FILES} 个证据文件，超出部分已忽略。`);
        break;
      }
      const ext = rawName.includes('.') ? rawName.slice(rawName.lastIndexOf('.')).toLowerCase() : '';
      if (!ALLOWED_MIME.has(file.type) && !ALLOWED_EXT.includes(ext)) {
        errors.push(`「${displayName}」格式不受支持，仅支持 PNG / JPG / WebP / GIF / PDF。`);
        continue;
      }
      if (file.size > MAX_FILE_BYTES) {
        errors.push(`「${displayName}」超过 5MB，请压缩后重新选择。`);
        continue;
      }
      if (file.size === 0) {
        errors.push(`「${displayName}」内容为空，请重新选择文件。`);
        continue;
      }
      const duplicated = state.files.some(
        (f) => f.file.name === file.name && f.file.size === file.size && f.file.lastModified === file.lastModified,
      );
      if (duplicated) {
        errors.push(`「${displayName}」已在列表中，无需重复添加。`);
        continue;
      }
      state.fileSeq += 1;
      state.files.push({ id: `file-${state.fileSeq}`, file });
    }
    renderEvidenceList();
    if (errors.length) setFieldError('evidence', errors.join(' '));
    else clearFieldError('evidence');
  }

  /* ======================================================================
   * 六、错误卡片
   * ==================================================================== */
  /**
   * 对外申诉页统一错误卡片：
   * 展示 message / user_action / request_id（可复制）/ code；
   * 429 显示等待秒数；可带重试按钮（重试按钮与主按钮同步倒计时）。
   */
  function buildAlertCard(err, options = {}) {
    const info = err || {};
    const title = options.title || (typeof info.message === 'string' && info.message ? info.message : '操作未能完成');
    const detail = options.detail && options.detail !== title ? options.detail : '';
    const action = options.userAction !== undefined ? options.userAction : typeof info.user_action === 'string' ? info.user_action : '';
    const extra = options.extra || '';
    const retryAfter = Number.isFinite(Number(info.retry_after)) && Number(info.retry_after) > 0 ? Math.ceil(Number(info.retry_after)) : 0;
    const requestId = info.request_id ? String(info.request_id) : '';
    const code = info.code ? String(info.code) : '';

    const nodes = [];
    if (options.onRetry) {
      const retryBtn = h(
        'button',
        { type: 'button', class: 'btn-outline btn-sm alert-retry', on: { click: () => options.onRetry() } },
        h('span', { class: 'btn-icon', 'aria-hidden': 'true' }, svgIcon('refresh', 14)),
        h('span', { class: 'btn-label' }, options.retryLabel || '重试'),
      );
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
          } else {
            labelEl.textContent = `请等待 ${remain} 秒`;
          }
        }, 1000);
      }
      nodes.push(retryBtn);
    }

    const meta = [];
    if (requestId) {
      meta.push(
        h(
          'span',
          { class: 'alert-rid' },
          h('span', { class: 'alert-rid-label' }, 'request_id'),
          h('code', null, requestId),
          copyBtn(requestId, ' request_id', { className: 'icon-btn-sm' }),
        ),
      );
    }
    if (code) meta.push(h('span', { class: 'alert-code' }, code));

    return h(
      'div',
      { class: 'appeal-alert', role: 'alert', tabindex: '-1' },
      h('span', { class: 'alert-icon', 'aria-hidden': 'true' }, svgIcon('alert', 20)),
      h(
        'div',
        { class: 'alert-body' },
        h('p', { class: 'alert-title' }, title),
        action ? h('p', { class: 'alert-action' }, action) : null,
        detail ? h('p', { class: 'alert-detail' }, `服务端信息：${detail}`) : null,
        retryAfter > 0 ? h('p', { class: 'alert-wait' }, `已触发频率限制：请等待 ${retryAfter} 秒后重试（倒计时结束后可再次操作）。`) : null,
        extra ? h('p', { class: 'alert-extra' }, extra) : null,
        meta.length ? h('div', { class: 'alert-meta' }, meta) : null,
        nodes.length ? h('div', { class: 'alert-actions' }, nodes) : null,
      ),
    );
  }

  function focusAlert(container) {
    if (!container) return;
    const card = container.querySelector('.appeal-alert');
    if (!card) return;
    try {
      card.focus({ preventScroll: true });
      card.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    } catch (err) {
      /* 忽略 */
    }
  }

  /* ======================================================================
   * 七、标签切换
   * ==================================================================== */
  function switchTab(tab, options = {}) {
    const next = tab === 'query' ? 'query' : 'submit';
    state.tab = next;
    const active = next === 'query';
    els.tabSubmit.classList.toggle('is-active', !active);
    els.tabSubmit.setAttribute('aria-selected', active ? 'false' : 'true');
    els.tabSubmit.tabIndex = active ? -1 : 0;
    els.tabQuery.classList.toggle('is-active', active);
    els.tabQuery.setAttribute('aria-selected', active ? 'true' : 'false');
    els.tabQuery.tabIndex = active ? 0 : -1;
    els.panelSubmit.hidden = active;
    els.panelQuery.hidden = !active;
    if (options.focusTab) {
      try {
        (active ? els.tabQuery : els.tabSubmit).focus({ preventScroll: true });
      } catch (err) {
        /* 忽略 */
      }
    }
    if (active && options.focusInput) {
      try {
        els.ticketInput.focus({ preventScroll: true });
      } catch (err) {
        /* 忽略 */
      }
    }
  }

  /* ======================================================================
   * 八、人机校验（失败不阻塞提交）
   * ==================================================================== */
  function renderChallenge() {
    const slot = els.challengeSlot;
    if (!slot) return;
    if (els.challengeRefresh) els.challengeRefresh.disabled = state.challengeLoading;
    slot.setAttribute('aria-busy', state.challengeLoading ? 'true' : 'false');

    if (state.challengeLoading) {
      slot.replaceChildren(
        h('div', { class: 'challenge-loading', role: 'status' }, h('span', { class: 'mini-spinner', 'aria-hidden': 'true' }), '正在获取校验题目…'),
      );
      return;
    }

    const challenge = state.challenge;
    if (challenge && challenge.id && challenge.question) {
      const expires = Number(challenge.expires_in) > 0 ? Math.round(Number(challenge.expires_in)) : 0;
      const answerInput = h('input', {
        class: 'input challenge-answer',
        id: 'challenge-answer',
        type: 'text',
        inputmode: 'text',
        maxlength: '16',
        autocomplete: 'off',
        autocorrect: 'off',
        autocapitalize: 'off',
        spellcheck: 'false',
        placeholder: '填写计算结果',
        required: true,
        'aria-required': 'true',
        'aria-describedby': 'challenge-help challenge-answer-error',
        on: {
          input: () => clearFieldError('challenge'),
        },
      });
      slot.replaceChildren(
        h(
          'div',
          { class: 'challenge-question-wrap' },
          h('p', { class: 'challenge-question', id: 'challenge-question' }, challenge.question),
          h('label', { class: 'field-label challenge-answer-label', for: 'challenge-answer' }, '您的答案'),
          answerInput,
          h(
            'p',
            { class: 'help', id: 'challenge-help' },
            expires > 0 ? `题目有效期约 ${expires} 秒；提交时会自动校验，答案错误可点击「换一题」重新获取。` : '提交时会自动校验；答案错误可点击「换一题」重新获取。',
          ),
          h('p', { class: 'field-error', id: 'challenge-answer-error', hidden: true }),
        ),
      );
      return;
    }

    /* 获取失败：隐藏题目，但明确告知仍可提交 */
    const err = state.challengeError;
    const waitText = err && Number.isFinite(Number(err.retry_after)) && Number(err.retry_after) > 0 ? `请等待 ${Math.ceil(Number(err.retry_after))} 秒后重试。` : '';
    const reason = err && typeof err.message === 'string' && err.message ? err.message : '校验题目暂时不可用';
    slot.replaceChildren(
      h(
        'div',
        { class: 'challenge-unavailable', role: 'status' },
        h('span', { class: 'challenge-unavailable-icon', 'aria-hidden': 'true' }, svgIcon('info', 18)),
        h(
          'div',
          null,
          h('p', { class: 'challenge-unavailable-title' }, '校验题目暂时无法加载'),
          h('p', { class: 'challenge-unavailable-text' }, `${reason}。您仍可以直接提交申诉，我们会在审核时人工核实。${waitText}`),
          h(
            'button',
            {
              type: 'button',
              class: 'btn-text',
              on: { click: () => void loadChallenge({ focusAnswer: false }) },
            },
            h('span', { class: 'btn-icon', 'aria-hidden': 'true' }, svgIcon('refresh', 14)),
            h('span', { class: 'btn-label' }, '重新获取题目'),
          ),
        ),
      ),
    );
  }

  async function loadChallenge(options = {}) {
    if (state.challengeLoading) return;
    state.challengeLoading = true;
    state.challengeError = null;
    renderChallenge();
    try {
      const res = await httpJson('/v1/appeal/challenge', { method: 'GET' });
      const id = res && typeof res.challenge_id === 'string' ? res.challenge_id : '';
      const question = res && typeof res.question === 'string' ? res.question : '';
      if (!id || !question) {
        throw new AppealError({
          status: 0,
          code: 'CHALLENGE_UNAVAILABLE',
          message: '校验题目暂时不可用',
          user_action: '您仍可以直接提交申诉。',
        });
      }
      state.challenge = {
        id,
        question,
        expires_in: Number(res.expires_in) > 0 ? Number(res.expires_in) : 0,
        fetchedAt: Date.now(),
      };
      state.challengeError = null;
    } catch (err) {
      state.challenge = null;
      state.challengeError = err instanceof AppealError ? err : new AppealError({ message: '校验题目暂时不可用' });
    } finally {
      state.challengeLoading = false;
    }
    renderChallenge();
    if (options.focusAnswer && state.challenge) {
      const answerEl = document.getElementById('challenge-answer');
      if (answerEl) {
        try {
          answerEl.focus({ preventScroll: true });
          answerEl.scrollIntoView({ block: 'center', behavior: 'smooth' });
        } catch (err) {
          /* 忽略 */
        }
      }
    }
  }

  function isChallengeExpired(challenge) {
    if (!challenge || !challenge.id || !challenge.expires_in) return false;
    return Date.now() - challenge.fetchedAt > Math.max(0, challenge.expires_in * 1000 - 1500);
  }

  /* ======================================================================
   * 九、提交申诉
   * ==================================================================== */
  function normalizeTicket(raw) {
    return String(raw === null || raw === undefined ? '' : raw).trim().toUpperCase();
  }

  function validateTicketFormat(ticket) {
    if (!ticket) return '请输入工单号后再查询。';
    if (!ticket.startsWith('AP-')) return '工单号应以 AP- 开头，请检查后重试（例如 AP-20261230-7KQ2MX）。';
    if (!/^AP-\d{8}-[A-Z0-9]{6}$/.test(ticket)) return '工单号格式不正确，应形如 AP-20261230-7KQ2MX，请检查后重试。';
    return '';
  }

  function validateSubmitForm() {
    const errors = [];
    const rid = els.requestId.value.trim();
    if (!rid) {
      errors.push({ field: 'request_id', message: '请填写请求编号（Request ID）。' });
    } else if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{3,79}$/.test(rid)) {
      errors.push({
        field: 'request_id',
        message: '请求编号格式不正确：应为 4–80 位字母、数字或 . _ : - 组成的编号（例如 req-8f3a2c1b），请检查后重试。',
      });
    }
    const contact = els.contact.value.trim();
    if (!contact) {
      errors.push({ field: 'contact', message: '请填写联系方式，便于我们在需要时与您核实。' });
    } else if (contact.length < 3 || contact.length > 128) {
      errors.push({ field: 'contact', message: '联系方式需为 3–128 个字符，请检查后重试。' });
    }
    const desc = els.description.value.trim();
    if (!desc) {
      errors.push({ field: 'description', message: '请填写申诉说明，便于我们了解当时的情况。' });
    } else if (desc.length < 5) {
      errors.push({ field: 'description', message: '申诉说明至少需要 5 个字，请补充描述后重试。' });
    } else if (desc.length > 2000) {
      errors.push({ field: 'description', message: '申诉说明不能超过 2000 字，请精简后重试。' });
    }
    if (state.files.length > MAX_FILES) {
      errors.push({ field: 'evidence', message: `最多上传 ${MAX_FILES} 个证据文件，请移除多余文件后重试。` });
    }
    if (state.challenge && state.challenge.id) {
      const answerEl = document.getElementById('challenge-answer');
      const answer = answerEl ? answerEl.value.trim() : '';
      if (!answer) {
        errors.push({ field: 'challenge', message: '请填写人机校验答案后再提交；如题目无法作答，可点击「换一题」。' });
      } else if (answer.length > 16) {
        errors.push({ field: 'challenge', message: '人机校验答案过长，请填写简短答案后重试。' });
      }
    }
    return errors;
  }

  function showSubmitError(err, options = {}) {
    const card = buildAlertCard(err, options);
    els.submitError.replaceChildren(card);
    els.submitError.hidden = false;
    focusAlert(els.submitError);
  }

  function hideSubmitError() {
    els.submitError.hidden = true;
    els.submitError.replaceChildren();
  }

  function buildSubmitFormData() {
    const fd = new FormData();
    fd.append('request_id', els.requestId.value.trim());
    fd.append('contact', els.contact.value.trim());
    fd.append('description', els.description.value.trim());
    fd.append('website', els.website.value || '');
    if (state.challenge && state.challenge.id) {
      fd.append('challenge_id', state.challenge.id);
      const answerEl = document.getElementById('challenge-answer');
      fd.append('challenge_answer', answerEl ? answerEl.value.trim() : '');
    }
    for (const item of state.files) {
      fd.append('evidence', item.file, item.file.name || 'evidence');
    }
    return fd;
  }

  async function submitAppeal(event) {
    if (event) event.preventDefault();
    if (state.submitting) return;
    clearAllFieldErrors();
    hideSubmitError();

    /* 题目到期前先换题，避免白白提交失败（刷新失败则不阻塞，按无题目提交） */
    if (state.challenge && state.challenge.id && isChallengeExpired(state.challenge)) {
      await loadChallenge({ focusAnswer: false });
      if (state.challenge && state.challenge.id) {
        showSubmitError(
          new AppealError({
            status: 0,
            code: 'CHALLENGE_EXPIRED',
            message: '校验题目已过期，已为您更换新题目。',
            user_action: '请重新填写答案后再提交。',
          }),
          { extra: '原题目已失效，请在新题目下方填写答案。' },
        );
        const answerEl = document.getElementById('challenge-answer');
        if (answerEl) {
          try {
            answerEl.focus({ preventScroll: true });
          } catch (err) {
            /* 忽略 */
          }
        }
        return;
      }
    }

    const errors = validateSubmitForm();
    if (errors.length) {
      for (const item of errors) setFieldError(item.field, item.message);
      const first = errors[0];
      const map = FIELD_MAP[first.field];
      const target = map ? document.getElementById(map.input) : null;
      if (target && typeof target.focus === 'function') {
        try {
          target.focus({ preventScroll: false });
          target.scrollIntoView({ block: 'center', behavior: 'smooth' });
        } catch (err) {
          /* 忽略 */
        }
      }
      return;
    }

    const formData = buildSubmitFormData();
    const hadChallenge = Boolean(state.challenge && state.challenge.id);
    state.submitting = true;
    setBtnBusy(els.submitBtn, true, '正在提交…', '提交申诉');

    try {
      const res = await httpJson('/v1/appeal', { method: 'POST', formData });
      state.submitting = false;
      setBtnBusy(els.submitBtn, false, '正在提交…', '提交申诉');
      state.submission = res && typeof res === 'object' ? res : {};
      renderSuccess(state.submission);
    } catch (err) {
      state.submitting = false;
      setBtnBusy(els.submitBtn, false, '正在提交…', '提交申诉');
      const error = err instanceof AppealError ? err : new AppealError({ message: '提交未成功，请稍后重试。' });
      const humanError = error.code === 'HUMAN_CHECK_FAILED' || error.code === 'HUMAN_CHECK_REQUIRED';
      let extra = '';
      if (humanError) extra = '已为您刷新校验题目，请重新作答后再提交。';
      else if (error.code === 'INVALID_EVIDENCE') extra = '请检查已选择的证据文件；不符合要求的文件可在上方列表中移除。';
      else if (error.code === 'PAYLOAD_TOO_LARGE') extra = '请减少附件数量或压缩文件后重试（单文件不超过 5MB，最多 3 个）。';
      showSubmitError(error, { extra });

      if (error.retry_after) {
        cooldownButton(els.submitBtn, error.retry_after, '提交申诉');
      } else if (hadChallenge || humanError) {
        /* 校验被消费或失败后，自动刷新题目；刷新失败也不会阻塞后续提交 */
        void loadChallenge({ focusAnswer: humanError });
      } else {
        /* 其他失败（如证据校验失败）同样换一题，避免旧题被消费后无法重试 */
        void loadChallenge({ focusAnswer: false });
      }
    }
  }

  /* ---- 成功视图 ---- */
  function defaultSuccessMessage(hours) {
    if (Number(hours) > 0) return `申诉已提交，我们会在 1–2 个工作日内完成审核。`;
    return '申诉已提交，我们会尽快完成审核。';
  }

  function renderSuccess(data) {
    const info = data && typeof data === 'object' ? data : {};
    const ticket = typeof info.ticket_id === 'string' && info.ticket_id ? info.ticket_id : '';
    const appealedRid = typeof info.appealed_request_id === 'string' && info.appealed_request_id ? info.appealed_request_id : els.requestId.value.trim();
    const created = info.created_at || new Date().toISOString();
    const hours = Number(info.expected_response_hours) > 0 ? Number(info.expected_response_hours) : 0;
    const message = typeof info.message === 'string' && info.message ? info.message : defaultSuccessMessage(hours);
    const expectedText = hours > 0 ? `约 ${fmtInt(hours)} 小时（1–2 个工作日）` : '1–2 个工作日';
    const queryHref = ticket ? `/appeal?ticket=${encodeURIComponent(ticket)}` : null;

    const queryLink = queryHref
      ? h(
          'a',
          {
            class: 'btn-primary success-query',
            id: 'success-query',
            href: queryHref,
            on: {
              click: (event) => {
                event.preventDefault();
                els.ticketInput.value = ticket;
                switchTab('query');
                void runQuery(ticket);
              },
            },
          },
          h('span', { class: 'btn-label' }, '查看处理进度'),
          h('span', { class: 'btn-icon', 'aria-hidden': 'true' }, svgIcon('arrowRight', 17)),
        )
      : null;

    const againBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn-ghost success-again',
        id: 'success-again',
        on: { click: () => resetForNewAppeal() },
      },
      h('span', { class: 'btn-label' }, '再提交一份申诉'),
    );

    const card = h(
      'div',
      { class: 'success-card' },
      h(
        'div',
        { class: 'success-mark', 'aria-hidden': 'true' },
        h('span', { class: 'success-mark-ring ring-a' }),
        h('span', { class: 'success-mark-ring ring-b' }),
        h('span', { class: 'success-mark-circle' }, svgIcon('check', 30)),
      ),
      h('p', { class: 'eyebrow success-eyebrow' }, 'APPEAL RECEIVED'),
      h('h2', { class: 'success-title', id: 'success-title', tabindex: '-1' }, '申诉已提交'),
      h('p', { class: 'success-lead' }, message),
      ticket
        ? h(
            'div',
            { class: 'ticket-box' },
            h('span', { class: 'ticket-box-label' }, '您的工单号'),
            h(
              'div',
              { class: 'ticket-box-row' },
              h('strong', { class: 'ticket-box-id mono', id: 'success-ticket' }, ticket),
              copyBtn(ticket, '工单号', { className: 'icon-btn-md' }),
            ),
            h('p', { class: 'ticket-box-hint' }, '请保存工单号，用于后续查询处理进度；查询不区分大小写。'),
          )
        : h('p', { class: 'ticket-missing' }, '工单号生成异常，请保留本页面截图并通过页脚邮箱联系我们。'),
      h(
        'dl',
        { class: 'success-meta' },
        h('div', { class: 'sm-row' }, h('dt', null, '关联请求编号'), h('dd', { class: 'mono' }, appealedRid || '—')),
        h('div', { class: 'sm-row' }, h('dt', null, '提交时间'), h('dd', null, fmtDateTime(created))),
        h('div', { class: 'sm-row' }, h('dt', null, '预计处理'), h('dd', null, expectedText)),
      ),
      h('div', { class: 'success-actions' }, queryLink, againBtn),
      h(
        'p',
        { class: 'success-note' },
        svgIcon('info', 14),
        '后续我们可能会通过您留下的联系方式与您核实情况，请留意查收；处理结果也会更新在工单状态中。',
      ),
    );

    els.submitSuccess.replaceChildren(card);
    els.submitSuccess.hidden = false;
    els.submitFormWrap.hidden = true;
    if (els.queryHint) els.queryHint.hidden = true;
    if (ticket) {
      try {
        window.history.replaceState(null, '', `/appeal?ticket=${encodeURIComponent(ticket)}`);
      } catch (err) {
        /* 忽略 */
      }
      els.ticketInput.value = ticket;
    }
    try {
      els.submitSuccess.scrollIntoView({ block: 'start', behavior: 'smooth' });
    } catch (err) {
      /* 忽略 */
    }
    const titleEl = document.getElementById('success-title');
    if (titleEl) {
      try {
        titleEl.focus({ preventScroll: true });
      } catch (err) {
        /* 忽略 */
      }
    }
  }

  function resetForNewAppeal() {
    const prevContact = els.contact.value;
    state.submission = null;
    state.files = [];
    state.lastQueryTicket = '';
    els.form.reset();
    els.contact.value = prevContact;
    clearAllFieldErrors();
    hideSubmitError();
    renderEvidenceList();
    updateDescriptionCount();
    els.submitSuccess.hidden = true;
    els.submitSuccess.replaceChildren();
    els.submitFormWrap.hidden = false;
    try {
      window.history.replaceState(null, '', '/appeal');
    } catch (err) {
      /* 忽略 */
    }
    switchTab('submit');
    void loadChallenge({ focusAnswer: false });
    if (els.serviceCard) {
      try {
        els.serviceCard.scrollIntoView({ block: 'start', behavior: 'smooth' });
      } catch (err) {
        /* 忽略 */
      }
    }
    try {
      els.requestId.focus({ preventScroll: true });
    } catch (err) {
      /* 忽略 */
    }
  }

  /* ======================================================================
   * 十、查询进度
   * ==================================================================== */
  function showQueryError(err, ticket) {
    const error = err instanceof AppealError ? err : new AppealError({ message: '查询失败，请稍后重试。' });
    let card;
    if (error.status === 404 || error.code === 'APPEAL_NOT_FOUND') {
      card = buildAlertCard(error, {
        title: '未找到该工单，请检查工单号是否正确。',
        detail: error.message && error.message !== '未找到该工单，请检查工单号是否正确。' ? error.message : '',
        userAction: error.user_action || '请核对工单号（以 AP- 开头）后重试，或返回「提交申诉」重新提交。',
        retryLabel: '重新查询',
        onRetry: () => void runQuery(ticket),
      });
    } else if (error.code === 'INVALID_TICKET' || error.status === 400) {
      card = buildAlertCard(error, {
        title: error.message || '工单号格式不正确，请检查后重试。',
        userAction: error.user_action || '工单号应以 AP- 开头，例如 AP-20261230-7KQ2MX；请检查后重试。',
      });
    } else {
      card = buildAlertCard(error, {
        retryLabel: '重新查询',
        onRetry: () => void runQuery(ticket),
      });
    }
    els.queryError.replaceChildren(card);
    els.queryError.hidden = false;
    els.queryResult.replaceChildren();
    els.queryResult.setAttribute('aria-busy', 'false');
    if (els.queryHint) els.queryHint.hidden = true;
    focusAlert(els.queryError);
  }

  function renderQuerySkeleton() {
    els.queryError.hidden = true;
    els.queryError.replaceChildren();
    if (els.queryHint) els.queryHint.hidden = true;
    els.queryResult.setAttribute('aria-busy', 'true');
    els.queryResult.replaceChildren(
      h(
        'div',
        { class: 'status-card status-skeleton', 'aria-hidden': 'true' },
        h('div', { class: 'skeleton sk-line w-30' }),
        h('div', { class: 'skeleton sk-line sk-big w-60' }),
        h('div', { class: 'skeleton sk-line w-90' }),
        h('div', { class: 'skeleton sk-block' }),
        h('div', { class: 'skeleton sk-block' }),
      ),
    );
  }

  function stepStatesFor(status) {
    if (status === 'released' || status === 'upheld') return ['done', 'done', 'done', 'current'];
    if (status === 'escalated') return ['done', 'done', 'active', 'todo'];
    return ['done', 'active', 'todo', 'todo'];
  }

  function buildSteps(status) {
    const states = stepStatesFor(status);
    return h(
      'ol',
      { class: 'steps', 'aria-label': '处理进度' },
      NOTICE_STEPS.map((label, index) => {
        const stateName = states[index] || 'todo';
        const isCurrent = stateName === 'active' || stateName === 'current';
        const li = h(
          'li',
          { class: `step is-${stateName}`, 'aria-current': isCurrent ? 'step' : null },
          h(
            'span',
            { class: 'step-dot', 'aria-hidden': 'true' },
            stateName === 'done' || stateName === 'current' ? svgIcon('check', 14) : String(index + 1),
          ),
          h('span', { class: 'step-label' }, label),
          h('span', { class: 'step-state' }, stateName === 'done' ? '已完成' : stateName === 'active' ? '进行中' : stateName === 'current' ? '当前状态' : '待处理'),
        );
        return li;
      }),
    );
  }

  function statusFootNote(status) {
    const meta = APPEAL_STATUS_META[status];
    return meta && meta.foot ? meta.foot : '如对处理结果有疑问，可通过页脚邮箱联系我们。';
  }

  function renderQueryResult(data, ticketInputValue) {
    const info = data && typeof data === 'object' ? data : {};
    const ticket = typeof info.ticket_id === 'string' && info.ticket_id ? info.ticket_id : normalizeTicket(ticketInputValue);
    const status = typeof info.status === 'string' && info.status ? info.status : 'pending';
    const meta = APPEAL_STATUS_META[status] || { label: info.status_label || status, tone: 'neutral', desc: '', foot: '' };
    const label = typeof info.status_label === 'string' && info.status_label ? info.status_label : meta.label;
    const message = typeof info.message === 'string' && info.message ? info.message : meta.desc || '工单状态已更新。';
    const created = info.created_at || '';
    const updated = info.updated_at || info.created_at || '';
    const appealedRid = typeof info.appealed_request_id === 'string' ? info.appealed_request_id : '';
    const hours = Number(info.expected_response_hours) > 0 ? Number(info.expected_response_hours) : 0;
    const expectedText = hours > 0 ? `约 ${fmtInt(hours)} 小时（1–2 个工作日）` : '1–2 个工作日';

    const card = h(
      'article',
      { class: `status-card tone-${meta.tone}`, id: 'query-result-card', 'aria-labelledby': 'query-result-title' },
      h(
        'div',
        { class: 'status-top' },
        h(
          'div',
          { class: 'status-top-main' },
          h('p', { class: 'eyebrow status-eyebrow' }, 'TICKET STATUS'),
          h(
            'div',
            { class: 'status-ticket-row' },
            h('h2', { class: 'status-ticket mono', id: 'query-result-title', tabindex: '-1' }, ticket || '—'),
            ticket ? copyBtn(ticket, '工单号', { className: 'icon-btn-md' }) : null,
          ),
        ),
        h(
          'span',
          { class: `status-badge tone-${meta.tone}` },
          h('span', { class: 'status-badge-dot', 'aria-hidden': 'true' }),
          label,
        ),
      ),
      h('p', { class: 'status-message' }, message),
      buildSteps(status),
      h(
        'dl',
        { class: 'status-meta' },
        h(
          'div',
          { class: 'stm-row' },
          h('dt', null, '关联请求编号'),
          h('dd', null, h('span', { class: 'mono', title: appealedRid }, appealedRid || '—'), appealedRid ? copyBtn(appealedRid, '关联请求编号') : null),
        ),
        h('div', { class: 'stm-row' }, h('dt', null, '提交时间'), h('dd', null, h('time', { datetime: created }, fmtDateTime(created)))),
        h('div', { class: 'stm-row' }, h('dt', null, '最近更新'), h('dd', null, h('time', { datetime: updated }, fmtDateTime(updated)))),
        h('div', { class: 'stm-row' }, h('dt', null, '预计处理'), h('dd', null, expectedText)),
      ),
      h(
        'p',
        { class: 'status-foot' },
        svgIcon('clock', 14),
        statusFootNote(status),
      ),
    );

    const resetBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn-outline btn-sm query-again',
        id: 'query-again',
        on: {
          click: () => {
            els.queryResult.replaceChildren();
            els.queryError.hidden = true;
            els.queryError.replaceChildren();
            els.ticketInput.value = '';
            state.lastQueryTicket = '';
            if (els.queryHint) els.queryHint.hidden = false;
            try {
              window.history.replaceState(null, '', '/appeal');
            } catch (err) {
              /* 忽略 */
            }
            try {
              els.ticketInput.focus({ preventScroll: true });
            } catch (err) {
              /* 忽略 */
            }
          },
        },
      },
      svgIcon('search', 15),
      h('span', { class: 'btn-label' }, '查询其他工单'),
    );

    els.queryError.hidden = true;
    els.queryError.replaceChildren();
    els.queryResult.setAttribute('aria-busy', 'false');
    els.queryResult.replaceChildren(card, h('div', { class: 'query-actions' }, resetBtn));
    if (els.queryHint) els.queryHint.hidden = true;

    try {
      card.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    } catch (err) {
      /* 忽略 */
    }
    const titleEl = document.getElementById('query-result-title');
    if (titleEl) {
      try {
        titleEl.focus({ preventScroll: true });
      } catch (err) {
        /* 忽略 */
      }
    }
  }

  async function runQuery(rawTicket, options = {}) {
    if (state.querying) return;
    clearFieldError('ticket');
    els.queryError.hidden = true;
    els.queryError.replaceChildren();
    const ticket = normalizeTicket(rawTicket !== undefined ? rawTicket : els.ticketInput.value);
    els.ticketInput.value = ticket;

    const formatError = validateTicketFormat(ticket);
    if (formatError) {
      if (!ticket) {
        setFieldError('ticket', formatError);
      } else if (!ticket.startsWith('AP-')) {
        setFieldError('ticket', formatError);
      } else {
        setFieldError('ticket', formatError);
      }
      els.queryResult.replaceChildren();
      if (els.queryHint) els.queryHint.hidden = false;
      try {
        els.ticketInput.focus({ preventScroll: true });
      } catch (err) {
        /* 忽略 */
      }
      return;
    }

    state.querying = true;
    state.lastQueryTicket = ticket;
    setBtnBusy(els.queryBtn, true, '查询中…', '查询工单');
    renderQuerySkeleton();

    try {
      const res = await httpJson(`/v1/appeal/${encodeURIComponent(ticket)}`, { method: 'GET' });
      state.querying = false;
      setBtnBusy(els.queryBtn, false, '查询中…', '查询工单');
      state.lastQueryTicket = ticket;
      renderQueryResult(res, ticket);
      try {
        window.history.replaceState(null, '', `/appeal?ticket=${encodeURIComponent(ticket)}`);
      } catch (err) {
        /* 忽略 */
      }
    } catch (err) {
      state.querying = false;
      setBtnBusy(els.queryBtn, false, '查询中…', '查询工单');
      const error = err instanceof AppealError ? err : new AppealError({ message: '查询失败，请稍后重试。' });
      if (error.retry_after) cooldownButton(els.queryBtn, error.retry_after, '查询工单');
      showQueryError(error, ticket);
    }
  }

  /* ======================================================================
   * 十一、事件绑定与初始化
   * ==================================================================== */
  function bindEvents() {
    /* 标签切换 */
    if (els.tabs) {
      els.tabs.addEventListener('click', (event) => {
        const tab = event.target && event.target.closest ? event.target.closest('[role="tab"]') : null;
        if (!tab) return;
        if (tab === els.tabQuery) switchTab('query', { focusInput: false });
        else switchTab('submit');
      });
      els.tabs.addEventListener('keydown', (event) => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const next = state.tab === 'submit' ? 'query' : 'submit';
        switchTab(next);
        try {
          (next === 'query' ? els.tabQuery : els.tabSubmit).focus({ preventScroll: true });
        } catch (err) {
          /* 忽略 */
        }
      });
    }

    /* 表单提交 */
    els.form.addEventListener('submit', (event) => void submitAppeal(event));

    /* 输入时清理字段错误 */
    els.requestId.addEventListener('input', () => clearFieldError('request_id'));
    els.contact.addEventListener('input', () => clearFieldError('contact'));
    els.description.addEventListener('input', () => {
      clearFieldError('description');
      updateDescriptionCount();
    });
    els.ticketInput.addEventListener('input', () => clearFieldError('ticket'));

    /* 证据文件 */
    els.evidencePick.addEventListener('click', () => {
      if (state.files.length >= MAX_FILES) {
        setFieldError('evidence', `最多上传 ${MAX_FILES} 个证据文件，请先移除部分文件后再添加。`);
        return;
      }
      els.evidenceInput.click();
    });
    els.evidenceInput.addEventListener('change', () => {
      handleEvidencePick(els.evidenceInput.files);
      els.evidenceInput.value = '';
    });

    /* 人机校验换题 */
    els.challengeRefresh.addEventListener('click', () => {
      if (state.challengeLoading) return;
      clearFieldError('challenge');
      void loadChallenge({ focusAnswer: false });
    });

    /* 查询 */
    els.queryForm.addEventListener('submit', (event) => {
      event.preventDefault();
      void runQuery();
    });
  }

  function init() {
    bindEvents();

    /* 移动端默认折叠申诉须知，桌面端保持展开 */
    if (els.notice && window.matchMedia && window.matchMedia('(max-width: 719px)').matches) {
      els.notice.open = false;
    }

    updateDescriptionCount();
    renderEvidenceList();

    /* URL 参数：?request_id= 预填；?ticket= 自动切到查询并查询 */
    let params;
    try {
      params = new URLSearchParams(window.location.search || '');
    } catch (err) {
      params = new URLSearchParams('');
    }
    const prefillRid = params.get('request_id');
    if (prefillRid) {
      const rid = String(prefillRid).trim().slice(0, 80);
      if (rid) els.requestId.value = rid;
    }
    const ticketParam = params.get('ticket');
    if (ticketParam) {
      const ticket = normalizeTicket(ticketParam);
      els.ticketInput.value = ticket;
      switchTab('query');
      if (ticket) void runQuery(ticket, { fromUrl: true });
    } else {
      switchTab('submit');
    }

    /* 页面加载即获取人机校验题目；失败不阻塞提交 */
    void loadChallenge({ focusAnswer: false });
  }

  init();
})();
