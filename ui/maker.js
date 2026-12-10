/* OwO Maker — Zero-Network Local WebView Controller (owo ui maker / OwO Mux --surface maker)
 * Strict-CSP compliant: pure DOM textContent/createElement, zero external network calls.
 * Talks exclusively to owo-control's same-origin proxy (/api/svc/maker/*, /api/approve/confirm, /api/theme/set). */

(function initOwOMakerUI(root) {
  'use strict';

  const VALID_SECTIONS = Object.freeze(['health', 'runs', 'config', 'approvals']);
  const RUN_CATEGORIES = Object.freeze(['all', 'mcad', 'ecad', 'dfm', 'render']);
  const STORAGE_TOKEN_KEY = 'owo_ui_session_token';
  const TOKEN_RE = /^[0-9a-f]{32,128}$/i;

  function hydrateFragmentToken(win, ui) {
    if (!win || !ui) {
      return null;
    }
    const hash = win.location && typeof win.location.hash === 'string' ? win.location.hash : '';
    let token = null;
    let subpath = null;

    if (hash.startsWith('#t=')) {
      const match = /^([0-9a-f]{32,128})(?:\/([a-z0-9_-]+))?$/i.exec(hash.slice(3).trim());
      if (match) {
        token = match[1];
        subpath = match[2] ? match[2].toLowerCase() : null;
        try {
          if (win.sessionStorage) {
            win.sessionStorage.setItem(STORAGE_TOKEN_KEY, token);
          }
        } catch (_err) {
          // Ignore restricted storage contexts.
        }
        try {
          if (win.history && typeof win.history.replaceState === 'function') {
            const path = win.location.pathname || '/maker';
            win.history.replaceState(null, '', subpath ? `${path}#/${subpath}` : path);
          }
        } catch (_err) {
          // Ignore restricted history APIs.
        }
      }
    } else if (hash.startsWith('#/')) {
      const candidate = hash.slice(2).trim().toLowerCase();
      if (VALID_SECTIONS.includes(candidate)) {
        subpath = candidate;
      }
    }

    if (!token) {
      const existingToken = typeof ui.getToken === 'function' ? ui.getToken() : null;
      if (!existingToken) {
        try {
          const stored = win.sessionStorage ? win.sessionStorage.getItem(STORAGE_TOKEN_KEY) : null;
          if (stored && TOKEN_RE.test(stored)) {
            token = stored;
          }
        } catch (_err) {
          // Ignore restricted storage contexts.
        }
      }
    }

    if (token && typeof ui.setToken === 'function') {
      try {
        ui.setToken(token);
      } catch (_err) {
        // Fail closed; API calls will report missing/invalid token.
      }
    }
    return { token, subpath };
  }

  function resolveInitialSection(doc, hashSubpath) {
    if (hashSubpath && VALID_SECTIONS.includes(hashSubpath)) {
      return hashSubpath;
    }
    const attr =
      doc && doc.documentElement && doc.documentElement.dataset
        ? doc.documentElement.dataset.owoSubpath
        : null;
    if (typeof attr === 'string' && VALID_SECTIONS.includes(attr.toLowerCase())) {
      return attr.toLowerCase();
    }
    return 'health';
  }

  function parseToolPayload(raw) {
    if (!raw || typeof raw !== 'object') {
      return {};
    }
    if (Array.isArray(raw.content) && raw.content.length > 0) {
      const first = raw.content[0];
      if (first && typeof first.text === 'string') {
        try {
          return JSON.parse(first.text);
        } catch (_err) {
          return { message: first.text };
        }
      }
    }
    return raw;
  }

  function statusPillClass(state) {
    switch (String(state || '').toLowerCase()) {
      case 'ok':
      case 'ready':
      case 'available':
      case 'installed':
      case 'approved':
      case 'passed':
        return 'owo-pill owo-pill--happy';
      case 'pending':
      case 'pending_approval':
      case 'degraded':
      case 'optional':
        return 'owo-pill owo-pill--working';
      case 'error':
      case 'failed':
      case 'missing':
      case 'denied':
      case 'expired':
        return 'owo-pill owo-pill--alert';
      default:
        return 'owo-pill owo-pill--idle';
    }
  }

  function unwrapToolResponse(raw, label) {
    const payload = parseToolPayload(raw);
    if (raw && raw.isError) {
      const code = payload && payload.error_code ? `${payload.error_code}: ` : '';
      const msg = (payload && payload.message) || `${label} failed`;
      throw new Error(`${code}${msg}`);
    }
    return payload;
  }

  function formatRunTimestamp(timestampUnix) {
    if (typeof timestampUnix !== 'number' || !Number.isFinite(timestampUnix) || timestampUnix <= 0) {
      return '';
    }
    const date = new Date(timestampUnix * 1000);
    return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
  }

  function renderMakerToml(form) {
    const rawPath = String(form.control_socket_path || '~/Library/Application Support/owo/maker/control.sock');
    const socketPath = rawPath
      .replace(/[\u0000-\u001f\u007f]/g, '')
      .replace(/\\/g, '\\\\')
      .replace(/"/g, '\\"');
    return [
      'schema_version = 1',
      'local_only = true',
      `control_socket_path = "${socketPath}"`,
      '',
      '[mcad]',
      `enabled = ${Boolean(form.mcad_enabled)}`,
      'engine = "build123d"',
      '',
      '[ecad]',
      `enabled = ${Boolean(form.ecad_enabled)}`,
      'engine = "kicad"',
      '',
      '[blender]',
      `enabled = ${Boolean(form.blender_enabled)}`,
      `metal_gpu = ${Boolean(form.blender_metal_gpu)}`,
      '',
      '[dfm]',
      `enabled = ${Boolean(form.dfm_enabled)}`,
      'allow_cloud_upload = false',
      '',
    ].join('\n');
  }

  function createController(env) {
    const doc = env.document;
    const win = env.window;
    const ui = env.OwOUI;

    const state = {
      section: 'health',
      runCategory: 'all',
      health: null,
      status: null,
      runs: [],
      configEnvelope: null,
      approvals: [],
      activeApprovalId: null,
      isRefreshing: false,
      isProposing: false,
      lastError: null,
    };

    function effectivePolicy() {
      const details = state.health && state.health.details && typeof state.health.details === 'object'
        ? state.health.details
        : null;
      const tier = details && typeof details.policy_tier === 'string'
        ? details.policy_tier.toLowerCase()
        : 'allow';
      const allowUnapproved = details && typeof details.allow_unapproved_writes === 'boolean'
        ? details.allow_unapproved_writes
        : tier === 'allow';
      return { tier, allowUnapproved, directApply: tier === 'allow' && allowUnapproved };
    }

    function policyBadgeInfo() {
      const { tier, allowUnapproved } = effectivePolicy();
      if (tier === 'allow' && allowUnapproved) {
        return { label: 'Allow (Direct)', cls: 'owo-pill owo-pill--happy' };
      }
      if (tier === 'allow') {
        return { label: 'Approval Gated', cls: 'owo-pill owo-pill--thinking' };
      }
      if (tier === 'prompt-user') {
        return { label: 'Prompt User', cls: 'owo-pill owo-pill--working' };
      }
      if (tier === 'read-only') {
        return { label: 'Read-Only', cls: 'owo-pill owo-pill--working' };
      }
      return { label: 'Disabled (Off)', cls: 'owo-pill owo-pill--alert' };
    }

    function el(tag, className, text) {
      const node = doc.createElement(tag);
      if (className) {
        node.className = className;
      }
      if (text !== undefined && text !== null) {
        node.textContent = String(text);
      }
      return node;
    }

    function clear(node) {
      while (node && node.firstChild) {
        node.removeChild(node.firstChild);
      }
    }

    function updateChrome() {
      const mode = ui && typeof ui.transport === 'function' ? ui.transport() : 'offline';
      const transportPill = doc.getElementById('maker-transport-pill');
      if (transportPill) {
        transportPill.textContent = mode === 'owo-ui' ? 'AF_UNIX' : mode === 'loopback' ? 'Loopback' : 'Offline';
        transportPill.className = mode === 'offline' ? 'owo-pill owo-pill--working' : 'owo-pill owo-pill--happy';
      }

      const runsBadge = doc.getElementById('nav-runs-count');
      if (runsBadge) {
        runsBadge.textContent = String(state.runs.length);
      }

      const pendingCount = state.approvals.filter((card) => card && card.status === 'pending').length;
      const approvalsBadge = doc.getElementById('nav-approvals-count');
      if (approvalsBadge) {
        approvalsBadge.textContent = String(pendingCount);
        approvalsBadge.className = pendingCount > 0 ? 'owo-pill owo-pill--working' : 'owo-pill owo-pill--idle';
      }

      const productBadge = doc.getElementById('maker-product-badge');
      if (productBadge) {
        const badgeState = state.lastError
          ? 'alert'
          : pendingCount > 0 || state.isRefreshing || mode === 'offline'
            ? 'working'
            : 'happy';
        productBadge.setAttribute('data-owo-state', badgeState);
      }

      const approvalLocked = Boolean(state.activeApprovalId);
      const navItems = doc.querySelectorAll('.owo-nav-item[data-section]');
      for (const item of navItems) {
        const active = item.getAttribute('data-section') === state.section;
        if (item.classList) {
          item.classList.toggle('is-active', active);
        }
        if (active) {
          item.setAttribute('aria-current', 'page');
        } else {
          item.removeAttribute('aria-current');
        }
        item.disabled = approvalLocked;
        if (approvalLocked) {
          item.setAttribute('aria-disabled', 'true');
        } else {
          item.removeAttribute('aria-disabled');
        }
      }

      const refreshBtn = doc.getElementById('maker-refresh-btn');
      if (refreshBtn) {
        refreshBtn.disabled = approvalLocked || state.isRefreshing;
        if (approvalLocked) {
          refreshBtn.setAttribute('aria-disabled', 'true');
        } else {
          refreshBtn.removeAttribute('aria-disabled');
        }
        if (state.isRefreshing) {
          refreshBtn.setAttribute('aria-busy', 'true');
          refreshBtn.textContent = 'Refreshing…';
        } else {
          refreshBtn.removeAttribute('aria-busy');
          refreshBtn.textContent = 'Refresh';
        }
      }
    }

    function buildToolchainCard(name, detail, present, extraLabel) {
      const row = el('div', 'maker-row-item');
      const meta = el('div', 'maker-row-meta');
      meta.appendChild(el('strong', '', name));
      meta.appendChild(el('span', 'owo-muted owo-mono', detail || 'Not detected'));
      row.appendChild(meta);

      const pillText = extraLabel || (present ? 'ready' : 'missing');
      row.appendChild(el('span', statusPillClass(present ? 'ready' : extraLabel === 'optional' ? 'optional' : 'missing'), pillText));
      return row;
    }

    function renderHealth(main) {
      const card = el('section', 'owo-card');
      const header = el('div', 'owo-card-header');
      header.appendChild(el('h2', '', 'Local Apple Silicon Toolchain Health'));
      header.appendChild(el('span', 'owo-pill owo-pill--happy', 'FOSS Local'));
      card.appendChild(header);

      const body = el('div', 'owo-card-body');
      const status = state.status || {};
      const tools = status.toolchains || status.tools || {};

      const list = el('div', 'maker-list');
      const build123d = tools.build123d || tools.mcad_uv || tools.mcad || status.build123d || {};
      const kicad = tools.kicad_cli || tools.kicad || tools.ecad || status.kicad || {};
      const blender = tools.blender || status.blender || {};
      const bambu = tools.bambu_studio || status.bambu_studio || {};

      list.appendChild(
        buildToolchainCard(
          'build123d (MCAD / OpenCASCADE arm64)',
          build123d.version || build123d.path || (build123d.available ? 'uv / build123d ready' : 'Install via uv'),
          Boolean(build123d.available || build123d.ok || build123d.installed)
        )
      );
      list.appendChild(
        buildToolchainCard(
          'KiCad 10 (kicad-cli ECAD)',
          kicad.version || kicad.path || (kicad.available ? 'kicad-cli ready' : 'brew install --cask kicad'),
          Boolean(kicad.available || kicad.ok || kicad.installed)
        )
      );
      list.appendChild(
        buildToolchainCard(
          'Blender 5.2.1 LTS (Metal GPU Visuals)',
          blender.version || blender.path || (blender.available ? 'Metal GPU ready' : 'Install Blender 5.2.1 LTS'),
          Boolean(blender.available || blender.ok || blender.installed)
        )
      );
      list.appendChild(
        buildToolchainCard(
          'BambuStudio CLI (Optional Slicer)',
          bambu.version || bambu.path || 'Optional local slicer',
          Boolean(bambu.available || bambu.ok || bambu.installed),
          bambu.available || bambu.ok || bambu.installed ? 'ready' : 'optional'
        )
      );
      body.appendChild(list);

      const policy = effectivePolicy();
      const invariants = el('div', 'maker-kv');
      invariants.appendChild(el('div', 'maker-kv-key', 'policy_tier'));
      invariants.appendChild(
        el(
          'div',
          'maker-kv-val owo-mono',
          `${policy.tier} (allow_unapproved_writes=${policy.allowUnapproved})`
        )
      );
      invariants.appendChild(el('div', 'maker-kv-key', 'local_only'));
      invariants.appendChild(el('div', 'maker-kv-val owo-mono', 'true (hard ADR-0014 const)'));
      invariants.appendChild(el('div', 'maker-kv-key', 'dfm.allow_cloud_upload'));
      invariants.appendChild(el('div', 'maker-kv-val owo-mono', 'false (zero cloud fab uploads)'));
      invariants.appendChild(el('div', 'maker-kv-key', 'control_socket'));
      invariants.appendChild(
        el(
          'div',
          'maker-kv-val owo-mono',
          (state.configEnvelope && state.configEnvelope.config && state.configEnvelope.config.control_socket_path) ||
            '~/Library/Application Support/owo/maker/control.sock'
        )
      );
      body.appendChild(invariants);

      card.appendChild(body);
      main.appendChild(card);
    }

    function renderRuns(main) {
      const card = el('section', 'owo-card');
      const header = el('div', 'owo-card-header');
      header.appendChild(el('h2', '', 'Recent Runs'));

      const filterBar = el('div', 'owo-segmented');
      for (const cat of RUN_CATEGORIES) {
        const btn = el('button', state.runCategory === cat ? 'owo-segment is-active' : 'owo-segment', cat.toUpperCase());
        btn.type = 'button';
        btn.setAttribute('aria-pressed', String(state.runCategory === cat));
        btn.addEventListener('click', () => {
          state.runCategory = cat;
          render();
        });
        filterBar.appendChild(btn);
      }
      header.appendChild(filterBar);
      card.appendChild(header);

      const body = el('div', 'owo-card-body');
      const filtered =
        state.runCategory === 'all'
          ? state.runs
          : state.runs.filter((run) => run && String(run.category || '').toLowerCase() === state.runCategory);

      if (filtered.length === 0) {
        body.appendChild(
          el(
            'div',
            'maker-empty',
            'No recorded runs yet. Run a CAD/ECAD/Blender/DFM check via owo maker or an MCP agent (owo_maker_*) to see history here.'
          )
        );
      } else {
        const list = el('div', 'maker-list');
        for (const run of filtered) {
          const row = el('div', 'maker-row-item');
          const meta = el('div', 'maker-row-meta');
          const titleRow = el('div', 'maker-row-title');
          titleRow.appendChild(el('strong', 'owo-mono', run.wire_tool || run.tool || 'owo_maker_run'));
          if (state.runCategory === 'all' && run.category) {
            titleRow.appendChild(el('span', 'maker-category-tag', String(run.category).toUpperCase()));
          }
          meta.appendChild(titleRow);
          const formattedWhen = formatRunTimestamp(run.timestamp_unix);
          const when = formattedWhen ? ` · ${formattedWhen}` : '';
          meta.appendChild(el('span', 'owo-muted', `${run.summary || `${run.category || 'run'} completed`}${when}`));
          row.appendChild(meta);
          row.appendChild(el('span', statusPillClass(run.status), run.status || 'ok'));
          list.appendChild(row);
        }
        body.appendChild(list);
      }

      card.appendChild(body);
      main.appendChild(card);
    }

    function renderConfig(main) {
      const policy = effectivePolicy();
      const badge = policyBadgeInfo();
      const card = el('section', 'owo-card');
      const header = el('div', 'owo-card-header');
      header.appendChild(el('h2', '', 'maker.toml Settings'));
      header.appendChild(el('span', badge.cls, badge.label));
      card.appendChild(header);

      const cfg = (state.configEnvelope && state.configEnvelope.config) || {
        local_only: true,
        control_socket_path: '~/Library/Application Support/owo/maker/control.sock',
        mcad: { enabled: true, engine: 'build123d' },
        ecad: { enabled: true, engine: 'kicad' },
        blender: { enabled: true, metal_gpu: true },
        dfm: { enabled: true, allow_cloud_upload: false },
      };

      const form = el('form');
      form.id = 'maker-config-form';

      const body = el('div', 'owo-card-body');
      body.appendChild(
        el(
          'p',
          'owo-muted',
          policy.directApply
            ? 'Changes are validated against maker.schema.json and applied atomically to ~/.config/owo/maker.toml under policy tier allow.'
            : 'Changes are validated against maker.schema.json and staged as a Pillar 5 Micro-Approval Card before touching ~/.config/owo/maker.toml.'
        )
      );

      const grid = el('div', 'maker-form-grid');

      function checkboxField(id, labelText, checked) {
        const label = el('label', 'maker-checkbox-row');
        const input = el('input');
        input.type = 'checkbox';
        input.id = id;
        input.checked = Boolean(checked);
        label.appendChild(input);
        label.appendChild(el('span', '', labelText));
        return { label, input };
      }

      const mcadField = checkboxField('cfg-mcad-enabled', 'MCAD enabled (build123d)', cfg.mcad && cfg.mcad.enabled !== false);
      const ecadField = checkboxField('cfg-ecad-enabled', 'ECAD enabled (KiCad 10)', cfg.ecad && cfg.ecad.enabled !== false);
      const blenderField = checkboxField('cfg-blender-enabled', 'Blender visuals enabled', cfg.blender && cfg.blender.enabled !== false);
      const metalField = checkboxField('cfg-blender-metal', 'Apple Silicon Metal GPU', cfg.blender && cfg.blender.metal_gpu !== false);
      const dfmField = checkboxField('cfg-dfm-enabled', 'Offline DFM enabled', cfg.dfm && cfg.dfm.enabled !== false);

      function syncMetalAvailability() {
        metalField.input.disabled = !blenderField.input.checked;
      }
      syncMetalAvailability();
      blenderField.input.addEventListener('change', syncMetalAvailability);

      grid.appendChild(mcadField.label);
      grid.appendChild(ecadField.label);
      grid.appendChild(blenderField.label);
      grid.appendChild(metalField.label);
      grid.appendChild(dfmField.label);
      body.appendChild(grid);

      const sockField = el('div', 'owo-field');
      const sockLabel = el('label', 'owo-label', 'Control Socket Path (0600 AF_UNIX)');
      sockLabel.setAttribute('for', 'cfg-socket-path');
      const sockInput = el('input', 'owo-input owo-mono');
      sockInput.id = 'cfg-socket-path';
      sockInput.type = 'text';
      sockInput.value = cfg.control_socket_path || '~/Library/Application Support/owo/maker/control.sock';
      sockField.appendChild(sockLabel);
      sockField.appendChild(sockInput);
      body.appendChild(sockField);

      const reasonField = el('div', 'owo-field');
      const reasonLabel = el('label', 'owo-label', 'Approval Summary');
      reasonLabel.setAttribute('for', 'cfg-reason');
      const reasonInput = el('input', 'owo-input');
      reasonInput.id = 'cfg-reason';
      reasonInput.type = 'text';
      reasonInput.value = 'Update maker.toml from owo ui maker';
      reasonField.appendChild(reasonLabel);
      reasonField.appendChild(reasonInput);
      body.appendChild(reasonField);

      const footer = el('div', 'owo-card-footer');
      const idleSubmitLabel = policy.directApply ? 'Apply maker.toml Update' : 'Propose maker.toml Update';
      const busySubmitLabel = policy.directApply ? 'Applying…' : 'Staging…';
      const submitBtn = el(
        'button',
        'owo-btn owo-btn-primary',
        state.isProposing ? busySubmitLabel : idleSubmitLabel
      );
      submitBtn.id = 'maker-config-submit';
      submitBtn.type = 'submit';
      if (state.isProposing) {
        submitBtn.disabled = true;
        submitBtn.setAttribute('aria-busy', 'true');
      }
      footer.appendChild(submitBtn);

      form.addEventListener('submit', async (event) => {
        if (event && typeof event.preventDefault === 'function') {
          event.preventDefault();
        }
        const proposedToml = renderMakerToml({
          control_socket_path: sockInput.value,
          mcad_enabled: mcadField.input.checked,
          ecad_enabled: ecadField.input.checked,
          blender_enabled: blenderField.input.checked,
          blender_metal_gpu: blenderField.input.checked && metalField.input.checked,
          dfm_enabled: dfmField.input.checked,
        });
        await proposeConfig(proposedToml, reasonInput.value, submitBtn);
      });

      form.appendChild(body);
      form.appendChild(footer);
      card.appendChild(form);
      main.appendChild(card);
    }

    async function proposeConfig(tomlText, reason, submitBtn) {
      if (state.isProposing) {
        return;
      }
      const policy = effectivePolicy();
      state.isProposing = true;
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.setAttribute('aria-busy', 'true');
        submitBtn.textContent = policy.directApply ? 'Applying…' : 'Staging…';
      }
      try {
        const res = await ui.call('/api/svc/maker/owo_maker_config_propose', {
          toml: tomlText,
          reason: reason || 'Update maker.toml from owo ui maker',
        });
        const payload = unwrapToolResponse(res, 'owo_maker_config_propose');
        const directApplied = payload.status === 'applied' || payload.status === 'approved_and_applied';
        if (ui && typeof ui.toast === 'function') {
          ui.toast(
            payload.message || (directApplied ? 'Applied ~/.config/owo/maker.toml' : 'Staged Micro-Approval Card for maker.toml'),
            'ok'
          );
        }
        await refresh();
        if (!directApplied) {
          state.section = 'approvals';
        }
        render();
      } catch (err) {
        if (ui && typeof ui.toast === 'function') {
          ui.toast(err.message || 'Failed to propose maker.toml update', 'error');
        }
      } finally {
        state.isProposing = false;
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.removeAttribute('aria-busy');
          submitBtn.textContent = effectivePolicy().directApply ? 'Apply maker.toml Update' : 'Propose maker.toml Update';
        }
      }
    }

    async function reviewApprovalCard(card, hostEl) {
      if (!ui || typeof ui.confirmApproval !== 'function' || state.activeApprovalId) {
        return false;
      }
      state.activeApprovalId = card.approval_id;
      updateChrome();
      if (hostEl && typeof hostEl.scrollIntoView === 'function') {
        hostEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
      const diffLines = String(card.diff_preview || '').split('\n');
      let approved = false;
      let shouldRefresh = false;
      try {
        approved = await ui.confirmApproval({
          title: `Approve ${card.wire_tool || 'OwO Maker action'}`,
          badge: card.status || 'pending',
          summary: card.summary || 'Confirm trust-boundary write',
          scope: Array.isArray(card.target_paths) ? card.target_paths.join(', ') : '',
          diffLines,
          danger: true,
          container: hostEl,
        });

        try {
          await ui.call('/api/approve/confirm', {
            id: card.approval_id,
            decision: approved ? 'approve' : 'deny',
          });
          if (ui && typeof ui.toast === 'function') {
            ui.toast(
              approved ? `Approved ${card.approval_id}` : `Denied ${card.approval_id}`,
              approved ? 'ok' : 'warn'
            );
          }
          shouldRefresh = true;
        } catch (err) {
          if (ui && typeof ui.toast === 'function') {
            ui.toast(err.message || 'Failed to submit approval decision', 'error');
          }
        }
      } finally {
        state.activeApprovalId = null;
        updateChrome();
      }

      if (shouldRefresh) {
        await refresh();
      }
      return approved;
    }

    function renderApprovals(main) {
      const badge = policyBadgeInfo();
      const card = el('section', 'owo-card');
      const header = el('div', 'owo-card-header');
      header.appendChild(el('h2', '', 'Pillar 5 Micro-Approval Cards'));
      header.appendChild(el('span', badge.cls, badge.label));
      card.appendChild(header);

      const body = el('div', 'owo-card-body');
      const host = el('div', 'maker-approval-host');
      host.id = 'maker-approval-host';
      body.appendChild(host);

      if (state.approvals.length === 0) {
        body.appendChild(el('div', 'maker-empty', 'No staged Micro-Approval Cards.'));
      } else {
        const list = el('div', 'maker-list');
        for (const item of state.approvals) {
          const row = el('div', 'maker-row-item');
          const meta = el('div', 'maker-row-meta');
          meta.appendChild(el('strong', 'owo-mono', item.wire_tool || 'owo_maker_write'));
          meta.appendChild(el('span', 'owo-muted', item.summary || item.approval_id));
          row.appendChild(meta);

          const right = el('div', 'owo-row');
          right.appendChild(el('span', statusPillClass(item.status), item.status || 'pending'));
          if (item.status === 'pending') {
            const reviewBtn = el('button', 'owo-btn owo-btn-primary', 'Review');
            reviewBtn.type = 'button';
            reviewBtn.addEventListener('click', () => {
              reviewApprovalCard(item, host);
            });
            right.appendChild(reviewBtn);
          }
          row.appendChild(right);
          list.appendChild(row);
        }
        body.appendChild(list);
      }

      card.appendChild(body);
      main.appendChild(card);
    }

    function render() {
      updateChrome();
      const main = doc.getElementById('maker-main');
      if (!main) {
        return;
      }
      clear(main);

      if (state.lastError) {
        const errCard = el('section', 'owo-card');
        const errBody = el('div', 'owo-card-body');
        const errRow = el('div', 'owo-row');
        errRow.appendChild(el('span', 'owo-pill owo-pill--alert', 'Service RPC Offline'));
        errBody.appendChild(errRow);
        errBody.appendChild(el('p', '', state.lastError));
        errCard.appendChild(errBody);
        main.appendChild(errCard);
      }

      switch (state.section) {
        case 'runs':
          renderRuns(main);
          break;
        case 'config':
          renderConfig(main);
          break;
        case 'approvals':
          renderApprovals(main);
          break;
        default:
          renderHealth(main);
          break;
      }
    }

    async function refresh() {
      if (state.isRefreshing) {
        return;
      }
      if (!ui || typeof ui.call !== 'function') {
        state.lastError = 'OwOUI runtime helper is unavailable.';
        render();
        return;
      }
      state.isRefreshing = true;
      state.lastError = null;
      updateChrome();
      try {
        const [healthRes, statusRes, runsRes, configRes, approvalsRes] = await Promise.all([
          ui.call('/api/svc/maker/owo_maker_health', {}).catch(() => null),
          ui.call('/api/svc/maker/owo_maker_status', {}),
          ui.call('/api/svc/maker/owo_maker_runs_list', {}),
          ui.call('/api/svc/maker/owo_maker_config_get', {}),
          ui.call('/api/svc/maker/owo_maker_approvals_list', {}),
        ]);
        if (healthRes && healthRes.isError) {
          const healthErr = parseToolPayload(healthRes);
          if (healthErr && healthErr.error_code === 'POLICY_OFF') {
            state.health = { details: { policy_tier: 'off', allow_unapproved_writes: false } };
          } else {
            state.health = null;
          }
        } else if (healthRes) {
          const healthPayload = parseToolPayload(healthRes);
          if (healthPayload && healthPayload.details && typeof healthPayload.details === 'object') {
            state.health = healthPayload;
          }
        } else {
          state.health = null;
        }
        state.status = unwrapToolResponse(statusRes, 'owo_maker_status');
        const runsPayload = unwrapToolResponse(runsRes, 'owo_maker_runs_list');
        state.runs = Array.isArray(runsPayload.runs) ? runsPayload.runs : [];
        state.configEnvelope = unwrapToolResponse(configRes, 'owo_maker_config_get');
        const approvalsPayload = unwrapToolResponse(approvalsRes, 'owo_maker_approvals_list');
        state.approvals = Array.isArray(approvalsPayload.approvals) ? approvalsPayload.approvals : [];
      } catch (err) {
        state.lastError = err && err.message ? err.message : 'Unable to reach owo-maker Service RPC';
      } finally {
        state.isRefreshing = false;
        updateChrome();
      }
      if (!state.activeApprovalId) {
        render();
      }
    }

    async function applyThemePreset(preset) {
      if (!ui || typeof ui.applyTheme !== 'function') {
        return;
      }
      const normalized = ui.applyTheme(preset);
      const select = doc.getElementById('maker-theme-select');
      if (select) {
        select.value = normalized;
      }
      try {
        if (typeof ui.call === 'function' && ui.transport && ui.transport() !== 'offline') {
          await ui.call('/api/theme/set', { preset: normalized });
        }
      } catch (_err) {
        // Keep local theme applied even if hub theme endpoint is unavailable.
      }
    }

    function bindEvents() {
      const navItems = doc.querySelectorAll('.owo-nav-item[data-section]');
      for (const item of navItems) {
        item.addEventListener('click', () => {
          if (state.activeApprovalId) {
            return;
          }
          const target = item.getAttribute('data-section');
          if (target && VALID_SECTIONS.includes(target)) {
            state.section = target;
            render();
          }
        });
      }

      const refreshBtn = doc.getElementById('maker-refresh-btn');
      if (refreshBtn) {
        refreshBtn.addEventListener('click', () => {
          if (!state.activeApprovalId) {
            refresh();
          }
        });
      }

      const themeSelect = doc.getElementById('maker-theme-select');
      if (themeSelect) {
        themeSelect.addEventListener('change', () => {
          applyThemePreset(themeSelect.value);
        });
      }
    }

    async function boot() {
      const hydrated = hydrateFragmentToken(win, ui);
      state.section = resolveInitialSection(doc, hydrated ? hydrated.subpath : null);
      if (ui && typeof ui.applyTheme === 'function' && doc.documentElement) {
        const currentTheme = ui.applyTheme(doc.documentElement.dataset.owoTheme || 'owo_brass');
        const select = doc.getElementById('maker-theme-select');
        if (select) {
          select.value = currentTheme;
        }
      }
      bindEvents();
      render();
      if (ui && typeof ui.transport === 'function' && ui.transport() !== 'offline') {
        await refresh();
      }
    }

    return Object.freeze({
      state,
      boot,
      refresh,
      render,
      proposeConfig,
      reviewApprovalCard,
      applyThemePreset,
    });
  }

  const api = Object.freeze({
    VALID_SECTIONS,
    hydrateFragmentToken,
    parseToolPayload,
    renderMakerToml,
    createController,
  });

  if (root && typeof root === 'object') {
    root.OwOMakerUI = api;
  }

  if (typeof document !== 'undefined' && typeof window !== 'undefined' && window.OwOUI) {
    const controller = createController({ document, window, OwOUI: window.OwOUI });
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', () => {
        controller.boot();
      });
    } else {
      controller.boot();
    }
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
