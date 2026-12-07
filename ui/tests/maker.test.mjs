import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..', '..');

class FakeElement {
  constructor(tag, id = '') {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.type = '';
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.dataset = {};
    this.classList = {
      toggle: (name, force) => {
        const set = new Set(this.className.split(/\s+/).filter(Boolean));
        if (force) {
          set.add(name);
        } else {
          set.delete(name);
        }
        this.className = Array.from(set).join(' ');
      },
    };
  }

  get firstChild() {
    return this.children[0] || null;
  }

  appendChild(child) {
    this.children.push(child);
    return child;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) {
      this.children.splice(idx, 1);
    }
    return child;
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  addEventListener(type, fn) {
    const list = this.listeners.get(type) || [];
    list.push(fn);
    this.listeners.set(type, list);
  }

  collectText() {
    return [this.textContent, ...this.children.map((c) => c.collectText())]
      .filter(Boolean)
      .join(' ');
  }
}

function createFakeDocument(subpath = 'health') {
  const byId = new Map();
  const make = (tag, id) => {
    const el = new FakeElement(tag, id);
    if (id) {
      byId.set(id, el);
    }
    return el;
  };
  const main = make('main', 'maker-main');
  const transportPill = make('span', 'maker-transport-pill');
  const runsBadge = make('span', 'nav-runs-count');
  const approvalsBadge = make('span', 'nav-approvals-count');
  const themeSelect = make('select', 'maker-theme-select');
  const refreshBtn = make('button', 'maker-refresh-btn');
  const navItems = ['health', 'runs', 'config', 'approvals'].map((sec) => {
    const btn = new FakeElement('button');
    btn.className = 'owo-nav-item';
    btn.setAttribute('data-section', sec);
    return btn;
  });

  return {
    documentElement: { dataset: { owoTheme: 'owo_brass', owoSubpath: subpath } },
    readyState: 'complete',
    createElement: (tag) => new FakeElement(tag),
    getElementById: (id) => byId.get(id) || null,
    querySelectorAll: (sel) => (sel.includes('data-section') ? navItems : []),
    _main: main,
    _transportPill: transportPill,
    _runsBadge: runsBadge,
    _approvalsBadge: approvalsBadge,
    _themeSelect: themeSelect,
    _refreshBtn: refreshBtn,
  };
}

function loadMakerModule() {
  const src = fs.readFileSync(path.join(repoRoot, 'ui', 'maker.js'), 'utf8');
  const sandbox = { globalThis: {} };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(src, sandbox, { filename: 'ui/maker.js' });
  return sandbox.OwOMakerUI;
}

test('maker.js renders toolchain health, runs, config, and approvals over owo-ui:// (OwO Mux --surface maker)', async () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('health');
  const calls = [];
  const toasts = [];
  let confirmedPayload = null;

  const mockOwOUI = {
    transport: () => 'owo-ui',
    applyTheme: (preset) => preset,
    toast: (msg, kind) => toasts.push({ msg, kind }),
    confirmApproval: async (cfg) => {
      confirmedPayload = cfg;
      return true;
    },
    call: async (endpoint, body) => {
      calls.push({ endpoint, body });
      switch (endpoint) {
        case '/api/svc/maker/owo_maker_status':
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  toolchains: {
                    build123d: { available: true, version: '0.9.1' },
                    kicad_cli: { available: true, version: '10.0.8' },
                    blender: { available: true, version: '5.2.1 LTS' },
                  },
                }),
              },
            ],
          };
        case '/api/svc/maker/owo_maker_runs_list':
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  runs: [
                    { wire_tool: 'owo_maker_mcad_build', category: 'mcad', status: 'ok', summary: 'enclosure.step built' },
                    { wire_tool: 'owo_maker_ecad_check_drc', category: 'ecad', status: 'ok', summary: '0 DRC violations' },
                  ],
                }),
              },
            ],
          };
        case '/api/svc/maker/owo_maker_config_get':
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  exists: true,
                  config: {
                    schema_version: 1,
                    local_only: true,
                    control_socket_path: '~/Library/Application Support/owo/maker/control.sock',
                    mcad: { enabled: true, engine: 'build123d' },
                    ecad: { enabled: true, engine: 'kicad' },
                    blender: { enabled: true, metal_gpu: true },
                    dfm: { enabled: true, allow_cloud_upload: false },
                  },
                }),
              },
            ],
          };
        case '/api/svc/maker/owo_maker_approvals_list':
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  pending_count: 1,
                  approvals: [
                    {
                      approval_id: '0123456789abcdef0123456789abcdef',
                      wire_tool: 'owo_maker_config_propose',
                      summary: 'Overwrite maker.toml',
                      target_paths: ['~/.config/owo/maker.toml'],
                      diff_preview: 'local_only = true',
                      status: 'pending',
                    },
                  ],
                }),
              },
            ],
          };
        case '/api/approve/confirm':
          return { ok: true };
        default:
          return { ok: true };
      }
    },
  };

  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: mockOwOUI,
  });

  await controller.boot();

  assert.equal(doc._transportPill.textContent, 'owo-ui:// AF_UNIX');
  assert.equal(doc._runsBadge.textContent, '2');
  assert.equal(doc._approvalsBadge.textContent, '1');
  const healthText = doc._main.collectText();
  assert.match(healthText, /build123d/);
  assert.match(healthText, /KiCad 10/);
  assert.match(healthText, /Blender 5\.2\.1 LTS/);
  assert.match(healthText, /0\.9\.1/);

  controller.state.section = 'runs';
  controller.render();
  assert.match(doc._main.collectText(), /enclosure\.step built/);
  assert.match(doc._main.collectText(), /0 DRC violations/);

  controller.state.section = 'approvals';
  controller.render();
  const approved = await controller.reviewApprovalCard(controller.state.approvals[0], new FakeElement('div'));
  assert.equal(approved, true);
  assert.equal(confirmedPayload.title, 'Approve owo_maker_config_propose');
  assert.ok(calls.some((c) => c.endpoint === '/api/approve/confirm' && c.body.decision === 'approve'));
});

test('maker.js hydrates 127.0.0.1 loopback #t=<token>/<subpath> fragment cleanly', () => {
  const OwOMakerUI = loadMakerModule();
  let capturedToken = null;
  let replacedUrl = null;
  const storage = new Map();
  const fakeWin = {
    location: {
      protocol: 'http:',
      hostname: '127.0.0.1',
      pathname: '/maker',
      hash: '#t=0123456789abcdef0123456789abcdef/approvals',
    },
    sessionStorage: {
      setItem: (k, v) => storage.set(k, v),
      getItem: (k) => storage.get(k) || null,
    },
    history: {
      replaceState: (_state, _title, url) => {
        replacedUrl = url;
      },
    },
  };

  const hydrated = OwOMakerUI.hydrateFragmentToken(fakeWin, {
    setToken: (t) => {
      capturedToken = t;
    },
  });

  assert.equal(capturedToken, '0123456789abcdef0123456789abcdef');
  assert.equal(hydrated.subpath, 'approvals');
  assert.equal(replacedUrl, '/maker#/approvals');
});

test('renderMakerToml enforces hard ADR-0014 local_only and allow_cloud_upload invariants', () => {
  const OwOMakerUI = loadMakerModule();
  const toml = OwOMakerUI.renderMakerToml({
    control_socket_path: '~/Library/Application Support/owo/maker/control.sock',
    mcad_enabled: true,
    ecad_enabled: true,
    blender_enabled: false,
    blender_metal_gpu: true,
    dfm_enabled: true,
  });

  assert.match(toml, /schema_version = 1/);
  assert.match(toml, /local_only = true/);
  assert.match(toml, /allow_cloud_upload = false/);
  assert.match(toml, /engine = "build123d"/);
  assert.match(toml, /engine = "kicad"/);
});

test('maker.js surfaces MCP isError responses as errors instead of silent ok', async () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('config');
  const toasts = [];
  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: {
      transport: () => 'owo-ui',
      applyTheme: (p) => p,
      toast: (msg, kind) => toasts.push({ msg, kind }),
      call: async () => ({
        isError: true,
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              error_code: 'READ_ONLY_MODE',
              message: 'blocked in read-only mode',
            }),
          },
        ],
      }),
    },
  });

  await controller.proposeConfig('schema_version = 1\n', 'test');
  assert.equal(controller.state.section, 'health');
  assert.equal(toasts.length, 1);
  assert.equal(toasts[0].kind, 'error');
  assert.match(toasts[0].msg, /READ_ONLY_MODE/);
});

test('hydrateFragmentToken does not shadow existing meta owo-token with stale sessionStorage', () => {
  const OwOMakerUI = loadMakerModule();
  let setCalled = false;
  OwOMakerUI.hydrateFragmentToken(
    {
      location: { hash: '', pathname: '/maker' },
      sessionStorage: {
        getItem: () => 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      },
    },
    {
      getToken: () => 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      setToken: () => {
        setCalled = true;
      },
    }
  );
  assert.equal(setCalled, false);
});
