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
    this.disabled = false;
    this.type = '';
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.dataset = {};
    this.scrolledIntoView = false;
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

  dispatchEvent(type, event = {}) {
    const list = this.listeners.get(type) || [];
    for (const fn of list) {
      fn(event);
    }
  }

  scrollIntoView() {
    this.scrolledIntoView = true;
  }

  findAll(predicate, out = []) {
    if (predicate(this)) {
      out.push(this);
    }
    for (const child of this.children) {
      child.findAll(predicate, out);
    }
    return out;
  }

  collectText() {
    return [this.textContent, ...this.children.map((c) => c.collectText())]
      .filter(Boolean)
      .join(' ');
  }
}

function createFakeDocument(subpath = 'runs') {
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
  const refreshBtn = make('button', 'maker-refresh-btn');
  refreshBtn.textContent = 'Refresh';
  const productBadge = make('div', 'maker-product-badge');
  const navItems = ['runs', 'health', 'config'].map((sec) => {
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
    _refreshBtn: refreshBtn,
    _productBadge: productBadge,
    _navItems: navItems,
  };
}

function loadMakerModule() {
  const src = fs.readFileSync(path.join(repoRoot, 'ui', 'maker.js'), 'utf8');
  const sandbox = { globalThis: {} };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(src, sandbox, { filename: 'ui/maker.js' });
  return sandbox.OwOMakerUI;
}

test('maker.js exposes exactly 3 sections (runs, health, config) with runs as default', async () => {
  const OwOMakerUI = loadMakerModule();
  assert.deepEqual([...OwOMakerUI.VALID_SECTIONS], ['runs', 'health', 'config']);

  const doc = createFakeDocument('approvals');
  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: { transport: () => 'offline', applyTheme: (p) => p },
  });
  await controller.boot();
  assert.equal(controller.state.section, 'runs', 'removed approvals subpath must fall back to runs');
});

test('maker.js renders runs (default), health, and config over owo-ui:// without polling local approvals', async () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('runs');
  const calls = [];
  const toasts = [];

  const mockOwOUI = {
    transport: () => 'owo-ui',
    applyTheme: (preset) => preset,
    toast: (msg, kind) => toasts.push({ msg, kind }),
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
                    {
                      wire_tool: 'owo_maker_mcad_build',
                      category: 'mcad',
                      status: 'ok',
                      summary: 'enclosure.step built',
                      artifact_path: 'build/enclosure.step',
                    },
                    {
                      wire_tool: 'owo_maker_ecad_check_drc',
                      category: 'ecad',
                      status: 'ok',
                      summary: '0 DRC violations',
                    },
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

  assert.equal(controller.state.section, 'runs');
  assert.equal(doc._transportPill.textContent, 'AF_UNIX');
  assert.equal(doc._productBadge.getAttribute('data-owo-state'), 'happy');
  assert.equal(doc._runsBadge.textContent, '2');
  assert.equal(
    calls.some((c) => c.endpoint === '/api/svc/maker/owo_maker_approvals_list'),
    false,
    'maker UI must not poll local approvals list'
  );
  assert.match(doc._main.collectText(), /enclosure\.step built/);
  assert.match(doc._main.collectText(), /0 DRC violations/);

  controller.state.section = 'health';
  controller.render();
  const healthText = doc._main.collectText();
  assert.match(healthText, /build123d/);
  assert.match(healthText, /KiCad 10/);
  assert.match(healthText, /Blender 5\.2\.1 LTS/);
  assert.match(healthText, /0\.9\.1/);
});

test('1-click Send to OwO Print renders on printable outputs and invokes owo_print_cad_to_plate', async () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('runs');
  const calls = [];
  const toasts = [];

  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: {
      transport: () => 'owo-ui',
      applyTheme: (p) => p,
      toast: (msg, kind) => toasts.push({ msg, kind }),
      call: async (endpoint, body) => {
        calls.push({ endpoint, body });
        if (endpoint === '/api/svc/print/owo_print_list_printers') {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  printers: [{ id: 'h2c', default: true, name: 'Bambu H2C' }],
                }),
              },
            ],
          };
        }
        if (endpoint === '/api/svc/print/owo_print_cad_to_plate') {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  plan: { output_path: 'enclosure.gcode.3mf' },
                }),
              },
            ],
          };
        }
        return { content: [{ type: 'text', text: '{}' }] };
      },
    },
  });

  controller.state.section = 'runs';
  controller.state.runs = [
    {
      wire_tool: 'owo_maker_mcad_build',
      category: 'mcad',
      status: 'ok',
      summary: 'enclosure.step built',
      artifact_path: 'build/enclosure.step',
    },
    {
      wire_tool: 'owo_maker_ecad_check_drc',
      category: 'ecad',
      status: 'ok',
      summary: '0 DRC violations',
    },
    {
      wire_tool: 'owo_maker_mcad_build',
      category: 'mcad',
      status: 'error',
      summary: 'failed.step error',
      artifact_path: 'build/failed.step',
    },
  ];
  controller.render();

  const printBtns = doc._main.findAll((n) => n.className.includes('maker-print-btn'));
  assert.equal(printBtns.length, 1, 'only successful printable run should render Send to OwO Print CTA');
  assert.equal(printBtns[0].textContent, 'Send to OwO Print');

  await controller.sendToPrint('build/enclosure.step', printBtns[0]);

  assert.ok(
    calls.some((c) => c.endpoint === '/api/svc/print/owo_print_list_printers'),
    'expected printer lookup before cad_to_plate'
  );
  const handoff = calls.find((c) => c.endpoint === '/api/svc/print/owo_print_cad_to_plate');
  assert.ok(handoff, 'expected owo_print_cad_to_plate call');
  assert.equal(handoff.body.printer_id, 'h2c');
  assert.deepEqual([...handoff.body.models], ['build/enclosure.step']);
  assert.equal(handoff.body.output_path, 'enclosure.gcode.3mf');
  assert.equal(printBtns[0].textContent, 'Sent to Print');
  assert.equal(toasts.length, 1);
  assert.equal(toasts[0].kind, 'ok');
  assert.match(toasts[0].msg, /OwO Print/);
});

test('Send to OwO Print surfaces error cleanly when owo-print has no printers', async () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('runs');
  const toasts = [];

  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: {
      transport: () => 'owo-ui',
      applyTheme: (p) => p,
      toast: (msg, kind) => toasts.push({ msg, kind }),
      call: async () => ({
        content: [{ type: 'text', text: JSON.stringify({ printers: [] }) }],
      }),
    },
  });

  const btn = new FakeElement('button');
  btn.textContent = 'Send to OwO Print';
  await controller.sendToPrint('build/case.stl', btn);

  assert.equal(btn.disabled, false);
  assert.equal(btn.textContent, 'Send to OwO Print');
  assert.equal(toasts.length, 1);
  assert.equal(toasts[0].kind, 'error');
  assert.match(toasts[0].msg, /printer/i);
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
      hash: '#t=0123456789abcdef0123456789abcdef/config',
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
  assert.equal(hydrated.subpath, 'config');
  assert.equal(replacedUrl, '/maker#/config');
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

test('proposeConfig directs staged approvals to OwO Control instead of switching to a removed tab', async () => {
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
      call: async (endpoint) => {
        if (endpoint === '/api/svc/maker/owo_maker_config_propose') {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  status: 'pending_approval',
                  approval_id: 'abcd1234',
                }),
              },
            ],
          };
        }
        return { content: [{ type: 'text', text: '{}' }] };
      },
    },
  });

  controller.state.section = 'config';
  await controller.proposeConfig('schema_version = 1\n', 'test');
  assert.equal(controller.state.section, 'config', 'must stay on config tab when approval is staged');
  assert.equal(toasts.length, 1);
  assert.equal(toasts[0].kind, 'ok');
  assert.match(toasts[0].msg, /OwO Control/);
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
  assert.equal(controller.state.section, 'runs');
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

test('Recent Runs formats timestamps, renders category tags in ALL view, and shows actionable empty state', () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('runs');
  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: { transport: () => 'owo-ui', applyTheme: (p) => p },
  });

  controller.state.section = 'runs';
  controller.state.runs = [];
  controller.render();
  assert.match(doc._main.collectText(), /owo maker/);
  assert.match(doc._main.collectText(), /owo_maker_\*/);

  controller.state.runs = [
    {
      wire_tool: 'owo_maker_mcad_build',
      category: 'mcad',
      status: 'ok',
      summary: 'enclosure.step built',
      timestamp_unix: 1733700000,
    },
    {
      wire_tool: 'owo_maker_dfm_check',
      category: 'dfm',
      status: 'ok',
      summary: 'out-of-range timestamp ignored',
      timestamp_unix: 1e16,
    },
  ];
  controller.render();
  const allText = doc._main.collectText();
  assert.doesNotMatch(allText, /@1733700000/);
  assert.doesNotMatch(allText, /Invalid Date/);
  assert.ok(
    doc._main.findAll((n) => n.className.includes('maker-category-tag') && n.textContent === 'MCAD').length === 1,
    'expected MCAD category tag in ALL view'
  );

  controller.state.runCategory = 'mcad';
  controller.render();
  assert.equal(
    doc._main.findAll((n) => n.className.includes('maker-category-tag')).length,
    0,
    'category tag should not repeat when filtered to a single category'
  );
});

test('maker.toml links Blender -> Metal GPU checkbox and places CTA in .owo-card-footer', () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('config');
  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: { transport: () => 'owo-ui', applyTheme: (p) => p },
  });

  controller.state.section = 'config';
  controller.render();

  const blenderInput = doc._main.findAll((n) => n.id === 'cfg-blender-enabled')[0];
  const metalInput = doc._main.findAll((n) => n.id === 'cfg-blender-metal')[0];
  assert.ok(blenderInput && metalInput, 'expected blender and metal checkboxes');
  assert.equal(metalInput.disabled, false);

  blenderInput.checked = false;
  blenderInput.dispatchEvent('change');
  assert.equal(metalInput.disabled, true);

  blenderInput.checked = true;
  blenderInput.dispatchEvent('change');
  assert.equal(metalInput.disabled, false);

  const footers = doc._main.findAll((n) => n.className.includes('owo-card-footer'));
  assert.equal(footers.length, 1, 'expected .owo-card-footer in config card');
  assert.match(footers[0].collectText(), /Apply maker\.toml Update/);
});

test('refresh and proposeConfig show busy states and guard against duplicate RPCs', async () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('config');
  let callCount = 0;
  let releaseCalls;
  const gate = new Promise((resolve) => {
    releaseCalls = resolve;
  });

  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: {
      transport: () => 'owo-ui',
      applyTheme: (p) => p,
      toast: () => {},
      call: async (endpoint) => {
        callCount += 1;
        await gate;
        if (endpoint === '/api/svc/maker/owo_maker_config_propose') {
          return { content: [{ type: 'text', text: JSON.stringify({ message: 'staged' }) }] };
        }
        return { content: [{ type: 'text', text: '{}' }] };
      },
    },
  });

  const r1 = controller.refresh();
  const r2 = controller.refresh();
  assert.equal(doc._refreshBtn.disabled, true);
  assert.equal(doc._refreshBtn.getAttribute('aria-busy'), 'true');
  assert.equal(doc._refreshBtn.textContent, 'Refreshing…');
  assert.equal(callCount, 4, 'second concurrent refresh must be ignored and approvals_list must not be polled');

  releaseCalls();
  await Promise.all([r1, r2]);
  assert.equal(doc._refreshBtn.disabled, false);
  assert.equal(doc._refreshBtn.getAttribute('aria-busy'), null);
  assert.equal(doc._refreshBtn.textContent, 'Refresh');

  let proposeCalls = 0;
  let releasePropose;
  const proposeGate = new Promise((resolve) => {
    releasePropose = resolve;
  });
  const submitBtn = new FakeElement('button', 'maker-config-submit');
  submitBtn.textContent = 'Apply maker.toml Update';
  const c2 = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: {
      transport: () => 'owo-ui',
      applyTheme: (p) => p,
      toast: () => {},
      call: async (endpoint) => {
        if (endpoint === '/api/svc/maker/owo_maker_config_propose') {
          proposeCalls += 1;
          await proposeGate;
          return { content: [{ type: 'text', text: JSON.stringify({ status: 'applied', message: 'applied' }) }] };
        }
        return { content: [{ type: 'text', text: '{}' }] };
      },
    },
  });

  const p1 = c2.proposeConfig('schema_version = 1\n', 'reason', submitBtn);
  const p2 = c2.proposeConfig('schema_version = 1\n', 'reason', submitBtn);
  assert.equal(submitBtn.disabled, true);
  assert.equal(submitBtn.getAttribute('aria-busy'), 'true');
  assert.equal(submitBtn.textContent, 'Applying…');
  assert.equal(proposeCalls, 1, 'second concurrent proposeConfig must be ignored');

  releasePropose();
  await Promise.all([p1, p2]);
  assert.equal(submitBtn.disabled, false);
  assert.equal(submitBtn.getAttribute('aria-busy'), null);
  assert.equal(submitBtn.textContent, 'Apply maker.toml Update');
});

test('maker.js renders policy badges dynamically from state.health.details', async () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('config');
  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: { transport: () => 'offline', applyTheme: (p) => p },
  });

  // 1. Default-open allow (allow_unapproved_writes = true)
  controller.state.health = { details: { policy_tier: 'allow', allow_unapproved_writes: true } };
  controller.state.section = 'config';
  controller.render();
  assert.match(doc._main.collectText(), /Allow \(Direct\)/);
  assert.match(doc._main.collectText(), /Apply maker\.toml Update/);

  // 2. Opt-in allow with allow_unapproved_writes = false -> Approval Gated
  controller.state.health = { details: { policy_tier: 'allow', allow_unapproved_writes: false } };
  controller.render();
  assert.match(doc._main.collectText(), /Approval Gated/);
  assert.match(doc._main.collectText(), /Propose maker\.toml Update/);
  assert.match(doc._main.collectText(), /OwO Control/);

  // 3. Opt-in prompt-user
  controller.state.health = { details: { policy_tier: 'prompt-user', allow_unapproved_writes: false } };
  controller.state.section = 'config';
  controller.render();
  assert.match(doc._main.collectText(), /Prompt User/);

  // 4. Opt-in read-only
  controller.state.health = { details: { policy_tier: 'read-only', allow_unapproved_writes: false } };
  controller.state.section = 'config';
  controller.render();
  assert.match(doc._main.collectText(), /Read-Only/);

  // 5. POLICY_OFF error from owo_maker_health renders Disabled (Off) instead of stale Allow
  const docOff = createFakeDocument('config');
  const offController = OwOMakerUI.createController({
    document: docOff,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: {
      transport: () => 'owo-ui',
      applyTheme: (p) => p,
      call: async (endpoint) => {
        if (endpoint === '/api/svc/maker/owo_maker_health') {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ error_code: 'POLICY_OFF', message: 'disabled' }) }],
          };
        }
        return { content: [{ type: 'text', text: '{}' }] };
      },
    },
  });
  offController.state.health = { details: { policy_tier: 'allow', allow_unapproved_writes: true } };
  await offController.refresh();
  offController.state.section = 'config';
  offController.render();
  assert.match(docOff._main.collectText(), /Disabled \(Off\)/);
});

test('offline error card wraps alert pill in .owo-row so it hugs content width', () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('runs');
  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: { transport: () => 'offline', applyTheme: (p) => p },
  });

  controller.state.lastError = 'daemon unreachable';
  controller.render();

  const alertRows = doc._main.findAll(
    (n) =>
      n.className.includes('owo-row') &&
      n.children.some((c) => c.className.includes('owo-pill--alert') && c.textContent === 'Service RPC Offline')
  );
  assert.equal(alertRows.length, 1, 'Service RPC Offline pill must be wrapped in .owo-row');
});

test('proposeConfig leaves live submit button re-enabled after refresh and sendToPrint recovers across mid-flight re-renders', async () => {
  const OwOMakerUI = loadMakerModule();
  const doc = createFakeDocument('config');
  const controller = OwOMakerUI.createController({
    document: doc,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: {
      transport: () => 'owo-ui',
      applyTheme: (p) => p,
      toast: () => {},
      call: async (endpoint) => {
        if (endpoint === '/api/svc/maker/owo_maker_config_propose') {
          return { content: [{ type: 'text', text: JSON.stringify({ status: 'applied', message: 'applied' }) }] };
        }
        return { content: [{ type: 'text', text: '{}' }] };
      },
    },
  });

  controller.state.section = 'config';
  controller.render();
  const initialBtn = doc._main.findAll((n) => n.id === 'maker-config-submit')[0];
  await controller.proposeConfig('schema_version = 1\n', 'test', initialBtn);
  const liveBtn = doc._main.findAll((n) => n.id === 'maker-config-submit')[0];
  assert.equal(liveBtn.disabled, false, 'live submit button must be re-enabled after proposeConfig refresh');
  assert.equal(liveBtn.getAttribute('aria-busy'), null);

  // Mid-flight re-render during sendToPrint must update the newly rendered live button on settle.
  let releasePrint;
  const printGate = new Promise((resolve) => {
    releasePrint = resolve;
  });
  const docRuns = createFakeDocument('runs');
  const runsCtrl = OwOMakerUI.createController({
    document: docRuns,
    window: { location: { protocol: 'owo-ui:', hash: '', pathname: '/maker' } },
    OwOUI: {
      transport: () => 'owo-ui',
      applyTheme: (p) => p,
      toast: () => {},
      call: async (endpoint) => {
        if (endpoint === '/api/svc/print/owo_print_list_printers') {
          await printGate;
          return { content: [{ type: 'text', text: JSON.stringify({ printers: [{ id: 'h2c', default: true }] }) }] };
        }
        return { content: [{ type: 'text', text: JSON.stringify({ plan: { output_path: 'box.gcode.3mf' } }) }] };
      },
    },
  });
  runsCtrl.state.section = 'runs';
  runsCtrl.state.runs = [
    { wire_tool: 'owo_maker_mcad_build', category: 'mcad', status: 'ok', summary: 'built', artifact_path: 'build/box.step' },
  ];
  runsCtrl.render();
  const firstPrintBtn = docRuns._main.findAll((n) => n.className.includes('maker-print-btn'))[0];
  const inflight = runsCtrl.sendToPrint('build/box.step', firstPrintBtn);
  // Force a mid-flight re-render (e.g., category toggle or refresh) that detaches firstPrintBtn.
  runsCtrl.render();
  const midFlightBtn = docRuns._main.findAll((n) => n.className.includes('maker-print-btn'))[0];
  assert.equal(midFlightBtn.disabled, true);
  assert.equal(midFlightBtn.textContent, 'Sending…');

  releasePrint();
  await inflight;
  const finalBtn = docRuns._main.findAll((n) => n.className.includes('maker-print-btn'))[0];
  assert.equal(finalBtn.disabled, false, 'live print button must recover after mid-flight re-render');
  assert.equal(finalBtn.textContent, 'Sent to Print');

  // Edge cases: non-terminal status, wrapper punctuation, dot-prefixed stems.
  assert.equal(OwOMakerUI.extractPrintableArtifact({ status: 'running', artifact_path: 'a.step' }), null);
  assert.equal(OwOMakerUI.extractPrintableArtifact({ status: 'ok', artifact_path: '.step' }), null);
  assert.equal(OwOMakerUI.extractPrintableArtifact({ status: 'ok', summary: 'built (enclosure.step) ok' }), 'enclosure.step');
  assert.equal(OwOMakerUI.derivePlateOutputName('..step'), 'plate.gcode.3mf');
  assert.equal(OwOMakerUI.derivePlateOutputName('.gcode.3mf'), 'plate.gcode.3mf');
});
