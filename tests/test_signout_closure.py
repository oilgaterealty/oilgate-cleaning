"""Regression tests for immediate management sign-out closure in management/app.js."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP_JS = ROOT / 'management' / 'app.js'

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');

const code = fs.readFileSync(process.argv[1], 'utf8');
const scenario = process.argv[2];

function makeElement(id, tag = 'div', attrs = {}) {
  const listeners = new Map();
  const el = {
    id,
    tagName: tag.toUpperCase(),
    hidden: false,
    disabled: false,
    textContent: '',
    innerHTML: '',
    dataset: { ...(attrs.dataset || {}) },
    classList: {
      _set: new Set(),
      toggle(cls, force) {
        if (force === undefined) {
          if (this._set.has(cls)) this._set.delete(cls);
          else this._set.add(cls);
        } else if (force) this._set.add(cls);
        else this._set.delete(cls);
      }
    },
    setAttribute() {},
    replaceChildren() { this.innerHTML = ''; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    async dispatch(type, event = {}) {
      for (const fn of listeners.get(type) || []) {
        await fn(event);
      }
    },
    dispatchSync(type, event = {}) {
      for (const fn of listeners.get(type) || []) {
        fn(event);
      }
    }
  };
  return el;
}

function createTab(name, fetchImpl, bus) {
  const sidebar = makeElement('', 'aside');
  const shell = makeElement('', 'div');
  const view = makeElement('view', 'div');
  const notice = makeElement('notice', 'p');
  const identityStatus = makeElement('identity-status', 'span');
  const breadcrumb = makeElement('breadcrumb', 'strong');
  const logout = makeElement('logout', 'button');
  const pageButtons = ['overview', 'jobs', 'cleaners', 'inquiries', 'pepper'].map(p =>
    makeElement('', 'button', { dataset: { page: p } })
  );

  const selectors = {
    '.sidebar': sidebar,
    '.shell': shell,
    '#view': view,
    '#notice': notice,
    '#identity-status': identityStatus,
    '#breadcrumb': breadcrumb,
    '#logout': logout
  };

  const windowListeners = new Map();
  const replaces = [];
  const storageMap = new Map();
  const sessionStorageMap = new Map([['stale', '1']]);

  const localStorageObj = {
    setItem(k, v) {
      const prev = storageMap.has(k) ? storageMap.get(k) : null;
      storageMap.set(k, String(v));
      bus.emitStorage(name, { key: k, oldValue: prev, newValue: String(v) });
    },
    getItem(k) { return storageMap.has(k) ? storageMap.get(k) : null; },
    removeItem(k) { storageMap.delete(k); },
    clear() { storageMap.clear(); }
  };
  const sessionStorageObj = {
    setItem(k, v) { sessionStorageMap.set(k, String(v)); },
    getItem(k) { return sessionStorageMap.has(k) ? sessionStorageMap.get(k) : null; },
    removeItem(k) { sessionStorageMap.delete(k); },
    clear() { sessionStorageMap.clear(); }
  };

  class MockBroadcastChannel {
    constructor(channelName) {
      this.name = channelName;
      this._listeners = [];
      bus.channels.push({ tab: name, channel: this });
    }
    addEventListener(type, fn) {
      if (type === 'message') this._listeners.push(fn);
    }
    postMessage(data) {
      bus.emitBroadcast(name, this.name, data);
    }
    close() {}
  }

  const scheduledTimers = [];
  let nextTimerId = 1;
  function mockSetTimeout(fn, ms) {
    const id = nextTimerId++;
    const entry = { id, fn, ms, cleared: false };
    scheduledTimers.push(entry);
    return id;
  }
  function mockClearTimeout(id) {
    const entry = scheduledTimers.find(t => t.id === id);
    if (entry) entry.cleared = true;
  }

  const sandbox = {
    console,
    Date,
    Math,
    JSON,
    Object,
    Array,
    String,
    Number,
    Boolean,
    Error,
    Promise,
    AbortController,
    crypto: { randomUUID: () => '00000000-0000-4000-8000-000000000001' },
    BroadcastChannel: MockBroadcastChannel,
    localStorage: localStorageObj,
    sessionStorage: sessionStorageObj,
    location: {
      replace(url) { replaces.push(url); }
    },
    setTimeout: mockSetTimeout,
    clearTimeout: mockClearTimeout,
    fetch: fetchImpl,
    document: {
      querySelector(sel) { return selectors[sel] || null; },
      querySelectorAll(sel) {
        if (sel === '[data-page],#logout') return [...pageButtons, logout];
        if (sel === '[data-page]') return pageButtons;
        if (sel === '[data-page="cleaners"],[data-page="inquiries"]') return pageButtons.filter(b => b.dataset.page === 'cleaners' || b.dataset.page === 'inquiries');
        return [];
      }
    },
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    }
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;

  const ctx = vm.createContext(sandbox);
  vm.runInContext(code, ctx, { filename: 'management/app.js' });

  return {
    name,
    ctx,
    sidebar,
    shell,
    view,
    notice,
    logout,
    replaces,
    storageMap,
    sessionStorageMap,
    scheduledTimers,
    emitWindow(type, event) {
      for (const fn of windowListeners.get(type) || []) fn(event);
    },
    readState() {
      return vm.runInContext('({ unlocked, role, csrf, accessGeneration, jobsCount: jobs.length })', ctx);
    }
  };
}

function makeBus() {
  const tabs = [];
  const channels = [];
  return {
    tabs,
    channels,
    emitBroadcast(senderTab, channelName, data) {
      for (const entry of channels) {
        if (entry.tab !== senderTab && entry.channel.name === channelName) {
          for (const fn of entry.channel._listeners) fn({ data });
        }
      }
    },
    emitStorage(senderTab, event) {
      for (const tab of tabs) {
        if (tab.name !== senderTab) {
          tab.emitWindow('storage', event);
        }
      }
    }
  };
}

async function flushMicrotasks(n = 5) {
  for (let i = 0; i < n; i++) await new Promise(r => setImmediate(r));
}

function okJson(obj) {
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(obj) });
}

(async () => {
  if (scenario === 'logout_immediate_before_delete_resolves') {
    const bus = makeBus();
    let resolveDelete;
    const deleteCalls = [];
    const tab = createTab('tab1', (path, opts = {}) => {
      if (path === '/api/session' && (!opts.method || opts.method === 'GET')) {
        return okJson({ role: 'manager', csrf: 'csrf-secret-123', mode: 'local', expires_in: 600 });
      }
      if (path === '/api/manage/jobs') return okJson({ items: [{ id: '1', space: 'Private Villa', type: 'House', date: '2026-12-31', status: 'Planned', version: 1 }] });
      if (path === '/api/manage/cleaners') return okJson({ items: [] });
      if (path === '/api/manage/inquiries') return okJson({ items: [] });
      if (path === '/api/session' && opts.method === 'DELETE') {
        deleteCalls.push({ path, opts });
        return new Promise(res => { resolveDelete = () => res(okJson({ signed_out: true })); });
      }
      throw new Error('Unexpected fetch: ' + path);
    }, bus);
    bus.tabs.push(tab);
    await flushMicrotasks();

    const before = tab.readState();
    const hadContentBefore = tab.view.innerHTML.includes('Private Villa');

    // Trigger logout WITHOUT resolving DELETE /api/session yet
    const clickPromise = tab.logout.dispatch('click');
    await flushMicrotasks(3);

    const during = tab.readState();
    const snapshotDuring = {
      sidebarHidden: tab.sidebar.hidden,
      shellHidden: tab.shell.hidden,
      viewEmpty: tab.view.innerHTML === '',
      unlocked: during.unlocked,
      csrfCleared: during.csrf === '',
      generationIncremented: during.accessGeneration > before.accessGeneration,
      deleteStarted: deleteCalls.length === 1,
      deleteCsrfHeader: deleteCalls[0]?.opts?.headers?.['X-CSRF-Token'] || null,
      hasAbortSignal: Boolean(deleteCalls[0]?.opts?.signal),
      sessionStorageCleared: tab.sessionStorageMap.size === 0
    };

    if (resolveDelete) resolveDelete();
    await clickPromise;
    await flushMicrotasks();

    console.log(JSON.stringify({
      hadContentBefore,
      snapshotDuring,
      replaces: tab.replaces
    }));
    return;
  }

  if (scenario === 'delayed_bootstrap_aborted_after_signout') {
    const bus = makeBus();
    let resolveSession;
    const tab = createTab('tab1', (path) => {
      if (path === '/api/session') {
        return new Promise(res => {
          resolveSession = () => res(okJson({ role: 'manager', csrf: 'csrf-late', mode: 'local', expires_in: 600 }));
        });
      }
      return okJson({ items: [{ id: '1', space: 'Leaked Record', type: 'House', date: '2026-12-31', status: 'Planned', version: 1 }] });
    }, bus);
    bus.tabs.push(tab);
    await flushMicrotasks(2);

    // Simulate cross-tab sign-out while bootstrap /api/session is still pending
    bus.emitBroadcast('tab2', 'oilgate-cleaning-signout', { type: 'signout', ts: '1' });
    await flushMicrotasks(2);

    // Now resolve the delayed /api/session response
    resolveSession();
    await flushMicrotasks(20);

    console.log(JSON.stringify({
      state: tab.readState(),
      sidebarHidden: tab.sidebar.hidden,
      shellHidden: tab.shell.hidden,
      viewHtml: tab.view.innerHTML,
      replaces: tab.replaces
    }));
    return;
  }

  if (scenario === 'cross_tab_broadcast_and_storage') {
    const bus = makeBus();
    const makeFetch = () => (path, opts = {}) => {
      if (path === '/api/session' && opts.method === 'DELETE') return okJson({ signed_out: true });
      if (path === '/api/session') return okJson({ role: 'manager', csrf: 'csrf-abc', mode: 'local', expires_in: 600 });
      if (path === '/api/manage/jobs') return okJson({ items: [{ id: '1', space: 'Shared Tab Job', type: 'House', date: '2026-12-31', status: 'Planned', version: 1 }] });
      return okJson({ items: [] });
    };
    const tab1 = createTab('tab1', makeFetch(), bus);
    const tab2 = createTab('tab2', makeFetch(), bus);
    // tab3 has no BroadcastChannel delivery (only storage event)
    const tab3 = createTab('tab3', makeFetch(), bus);
    bus.tabs.push(tab1, tab2, tab3);
    // Remove tab3 from BroadcastChannel bus so it must rely solely on storage event
    for (let i = bus.channels.length - 1; i >= 0; i--) {
      if (bus.channels[i].tab === 'tab3') bus.channels.splice(i, 1);
    }
    await flushMicrotasks();

    await tab1.logout.dispatch('click');
    await flushMicrotasks();

    console.log(JSON.stringify({
      tab2: {
        sidebarHidden: tab2.sidebar.hidden,
        shellHidden: tab2.shell.hidden,
        viewEmpty: tab2.view.innerHTML === '',
        unlocked: tab2.readState().unlocked,
        replaces: tab2.replaces
      },
      tab3: {
        sidebarHidden: tab3.sidebar.hidden,
        shellHidden: tab3.shell.hidden,
        viewEmpty: tab3.view.innerHTML === '',
        unlocked: tab3.readState().unlocked,
        replaces: tab3.replaces
      }
    }));
    return;
  }

  if (scenario === 'pageshow_bfcache_restore') {
    const bus = makeBus();
    const tab = createTab('tab1', (path) => {
      if (path === '/api/session') return okJson({ role: 'manager', csrf: 'csrf-bf', mode: 'local', expires_in: 600 });
      if (path === '/api/manage/jobs') return okJson({ items: [{ id: '1', space: 'Cached Job', type: 'House', date: '2026-12-31', status: 'Planned', version: 1 }] });
      return okJson({ items: [] });
    }, bus);
    bus.tabs.push(tab);
    await flushMicrotasks();

    // Non-persisted pageshow on normal load should NOT close
    tab.emitWindow('pageshow', { persisted: false });
    const afterNormalPageshow = {
      sidebarHidden: tab.sidebar.hidden,
      shellHidden: tab.shell.hidden,
      unlocked: tab.readState().unlocked,
      replaces: [...tab.replaces]
    };

    // Persisted pageshow (bfcache Back navigation) MUST close and redirect
    tab.emitWindow('pageshow', { persisted: true });
    const afterPersistedPageshow = {
      sidebarHidden: tab.sidebar.hidden,
      shellHidden: tab.shell.hidden,
      viewEmpty: tab.view.innerHTML === '',
      unlocked: tab.readState().unlocked,
      replaces: [...tab.replaces]
    };

    console.log(JSON.stringify({ afterNormalPageshow, afterPersistedPageshow }));
    return;
  }

  if (scenario === 'stalled_delete_aborted_and_redirects') {
    const bus = makeBus();
    let aborted = false;
    const tab = createTab('tab1', (path, opts = {}) => {
      if (path === '/api/session' && opts.method === 'DELETE') {
        return new Promise((_, reject) => {
          if (opts.signal) {
            opts.signal.addEventListener('abort', () => {
              aborted = true;
              reject(new Error('AbortError'));
            });
          }
        });
      }
      if (path === '/api/session') return okJson({ role: 'manager', csrf: 'csrf-hang', mode: 'local', expires_in: 600 });
      return okJson({ items: [] });
    }, bus);
    bus.tabs.push(tab);
    await flushMicrotasks();

    const clickPromise = tab.logout.dispatch('click');
    await flushMicrotasks(3);

    // Fire the bounded AbortController timeout (expected <= 10000ms, e.g. 4000ms)
    const abortTimer = tab.scheduledTimers.find(t => !t.cleared && t.ms > 0 && t.ms <= 10000);
    if (abortTimer) {
      abortTimer.fn();
      await clickPromise;
      await flushMicrotasks();
    }

    console.log(JSON.stringify({
      hasBoundedTimer: Boolean(abortTimer),
      timerMs: abortTimer ? abortTimer.ms : null,
      aborted,
      sidebarHidden: tab.sidebar.hidden,
      shellHidden: tab.shell.hidden,
      replaces: tab.replaces
    }));
    return;
  }
})();
"""


@unittest.skipUnless(shutil.which('node'), 'Node.js runtime required for frontend closure tests')
class SignOutClosureTests(unittest.TestCase):
    def run_scenario(self, scenario):
        proc = subprocess.run(
            ['node', '-e', HARNESS, str(APP_JS), scenario],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f'Node harness failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}')
        return json.loads(proc.stdout.strip())

    def test_logout_hides_shell_and_locks_before_delete_resolves(self):
        result = self.run_scenario('logout_immediate_before_delete_resolves')
        self.assertTrue(result['hadContentBefore'])
        during = result['snapshotDuring']
        self.assertTrue(during['sidebarHidden'])
        self.assertTrue(during['shellHidden'])
        self.assertTrue(during['viewEmpty'])
        self.assertFalse(during['unlocked'])
        self.assertTrue(during['csrfCleared'])
        self.assertTrue(during['generationIncremented'])
        self.assertTrue(during['deleteStarted'])
        self.assertEqual(during['deleteCsrfHeader'], 'csrf-secret-123')
        self.assertTrue(during['hasAbortSignal'])
        self.assertTrue(during['sessionStorageCleared'])
        self.assertEqual(result['replaces'], ['/staff'])

    def test_delayed_bootstrap_cannot_unlock_after_signout(self):
        result = self.run_scenario('delayed_bootstrap_aborted_after_signout')
        self.assertFalse(result['state']['unlocked'])
        self.assertTrue(result['sidebarHidden'])
        self.assertTrue(result['shellHidden'])
        self.assertEqual(result['viewHtml'], '')
        self.assertEqual(result['replaces'], ['/staff'])

    def test_cross_tab_signout_via_broadcast_and_storage_tombstone(self):
        result = self.run_scenario('cross_tab_broadcast_and_storage')
        for key in ('tab2', 'tab3'):
            tab = result[key]
            self.assertTrue(tab['sidebarHidden'], key)
            self.assertTrue(tab['shellHidden'], key)
            self.assertTrue(tab['viewEmpty'], key)
            self.assertFalse(tab['unlocked'], key)
            self.assertEqual(tab['replaces'], ['/staff'], key)

    def test_pageshow_persisted_hides_shell_and_redirects(self):
        result = self.run_scenario('pageshow_bfcache_restore')
        normal = result['afterNormalPageshow']
        self.assertFalse(normal['sidebarHidden'])
        self.assertFalse(normal['shellHidden'])
        self.assertTrue(normal['unlocked'])
        self.assertEqual(normal['replaces'], [])

        persisted = result['afterPersistedPageshow']
        self.assertTrue(persisted['sidebarHidden'])
        self.assertTrue(persisted['shellHidden'])
        self.assertTrue(persisted['viewEmpty'])
        self.assertFalse(persisted['unlocked'])
        self.assertEqual(persisted['replaces'], ['/staff'])

    def test_stalled_delete_aborted_and_still_redirects(self):
        result = self.run_scenario('stalled_delete_aborted_and_redirects')
        self.assertTrue(result['hasBoundedTimer'])
        self.assertEqual(result['timerMs'], 4000)
        self.assertTrue(result['aborted'])
        self.assertTrue(result['sidebarHidden'])
        self.assertTrue(result['shellHidden'])
        self.assertEqual(result['replaces'], ['/staff'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
