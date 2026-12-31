// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Gabriel Moreno and contributors
// `window.api`: the page's bridge to the backend (src-tauri). Every call goes through one
// command, `ipc`, with the channel name; backend events arrive as one event, `termcraft`.
// Loaded as a classic script before the app module, so `window.api` exists when it starts.
'use strict';
(() => {
  const { invoke } = window.__TAURI__.core;
  const { listen } = window.__TAURI__.event;

  const clean = (args) => args.map((a) => (a === undefined ? null : a));
  const call = (channel) => (...args) => invoke('ipc', { channel, args: clean(args) })
    .catch((e) => { throw new Error(typeof e === 'string' ? e : e?.message || String(e)); });
  const fire = (channel) => (...args) => { invoke('ipc', { channel, args: clean(args) }).catch(() => {}); };
  // Calls are handled concurrently; keystrokes carry a per-tab sequence number so the backend
  // writes them in the order they were typed.
  const writeSeq = new Map();
  const write = (tabId, data) => {
    const n = (writeSeq.get(tabId) || 0) + 1;
    writeSeq.set(tabId, n);
    invoke('ipc', { channel: 'conn:write', args: [tabId, data, n] }).catch(() => {});
  };

  // Only the newest size matters, and sizes must not overtake each other.
  const sizes = new Map();
  const resize = async (tabId, cols, rows) => {
    const busy = sizes.has(tabId);
    sizes.set(tabId, [cols, rows]);
    if (busy) return;
    for (let s; (s = sizes.get(tabId));) {
      sizes.set(tabId, null);
      await invoke('ipc', { channel: 'conn:resize', args: [tabId, ...s] }).catch(() => {});
    }
    sizes.delete(tabId);
  };

  const listeners = new Map();
  listen('termcraft', (e) => {
    const { channel, args } = e.payload || {};
    for (const cb of [...(listeners.get(channel) || [])]) {
      try { cb(...(args || [])); } catch (err) { console.error(err); }
    }
  });
  const on = (channel) => (cb) => {
    if (!listeners.has(channel)) listeners.set(channel, new Set());
    listeners.get(channel).add(cb);
    return () => listeners.get(channel)?.delete(cb);
  };

  // Files dropped from the system: the window reports their paths; the page gets a normal
  // dragover/drop on the element under the pointer, with File-like items that carry the path.
  const PATH = Symbol('path');
  const fileItems = (paths) => paths.map((p) => ({ name: String(p).split(/[\\/]/).pop(), [PATH]: String(p) }));
  const transfer = (data, files = []) => ({
    files, items: files, types: files.length ? ['Files'] : [...data.keys()], getData: (t) => data.get(t) || '', setData: (t, v) => { data.set(t, String(v)); }, dropEffect: 'copy', effectAllowed: 'all',
  });
  /** Send a drag event; true when a handler accepted it (preventDefault). */
  const dragEvent = (type, target, x, y, dataTransfer) => {
    const ev = new Event(type, { bubbles: true, cancelable: true });
    Object.assign(ev, { clientX: x, clientY: y });
    Object.defineProperty(ev, 'dataTransfer', { value: dataTransfer });
    return !target.dispatchEvent(ev);
  };
  const under = (x, y) => document.elementFromPoint(x, y) || document.body;

  // Drags inside the page (tabs, sessions, buttons, SFTP files). The window takes over the
  // system's own drag and drop to learn the paths of dropped files, and then the page's drops never
  // arrive (or, on Windows, no drag starts at all). So these follow the pointer instead and send
  // the page the same events, the same way on every system.
  let drag = null;
  const source = (e) => e.target?.closest?.('[draggable="true"]');
  window.addEventListener('dragstart', (e) => {
    if (e.isTrusted && source(e)) { e.preventDefault(); e.stopImmediatePropagation(); }
  }, true);
  const moveTo = (x, y) => {
    const target = under(x, y);
    if (drag.over && drag.over !== target) dragEvent('dragleave', drag.over, x, y, drag.transfer);
    drag.over = target;
    drag.accepted = dragEvent('dragover', target, x, y, drag.transfer);
    document.body.style.cursor = drag.accepted ? 'grabbing' : 'no-drop';
  };
  const endDrag = (x, y, drop) => {
    const d = drag;
    drag = null;
    if (!d?.transfer) return;
    document.body.style.cursor = '';
    document.body.style.userSelect = document.body.style.webkitUserSelect = '';
    if (d.over) dragEvent('dragleave', d.over, x, y, d.transfer);
    if (drop && d.accepted) dragEvent('drop', d.over, x, y, d.transfer);
    dragEvent('dragend', d.source, x, y, d.transfer);
    // Letting go is not a click.
    const noClick = (e) => { e.preventDefault(); e.stopImmediatePropagation(); };
    window.addEventListener('click', noClick, { capture: true, once: true });
    setTimeout(() => window.removeEventListener('click', noClick, true), 0);
  };
  window.addEventListener('pointerdown', (e) => {
    const el = e.button === 0 && e.pointerType !== 'touch' && source(e);
    drag = el ? { source: el, x: e.clientX, y: e.clientY, id: e.pointerId } : null;
  }, true);
  window.addEventListener('pointermove', (e) => {
    if (!drag || e.pointerId !== drag.id) return;
    if (!(e.buttons & 1)) return endDrag(e.clientX, e.clientY, false); // let go outside the window
    if (!drag.transfer) {
      if (Math.hypot(e.clientX - drag.x, e.clientY - drag.y) < 6) return;
      drag.transfer = transfer(new Map());
      document.body.style.userSelect = document.body.style.webkitUserSelect = 'none';
      try { document.documentElement.setPointerCapture(e.pointerId); } catch { /* fine without */ }
      dragEvent('dragstart', drag.source, drag.x, drag.y, drag.transfer);
    }
    moveTo(e.clientX, e.clientY);
  }, true);
  window.addEventListener('pointerup', (e) => { if (drag && e.pointerId === drag.id) endDrag(e.clientX, e.clientY, true); }, true);
  window.addEventListener('pointercancel', () => endDrag(0, 0, false), true);
  window.addEventListener('blur', () => endDrag(0, 0, false));
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && drag?.transfer) { e.preventDefault(); e.stopImmediatePropagation(); endDrag(0, 0, false); }
  }, true);

  // Files from the system.
  let lastTarget = null;
  const fileDrag = (type, p, paths = []) => {
    // Windows reports physical pixels; macOS and Linux report the page's own.
    const ratio = /Windows/.test(navigator.userAgent) ? window.devicePixelRatio || 1 : 1;
    const x = (p?.x || 0) / ratio;
    const y = (p?.y || 0) / ratio;
    const target = under(x, y);
    if (lastTarget && lastTarget !== target) dragEvent('dragleave', lastTarget, x, y, transfer(new Map()));
    dragEvent(type, target, x, y, transfer(new Map(), fileItems(paths)));
    lastTarget = target;
  };
  const leave = () => { if (lastTarget) dragEvent('dragleave', lastTarget, 0, 0, transfer(new Map())); lastTarget = null; };
  let filesOver = false; // dragged text or links are not for us
  listen('tauri://drag-enter', (e) => { filesOver = !!e.payload?.paths?.length; if (filesOver) fileDrag('dragover', e.payload.position, e.payload.paths); });
  listen('tauri://drag-over', (e) => { if (filesOver) fileDrag('dragover', e.payload?.position); });
  listen('tauri://drag-leave', () => { leave(); filesOver = false; });
  listen('tauri://drag-drop', (e) => { if (e.payload?.paths?.length) fileDrag('drop', e.payload.position, e.payload.paths); leave(); filesOver = false; });

  window.api = {
    store: {
      tree: call('store:tree'),
      saveSession: call('store:saveSession'),
      deleteSession: call('store:deleteSession'),
      saveFolder: call('store:saveFolder'),
      deleteFolder: call('store:deleteFolder'),
      move: call('store:move'),
      settings: call('store:settings'),
      saveSettings: call('store:saveSettings'),
      knownHosts: call('store:knownHosts'),
      deleteKnownHost: call('store:deleteKnownHost'),
      exportSessions: call('store:export'),
      importSessions: call('store:import'),
      importSshConfig: call('store:importSshConfig'),
      saveCredentials: call('store:saveCredentials'),
      saveCredential: call('cred:save'),
      deleteCredential: call('cred:delete'),
      parseHosts: call('hosts:parse'),
      importHosts: call('hosts:import'),
    },
    batch: { start: call('batch:start'), cancel: call('batch:cancel'), onUpdate: on('batch:update'), onDone: on('batch:done') },
    tftp: { status: call('tftp:status'), start: call('tftp:start'), stop: call('tftp:stop'), onTransfer: on('tftp:transfer'), onLog: on('tftp:log') },
    xfer: { send: call('xfer:send'), receive: call('xfer:receive'), cancel: call('xfer:cancel'), onProgress: on('xfer:progress') },
    keys: { list: call('keys:list'), generate: call('keys:generate'), install: call('keys:install') },
    conn: {
      open: call('conn:open'),
      write,
      resize,
      ack: fire('conn:ack'),
      close: call('conn:close'),
      sendBreak: call('conn:break'),
      log: call('conn:log'),
      onData: on('conn:data'),
      onState: on('conn:state'),
      onStatus: on('conn:status'),
      onLog: on('conn:log'),
      onSessionSaved: on('session:saved'),
    },
    serial: { list: call('serial:list') },
    rns: { tools: call('rns:tools') },
    sftp: {
      open: call('sftp:open'),
      close: call('sftp:close'),
      listRemote: call('sftp:listRemote'),
      listLocal: call('sftp:listLocal'),
      remoteOp: call('sftp:remoteOp'),
      localOp: call('sftp:localOp'),
      download: call('sftp:download'),
      upload: call('sftp:upload'),
      onProgress: on('sftp:progress'),
      onClosed: on('sftp:closed'),
    },
    remote: {
      vncOpen: call('remote:vncOpen'),
      vncClose: call('remote:vncClose'),
      rdpLaunch: call('remote:rdpLaunch'),
      rdpClose: call('remote:rdpClose'),
      onStatus: on('remote:status'),
    },
    scp: {
      open: call('scp:open'),
      close: call('scp:close'),
      upload: call('scp:upload'),
      download: call('scp:download'),
      cancel: call('scp:cancel'),
      onProgress: on('scp:progress'),
      onClosed: on('scp:closed'),
      onLog: on('scp:log'),
    },
    script: { run: call('script:run'), cancel: call('script:cancel'), examplesDir: call('app:examplesDir') },
    dialog: { openFile: call('dialog:openFile'), openDir: call('dialog:openDir'), openPaths: call('dialog:openPaths') },
    file: { readText: call('file:readText'), saveText: call('file:saveText'), saveOutput: call('file:saveOutput'), pathFor: (file) => (file && file[PATH]) || '' },
    clipboard: { read: call('clipboard:read'), write: call('clipboard:write') },
    app: {
      info: call('app:info'),
      openPath: call('shell:openPath'),
      openExternal: call('shell:openExternal'),
      run: call('shell:run'),
      about: call('app:about'),
      licenseText: call('app:licenseText'),
      keychainStatus: call('app:keychainStatus'),
      setMenuState: call('menu:state'),
      setChrome: call('app:chrome'),
    },
    onMenu: on('menu:action'),
    /** Handle requests from the backend (prompts, script queries). Handler may return a promise. */
    onRequest: (handler) => {
      on('main:request')(async ({ id, type, payload }) => {
        let result = null;
        try { result = await handler(type, payload); } catch (err) { console.error(err); }
        invoke('ipc', { channel: 'main:response', args: [id, result === undefined ? null : result] }).catch(() => {});
      });
    },
  };
  Object.freeze(window.api);
})();
