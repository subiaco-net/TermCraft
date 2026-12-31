// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Gabriel Moreno and contributors
// SFTP tabs end-to-end (the real sftp-server), behind a two-step login on a server that only knows
// older key exchange and MAC algorithms. Also: dragging inside the window, and closing tabs.
// Run: npm run test:e2e -- sftp
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { Server } = require('ssh2');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const SFTP_SERVER = ['/usr/libexec/sftp-server', '/usr/lib/openssh/sftp-server', '/usr/lib/ssh/sftp-server', '/usr/libexec/openssh/sftp-server'].find((p) => fs.existsSync(p));

function startServer(root, stats) {
  const algorithms = { kex: ['ecdh-sha2-nistp256'], hmac: ['hmac-sha1'], cipher: ['aes128-ctr'] };
  const server = new Server({ hostKeys: [require('../keygen').testHostKey()], algorithms }, (client) => {
    client.on('authentication', (ctx) => {
      if (ctx.method !== 'keyboard-interactive') return ctx.reject(['keyboard-interactive']);
      ctx.prompt([{ prompt: 'Password: ', echo: false }], (pw) => {
        ctx.prompt([{ prompt: 'Verification code: ', echo: false }], (code) => {
          stats.logins.push([pw[0], code[0]].join('/'));
          if (pw[0] === 'secret' && code[0] === '123456') ctx.accept(); else ctx.reject(['keyboard-interactive']);
        });
      });
    });
    client.on('ready', () => client.on('session', (accept) => accept().on('subsystem', (acc) => {
      const ch = acc();
      const proc = spawn(SFTP_SERVER, [], { cwd: root });
      stats.kill = () => client.end();
      proc.stdin.on('error', () => {}); // the program may end first, e.g. when a transfer is cancelled
      ch.pipe(proc.stdin);
      proc.stdout.pipe(ch);
      ch.on('close', () => proc.kill());
    })));
    client.on('error', () => {});
  });
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r(server)));
}

module.exports = async function smoke(win, { store, control }) {
  if (!SFTP_SERVER) { console.log('[smoke] PASS skipped (no sftp-server on this system)'); return; }
  const js = (code) => win.webContents.executeJavaScript(code);
  const check = (label, ok) => console.log(`[smoke] ${ok ? 'PASS' : 'FAIL'} ${label}`);
  const waitFor = async (expr, ms = 10000) => { for (let i = 0; i < ms / 100; i++) { if (await js(`!!(${expr})`)) return true; await sleep(100); } return false; };
  const T = 'window.termcraft.active';
  const press = () => js(`void document.querySelector('.modal-footer .primary, .modal-footer .danger').click()`);

  const real = (p) => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));
  const remote = real('tc-sftp-remote-');
  const local = real('tc-sftp-local-');
  fs.mkdirSync(path.join(remote, 'docs'));
  fs.writeFileSync(path.join(remote, 'docs', 'a.txt'), 'remote a');
  fs.symlinkSync('nowhere', path.join(remote, 'docs', 'b-broken'));
  fs.writeFileSync(path.join(remote, 'docs', 'c.txt'), 'remote c');
  fs.writeFileSync(path.join(remote, 'same.txt'), 'top');
  fs.writeFileSync(path.join(remote, 'docs', 'same.txt'), 'in docs');
  const big = Buffer.alloc(20 * 1024 * 1024, 7);
  fs.writeFileSync(path.join(remote, 'big.bin'), big);
  fs.writeFileSync(path.join(local, 'up é 日本.txt'), 'local file');
  fs.writeFileSync(path.join(local, 'dropped.txt'), 'from Finder');

  const stats = { logins: [] };
  const server = await startServer(remote, stats);
  const sess = await store.saveSession({ name: 'Files', protocol: 'ssh2', host: '127.0.0.1', port: server.address().port, username: 'me', auth: { methods: ['keyboard-interactive'], useAgent: false, password: 'secret' } });
  win.setSize(1280, 800);
  await sleep(500);
  await js(`window.termcraft.reloadTree().then(() => null)`);
  await js(`(window.__errors = [], addEventListener('error', (e) => __errors.push(e.message)), addEventListener('unhandledrejection', (e) => __errors.push(String(e.reason))), null)`);

  // ---- login ----
  await js(`void window.termcraft.openSftp(window.termcraft.tree.sessions.find((s) => s.id === '${sess.id}'))`);
  await waitFor(`/Host Key/.test(document.querySelector('.modal-header span')?.textContent)`);
  await press();
  check('the saved password is used, then the code is asked for', await waitFor(`/Verification code/.test(document.querySelector('.modal')?.innerText)`));
  check('a one-time code can not be saved', !(await js(`!!document.querySelector('.modal .save-login')`)));
  await js(`(() => { document.querySelector('.modal input').value = '123456'; document.querySelector('.modal-footer .primary').click(); return null; })()`);
  check('SFTP tab connects', await waitFor(`${T}.state === 'connected'`));
  check(`one login: ${stats.logins}`, stats.logins.join() === 'secret/123456');
  check('remote files are listed', await waitFor(`${T}.remote.entries.some((e) => e.name === 'big.bin')`));

  // ---- transfers ----
  await js(`${T}.local.load(${JSON.stringify(local)}).then(() => null)`);
  const exists = async (f, want, ms = 10000) => { for (let i = 0; i < ms / 100; i++) { try { if (fs.readFileSync(f).equals(Buffer.from(want))) return true; } catch { /* not there yet */ } await sleep(100); } return false; };
  await js(`void ${T}.transfer('remote', ['big.bin'])`);
  check('20 MB download arrives intact', await exists(path.join(local, 'big.bin'), big));
  await js(`void ${T}.transfer('remote', ['docs'])`);
  check('a broken link does not stop a folder download', (await exists(path.join(local, 'docs', 'a.txt'), 'remote a')) && (await exists(path.join(local, 'docs', 'c.txt'), 'remote c')));
  check('and is reported', await waitFor(`[...document.querySelectorAll('.transfer.failed')].some((r) => /Everything else was transferred/.test(r.title))`));
  await js(`void ${T}.transfer('local', ['up é 日本.txt'])`);
  check('upload with a unicode name', await exists(path.join(remote, 'up é 日本.txt'), 'local file'));

  // ---- dragging ----
  const center = (sel) => js(`(() => { const r = document.querySelector('${sel}').getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
  // The window reports physical pixels on Windows only.
  const scale = process.platform === 'win32' ? await js('devicePixelRatio') : 1;
  // With the mouse, as a person does it.
  const dragTo = (find, to) => js(`(() => {
    const el = ${find}; const r = el.getBoundingClientRect(); const from = { x: r.left + 20, y: r.top + r.height / 2 }; const to = ${JSON.stringify(to)};
    const ev = (type, p, buttons, target) => target.dispatchEvent(new PointerEvent(type, { bubbles: true, cancelable: true, pointerId: 1, pointerType: 'mouse', button: 0, buttons, clientX: p.x, clientY: p.y }));
    ev('pointerdown', from, 1, el);
    el.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }));
    for (const k of [0.1, 0.5, 1]) ev('pointermove', { x: from.x + (to.x - from.x) * k, y: from.y + (to.y - from.y) * k }, 1, document.body);
    ev('pointerup', to, 0, document.body);
    return null;
  })()`);
  const drop = async (at, paths) => control.drag({ x: at.x * scale, y: at.y * scale, paths });
  await js(`(${T}.remote.el.id = 'pane-remote', ${T}.local.el.id = 'pane-local', null)`);
  await waitFor(`${T}.remote.entries.length`);
  fs.rmSync(path.join(local, 'big.bin'));
  await dragTo(`[...${T}.remote.el.querySelectorAll('tbody tr')].find((r) => /same\\.txt/.test(r.textContent))`, await center('#pane-local'));
  check('dragging a remote file to the local side downloads it', await exists(path.join(local, 'same.txt'), 'top'));
  await control.mockDialogs([[path.join(local, 'dropped.txt')]]);
  await js(`window.api.dialog.openPaths({}).then(() => null)`); // drops approve files natively; here the dialog does
  await drop(await center('#pane-remote'), [path.join(local, 'dropped.txt')]);
  check('a file dropped from the system lands where it was dropped', await exists(path.join(remote, 'dropped.txt'), 'from Finder'));

  // ---- the pane moves while a question is open ----
  await js(`${T}.remote.load(${JSON.stringify(remote)}).then(() => { ${T}.remote.selected = new Set(['same.txt']); void ${T}.remote.remove(); return null; })`);
  await waitFor(`document.querySelector('.modal')`);
  await js(`${T}.remote.load(${JSON.stringify(path.join(remote, 'docs'))}).then(() => null)`);
  await press();
  for (let i = 0; i < 50 && fs.existsSync(path.join(remote, 'same.txt')); i++) await sleep(100);
  check('delete removes the file that was chosen, not its namesake', !fs.existsSync(path.join(remote, 'same.txt')) && fs.existsSync(path.join(remote, 'docs', 'same.txt')));

  fs.writeFileSync(path.join(local, 'keep.txt'), 'keep');
  const err = await js(`window.api.sftp.localOp('rename', ${JSON.stringify(path.join(local, 'dropped.txt'))}, ${JSON.stringify(path.join(local, 'keep.txt'))}).then(() => '', (e) => e.message)`);
  check('renaming does not replace another file', /already exists/.test(err) && fs.readFileSync(path.join(local, 'keep.txt'), 'utf8') === 'keep');

  // ---- connection lost ----
  stats.kill();
  check('a lost connection is noticed', await waitFor(`${T}.state === 'disconnected'`));

  // ---- tabs ----
  if (process.platform !== 'win32') {
    const sh = (name) => js(`void window.termcraft.openSession({ name: '${name}', protocol: 'local', local: { shell: '/bin/sh', args: '' } })`);
    for (const n of ['one', 'two']) await sh(n);
    await waitFor(`window.termcraft.tabs.filter((t) => t.state === 'connected').length === 2`);
    const titles = () => js(`window.termcraft.tabs.map((t) => t.title.split(':')[0]).join()`);
    await dragTo(`document.querySelectorAll('.tab')[1]`, await center('.tab:nth-child(3)'));
    check(`dragging a tab moves that tab (${await titles()})`, (await titles()) === 'SFTP,two,one');
    await drop(await center('.tab:nth-child(3)'), [path.join(local, 'keep.txt')]);
    check('a file dropped on a tab does not move tabs', (await titles()) === 'SFTP,two,one');

    // A session dragged into a folder of the Session Manager.
    const folder = await store.saveFolder({ name: 'Racks', parent: '' });
    await js(`window.termcraft.reloadTree().then(() => null)`);
    await sleep(200);
    const row = (text) => `[...document.querySelectorAll('[draggable="true"]')].filter((e) => !e.closest('.tab') && !e.classList.contains('tab') && e.textContent.includes('${text}')).pop()`;
    const at = await js(`(() => { const r = ${row('Racks')}.getBoundingClientRect(); return { x: r.left + 30, y: r.top + r.height / 2 }; })()`);
    await dragTo(row('Files'), at);
    await sleep(400);
    check('a session can be dragged into a folder', (await store.getTree()).sessions.find((s) => s.id === sess.id).parent === folder.id);

    // Ctrl+C under a flood of output.
    await js(`(window.termcraft.activate(window.termcraft.tabs[1]), ${T}.term.input('yes flood\\r'), null)`);
    await sleep(1500);
    const t0 = Date.now();
    await js(`(${T}.term.input('\\x03'), ${T}.term.input('echo stop-$((4+4))\\r'), null)`);
    const stopped = await waitFor(`${T}.screenLines().join().includes('stop-8')`, 15000);
    check(`Ctrl+C stops a flood quickly (${Date.now() - t0} ms)`, stopped && Date.now() - t0 < 3000);

    // Answers to queries stay in their own terminal while broadcasting.
    await js(`(window.termcraft.broadcast = true, window.__sent = [], window.termcraft.tabs.filter((t) => t.kind === 'terminal').forEach((t) => { const s = t.send.bind(t); t.send = (d) => { __sent.push(t.title + JSON.stringify(d)); s(d); }; }), null)`);
    await js(`(${T}.term.write('\\x1b[6n'), null)`);
    await sleep(300);
    const replies = await js('__sent.splice(0)');
    await js(`(${T}.term.input('x'), null)`);
    await sleep(100);
    const typed = await js('__sent.splice(0)');
    check(`broadcast sends typing (${typed.length}) but not automatic replies (${replies.length})`, replies.length === 1 && typed.length === 2);
    await js(`(window.termcraft.broadcast = false, null)`);

    // A renamed tab keeps its name when settings are applied.
    await js(`(${T}.rename('mine'), ${T}.applySettings(), null)`);
    check('a renamed tab keeps its name', (await js(`${T}.title`)) === 'mine');

    // Close pressed twice.
    await js(`(() => { const t = window.termcraft.tabs[1]; void window.termcraft.closeTab(t); void window.termcraft.closeTab(t); return null; })()`);
    for (let i = 0; i < 2; i++) { await sleep(300); await js(`[...document.querySelectorAll('.modal-footer .primary, .modal-footer .danger')].pop()?.click(), null`); }
    await sleep(300);
    check('closing a tab twice closes only that tab', (await titles()) === 'SFTP,one');
  }
  const errors = await js('window.__errors');
  check(`no script errors ${JSON.stringify(errors)}`, errors.length === 0);
  server.close();
};
