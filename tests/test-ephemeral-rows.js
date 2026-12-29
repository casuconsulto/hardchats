// ephemeral confirmation rows (dec 28, 2026): queued/command/upload
// rows reconcile against landed traffic and never persist/resurrect.
//
// the page under test is the real index.html + app.js in jsdom,
// fetch stubbed at both boundaries (same-origin /api/bouncer/*
// and api.casuconsulto.click/bownser/*) and WebSocket stubbed
// with a scriptable fake. covers: token handoff bootstrap, ui
// conversation list (daemon-only channels hidden), recent
// normalization (privmsg/system/topic/dm), live events + unread
// badges, send envelopes, control commands, unknown slash as
// chat, // escape, mark_read, reconnect resume, kv fallback.
// usage: node tests/test-transport.js (exit 0 = all pass)
const fs = require('fs');
const path = require('path');

let JSDOM;
for (const candidate of ['jsdom',
    '/home/hatch/workspace/jsdom-test/node_modules/jsdom',
    '/home/hatch/workspace/themes/node_modules/jsdom',
    '/tmp/jsdom-run/node_modules/jsdom']) {
  try { ({ JSDOM } = require(candidate)); break; } catch (e) { /* next */ }
}
if (!JSDOM) { console.error('jsdom not found'); process.exit(1); }

const HC = path.join(__dirname, '..');
const indexHtml = fs.readFileSync(path.join(HC, 'index.html'), 'utf8');
const appJs = fs.readFileSync(path.join(HC, 'app.js'), 'utf8');

const results = [];
function check(name, ok, extra) {
  results.push([ok ? 'PASS' : 'FAIL', name, extra || '']);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const nowSec = Date.now() / 1000;
function makePage(opts) {
  opts = opts || {};
  const dom = new JSDOM(indexHtml, {
    url: opts.url || 'https://hardchats.casuconsulto.click/',
    runScripts: 'outside-only', pretendToBeVisual: true,
  });
  const w = dom.window;
  w.alert = () => {};
  w.matchMedia = () => ({ matches: false, addEventListener: () => {} });
  const fetches = [];
  const reply = (data, status) => ({
    status: status || 200, ok: (status || 200) < 300,
    json: async () => data,
  });
  w.fetch = async (url, o) => {
    const u = String(url);
    fetches.push(u);
    if (u.includes('/bownser-token')) {
      if (opts.noToken) return reply({ ok: false, error: 'not found' }, 404);
      return reply({ ok: true, token: 'tok123', exp: Date.now() + 3600000,
        apiBase: 'https://api.casuconsulto.click/bownser',
        wsUrl: 'wss://api.casuconsulto.click/bownser/ws' });
    }
    if (u.includes('api.casuconsulto.click/bownser/conversations')) {
      return reply({ ok: true, conversations: [
        { id: 'irc:oz:ircd.chat:#tcpdirect', protocol: 'irc', server: 'ircd.chat', channel: '#tcpdirect', users: 44, topic: 'the topic', ui: true },
        { id: 'irc:oz:ircd.chat:#daemononly', protocol: 'irc', server: 'ircd.chat', channel: '#daemononly', users: 3 },
        { id: 'irc:oz:ircd.chat:alice', protocol: 'irc', server: 'ircd.chat', channel: 'alice', users: 1, dm: true, ui: true },
      ] });
    }
    if (u.includes('api.casuconsulto.click/bownser/status')) {
      return reply({ ok: true, connected: true, nick: 'oz', server: 'ircd.chat' });
    }
    if (u.includes('api.casuconsulto.click/bownser/recent')) {
      const conv = decodeURIComponent(u.split('conversation=')[1].split('&')[0]);
      if (conv.endsWith('#tcpdirect')) return reply({ ok: true, messages: [
        { id: 'e1', ts: nowSec - 60, type: 'topic', channel: '#tcpdirect', nick: 'ircd.chat', target: '#tcpdirect', text: 'the topic' },
        { id: 'e2', ts: nowSec - 50, type: 'join', channel: '#tcpdirect', nick: 'bob', target: '#tcpdirect', text: '' },
        { id: 'e3', ts: nowSec - 40, type: 'privmsg', channel: '#tcpdirect', nick: 'bob', target: '#tcpdirect', text: 'hello from recent', prefix: '@' },
      ] });
      return reply({ ok: true, messages: [] });
    }
    if (u.includes('api.casuconsulto.click/bownser/users')) {
      return reply({ ok: true, users: [{ nick: 'oz', modes: 'o', prefix: '@' }, { nick: 'bob', modes: '', prefix: '' }], count: 2 });
    }
    if (u.includes('api.casuconsulto.click/bownser/history')) {
      return reply({ ok: true, messages: [
        { id: 'h1', ts: nowSec - 86400, type: 'message', channel: '#tcpdirect', nick: 'carol', text: 'old archive line', echo: false },
      ], has_more: false });
    }
    if (u.includes('/messages')) {
      return reply({ ok: true, channels: ['#tcpdirect'], messages: [],
        status: { state: 'online', nick: 'oz' } });
    }
    if (u.includes('/users')) return reply({ ok: true, users: [] });
    return reply({ ok: true });
  };
  const sockets = [];
  w.WebSocket = class FakeWS {
    constructor(url, protocols) {
      this.url = url;
      this.protocols = protocols;
      this.readyState = 1;
      this.sent = [];
      sockets.push(this);
      setTimeout(() => { if (this.onopen) this.onopen(); }, 0);
    }
    send(data) {
      const m = JSON.parse(data);
      this.sent.push(m);
      if (m.client_id && this.onmessage) {
        setTimeout(() => this.onmessage({ data: JSON.stringify(
          { type: 'ack', client_id: m.client_id, ok: true }) }), 0);
      }
    }
    close() {
      this.readyState = 3;
      if (this.onclose) this.onclose();
    }
    push(env) {
      if (this.onmessage) this.onmessage({ data: JSON.stringify(env) });
    }
  };
  w.eval(appJs);
  return { w, fetches, sockets };
}

(async () => {
  const { w, sockets } = makePage();
  await sleep(120);
  const doc = w.document;
  const log = doc.getElementById('log');
  const logText = () => log.textContent;
  const ws = sockets[0];
  ws.push({ type: 'hello', seq: 10, user: 'oz',
    status: { nick: 'oz', server: 'ircd.chat', connected: true },
    conversations: [
      { id: 'irc:oz:ircd.chat:#tcpdirect', channel: '#tcpdirect', server: 'ircd.chat', users: 44, topic: 'the topic', ui: true },
      { id: 'irc:oz:ircd.chat:alice', channel: 'alice', server: 'ircd.chat', users: 1, dm: true, ui: true },
    ], mark_read: {} });
  await sleep(20);
  const input = doc.getElementById('msgInput');
  const form = doc.getElementById('composer');
  const type = async (v) => {
    input.value = v;
    input.dispatchEvent(new w.Event('input', { bubbles: true }));
    form.dispatchEvent(new w.Event('submit', { bubbles: true, cancelable: true }));
  };

  // echo lands during the send await (before ack): pending row was
  // rendered first, so echo reconciles it — one row, none pending.
  await type('good bot');
  ws.push({ type: 'event', seq: 11, conversation: 'irc:oz:ircd.chat:#tcpdirect',
    event: { id: 'gb1', ts: nowSec, type: 'privmsg', channel: '#tcpdirect', nick: 'oz', text: 'good bot', echo: true } });
  await sleep(80);
  check('echo during send: exactly one good bot row',
    [...log.querySelectorAll('.msg')].filter((r) => r.textContent.includes('good bot')).length === 1,
    logText());
  check('echo during send: no pending row left',
    !log.querySelector('.msg.pending'), logText());

  // transformed echo still confirms oldest pending in channel
  await type('hello there');
  await sleep(80);
  check('pending row present before echo', !!log.querySelector('.msg.pending'), logText());
  ws.push({ type: 'event', seq: 12, conversation: 'irc:oz:ircd.chat:#tcpdirect',
    event: { id: 'ht1', ts: nowSec, type: 'privmsg', channel: '#tcpdirect', nick: 'oz', text: 'hello there!', echo: true } });
  await sleep(40);
  check('transformed echo clears pending', !log.querySelector('.msg.pending'), logText());

  // command echo (/np) cleared by landed result traffic
  await type('/np');
  await sleep(80);
  check('command echo rendered', logText().includes('» /np'), logText());
  ws.push({ type: 'event', seq: 13, conversation: 'irc:oz:ircd.chat:#tcpdirect',
    event: { id: 'np1', ts: nowSec, type: 'privmsg', channel: '#tcpdirect', nick: 'oz', text: 'now playing: x', echo: true } });
  await sleep(40);
  check('landed traffic clears command echo', !logText().includes('» /np'), logText());
  check('np result remains', logText().includes('now playing: x'), logText());

  // close/reopen (switch away and back): no ephemera resurrect
  await type('/np');
  await sleep(80);
  check('second command echo rendered', logText().includes('» /np'), logText());
  const aliceBtn = [...doc.querySelectorAll('#channelList button')]
    .find((b) => b.textContent.includes('alice'));
  aliceBtn.click(); await sleep(80);
  const tcpBtn = [...doc.querySelectorAll('#channelList button')]
    .find((b) => b.textContent.includes('#tcpdirect'));
  tcpBtn.click(); await sleep(120);
  check('reopen: no ephemeral row resurrects', !logText().includes('» /np'), logText());
  check('reopen: no pending row resurrects', !log.querySelector('.msg.pending'), logText());

  let fail = 0;
  for (const [st, name, extra] of results) {
    console.log(st, name, st === 'FAIL' ? extra : '');
    if (st === 'FAIL') fail++;
  }
  console.log(results.length - fail + '/' + results.length + ' passed');
  w.close();
  process.exit(fail ? 1 : 0);
})();
