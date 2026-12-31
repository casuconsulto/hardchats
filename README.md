# hardchats

a web IRC client — "IRC, held open while you're away." IRC is the old
text chat protocol; a *bouncer* is a program that stays connected to
IRC servers on your behalf so you don't miss messages while offline.
here the bouncer daemon (called **bownser**, a separate repo) holds the
only IRC connection, and this repo is the window you look through: a
static web UI plus the API routes the browser and the daemon talk to.
the browser never touches IRC directly.

live at https://hardchats.casuconsulto.click (login required — it is
oz's personal client, not a public service).

## what it does

- channels, scrollback, and composing/sending, with the daemon
  confirming what it actually said (an ack) rather than the UI assuming
  a send worked
- live updates over a websocket pub/sub transport, with an HTTP
  polling transport as a rollback path (`?transport=kv`)
- unified-auth login (auth.casuconsulto.click, oidc-lite;
  scopes hardchats:irc:read/write + hardchats:accounts:admin,
  principal -> irc account mapping server-side). no local
  passcode or passkey ceremony; casu-deck la.irc bearer
  sessions keep working until slice 3
- web push notifications, image uploads (with optional, off-by-default
  image describing), and archive search over past messages
- a large theme/font system: shared theme selector, self-hosted fonts,
  installable as a PWA

## how it works

```
browser --https--> hardchats.casuconsulto.click   (static ui)
        --wss----> api.casuconsulto.click/bownser/ws  (live transport)
        --https--> /api/bouncer/*                  (auth, push, uploads,
                                                    archive, fallback)
daemon  --https--> POST /api/bouncer/ingest        (channel traffic in)
daemon  --https--> GET  /api/bouncer/outbox?wait=25 (sends out, long-poll)
daemon  --https--> POST /api/bouncer/ack           (confirm sent)
```

the `/api/bouncer/*` routes are served by a small zero-dependency Node
relay (`relay/server.js`, loopback only, behind the Caddy reverse
proxy) dispatching to handler modules in `api/bouncer/`, backed by a
direct SQLite store (`api/bouncer/_store.js`). login is the
oidc-lite client in `api/bouncer/_oidc.js` (`/auth/login` ->
IdP, `/auth/callback` mints the 24h __Host- session);
`/api/bouncer/bownser-token` exchanges it for a scoped
bownser token for the caller's mapped account.

## structure

```
index.html        static ui shell + theme boot
app.js            login, channels, transports, composer, uploads
appearance.js     theme selector mount
style.css         base styles + theme reskins
themes.css        vendored theme colors (generated, don't hand-edit)
fonts.css, fonts/ generated @font-face rules + self-hosted woff2 fonts
sw.js             web push service worker
api/bouncer/      router.js dispatches /api/bouncer/*; _*.js handlers;
                  _store.js is the sqlite store
relay/            the node relay (api dispatch + static fallback)
tests/            router/store checks + jsdom ui suites
```

## run / test

Node >= 18, zero runtime dependencies.

```
node relay/server.js
# binds 127.0.0.1:8027 by default (HARDCHATS_LISTEN to override),
# serves the ui from this directory and the /api/bouncer/* routes
```

a bare local run gives you the UI shell; a working client additionally
needs the bownser daemon connected to IRC and the relay's environment
configured (database file, daemon/API tokens, passcode hash, push keys,
archive service — the variables are documented in
[docs/history.md](docs/history.md) and named in the handler modules).
secrets are never in git.

tests:

```
npm test
```

## status / notes

personal infrastructure: one person's IRC presence, kept open around
the clock. deploys go through the org's deployment driver (the tool
that deploys projects from a registry manifest and verifies a
per-deploy token live on the site) — the static UI and the relay deploy
as separate entries, and a staging preview exists for trying UI changes
before they reach the main site.

- [docs/history.md](docs/history.md) — history, environment variables,
  passkey design, and deploy notes moved out of this readme

## glossary

| term | meaning |
|---|---|
| registry | the list of projects and their deploy manifests |
| oz | the maintainer |
