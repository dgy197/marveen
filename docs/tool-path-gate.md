# Fájleszköz-kapu (tool-path-gate, TOOLPATHGATE1207)

A sub-ágensek natív fájleszközeit (Read, Write, Edit, MultiEdit, NotebookEdit, Grep, Glob) szűrő PreToolUse-hook:
`scripts/hooks/tool-path-gate.mjs`. A dashboard minden sub-ágens beállításába beköti (`injectToolPathGate`, az ágens
azonosítója a hook argumentuma), a fő ágensbe nem.

Miért kell: a Bash-sandbox (`docs/bash-sandbox.md`) a Write/Edit/Read eszközt NEM fedi, ezek sandbox nélkül futnak.
Ez a kapu az OS-határ terv (c83bbcd2, v2) B0 szelete.

## Mit enged és mit tilt

Írás (Write, Edit, MultiEdit, NotebookEdit): ALLOWLIST.
- Írható: az ágens saját mappája (`agents/<id>`), a `~/worktrees/<id>`, a SAJÁT scratch-mappája
  (`/private/tmp/claude-<uid>/<slug>`, ahol a slug az `agents/<id>` valódi útja a `/` jeleket `-`-re cserélve; a temp-gyökér
  és más ágens slugja tiltott), és amit a gazda neki megad (`store/tool-path-gate.json` `write` listája, valamint a
  `store/bash-sandbox-write-paths.json` ugyanazon ágensre szóló sorai).
- Mindig tiltott, minden engedély ellenére: a `store/`, más ágens mappája, a saját mappában a következő indításkor kódot
  futtató fájlok (`.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks|agents|skills|commands|sandbox/`,
  `.claude-config/settings.json`, `.claude-config/.claude.json`, `.claude-config/.mcp.json`, `.claude-config/.credentials.json`),
  a szigorú profil önvédő listája (`scripts/hooks/self-protect-paths.mjs`: ugyanez a lista adja a `strictSelfProtectDeny`
  szabályait; `scripts/`, `templates/profiles/`, `.env`, `~/.claude/hooks/`, a `store/` konfigfájljai, a saját
  `.claude-config` plugin/skill/hook mappák), a már létező fájl, amelynek egynél több hardlinkje van, és a 4096 karakternél
  hosszabb útvonal- vagy minta-argumentum (`too-long`).

Olvasás (Read, Grep, Glob): TILTÓLISTA.
- Tiltott: a `store/`, más ágens mappája, kulcs-, adatbázis- és hitelesítő fájl a nevéről bárhol, hardlinkelt fájl, és a
  Grep/Glob olyan gyökérrel, ami a `store/` vagy egy másik ágens mappájának őse (a rekurzív keresés beolvasná őket).
- A Grep `glob` és a Glob `pattern` UTOLSÓ komponensére is fut a kulcsnév-szabály (legalább 3 literális karakterrel):
  `**/.credentials.json`, `.cred*`, `claudeclaw.*` tiltott, `*` és `**/*` nem. Egy csupa-joker Grep engedett gyökér alatt
  így is beolvas ilyen fájlt: a teljes lezárás a B1 szelet Seatbelt read-deny-ja.

A `dist/` mostantól a `scripts/hooks` mappával együtt működik: a `dist/web/agent-scaffold.js` a
`scripts/hooks/self-protect-paths.mjs`-et importálja (közös lista a kapuval). Élő út, ami a `dist`-et nélküle futtatná, nincs
(a LaunchAgent és a Linux-telepítő a telepítési fán belül indít, a csomag privát); egy csak a `dist`-et másoló tesztfixture-nek
ezt a modult is másolnia kell.

Az útvonal feloldása realpath-szal megy (symlink, `..`, még nem létező mappa, kis- és nagybetű).

## Módok ügynökönként

`store/tool-path-gate.json` (csak a gazda és a fő ágens írja; a self-pace kapu védett fájlja):
```json
{"default": "shadow", "agents": {"soma": {"mode": "enforce", "write": ["~/marveen-wt"]}}}
```
- `off`: nem vizsgál.
- `shadow` (alapértelmezés, a fájl hiányában is): soha nem tilt, csak naplóz: minden tiltandó hívás egy JSON-sor a
  `store/tool-path-gate-shadow.jsonl`-ban. Ebből készül az ágens írási listája az élesítés előtt.
- `enforce`: tilt, és megmondja, mit kérjen az ágens.
- Ha a fájl létezik, de nem olvasható vagy rossz alakú: fail-closed, mindenki `enforce`, csak az alap-allowlisttel.

Bevezetés: minden ágens shadow-ban indul; a napló alapján az ágens `write` listája kitöltve; ágensenként `enforce`.

## Amit NEM fed

- A Bash-t (arra a Bash-sandbox és a B1 Seatbelt-szabályok valók) és az MCP-eszközöket.
- A futás közben összerakott vagy máshol (szkriptben) álló útvonalat.
- A fő ágenst (D4: külön kártya).
- Szöveges kapu, nem OS-határ: azonos uid alatt egy sandbox nélküli folyamat mindent elér.
