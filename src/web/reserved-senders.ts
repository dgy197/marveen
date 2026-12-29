// Bus sender names that no HTTP caller may ever claim. Kept in its own module so
// the message route can reserve them without importing the questions store.

/** Bus sender of an owner answer given in the dashboard UI (the answer node uses it; HTTP may never claim it). */
export const OWNER_UI_SENDER = 'owner-ui'

/**
 * The sender of the note. NOT 'system': a signed 'system' row is what authenticates a directive, so no agent-written
 * text may stand in one (system-directive.ts). An id that is no agent gets the same untrusted framing on delivery;
 * POST /api/messages refuses it, so only the watcher can write such a note.
 */
export const PANEL_WATCH_SENDER = 'panel-watch'
