import { describe, it, expect } from 'vitest'
import { EMAIL_GATE_MATCHER } from '../web/agent-scaffold.js'

// card e057e7bf K1 (HELD BACK until Brainy decides K1; drop this file and its commit if K1 = separate card).
// Spec F5 / AC12: the Google Calendar tools never reached the sub-agent gate, because EMAIL_GATE_MATCHER
// fires on mail-like names only. Measured on the live hajcsar matcher (python re.fullmatch, 2026-11-02):
// mcp__google-calendar__create_event, mcp__claude_ai_Google_Calendar__create_event,
// mcp__google-calendar__createInvite and mcp__google-calendar__create_meeting do NOT match, so the hook never
// runs for them and the ledger fix in gateDecision alone would not protect a calendar invite. The matcher
// of an INSTALLED agent is rewritten only when the dashboard restarts (Brainy GO, spec R4).
//
// AC12 wording: a `mcp__<server>__<tool>` name matches when the server or tool segment contains `calendar`
// (any case), or the tool segment holds `event` / `invite` / `meeting` / `attendee` / `guest` / `appointment`
// plus a write verb (review round 1, L2: the nouns attendee / guest / appointment and the word calendar in
// the tool name were added; the matcher routes on the noun alone, the hook tells a reader from a writer). The Telegram /
// Discord / Slack channel tools stay out. Over-routing is harmless: the hook decides, and a reader passes.
// Counterpart rows for the decision itself live in email-send-gate.test.ts (ledger_recipients block).
const full = new RegExp(`^(${EMAIL_GATE_MATCHER})$`)

describe('EMAIL_GATE_MATCHER reaches the calendar tools (card e057e7bf, K1, AC12)', () => {
  const MUST_MATCH = [
    'mcp__google-calendar__create_event',
    'mcp__claude_ai_Google_Calendar__create_event',
    'mcp__google-calendar__createInvite',
    'mcp__google-calendar__create_meeting',
    'mcp__ms365__create-calendar-event',
    'mcp__gmail__create_event',
    'mcp__outlook__create_event',
    // the `calendar` server word routes the whole server (over-routing is harmless: the hook decides)
    'mcp__claude_ai_Google_Calendar__list_events',
    'mcp__google-calendar__list_events',
    // a Calendar-case server word and a tool-segment word on a server with neither
    'mcp__GoogleCalendar__update_event',
    'mcp__workspace__create_meeting',
    'mcp__workspace__send_invite',
    // review round 1 (L2): the calendar / attendee / guest / appointment word in the TOOL name routes, on a
    // server whose own name carries no calendar word
    'mcp__x__create_calendar_entry',
    'mcp__x__calendar_create',
    'mcp__workspace__add_attendees',
    'mcp__workspace__schedule_appointment',
    'mcp__workspace__create_appointment',
    'mcp__workspace__share_calendar',
    'mcp__x__add-guest',
    'mcp__google-workspace__manage_calendar',
  ]
  for (const tool of MUST_MATCH) {
    it(`fires for ${tool}`, () => {
      expect(full.test(tool)).toBe(true)
    })
  }

  const MUST_NOT_MATCH = [
    'mcp__plugin_telegram_telegram__reply',
    'mcp__plugin_discord_discord__reply',
    'mcp__plugin_slack_slack__send_message',
    // a channel plugin keeps out even with a calendar-looking tool name
    'mcp__plugin_telegram_telegram__create_event',
    'mcp__plugin_discord_discord__create_meeting',
    'mcp__plugin_slack_slack__create_invite',
    'mcp__plugin_telegram_telegram__create_appointment',
    'mcp__plugin_slack_slack__add_guest',
  ]
  for (const tool of MUST_NOT_MATCH) {
    it(`stays out for ${tool}`, () => {
      expect(full.test(tool)).toBe(false)
    })
  }

  // Spec scope item 7 names the google_workspace create_filter too, but AC12 does not give it a rule
  // (no calendar word, no event / invite / meeting). Pinned separately so K1's final wording can drop it.
  const SCOPE_ITEM_7_ONLY = ['mcp__google_workspace__create_filter', 'mcp__google-workspace__create_rule']
  for (const tool of SCOPE_ITEM_7_ONLY) {
    it(`scope item 7 (not in AC12): fires for ${tool}`, () => {
      expect(full.test(tool)).toBe(true)
    })
  }
})
