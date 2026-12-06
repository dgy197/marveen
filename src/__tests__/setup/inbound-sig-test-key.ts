// Card aa93af76: one in-memory inbound-signature key per vitest worker.
//
// The server now refuses to write an agent_messages row without a key (createAgentMessage and the coordinator's
// createHandoffMessage throw), and delivery only honours a signed row. A test store has no store/.inbound-sig-key, so
// without this every test that writes or delivers a row through the real functions would fail. The key lives in memory
// only: the live store and its key file are never read (the seam is consulted before any file).
//
// This file deliberately imports nothing from src/: it sets the slot that src/inbound-sig.ts reads
// (_setInboundSigKeyForTest is the same write), so the setup does not load src/config.js or src/inbound-sig.js into the
// module cache before a test file's own vi.mock('../config.js') takes effect.
//
// A test that exercises the real key file switches the seam off: _setInboundSigKeyForTest(undefined). The "no key"
// case is _setInboundSigKeyForTest(null).
import { randomBytes } from 'node:crypto'

(globalThis as Record<symbol, Buffer | null | undefined>)[Symbol.for('marveen.inboundSigTestKey')] = randomBytes(32)
