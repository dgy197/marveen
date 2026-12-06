// Card 95042da9, install decision (owner): email_send maxLevel is 2, level 3 is forbidden (at 3 the mail
// approval gate waves every send through). The POST /api/autonomy route caps a level at the lower of the
// stored maxLevel and this pin, so a drifted or missing stored ceiling cannot open level 3. Mirrors
// CEILING_PINS in scripts/lib/autonomy-config-merge.mjs (which lowers the stored value); a test keeps them equal.
export const AUTONOMY_CEILING_PINS = { email_send: 2 } as const
