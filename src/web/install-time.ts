// The time and the zone label of an approval text come from the same constant, so they cannot disagree; APP_TZ is
// always a usable zone (config.ts falls back to the host zone, then UTC), so there is no error path here.

import { APP_TZ } from '../config.js'

/** The city part of the zone name; a name without '/' and an 'Etc/' name (inverted GMT sign) stay whole. */
export function installZoneLabel(tz: string = APP_TZ): string {
  if (tz.startsWith('Etc/')) return tz
  return tz.slice(tz.lastIndexOf('/') + 1).replaceAll('_', ' ')
}

export function formatInstallTime(epochSeconds: number): string {
  return new Date(epochSeconds * 1000).toLocaleString('hu-HU', { timeZone: APP_TZ })
}
