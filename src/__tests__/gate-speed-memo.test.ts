// GATESPEED1222: the memoised helpers of the gates answer the second question as the first one.
import { it, expect } from 'vitest'
// @ts-expect-error -- plain .mjs without types
import { globMatchesName, normalizePathSegments } from '../../scripts/self-pace-gate.mjs'

it('a glob gives the same answer again, an unreadable one stays fail-closed', () => {
  for (let i = 0; i < 2; i++) {
    expect([globMatchesName('set*.json', 'SETTINGS.json'), globMatchesName('set*.json', 'other.json')]).toEqual([true, false])
    // card 2ff2428c: a reversed range matches anything here, the strict side (upstream reads it swapped)
    expect([globMatchesName('[x-1]', '5'), globMatchesName('[x-1]', '!')]).toEqual([true, true])
    expect(globMatchesName('[!x-1]', 'anything')).toBe(true) // no reading compiles
  }
})

it('the shared path segments cannot be changed by one caller for the next', () => {
  const first = normalizePathSegments('/a/./b/../c')
  try { first.push('x') } catch { /* a frozen array is as good: what counts is the next answer */ }
  expect(normalizePathSegments('/a/./b/../c')).toEqual(['', 'a', 'c'])
})

it('past the memo cap the answers stay right', () => {
  for (let i = 0; i < 20_005; i++) normalizePathSegments(`/n/${i}`)
  expect(normalizePathSegments('/n/3')).toEqual(['', 'n', '3'])
})
