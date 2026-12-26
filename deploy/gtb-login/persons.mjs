/**
 * The people who may sign in, one per line: `<GTB UUID> <name>`. Lines starting with # are ignored.
 * Read again for every sign-in, so a change needs no restart. A broken line admits nobody it was meant
 * for and is reported, but does not lock out the others.
 */
import { readFile } from 'node:fs/promises';
import { isUuid } from './gtb.mjs';

/** @returns {{ people: Map<string, string>, broken: number[] }} */
export function parsePersons(text) {
  const people = new Map();
  const broken = [];
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.replace(/^\uFEFF/, '').trim();
    if (!line || line.startsWith('#')) return;
    const [, id = '', name = ''] = /^(\S+)\s+(.+)$/.exec(line) ?? [];
    const uuid = id.toLowerCase();
    if (!isUuid(uuid) || name.length > 128 || people.has(uuid)) broken.push(index + 1);
    else people.set(uuid, name);
  });
  return { people, broken };
}

/** @returns {(uuid: string) => Promise<string|null>} the name, or null for somebody who is not listed */
export function personsFile(path, log = console) {
  return async (uuid) => {
    const { people, broken } = parsePersons(await readFile(path, 'utf8'));
    if (broken.length) log.warn(`persons file: line ${broken.join(', ')} is ignored`);
    return people.get(uuid) ?? null;
  };
}
