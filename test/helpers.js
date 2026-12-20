// Shared test helpers: deterministic random generators so failures are reproducible.

export function rng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const WORDS = ['id', 'name', 'items', 'data', 'user', 'balance', 'a', 'b', 'x_y', 'k-1', 'owner', 'count', 'tags', 'meta', 'zip code', "it's", 'ünï'];

export function randomValue(r, depth = 0) {
  const roll = r();
  if (depth > 3 || roll < 0.45) {
    const k = Math.floor(r() * 6);
    if (k === 0) return Math.floor(r() * 2000) - 1000;
    if (k === 1) return Math.round(r() * 1e6) / 100;
    if (k === 2) return r() < 0.5;
    if (k === 3) return null;
    if (k === 4) return WORDS[Math.floor(r() * WORDS.length)] + String(Math.floor(r() * 99));
    return 'q"uote\\ \n\ttab';
  }
  if (roll < 0.72) {
    const n = Math.floor(r() * 4);
    return Array.from({ length: n }, () => randomValue(r, depth + 1));
  }
  const o = {};
  const n = Math.floor(r() * 5);
  for (let i = 0; i < n; i++) o[WORDS[Math.floor(r() * WORDS.length)]] = randomValue(r, depth + 1);
  return o;
}

/** Every singular path of a plain value, with the value found there. */
export function allPaths(value, prefix = '$', out = []) {
  out.push({ path: prefix, value });
  if (Array.isArray(value)) value.forEach((v, i) => allPaths(v, `${prefix}[${i}]`, out));
  else if (value && typeof value === 'object') {
    for (const k of Object.keys(value)) allPaths(value[k], `${prefix}['${k.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}']`, out);
  }
  return out;
}
