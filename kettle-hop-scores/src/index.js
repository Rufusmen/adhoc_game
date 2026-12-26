// Leaderboard for Kettle Hop: a Cloudflare Worker with a D1 database.
//   GET  /scores                       -> {top}
//   POST /run                          -> {token}   call when a run starts
//   POST /scores {name, score, token}  -> {top, rank, best}
const TOP = 10, NAME_LENGTH = 12, TOKEN_LIFE = 6 * 3600e3;
// Fastest possible scoring in the game is about 1.4 points a second (gates plus sugar), with a little slack.
const mostPoints = ms => Math.floor(ms / 1000 * 1.45) + 3;

const bytes = s => new TextEncoder().encode(s);
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = s => new Uint8Array((s.match(/../g) || []).map(x => parseInt(x, 16)));
const key = env => crypto.subtle.importKey('raw', bytes(env.SIGN_KEY), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign', 'verify']);

async function newToken(env) {
  const body = `${Date.now()}.${crypto.randomUUID()}`;
  return `${body}.${hex(await crypto.subtle.sign('HMAC', await key(env), bytes(body)))}`;
}
async function readToken(env, token) {
  const [time, id, sig, extra] = String(token).split('.');
  if (extra !== undefined || !/^[0-9a-f]{64}$/.test(sig || '')) return null;
  if (!await crypto.subtle.verify('HMAC', await key(env), unhex(sig), bytes(`${time}.${id}`))) return null;
  const age = Date.now() - Number(time);
  return age >= 0 && age < TOKEN_LIFE ? {id, age} : null;
}
const cleanName = s => [...String(s ?? '').normalize('NFKC').replace(/[^\p{L}\p{M}\p{N} _.-]/gu, '').replace(/\s+/g, ' ').trim()].slice(0, NAME_LENGTH).join('').trim();
const top = async env => (await env.DB.prepare('SELECT name, score FROM players ORDER BY score DESC, at ASC LIMIT ?').bind(TOP).all()).results;

async function save(req, env) {
  const text = await req.text();
  let d; try { d = JSON.parse(text.slice(0, 1000)); } catch { return [400, {error: 'That request made no sense.'}]; }
  const name = cleanName(d?.name), score = d?.score;
  if (!name) return [400, {error: 'Use letters or numbers in your name.'}];
  if (!Number.isInteger(score) || score < 1) return [400, {error: 'There is no score to save.'}];
  const run = await readToken(env, d.token);
  if (!run) return [403, {error: 'This run can no longer be saved.'}];
  if (score > mostPoints(run.age)) return [403, {error: 'That score is too high for the time played.'}];

  const now = Date.now(), id = name.toLowerCase();
  await env.DB.prepare('DELETE FROM runs WHERE at < ?').bind(now - TOKEN_LIFE).run();
  // One save per run. A repeat (say, a retry after a dropped reply) changes nothing and just gets the board back.
  const first = await env.DB.prepare('INSERT OR IGNORE INTO runs (id, at) VALUES (?, ?)').bind(run.id, now).run();
  if (first.meta.changes) {
    await env.DB.prepare(`INSERT INTO players (id, name, score, at) VALUES (?, ?, ?, ?)
      ON CONFLICT (id) DO UPDATE SET name = excluded.name, score = excluded.score, at = excluded.at WHERE excluded.score > players.score`)
      .bind(id, name, score, now).run();
  }
  const me = await env.DB.prepare('SELECT score, at FROM players WHERE id = ?').bind(id).first();
  if (!me) return [409, {error: 'This run was already saved under another name.'}];
  const ahead = await env.DB.prepare('SELECT COUNT(*) AS n FROM players WHERE score > ?1 OR (score = ?1 AND at < ?2)').bind(me.score, me.at).first();
  return [200, {top: await top(env), rank: ahead.n + 1, best: me.score}];
}

async function route(req, env, allowed) {
  const path = new URL(req.url).pathname, post = req.method === 'POST';
  if (post) {
    if (!allowed) return [403, {error: 'Scores can only be saved from the game.'}];
    // The address is only used to count requests for a minute. It is never stored.
    const {success} = await env.LIMIT.limit({key: req.headers.get('CF-Connecting-IP') || 'local'});
    if (!success) return [429, {error: 'Too many tries. Wait a minute.'}];
  }
  if (path === '/scores' && req.method === 'GET') return [200, {top: await top(env)}];
  if (path === '/scores' && post) return save(req, env);
  if (path === '/run' && post) return [200, {token: await newToken(env)}];
  return [404, {error: 'Not found.'}];
}
export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '', allowed = env.ORIGINS.split(',').includes(origin);
    let status, body;
    try { [status, body] = await route(req, env, allowed); }
    catch (e) { console.error(e); [status, body] = [500, {error: 'The leaderboard had a problem.'}]; }
    const headers = {'Content-Type': 'application/json', 'Cache-Control': 'no-store', Vary: 'Origin'};
    if (allowed) headers['Access-Control-Allow-Origin'] = origin;
    return new Response(JSON.stringify(body), {status, headers});
  }
};
