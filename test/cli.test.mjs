import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import net from 'node:net'
import test from 'node:test'
import { buildPaths, clean, parse, portsToProbe, probe, render } from '../bin/breachpath.mjs'

const row = (...cells) => cells.join('\t')
const weak = [
  row('fail', 'critical', 'redis.noauth', '0.0.0.0:6379 (container cache) answered PING without a password'),
  row('fail', 'high', 'docker.host_access', 'cache controls the host (docker.sock as root) and has a weak public entry (6379)'),
  row('fail', 'high', 'files.suid_shell', 'SUID binaries that give root: /usr/local/bin/find'),
  row('skip', 'high', 'sys.eol', 'unknown'),
  '# grade F INCOMPLETE (1 checks skipped) critical=1 high=2 medium=0',
].join('\n')
const cli = (...args) => spawnSync(process.execPath, ['bin/breachpath.mjs', ...args], { encoding: 'utf8' })

test('joins Redis and host access of the same container', () => {
  const [first] = buildPaths(parse(weak).rows, new Set([6379]))
  assert.equal(first.title, 'internet → Redis → root on the host')
  assert.equal(first.sure, true)
  assert.equal(first.steps.length, 3)
})
test('does not call a path observed when the port is closed or unchecked', () => {
  assert.equal(buildPaths(parse(weak).rows, new Set([22]))[0].sure, false)
  assert.equal(buildPaths(parse(weak).rows, null)[0].sure, false)
})
test('does not join different containers', () => {
  const rows = parse(weak.replace('cache controls', 'other controls')).rows
  assert.ok(buildPaths(rows, null).some((p) => p.title === 'internet → all Redis data'))
})
test('report shows grade, skipped checks and no color by default', () => {
  const text = render(parse(weak), new Set([22, 6379]))
  assert.match(text, /Grade: F {2}incomplete/)
  assert.match(text, /Not checked\n {3}- unknown/)
  assert.ok(!text.includes('\u001b'))
})
test('hostile output cannot drive the terminal or forge rows', () => {
  const r = parse('fail\tlow\tsys.reboot\t\u001b[2J\u202ehi\u009b31m\nfail\tcritical\tbad id!\tx\nnonsense\n# grade A critical=0')
  assert.equal(r.rows.length, 1)
  assert.equal(clean(r.rows[0].evidence), r.rows[0].evidence)
  assert.ok(!/[\u001b\u009b\u202e]/.test(r.rows[0].evidence))
})
test('does not advise removing docker.sock from a proxy', () => {
  const text = render(parse(row('fail', 'medium', 'docker.host_access', 'traefik controls the host (docker.sock as root); public: 443') + '\n# grade B'), null)
  assert.match(text, /socket proxy/)
})
test('probe tells open from closed', async () => {
  const s = net.createServer().listen(0, '127.0.0.1')
  await new Promise((r) => s.once('listening', r))
  const { port } = s.address()
  assert.deepEqual([...(await probe('127.0.0.1', [port]))], [port])
  await new Promise((r) => s.close(r))
  assert.deepEqual([...(await probe('127.0.0.1', [port]))], [])
})
test('probes ports named in the report', () => {
  assert.ok(portsToProbe(parse(row('info', '-', 'net.listener', '*:8443 (x): open')).rows).includes(8443))
})
test('rejects option injection and extra hosts', () => {
  for (const args of [['-oProxyCommand=x'], ['a', 'b'], ['a;b'], ['--local', 'a']]) assert.equal(cli(...args).status, 2, args.join(' '))
})
test('versions match', () => {
  const v = cli('--version').stdout.trim()
  assert.equal(JSON.parse(readFileSync('.claude-plugin/plugin.json')).version, v)
  assert.ok(readFileSync('skills/breachpath/scripts/collect.sh', 'utf8').includes(`# breachpath ${v}\\n`))
})
