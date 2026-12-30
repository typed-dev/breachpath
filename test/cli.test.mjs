import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import dgram from 'node:dgram'
import net from 'node:net'
import test from 'node:test'
import { below, buildPaths, clean, compare, connects, explain, explainSsh, parse, portsToProbe, probe, render, udpAnswers } from '../bin/breachpath.mjs'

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
test('explains the example host and refused or silent ports', async () => {
  const r = cli('root@example.com')
  assert.equal(r.status, 2)
  assert.match(r.stderr, /only an example/)
  const s = net.createServer().listen(0, '127.0.0.1')
  await new Promise((done) => s.once('listening', done))
  const { port } = s.address()
  await new Promise((done) => s.close(done))
  assert.match(explain(await connects('127.0.0.1', port, 1000), 'h', port), /refused/)
  assert.match(explain('ETIMEDOUT', 'h', 22), /did not answer in 10 seconds/)
  assert.match(explainSsh('u@h: Permission denied (publickey).', 'u@h'), /login was refused/)
})
test('UDP counts only a real answer', async () => {
  const s = dgram.createSocket('udp4')
  s.on('message', (_, from) => s.send('x', from.port, from.address))
  await new Promise((done) => s.bind(0, '127.0.0.1', done))
  assert.equal(await udpAnswers('127.0.0.1', s.address().port, Buffer.from('q'), 1000), true)
  s.removeAllListeners('message')
  assert.equal(await udpAnswers('127.0.0.1', s.address().port, Buffer.from('q'), 200), false)
  s.close()
})
const snap = (text, openPorts = null) => ({ version: 'x', time: '2026-01-02T00:00:00Z', openPorts, ...parse(text) })
test('compares with the last run', () => {
  const updates = (n) => row('fail', 'medium', 'sys.security_updates', `${n} security updates pending`)
  const d = compare(snap(`${updates(3)}\n${row('fail', 'low', 'sys.reboot', 'reboot')}\n# grade C`, [22, 6379]), snap(`${updates(5)}\n${row('fail', 'high', 'files.suid_shell', '/x')}\n# grade C`, [22]))
  assert.deepEqual(d.fixed.map((r) => r.check), ['sys.reboot'])
  assert.deepEqual(d.added.map((r) => r.check), ['files.suid_shell'])
  assert.deepEqual(d.closedPorts, [6379])
  assert.equal(compare(null, snap('# grade A')), null)
})
test('a redeployed Swarm task is not a new finding', () => {
  const task = (id) => snap(['a', 'b'].map((n) => row('warn', 'medium', 'docker.host_access', `${n}.1.${id} controls the host`)).join('\n') + '\n# grade B')
  const d = compare(task('x'.repeat(25)), task('y'.repeat(25)))
  assert.deepEqual([d.added, d.fixed], [[], []])
})
test('a run without root does not claim fixes', () => {
  const d = compare(snap(`${row('fail', 'high', 'files.suid_shell', '/x')}\n# grade C`), snap('# grade ? INCOMPLETE'))
  assert.deepEqual(d.fixed, [])
})
test('grade threshold', () => {
  assert.equal(below('C', 'B'), true)
  assert.equal(below('B', 'B'), false)
  assert.equal(below('F', 'D'), true)
  assert.equal(below('?', 'D'), true)
  assert.equal(cli('--fail-below', 'Z', 'h').status, 2)
})
test('open panels and databases become paths', () => {
  const rows = parse([row('fail', 'critical', 'panel.open', '1.2.3.4:9000 (container p): Portainer without an administrator'), row('fail', 'critical', 'db.noauth', '0.0.0.0:27017 (container m): MongoDB lists its databases without a password')].join('\n')).rows
  const paths = buildPaths(rows, new Set([9000]))
  assert.deepEqual(paths.map((p) => [p.title, p.sure]), [['internet → an open control panel', true], ['internet → the whole database', false]])
})
test('versions match', () => {
  const v = cli('--version').stdout.trim()
  assert.equal(JSON.parse(readFileSync('.claude-plugin/plugin.json')).version, v)
  assert.ok(readFileSync('skills/breachpath/scripts/collect.sh', 'utf8').includes(`# breachpath ${v}\\n`))
})
