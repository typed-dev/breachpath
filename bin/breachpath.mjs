#!/usr/bin/env node
// Runs the read-only collector over SSH, checks ports from this machine and prints a report.
import { spawn } from 'node:child_process'
import { readFileSync, realpathSync } from 'node:fs'
import net from 'node:net'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const COLLECTOR = new URL('../skills/breachpath/scripts/collect.sh', import.meta.url)
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const BASE_PORTS = [22, 80, 443, 2375, 2376, 2377, 3306, 5432, 6379, 7946, 9200, 11211, 27017]
const MAX_OUTPUT = 2_000_000

const HELP = `breachpath ${version}: how your server would actually be hacked

Usage
  npx breachpath [options] [user@]host [-- ssh options]
  sudo npx breachpath --local

Options
  --local      audit this machine instead of connecting over SSH
  --no-probe   do not check ports from this machine
  --json       print facts as JSON
  -h, --help   show this help
  -v, --version

Examples
  npx breachpath root@example.com
  npx breachpath deploy@example.com -- -p 2222 -i ~/.ssh/key

The audit only reads. Use it on servers you own or may test.`

const FIX = {
  'redis.noauth': 'publish the port on 127.0.0.1 only, then set a password',
  'net.public_datastore': 'publish the port on 127.0.0.1 only, or remove it',
  'net.docker_api': 'stop exposing the Docker API; use SSH instead',
  'postgres.trust': 'use scram-sha-256 instead of trust',
  'web.exposed_files': 'move the files out of the web root and rotate the secrets',
  'docker.host_access': 'close the public entry first, then drop host access it does not need',
  'docker.sock_perms': 'chmod 660 /var/run/docker.sock',
  'ssh.root_login': 'PermitRootLogin prohibit-password',
  'ssh.password_auth': 'use keys, then PasswordAuthentication no',
  'ssh.empty_passwords': 'PermitEmptyPasswords no',
  'ssh.bruteforce': 'turn off password login, or install fail2ban',
  'acct.uid0': 'investigate now: only root should have uid 0',
  'acct.empty_password': 'lock the account: passwd -l USER',
  'files.suid_shell': 'chmod u-s the file; find out who put it there',
  'files.root_jobs': 'make the script and its directories owned by root',
  'files.env_readable': 'chmod 600',
  'files.private_keys': 'chmod 600',
  'net.firewall': 'allow SSH first, then enable ufw',
  'sys.security_updates': 'apt upgrade',
  'sys.auto_updates': 'enable unattended-upgrades and check that its timer runs',
  'sys.eol': 'upgrade to a supported release',
  'sys.reboot': 'reboot at a quiet time',
}

// The server may be hostile: drop anything that could drive the terminal.
export const clean = (s) => s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, ' ')

export function parse(text) {
  const rows = []
  let grade = null
  for (const line of clean(text).split('\n')) {
    const g = line.match(/^# grade ([A-F?])( INCOMPLETE)?/)
    if (g) grade = { letter: g[1], incomplete: Boolean(g[2]) }
    const [status, severity, check, evidence, extra] = line.split('\t')
    if (!/^(pass|warn|fail|skip|info)$/.test(status) || !evidence || extra !== undefined) continue
    if (/^(critical|high|medium|low|-)$/.test(severity) && /^[a-z0-9_.]+$/.test(check)) rows.push({ status, severity, check, evidence })
  }
  return { grade, rows }
}

// Proxies and panels often need docker.sock, so do not tell people to remove it.
const hint = (r) => (r.check === 'docker.host_access' && r.severity !== 'high' ? 'if it needs this access, keep it updated or put a socket proxy in front' : FIX[r.check])

const portOf = (row) => Number(row.evidence.match(/:(\d{1,5}) \(/)?.[1]) || null

export function portsToProbe(rows) {
  const ports = new Set(BASE_PORTS)
  for (const r of rows) {
    if (/^(net\.|redis\.)/.test(r.check)) ports.add(portOf(r))
    if (r.check === 'ssh.ports') for (const p of r.evidence.match(/\d+/g) ?? []) ports.add(Number(p))
  }
  return [...ports].filter((p) => p > 0 && p < 65536).sort((a, b) => a - b).slice(0, 100)
}

// Common paths only. Anything that needs judgement is left to the agent skill.
export function buildPaths(rows, open) {
  const failed = (check) => rows.filter((r) => r.status === 'fail' && r.check === check)
  const paths = []
  const reach = (row) => {
    const port = portOf(row)
    if (!open || !port) return { proof: 'not checked from outside', seen: null }
    return open.has(port)
      ? { proof: `port ${port} answers from this machine`, seen: true }
      : { proof: `port ${port} does not answer from this machine: an outer firewall may be the only barrier`, seen: false }
  }
  const add = (title, steps, used, sure = true) => paths.push({ title, steps, used, sure, fix: FIX[used[0].check] })

  for (const redis of failed('redis.noauth')) {
    const name = redis.evidence.match(/\(container (\S+)\)/)?.[1]
    const host = name && failed('docker.host_access').find((r) => r.severity === 'high' && r.evidence.startsWith(`${name} `))
    const { proof, seen } = reach(redis)
    const steps = [proof, 'Redis accepts commands without a password']
    if (host) steps.push(`its container ${host.evidence.match(/^\S+ (controls the host \(.*?\))/)?.[1] ?? 'controls the host'}`)
    add(host ? 'internet → Redis → root on the host' : 'internet → all Redis data', steps, host ? [redis, host] : [redis], seen === true)
  }
  for (const api of failed('net.docker_api')) {
    const { proof, seen } = reach(api)
    add('internet → Docker API → root on the host', [proof, 'the Docker API gives full control unless it demands a client certificate'], [api], seen === true && portOf(api) === 2375)
  }
  for (const web of failed('web.exposed_files')) add('internet → secrets or source code over HTTP', [web.evidence], [web])
  for (const host of failed('docker.host_access')) {
    if (host.severity === 'high' && !paths.some((p) => p.used.includes(host))) add('weak public service → container → root on the host', [host.evidence], [host], false)
  }
  for (const empty of failed('ssh.empty_passwords')) add('internet → SSH without a password', [empty.evidence, ...failed('acct.empty_password').map((r) => `empty: ${r.evidence}`)], [empty], failed('acct.empty_password').length > 0)
  for (const root of failed('ssh.root_login')) add('internet → guessed password → root', [root.evidence, 'needs a weak or leaked root password'], [root], false)
  const local = ['files.suid_shell', 'files.root_jobs', 'docker.sock_perms'].flatMap(failed)
  if (local.length) add('any local account → root', [...local.map((r) => r.evidence), 'needs a way to get a local account first'], local, false)
  return paths.sort((a, b) => b.sure - a.sure)
}

export function render({ grade, rows }, open, { color = false, target = '' } = {}) {
  const c = (code) => (s) => (color ? `\u001b[${code}m${s}\u001b[0m` : s)
  const bold = c(1), dim = c(2), red = c('1;31'), yellow = c(33), green = c('1;32')
  const tone = 'AB'.includes(grade.letter) ? green : 'C?'.includes(grade.letter) ? yellow : red
  const paths = buildPaths(rows, open)
  const used = new Set(paths.flatMap((p) => p.used))
  const out = ['', `${bold('breachpath')} ${dim(target)}`, '', `Grade: ${tone(grade.letter)}${grade.incomplete ? yellow('  incomplete, some checks were skipped') : ''}`]
  if (open) out.push(dim(`Open from this machine: ${[...open].join(', ') || 'none of the checked ports'}`))
  out.push('')
  paths.forEach((p, i) => {
    out.push(`${(p.sure ? red : yellow)(`${i + 1}. ${p.title}`)}  ${dim(p.sure ? 'observed' : 'possible')}`)
    p.steps.forEach((s) => out.push(`   - ${s}`))
    if (p.fix) out.push(`   ${green('Fix:')} ${p.fix}`)
    out.push('')
  })
  if (!paths.length) out.push('No known attack path found. That does not prove the server is safe.', '')

  const list = (title, items, withFix) => {
    if (items.length) out.push(bold(title), ...items.map((r) => `   - ${r.evidence}${withFix && hint(r) ? dim(`  → ${hint(r)}`) : ''}`), '')
  }
  const order = ['critical', 'high', 'medium', 'low', '-']
  const rest = (status) => rows.filter((r) => r.status === status && !used.has(r)).sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity))
  list('Also worth fixing', rest('fail'), true)
  list('Depends on your setup', rest('warn'), false)
  list('Not checked', rest('skip'), false)
  out.push(dim('Nothing was changed. For deeper paths and safe fixes, use the agent skill:'), dim('  npx skills add typed-dev/breachpath'), '')
  return out.join('\n')
}

export function probe(host, ports, { timeout = 3000, parallel = 16 } = {}) {
  const open = []
  const queue = [...ports]
  const check = (port) => new Promise((resolve) => {
    const s = net.connect({ host, port })
    const done = (ok) => { s.destroy(); if (ok) open.push(port); resolve() }
    s.setTimeout(timeout, () => done(false)).once('connect', () => done(true)).once('error', () => done(false))
  })
  const worker = async () => { while (queue.length) await check(queue.shift()) }
  return Promise.all(Array.from({ length: parallel }, worker)).then(() => new Set(open.sort((a, b) => a - b)))
}

function run(cmd, args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'inherit'] })
    let out = ''
    child.stdout.setEncoding('utf8').on('data', (d) => { out += d; if (out.length > MAX_OUTPUT) child.kill() })
    child.stdin.on('error', () => {}).end(input ?? '')
    child.on('error', (e) => reject(e.code === 'ENOENT' ? new Error(`${cmd} not found`) : e)).on('close', (code) => resolve({ code, out }))
  })
}

const AS_ROOT = 'if [ "$(id -u)" = 0 ]; then exec bash -s; elif sudo -n true 2>/dev/null; then exec sudo -n bash -s; else echo "breachpath: no passwordless sudo, results will be incomplete" >&2; exec bash -s; fi'

async function main(argv) {
  const split = argv.indexOf('--')
  const sshArgs = split < 0 ? [] : argv.slice(split + 1)
  const { values: opt, positionals } = parseArgs({
    args: split < 0 ? argv : argv.slice(0, split),
    allowPositionals: true,
    options: {
      local: { type: 'boolean' }, 'no-probe': { type: 'boolean' }, json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
    },
  })
  if (opt.version) return console.log(version)
  if (opt.help || (!opt.local && !positionals.length)) return console.log(HELP)
  const target = positionals[0]
  if (opt.local ? positionals.length || sshArgs.length : positionals.length !== 1) throw new Error('give one server, or --local alone')
  if (target && !/^[A-Za-z0-9_][A-Za-z0-9_.@:-]*$/.test(target)) throw new Error(`not a valid host: ${clean(target)}`)

  const say = (s) => { if (process.stderr.isTTY) console.error(s) }
  say(opt.local ? 'Reading this machine...' : `Reading ${target} over SSH...`)
  const script = readFileSync(COLLECTOR, 'utf8').replaceAll('\r\n', '\n')
  const { code, out } = opt.local ? await run('bash', ['-s'], script) : await run('ssh', ['-T', ...sshArgs, target, AS_ROOT], script)
  const report = parse(out)
  if (!report.grade) throw new Error(code === 255 ? 'SSH connection failed' : `the collector did not finish (exit ${code})`)

  let open = null
  if (!opt.local && !opt['no-probe']) {
    const cfg = await run('ssh', ['-G', ...sshArgs, target])
    const host = cfg.out.match(/^hostname (\S+)$/m)?.[1]
    if (host) { say('Checking ports from this machine...'); open = await probe(host, portsToProbe(report.rows)) }
  }
  if (opt.json) return console.log(JSON.stringify({ version, grade: report.grade, openPorts: open && [...open], paths: buildPaths(report.rows, open).map(({ used, ...p }) => ({ ...p, checks: used.map((r) => r.check) })), rows: report.rows }, null, 2))
  console.log(render(report, open, { color: process.stdout.isTTY && !process.env.NO_COLOR, target: opt.local ? 'this machine' : target }))
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((e) => { console.error(`breachpath: ${e.message}`); process.exitCode = 2 })
}
