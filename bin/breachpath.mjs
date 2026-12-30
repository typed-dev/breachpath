#!/usr/bin/env node
// Runs the read-only collector over SSH, checks ports from this machine and prints a report.
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import dgram from 'node:dgram'
import dns from 'node:dns/promises'
import { mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { homedir, networkInterfaces } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const COLLECTOR = new URL('../skills/breachpath/scripts/collect.sh', import.meta.url)
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const BASE_PORTS = [22, 80, 443, 2375, 2376, 2377, 3306, 5432, 6379, 7946, 9200, 11211, 27017]
const CONNECT_SECONDS = 10
const MAX_OUTPUT = 2_000_000
const GRADES = 'ABCDF'

const HELP = `breachpath ${version}: how your server would actually be hacked

Usage
  npx breachpath [options] [user@]host [-- ssh options]
  sudo npx breachpath --local

Options
  --local            audit this machine instead of connecting over SSH
  --no-probe         do not check ports from this machine
  --ipv6 ADDRESS     also check ports on this IPv6 address of the server
  --fail-below GRADE exit with code 1 if the grade is worse, for CI (A, B, C or D)
  --no-save          do not remember this result for the next comparison
  --json             print facts as JSON
  -h, --help         show this help
  -v, --version

Examples
  npx breachpath root@203.0.113.10
  npx breachpath deploy@my-server -- -p 2222 -i ~/.ssh/key

Exit codes: 0 done, 1 grade below --fail-below, 2 the audit could not run.
The audit only reads. Use it on servers you own or may test.`

const FIX = {
  'redis.noauth': 'publish the port on 127.0.0.1 only, then set a password',
  'db.noauth': 'publish the port on 127.0.0.1 only, then turn on authentication',
  'panel.open': 'close the port to the internet, then set up a login',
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
  'net.firewall_ipv6': 'filter IPv6 like IPv4; with ufw set IPV6=yes and reload',
  'sys.security_updates': 'apt upgrade',
  'sys.auto_updates': 'enable unattended-upgrades and check that its timer runs',
  'sys.eol': 'upgrade to a supported release',
  'sys.reboot': 'reboot at a quiet time',
}

// Proxies and panels often need docker.sock, so do not tell people to remove it.
const hint = (r) => (r.check === 'docker.host_access' && r.severity !== 'high' ? 'if it needs this access, keep it updated or put a socket proxy in front' : FIX[r.check])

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

const portOf = (row) => Number(row.evidence.match(/:(\d{1,5}) \(/)?.[1]) || null

export function portsToProbe(rows) {
  const ports = new Set(BASE_PORTS)
  for (const r of rows) {
    if (/^(net\.(?!public_udp)|redis\.|db\.|panel\.)/.test(r.check)) ports.add(portOf(r))
    if (r.check === 'ssh.ports') for (const p of r.evidence.match(/\d+/g) ?? []) ports.add(Number(p))
  }
  return [...ports].filter((p) => p > 0 && p < 65536).sort((a, b) => a - b).slice(0, 100)
}

const OPEN_SERVICES = {
  'redis.noauth': ['Redis', 'all Redis data', () => 'Redis accepts commands without a password'],
  'db.noauth': ['database', 'the whole database', (r) => r.evidence.replace(/^\S+ \(.*?\): /, '')],
  'panel.open': ['control panel', 'an open control panel', (r) => r.evidence.replace(/^\S+ \(.*?\): /, '')],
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

  for (const [check, [service, impact, describe]] of Object.entries(OPEN_SERVICES)) {
    for (const row of failed(check)) {
      const name = row.evidence.match(/\(container (\S+)\)/)?.[1] ?? (check === 'db.noauth' ? row.evidence.match(/^([\w.-]+) \(/)?.[1] : null)
      const host = name && failed('docker.host_access').find((r) => r.severity === 'high' && r.evidence.startsWith(`${name} `))
      const { proof, seen } = reach(row)
      const steps = [proof, describe(row)]
      if (host) steps.push(`its container ${host.evidence.match(/^\S+ (controls the host \(.*?\))/)?.[1] ?? 'controls the host'}`)
      add(host ? `internet → ${service} → root on the host` : `internet → ${impact}`, steps, host ? [row, host] : [row], seen === true)
    }
  }
  for (const api of failed('net.docker_api')) {
    const { proof, seen } = reach(api)
    add('internet → Docker API → root on the host', [proof, 'the Docker API gives full control unless it demands a client certificate'], [api], seen === true && portOf(api) === 2375)
  }
  for (const web of failed('web.exposed_files')) {
    // Seen by the server on its own address; an outer firewall could still hide it.
    const ports = [80, 443, ...[...web.evidence.matchAll(/:(\d{1,5}) \(/g)].map((m) => Number(m[1]))]
    const seen = open && ports.some((p) => open.has(p))
    add('internet → secrets or source code over HTTP', [web.evidence, ...(open && !seen ? ['web ports do not answer from this machine: an outer firewall may be the only barrier'] : [])], [web], Boolean(seen))
  }
  for (const host of failed('docker.host_access')) {
    if (host.severity === 'high' && !paths.some((p) => p.used.includes(host))) add('weak public service → container → root on the host', [host.evidence], [host], false)
  }
  for (const empty of failed('ssh.empty_passwords')) add('internet → SSH without a password', [empty.evidence, ...failed('acct.empty_password').map((r) => `empty: ${r.evidence}`)], [empty], failed('acct.empty_password').length > 0)
  for (const root of failed('ssh.root_login')) add('internet → guessed password → root', [root.evidence, 'needs a weak or leaked root password'], [root], false)
  const local = ['files.suid_shell', 'files.root_jobs', 'docker.sock_perms'].flatMap(failed)
  if (local.length) add('any local account → root', [...local.map((r) => r.evidence), 'needs a way to get a local account first'], local, false)
  return paths.sort((a, b) => b.sure - a.sure)
}

// A check with one row is the same finding even when its text changes, such as an update count.
export function compare(before, now) {
  if (!before) return null
  const problems = (rows) => rows.filter((r) => r.status === 'fail' || r.status === 'warn')
  const count = (rows, check) => rows.filter((r) => r.check === check).length
  const single = (check) => count(before.rows, check) <= 1 && count(now.rows, check) <= 1
  // Swarm gives a task a new random suffix on every deploy.
  const key = (r) => (single(r.check) ? r.check : `${r.check}|${r.evidence.replace(/\.\d+\.[a-z0-9]{25}\b/g, '')}`)
  const rank = (r) => (r.status === 'fail' ? 10 : 0) + ['low', 'medium', 'high', 'critical'].indexOf(r.severity)
  const old = new Map(problems(before.rows).map((r) => [key(r), r]))
  const current = new Map(problems(now.rows).map((r) => [key(r), r]))
  const skipped = new Set(now.rows.filter((r) => r.status === 'skip').map((r) => r.check))
  const worstFirst = (list) => list.sort((a, b) => rank(b) - rank(a))
  const partial = now.grade.incomplete && !before.grade.incomplete
  return {
    since: before.time,
    otherVersion: before.version !== version,
    grade: [before.grade.letter, now.grade.letter],
    added: worstFirst([...current].filter(([k, r]) => !old.has(k) || rank(r) > rank(old.get(k))).map(([, r]) => r)),
    // Without full access a finding can vanish only because it was not looked at.
    fixed: worstFirst([...old].filter(([k, r]) => (!current.has(k) || rank(current.get(k)) < rank(r)) && !skipped.has(r.check) && (!partial || now.rows.some((n) => n.check === r.check && n.status === 'pass'))).map(([, r]) => r)),
    openedPorts: before.openPorts && now.openPorts ? now.openPorts.filter((p) => !before.openPorts.includes(p)) : [],
    closedPorts: before.openPorts && now.openPorts ? before.openPorts.filter((p) => !now.openPorts.includes(p)) : [],
  }
}

export const below = (letter, minimum) => letter === '?' || GRADES.indexOf(letter) > GRADES.indexOf(minimum)

export function render({ grade, rows }, open, { color = false, target = '', notes = [], changes = null } = {}) {
  const c = (code) => (s) => (color ? `\u001b[${code}m${s}\u001b[0m` : s)
  const bold = c(1), dim = c(2), red = c('1;31'), yellow = c(33), green = c('1;32')
  const tone = 'AB'.includes(grade.letter) ? green : 'C?'.includes(grade.letter) ? yellow : red
  const paths = buildPaths(rows, open)
  const used = new Set(paths.flatMap((p) => p.used))
  const out = ['', `${bold('breachpath')} ${dim(target)}`, '', `Grade: ${tone(grade.letter)}${grade.incomplete ? yellow('  incomplete, some checks were skipped') : ''}`]
  if (open) out.push(dim(`Open from this machine: ${[...open].join(', ') || 'none of the checked ports'}`))
  out.push(...notes.map(dim), '')

  if (changes) {
    const { added, fixed, openedPorts, closedPorts } = changes
    const day = String(changes.since).slice(0, 10)
    if (!added.length && !fixed.length && !openedPorts.length && !closedPorts.length) out.push(dim(`No changes since ${day}`), '')
    else {
      out.push(bold(`Since ${day}: ${changes.grade[0]} → ${changes.grade[1]}`))
      out.push(...fixed.map((r) => `   ${green('fixed')} ${r.evidence}`), ...added.map((r) => `   ${red('new')}   ${r.evidence}`))
      if (closedPorts.length) out.push(`   ${green('fixed')} closed ports: ${closedPorts.join(', ')}`)
      if (openedPorts.length) out.push(`   ${red('new')}   open ports: ${openedPorts.join(', ')}`)
      if (changes.otherVersion && added.length) out.push(dim('   breachpath was updated since then, so "new" can be an old problem it could not see before'))
      out.push('')
    }
  }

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

export function connects(host, port, timeout) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port, autoSelectFamily: true })
    const done = (error) => { s.destroy(); resolve(error) }
    s.setTimeout(timeout, () => done('ETIMEDOUT')).once('connect', () => done(null)).once('error', (e) => done(e.code ?? e.errors?.[0]?.code ?? 'ERROR'))
  })
}

export async function probe(host, ports, { timeout = 3000, parallel = 16 } = {}) {
  const open = []
  const queue = [...ports]
  const worker = async () => {
    while (queue.length) {
      const port = queue.shift()
      if ((await connects(host, port, timeout)) === null) open.push(port)
    }
  }
  await Promise.all(Array.from({ length: parallel }, worker))
  return new Set(open.sort((a, b) => a - b))
}

// UDP has no handshake: only an answer proves anything, silence does not.
const UDP = {
  53: ['DNS', Buffer.from('4250010000010000000000000000020001', 'hex')],
  123: ['NTP', Buffer.concat([Buffer.from([0x1b]), Buffer.alloc(47)])],
  11211: ['memcached', Buffer.concat([Buffer.from([0, 1, 0, 0, 0, 1, 0, 0]), Buffer.from('version\r\n')])],
}
export function udpAnswers(host, port, payload, timeout = 2000) {
  return new Promise((resolve) => {
    const s = dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4')
    const done = (ok) => { clearTimeout(timer); s.close(); resolve(ok) }
    const timer = setTimeout(() => done(false), timeout)
    s.once('message', () => done(true)).once('error', () => done(false))
    s.connect(port, host, (e) => { if (!e) s.send(payload, () => {}) })
  })
}

const hasIPv6 = () => Object.values(networkInterfaces()).flat().some((a) => a.family === 'IPv6' && !a.internal && /^[23]/.test(a.address))

async function lookOutside(host, rows, ipv6) {
  const notes = []
  const found = net.isIP(host) ? [{ address: host, family: net.isIP(host) }] : await dns.lookup(host, { all: true }).catch(() => [])
  if (!found.length) return { open: null, notes: [`Ports not checked: ${host} has no address from this machine`] }
  const main = (found.find((a) => a.family === 4) ?? found[0]).address
  const ports = portsToProbe(rows)
  // The address the server reports about itself is only shown: a hostile server could name someone else's.
  const reported = rows.find((r) => r.check === 'net.ipv6')?.evidence
  const second = ipv6 ?? found.find((a) => a.family === 6 && a.address !== main)?.address
  const tcp6 = second && hasIPv6() ? probe(second, ports) : null
  const [open, open6, ...udp] = await Promise.all([probe(main, ports), tcp6, ...Object.entries(UDP).map(async ([port, [name, payload]]) => ((await udpAnswers(main, Number(port), payload)) ? `${name} ${port}` : null))])
  if (open6) {
    const extra = [...open6].filter((p) => !open.has(p))
    notes.push(`Open over IPv6: ${[...open6].join(', ') || 'none of the checked ports'}${extra.length ? `  (closed over IPv4: ${extra.join(', ')})` : ''}`)
    for (const p of extra) open.add(p)
  } else if (second) notes.push('IPv6 not checked: this machine has no IPv6')
  else if (reported) notes.push(`IPv6 not checked. The server reports ${reported}; if that is right, add --ipv6 ${reported}`)
  const answers = udp.filter(Boolean)
  if (answers.length) notes.push(`Answers over UDP: ${answers.join(', ')}`)
  return { open: new Set([...open].sort((a, b) => a - b)), notes }
}

function progress() {
  const live = process.stderr.isTTY
  const frames = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
  let text = '', tick = 0, timer = null
  const wipe = () => { if (live && timer) process.stderr.write('\r\u001b[K') }
  const draw = () => process.stderr.write(`\r\u001b[K${frames[tick++ % frames.length]} ${text}`)
  return {
    // Plain line: ssh may ask for a password or a host key right after it.
    say(line) { if (live) { this.stop(); console.error(line) } },
    step(next) { text = next; if (live) { timer ??= setInterval(draw, 100); draw() } },
    log(line) { wipe(); console.error(line) },
    stop() { wipe(); clearInterval(timer); timer = null },
  }
}

function askHidden(question) {
  return new Promise((resolve, reject) => {
    const { stdin, stderr } = process
    // Echo goes off before the question appears, or a fast paste would show.
    stdin.setRawMode(true); stderr.write(question); stdin.setEncoding('utf8'); stdin.resume()
    let value = ''
    const finish = (fn) => { stdin.setRawMode(false); stdin.pause(); stdin.off('data', read); stderr.write('\n'); fn() }
    const read = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') return finish(() => resolve(value))
        if (ch === '\u0003' || ch === '\u0004') return finish(() => reject(new Error('cancelled')))
        if (ch === '\u007f' || ch === '\b') value = value.slice(0, -1)
        else if (ch >= ' ') value += ch
      }
    }
    stdin.on('data', read)
  })
}

// Runs in bash on the server whatever the login shell is, so it must not contain single quotes.
// The password is tried once on its own. In the real run everything before "#start" is dropped,
// so a password that sudo did not ask for is never executed as a command.
const REMOTE = `bash -c '
if [ "$(id -u)" = 0 ]; then echo "# auth root"; exec bash -s -- --progress; fi
if ! command -v sudo >/dev/null 2>&1; then echo "# auth none"; exec bash -s -- --progress; fi
if sudo -n true 2>/dev/null; then echo "# auth sudo"; exec sudo -n bash -s -- --progress; fi
echo "# auth password"
while IFS= read -r p && [ -n "$p" ]; do
  if printf "%s\\n" "$p" | sudo -k -S -p "" true >/dev/null 2>&1; then
    echo "# auth ok"
    { printf "%s\\n#start\\n" "$p"; unset p; exec cat; } |
      sudo -k -S -p "" bash -c "while IFS= read -r l; do [ \\"\\$l\\" = \\"#start\\" ] && break; done; exec bash -s -- --progress"
    exit
  fi
  echo "# auth wrong"
done
echo "# auth none"; exec bash -s -- --progress
'`

function capture(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'ignore'] })
    let out = ''
    child.stdout.setEncoding('utf8').on('data', (d) => { out += d })
    child.on('error', (e) => reject(e.code === 'ENOENT' ? new Error(`${cmd} is not installed`) : e)).on('close', () => resolve(out))
  })
}

function collect(cmd, args, script, ui, user) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'] })
    let out = '', errors = '', rest = '', tries = 0, sent = false
    const start = () => { if (!sent) { sent = true; ui.step('Reading the server'); child.stdin.end(script) } }
    const password = async (retry) => {
      ui.stop()
      if (!process.stdin.isTTY || !process.stderr.isTTY || ++tries > 3) return child.stdin.write('\n')
      if (retry) console.error('sudo refused. Wrong password, or this user may not use sudo.')
      child.stdin.write(`${await askHidden(`sudo password for ${user} (sent over SSH, not saved; Enter to go on without it): `)}\n`)
      ui.step('Checking the password')
    }
    const onLine = (line) => {
      const step = line.match(/^# step ([A-Za-z ]{1,40})$/)
      if (step) return ui.step(`Checking ${step[1]}`)
      const auth = sent ? null : line.match(/^# auth (\w+)$/)?.[1]
      if (auth === 'password' || auth === 'wrong') password(auth === 'wrong').catch((e) => { child.kill(); reject(e) })
      else if (auth) {
        if (auth === 'none') ui.log('No sudo access: the result will be incomplete.')
        start()
      }
    }
    child.stdout.setEncoding('utf8').on('data', (d) => {
      out += d; rest += d
      if (out.length > MAX_OUTPUT) child.kill()
      const lines = rest.split('\n'); rest = lines.pop()
      lines.forEach(onLine)
    })
    child.stderr.setEncoding('utf8').on('data', (d) => {
      errors = (errors + d).slice(-4000)
      const text = clean(d).split('\n').filter((l) => l.trim() && !l.startsWith('Pseudo-terminal')).join('\n')
      if (text) ui.log(text)
    })
    child.stdin.on('error', () => {})
    if (cmd === 'bash') start()
    child.on('error', (e) => reject(e.code === 'ENOENT' ? new Error(`${cmd} is not installed`) : e)).on('close', (code) => resolve({ code, out, errors }))
  })
}

export function explain(code, host, port) {
  const where = `${host}:${port}`
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return `cannot find ${host}. Check the address and your connection.`
  if (code === 'ECONNREFUSED') return `${where} refused the connection. SSH may use another port: add -- -p PORT`
  if (code === 'ETIMEDOUT') return `${where} did not answer in ${CONNECT_SECONDS} seconds. Check the address, the port, and whether a firewall or VPN is in the way.`
  return `cannot reach ${where} (${code})`
}

export function explainSsh(errors, target) {
  if (/REMOTE HOST IDENTIFICATION HAS CHANGED/.test(errors)) return 'the server key has changed. If you did not reinstall the server, stop: someone may be in the middle.'
  if (/Host key verification failed/.test(errors)) return `the server key is not trusted yet. Run "ssh ${target}" once and confirm it.`
  if (/Permission denied/.test(errors)) return `SSH login was refused. Check that "ssh ${target}" works, or pick a key: -- -i ~/.ssh/key`
  if (/timed out/i.test(errors)) return 'SSH timed out'
  return `the SSH connection failed. Check that "ssh ${target}" works.`
}

function stateFile(id) {
  const base = process.platform === 'win32' ? process.env.LOCALAPPDATA ?? homedir() : process.env.XDG_STATE_HOME ?? join(homedir(), '.local', 'state')
  return join(base, 'breachpath', `${createHash('sha256').update(id).digest('hex').slice(0, 24)}.json`)
}
function readState(file) {
  try {
    const s = JSON.parse(readFileSync(file, 'utf8'))
    return s.grade?.letter && Array.isArray(s.rows) ? s : null
  } catch { return null }
}
function saveState(file, state) {
  // The file lists weaknesses, so only the owner may read it.
  mkdirSync(join(file, '..'), { recursive: true, mode: 0o700 })
  writeFileSync(`${file}.tmp`, JSON.stringify(state), { mode: 0o600 })
  renameSync(`${file}.tmp`, file)
}

async function main(argv) {
  const split = argv.indexOf('--')
  const sshArgs = split < 0 ? [] : argv.slice(split + 1)
  const { values: opt, positionals } = parseArgs({
    args: split < 0 ? argv : argv.slice(0, split),
    allowPositionals: true,
    options: {
      local: { type: 'boolean' }, 'no-probe': { type: 'boolean' }, json: { type: 'boolean' }, 'no-save': { type: 'boolean' },
      ipv6: { type: 'string' }, 'fail-below': { type: 'string' },
      help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
    },
  })
  if (opt.version) return console.log(version)
  if (opt.help || (!opt.local && !positionals.length)) return console.log(HELP)
  const target = positionals[0]
  const minimum = opt['fail-below']?.toUpperCase()
  if (minimum !== undefined && !/^[ABCD]$/.test(minimum)) throw new Error('--fail-below takes A, B, C or D')
  if (opt.ipv6 && !net.isIPv6(opt.ipv6)) throw new Error('--ipv6 takes an IPv6 address')
  if (opt.local ? positionals.length || sshArgs.length : positionals.length !== 1) throw new Error('give one server, or --local alone')
  if (target && !/^[A-Za-z0-9_][A-Za-z0-9_.@:-]*$/.test(target)) throw new Error(`not a valid host: ${clean(target)}`)
  if (target && /(^|[@.])example\.(com|org|net)$/i.test(target)) throw new Error(`${target} is only an example. Put your own server there, like root@203.0.113.10`)

  const ui = progress()
  const script = readFileSync(COLLECTOR, 'utf8').replaceAll('\r\n', '\n')
  let result, host = null, id = 'local', user = ''
  try {
    if (opt.local) result = await collect('bash', ['-s', '--', '--progress'], script, ui)
    else {
      const cfg = await capture('ssh', ['-G', ...sshArgs, target])
      const get = (name) => cfg.match(new RegExp(`^${name} (.+)$`, 'm'))?.[1]
      host = get('hostname')
      const port = Number(get('port')) || 22
      user = host ? `${get('user')}@${host}` : target
      id = `${user}:${port}`
      ui.say(`Connecting to ${target}${host && !target.endsWith(host) ? ` (${host})` : ''}...`)
      const direct = host && [get('proxyjump'), get('proxycommand')].every((v) => !v || v === 'none')
      const problem = direct ? await connects(host, port, CONNECT_SECONDS * 1000) : null
      if (problem) throw new Error(explain(problem, host, port))
      const defaults = ['-o', `ConnectTimeout=${CONNECT_SECONDS}`, '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=4']
      result = await collect('ssh', ['-T', ...sshArgs, ...defaults, target, REMOTE], script, ui, user)
    }
    const report = parse(result.out)
    if (!report.grade) throw new Error(result.code === 255 ? explainSsh(result.errors, target) : `the collector did not finish (exit ${result.code})`)

    let open = null, notes = []
    if (host && !opt['no-probe']) {
      ui.step('Checking ports from this machine')
      ;({ open, notes } = await lookOutside(host, report.rows, opt.ipv6))
    }
    ui.stop()
    const now = { version, time: new Date().toISOString(), grade: report.grade, rows: report.rows, openPorts: open && [...open] }
    const file = stateFile(id)
    const changes = compare(readState(file), now)
    if (!opt['no-save']) {
      try { saveState(file, now) } catch (e) { console.error(`breachpath: could not save this result (${e.code})`) }
    }
    if (opt.json) console.log(JSON.stringify({ ...now, notes, changes, paths: buildPaths(report.rows, open).map(({ used, ...p }) => ({ ...p, checks: used.map((r) => r.check) })) }, null, 2))
    else console.log(render(report, open, { color: process.stdout.isTTY && !process.env.NO_COLOR, target: opt.local ? 'this machine' : target, notes, changes }))
    if (minimum && below(report.grade.letter, minimum)) {
      console.error(`breachpath: grade ${report.grade.letter} is below ${minimum}`)
      process.exitCode = 1
    }
  } finally { ui.stop() }
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((e) => { console.error(`breachpath: ${e.message}`); process.exitCode = 2 })
}
