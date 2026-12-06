// Fail if a package-lock.json pins any version published less than N days
// ago (default 7). `min-release-age` in .npmrc only filters new resolutions;
// `npm ci` installs the lockfile as it is, so the cooldown is enforced here.
// Node standard library only; run it before `npm ci`, i.e. before any
// third-party code.
//
//   node .github/check_lock_age.mjs app/package-lock.json [days]

import { readFileSync } from 'node:fs'

const [lockPath, daysArg = '7'] = process.argv.slice(2)
const days = Number(daysArg)
if (!lockPath || !(days >= 0)) {
  console.error('usage: check_lock_age.mjs <package-lock.json> [days]')
  process.exit(2)
}
const REGISTRY = 'https://registry.npmjs.org/'
const lock = JSON.parse(readFileSync(lockPath, 'utf8'))
// npm ci installs what `resolved` and `integrity` name, not what `version`
// says, so each entry must point at the registry's own tarball for its
// version, and its hash is compared with the registry's below.
if (!(lock.lockfileVersion >= 2) || typeof lock.packages !== 'object' || lock.packages === null) {
  console.error(`${lockPath}: needs lockfileVersion 2 or 3 with a "packages" map`)
  process.exit(1)
}
const wanted = new Map() // name -> Map(version -> integrity)
for (const [path, entry] of Object.entries(lock.packages)) {
  if (!path || entry.link) continue
  const name = entry.name ?? path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length)
  const base = name.slice(name.lastIndexOf('/') + 1)
  const expected = `${REGISTRY}${name}/-/${base}-${entry.version}.tgz`
  if (entry.resolved !== expected) {
    console.error(`${path}: resolved ${entry.resolved ?? '(none)'} is not ${expected}`)
    process.exitCode = 1
    continue
  }
  if (!entry.integrity?.startsWith('sha512-')) {
    console.error(`${path}: no sha512 integrity`)
    process.exitCode = 1
    continue
  }
  if (!wanted.has(name)) wanted.set(name, new Map())
  wanted.get(name).set(entry.version, entry.integrity)
}
if (wanted.size === 0) {
  console.error(`${lockPath}: no packages to check`)
  process.exit(1)
}

const cutoff = Date.now() - days * 86400_000
const young = []
const names = [...wanted.keys()]
async function check(name) {
  const url = REGISTRY + name.replace('/', '%2F')
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { headers: { accept: 'application/json' }, redirect: 'error' })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      const doc = await res.json()
      const time = doc.time ?? {}
      for (const [v, integrity] of wanted.get(name)) {
        const t = Date.parse(time[v])
        if (!Number.isFinite(t)) throw new Error(`no publish time for ${v}`)
        if (t > cutoff) young.push(`${name}@${v} (published ${time[v]})`)
        if (doc.versions?.[v]?.dist?.integrity !== integrity) {
          console.error(`${name}@${v}: locked integrity differs from the registry's`)
          process.exitCode = 1
        }
      }
      return
    } catch (e) {
      if (attempt >= 3) throw new Error(`${name}: ${e.message}`)
      await new Promise((r) => setTimeout(r, 2000 * attempt))
    }
  }
}
const queue = [...names]
await Promise.all(
  Array.from({ length: 8 }, async () => {
    while (queue.length) await check(queue.shift())
  }),
)
if (young.length) {
  console.error(`${lockPath}: ${young.length} locked version(s) younger than ${days} days:`)
  for (const y of young.sort()) console.error(`  ${y}`)
  process.exitCode = 1
} else if (!process.exitCode) {
  console.log(`${lockPath}: all ${names.length} packages are at least ${days} days old`)
}
