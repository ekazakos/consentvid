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
const wanted = new Map() // name -> Set of versions
for (const [path, entry] of Object.entries(lock.packages ?? {})) {
  if (!path || entry.link) continue
  if (!entry.resolved?.startsWith(REGISTRY)) {
    console.error(`${path}: not from ${REGISTRY} (${entry.resolved ?? 'no resolved URL'})`)
    process.exitCode = 1
    continue
  }
  const name = entry.name ?? path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length)
  if (!wanted.has(name)) wanted.set(name, new Set())
  wanted.get(name).add(entry.version)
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
      const time = (await res.json()).time ?? {}
      for (const v of wanted.get(name)) {
        const t = Date.parse(time[v])
        if (!Number.isFinite(t)) throw new Error(`no publish time for ${v}`)
        if (t > cutoff) young.push(`${name}@${v} (published ${time[v]})`)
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
