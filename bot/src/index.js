// Cloudflare Worker entry: cron only (no HTTP endpoint).
import { logError, runOnce } from './bot.js'

export default {
  // The runtime waits for the returned promise, so no ctx.waitUntil is needed.
  // A failed run is thrown after runOnce has logged it, so the Cron Events
  // dashboard shows it as an error rather than a success. What is thrown
  // carries a fixed error class only (no addresses, DIDs or server words).
  async scheduled(controller, env) {
    let summary
    try {
      summary = await runOnce(env, { now: controller.scheduledTime || Date.now() })
    } catch (e) {
      throw new Error(`bot run failed: ${logError(e)}`)
    }
    if (summary.error) throw new Error(`bot run failed: ${summary.error}`)
  },
}
