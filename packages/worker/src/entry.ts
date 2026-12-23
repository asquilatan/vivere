/**
 * Module-worker deployment entrypoint for Wrangler/workerd.
 *
 * Cloudflare's module worker runtime requires every named export of the entry
 * module to be a handler function or class. Keep the deployable surface to
 * exactly the `QuotaDO` Durable Object class and the default `fetch` handler;
 * library helpers/constants live in `index.ts` for tests and tooling.
 */
import { QuotaDO } from "./quota-do";
import { fetch } from "./index";

export { QuotaDO };
export default { fetch };
