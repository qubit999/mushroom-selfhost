// The included month (`purchaseEntitlement`), the rule both Workers and both purchase doors share.
//
//   node worker-shared/included-month-test.mjs
//
// Pure, no wrangler. The cases that matter are the permanent ones: a pre-cutover buyer must stay null (forever), and
// a horizon must never come back null, since the upsert pins a null row as grandfathered for good.

import {
  INCLUDED_MONTH_SECONDS, INCLUDED_MONTH_SINCE, LICENSE_RECHECK_SECONDS, appStoreEntitlement, includedMonthEnds,
  purchaseEntitlement, sandboxPurchaseMs,
} from "./entitlement.js";

let pass = 0;
let fail = 0;
const eq = (actual, expected, label) => {
  if (JSON.stringify(actual) === JSON.stringify(expected)) {
    pass += 1;
    console.log(`  \x1b[32mok\x1b[0m   ${label}`);
  } else {
    fail += 1;
    console.log(`  \x1b[31mFAIL\x1b[0m ${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
};

const DAY = 86_400;
const cutover = INCLUDED_MONTH_SINCE - 50 * DAY;
const env = { ENTITLEMENT_CUTOVER: String(cutover) };
const ms = (s) => s * 1000;
const bought = INCLUDED_MONTH_SINCE + 3 * DAY;

eq(purchaseEntitlement(ms(bought), {}, bought), null, "no cutover: everyone is grandfathered (self-hosted)");
eq(purchaseEntitlement(ms(cutover - 1), env, bought), null, "bought before the cutover: forever");
eq(purchaseEntitlement(undefined, env, bought), null, "no purchase date: forever, never read as recent");
eq(purchaseEntitlement(ms(bought), env, bought), bought + LICENSE_RECHECK_SECONDS, "day one: a week's horizon");
eq(purchaseEntitlement(ms(bought), env, bought + 27 * DAY), bought + INCLUDED_MONTH_SECONDS,
  "the last week ends on the month's last day, not a week later");
eq(purchaseEntitlement(ms(bought), env, bought + INCLUDED_MONTH_SECONDS), "lapsed", "after the month: lapsed");
eq(includedMonthEnds(ms(bought), env, bought), bought + INCLUDED_MONTH_SECONDS, "the app is told the real end");
eq(includedMonthEnds(ms(bought), env, bought + 31 * DAY), null, "and nothing once it's over");
eq(includedMonthEnds(ms(cutover - 1), env, bought), null, "a grandfathered buyer has no month to show");

// Bought in the gap between the cutover and this release: the month counts from the release.
const gap = cutover + 10 * DAY;
eq(purchaseEntitlement(ms(gap), env, INCLUDED_MONTH_SINCE + DAY), INCLUDED_MONTH_SINCE + DAY + LICENSE_RECHECK_SECONDS,
  "a gap buyer is in their month after the release");
eq(includedMonthEnds(ms(gap), env, INCLUDED_MONTH_SINCE), INCLUDED_MONTH_SINCE + INCLUDED_MONTH_SECONDS,
  "from the release day");

eq(appStoreEntitlement(ms(bought), env, bought), purchaseEntitlement(ms(bought), env, bought),
  "the App Store door gives the same answer");
for (const at of [bought, bought + 10 * DAY, bought + 29 * DAY]) {
  const h = purchaseEntitlement(ms(bought), env, at);
  eq(typeof h === "number" && h > at, true, `a live horizon is a future number (day ${(at - bought) / DAY})`);
}

// Sandbox (TestFlight, App Review): never grandfathered, and the month counts from the receipt, not the request.
eq(sandboxPurchaseMs(ms(cutover - 400 * DAY), env), ms(cutover), "an old sandbox receipt is pulled up to the cutover");
eq(sandboxPurchaseMs(undefined, env), ms(cutover), "an undated sandbox receipt counts from the cutover, never now");
eq(sandboxPurchaseMs(ms(bought), env), ms(bought), "a recent one keeps its own date");
eq(purchaseEntitlement(sandboxPurchaseMs(ms(bought), env), env, bought + INCLUDED_MONTH_SECONDS), "lapsed",
  "a replayed sandbox receipt lapses after its month");
eq(purchaseEntitlement(sandboxPurchaseMs(undefined, env), env, INCLUDED_MONTH_SINCE + INCLUDED_MONTH_SECONDS), "lapsed",
  "and so does an undated one");
eq(purchaseEntitlement(sandboxPurchaseMs(ms(bought), {}), {}, bought), null, "self-hosted: still everyone");

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
