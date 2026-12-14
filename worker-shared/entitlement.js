// The entitlement rules both Workers must agree on, in one place.
//
// mushroom-files gates Spore Storage and mushroom-messaging gates Friends on the same
// membership, so a rule that differs by one character keeps one feature and drops the other.
// Hand-copied, nothing in either test.sh would notice a one-sided edit, and the
// `appTransactionId` binding below is exactly the kind of line that must never be fixed in
// only one place. Same pattern as ./apple-roots.js.
//
// No bare imports. `appStoreVerifiers` stays in each worker and is passed in as
// `verifiersFor`, because its `import("@apple/app-store-server-library")` must resolve against
// each worker's package.json; from this directory it would resolve from the wrong place (see
// apple-roots.js). The logic is what drifts, so that's what lives here.

const now = () => Math.floor(Date.now() / 1000);

/// How long a live membership lasts before the app must prove it again. Shorter than a billing
/// period, so a lapse is noticed within a week, and it doubles as a grace period for a failed
/// card.
///
/// One declaration for both Workers: two schedules would make a Mac re-activate twice as often.
export const LICENSE_RECHECK_SECONDS = 7 * 24 * 60 * 60;

/// Grace past a sandbox subscription's expiry. See `verifyAppSubscription`.
const SANDBOX_SLACK_SECONDS = 24 * 60 * 60;

/// Friends and file sharing come with every purchase for its first month (roadmap item 10). Never charged, nothing
/// taken up front: after it, sending and sharing ask for the membership.
export const INCLUDED_MONTH_SECONDS = 30 * 24 * 60 * 60;

/// The day the included month shipped. A purchase between the cutover and this day counts from here, so the few who
/// bought in that gap get their month too. A date after the real deploy only makes those months a little later.
export const INCLUDED_MONTH_SINCE = Date.UTC(2026, 10, 23) / 1000;

/// When a one-time purchase (Gumroad or App Store) stops carrying the membership features: `null` for forever, a
/// horizon while its included month runs, or "lapsed" after.
///
/// Buyers before ENTITLEMENT_CUTOVER are grandfathered forever, as App Store Review Guideline
/// 3.1.2(a) requires: "you should not take away the primary functionality existing users have
/// already paid for."
///
/// Cutover 0 (the default) grandfathers everyone. That makes deploying this a provable no-op,
/// lets the switch be a later config edit, and gives self-hosters (who set nothing) an install
/// that never expires.
///
/// A missing purchase date counts as pre-cutover. Apple marks `originalPurchaseDate` optional and Gumroad has
/// omitted fields before; reading absence as "bought recently" would lock an old buyer out, exactly what 3.1.2(a)
/// forbids.
///
/// The month counts from the purchase, not from a first activation, so both Workers reach the same date with no
/// state of their own and a reinstall can't restart it. Each answer is capped at one recheck window, like a
/// membership's, so the client comes back and the last week ends on the day.
export function purchaseEntitlement(purchasedMs, env, at = now()) {
  const cutover = Number(env.ENTITLEMENT_CUTOVER ?? 0);
  if (!Number.isFinite(cutover) || cutover <= 0) return null;
  // `Number.isFinite`, not `=== null`: a caller forwarding Apple's optional
  // `originalPurchaseDate` as `undefined` would get NaN, `NaN < cutover` is false, and the answer
  // would be "lapsed", the 3.1.2(a) outcome above. Anything not a real number is pre-cutover.
  if (!Number.isFinite(purchasedMs)) return null;
  const purchased = Math.floor(purchasedMs / 1000);
  if (purchased < cutover) return null;
  const ends = Math.max(purchased, INCLUDED_MONTH_SINCE) + INCLUDED_MONTH_SECONDS;
  return ends > at ? Math.min(at + LICENSE_RECHECK_SECONDS, ends) : "lapsed";
}

/// The last day of a purchase's included month, while it runs, else null. For the app to show; access itself is
/// `purchaseEntitlement`'s horizon, rechecked weekly.
export function includedMonthEnds(purchasedMs, env, at = now()) {
  if (typeof purchaseEntitlement(purchasedMs, env, at) !== "number") return null;
  return Math.max(Math.floor(purchasedMs / 1000), INCLUDED_MONTH_SINCE) + INCLUDED_MONTH_SECONDS;
}

/// The App Store side of `purchaseEntitlement`. "lapsed" isn't a refusal by itself: `activateDevice` then looks for
/// a live StoreKit subscription or a redeemed website membership.
export function appStoreEntitlement(originalPurchaseMs, env, at = now()) {
  return purchaseEntitlement(originalPurchaseMs, env, at);
}

/// The purchase date a Sandbox AppTransaction counts from. TestFlight hands these out free, so one is never
/// grandfathered: the date is pulled up to the cutover. It stays the receipt's own date otherwise, never the time of
/// the request, or every activation would start a fresh included month and a replayed receipt would never lapse.
/// App Review still gets its month, counted from its sandbox purchase.
export function sandboxPurchaseMs(originalPurchaseDate, env) {
  const cutoverMs = Math.max(0, Number(env.ENTITLEMENT_CUTOVER ?? 0) || 0) * 1000;
  return Math.max(Number.isFinite(originalPurchaseDate) ? originalPurchaseDate : 0, cutoverMs);
}

/// Whether this deployment means to gate on the cutover but has lost the var.
///
/// `wrangler deploy` replaces `vars` wholesale and `ENTITLEMENT_CUTOVER` ships commented out, so
/// one deploy from a stale config makes both rules answer NULL for everyone. Existing rows are
/// safe (the upsert's CASE only moves horizon to horizon), but a new row is permanent: the INSERT
/// writes NULL and the CASE pins it, free hosting forever unless someone hand-edits production.
/// The CASE can't catch it; it only sees the conflict path.
///
/// A self-hosted box sets neither var, so the pair is the signal: a subscription product with
/// no cutover is a misconfiguration, and the caller answers 503 rather than minting a permanent
/// grandfather. 503 because both clients treat it as soft and never latch it, unlike the 403
/// `subscription_required` §12 forbids handing a paying user.
export function entitlementMisconfigured(env) {
  const cutover = Number(env.ENTITLEMENT_CUTOVER ?? 0);
  if (Number.isFinite(cutover) && cutover > 0) return false;
  return String(env.APPSTORE_SUBSCRIPTION_PRODUCT_IDS ?? "").split(/[\s,]+/).filter(Boolean).length > 0;
}

/// Verify the JWS for an auto-renewable subscription transaction.
/// Returns `{ status, entitledUntil }` where status is "active" | "invalid" | "unconfigured".
///
/// Same verifier, roots and Production-then-Sandbox loop as each worker's
/// `verifyAppTransaction`; only the payload differs. Sandbox must work: App Review tests in-app
/// purchases there, with accelerated renewals (a month is minutes).
///
/// `verifiersFor` is the caller's own `appStoreVerifiers` (see the top of this file).
///
/// `expectedAppTransactionID` binds the subscription to the same Apple Account as the
/// credential, and it's required. Apple marks `appTransactionId` optional, but waiving the check
/// when absent makes a subscription JWS a bearer token anyone could present. Every transaction we
/// see is freshly signed and `verifyAppTransaction` already requires it, so this costs nothing.
export async function verifyAppSubscription(jws, env, expectedAppTransactionID, verifiersFor) {
  const verdict = (status, entitledUntil = null) => ({ status, entitledUntil });

  if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jws)) return verdict("invalid");

  const appAppleID = Number(env.APPSTORE_APP_APPLE_ID ?? 0);
  if (!Number.isFinite(appAppleID) || appAppleID <= 0) return verdict("unconfigured");

  // A var, so renaming a product in App Store Connect is a config edit, not a deploy. Empty
  // means not configured, which a self-hosted box never needs: its cutover is 0, so nothing asks.
  const wanted = String(env.APPSTORE_SUBSCRIPTION_PRODUCT_IDS ?? "").split(/[\s,]+/).filter(Boolean);
  if (!wanted.length) return verdict("unconfigured");

  let verifiers;
  try {
    verifiers = await verifiersFor(appAppleID);
  } catch (error) {
    console.error("appstore: verifier construction failed", error?.message ?? error);
    return verdict("unconfigured");
  }

  for (const [index, verifier] of verifiers.entries()) {
    // `verifiersFor` returns Production then Sandbox.
    const sandbox = index > 0;
    let tx;
    try {
      tx = await verifier.verifyAndDecodeTransaction(jws);
    } catch {
      continue;   // wrong environment, or not ours; try the next verifier
    }
    // "unconfigured", not "invalid". The app only sends a JWS whose product id matched
    // `StoreEntitlement.productIDMonthly` or `.productIDYearly`, so a verified transaction
    // missing from this list means our list is wrong (a typo, a renamed product). "invalid"
    // becomes a 403 `subscription_required`, which both clients latch (`markNotEntitled` /
    // `markNoServerFeatures`), so one bad config character would revoke a paid feature from
    // every subscriber, which §12 forbids. An empty var already fails soft with 503; a wrong one
    // must too.
    if (!wanted.includes(tx.productId)) return verdict("unconfigured");
    if (tx.revocationDate) return verdict("invalid");
    // Required, not "checked when present", or a subscription JWS is a bearer token: anyone
    // could present a published one beside their own app transaction for as long as it lived.
    // `verifyAppTransaction` already requires it; this path has no reason to be more generous.
    if (typeof tx.appTransactionId !== "string" || !tx.appTransactionId) return verdict("invalid");
    if (tx.appTransactionId !== expectedAppTransactionID) return verdict("invalid");
    // One recheck window of slack past the raw expiry, and not out of generosity.
    //
    // Apple leaves `expiresDate` in the past during a billing grace period, while it's still
    // collecting and `Transaction.currentEntitlements` still hands the app the transaction.
    // Refusing on the raw date answers 403 `subscription_required` to a subscriber mid-retry,
    // which both clients latch and persist (`markNotEntitled` / `markNoServerFeatures`, plus
    // `activationBlocked`). CLAUDE.md §12: "never lock a paying user out".
    //
    // Sandbox gets a day. Anyone with a TestFlight build can buy there for free, and a week per
    // free purchase is a free membership. Not zero: accelerated renewals stop within about an
    // hour, and App Review mid-session must not see Friends refused.
    const expires = typeof tx.expiresDate === "number" ? tx.expiresDate : 0;
    const slack = sandbox ? SANDBOX_SLACK_SECONDS : LICENSE_RECHECK_SECONDS;
    if (expires <= Date.now() - slack * 1000) return verdict("invalid");
    // The same horizon a Gumroad membership gets, never Apple's own expiry. Apple refunds are
    // invisible here (that needs App Store Server Notifications V2 and a webhook), so a yearly
    // transaction's `expiresDate` would be a horizon up to 365 days out that nothing could take
    // back. The client re-activates when it lapses and presents whatever
    // `Transaction.currentEntitlements` holds then: the renewal, or nothing.
    //
    // Capped at expiry plus the slack, so a lapsed subscriber activating near the end of the
    // grace window gets what's left of it, not a fresh week.
    return verdict("active", Math.min(now() + LICENSE_RECHECK_SECONDS, Math.floor(expires / 1000) + slack));
  }
  return verdict("invalid");
}

// MARK: Setapp

/// How long a verified Setapp subscription buys before the app has to prove it again.
///
/// Exactly 24 hours, shorter than `LICENSE_RECHECK_SECONDS` on purpose. Setapp's terms ask for
/// an access check "every session or at minimum once per 24 hours", and this horizon expiring is
/// the only re-check trigger, so the horizon is the cadence. Longer quietly breaks that.
///
/// Its own constant: two vendors' rules, and one number serving both would drift into breaking
/// whichever it wasn't chosen for.
export const SETAPP_RECHECK_SECONDS = 24 * 60 * 60;

/// Whether this deployment can talk to Setapp at all.
///
/// Both halves: the client id names the app and the secret proves we're it. Same idea and same
/// soft 503 as `entitlementMisconfigured` above.
///
/// This keeps the Setapp branch inert until configured: the code and migrations can ship
/// without affecting anything. A self-hosted box sets neither and is refused here rather than at
/// a network boundary it can't cross anyway (`globalOutbound = no-internet`).
export function setappMisconfigured(env) {
  return !env.SETAPP_CLIENT_ID || !env.SETAPP_CLIENT_SECRET;
}

// Setapp's API sits behind Cloudflare, which answers 403 with no body to a request without a
// User-Agent, and a Worker's fetch sends none.
const SETAPP_USER_AGENT = "mushroom-worker/1";

/// Exchange a Setapp authorization code for the answer to one question: may this person use our
/// app right now?
///
/// Returns `{ status, userID }` where status is:
///   "active"      - Setapp says yes. `userID` is the stable account id to key the licence on.
///   "refused"     - Setapp says no (lapsed, cancelled, refunded). A real answer, not an error.
///   "invalid"     - the code was rejected: expired, already spent, or not ours.
///   "unreachable" - Setapp could not be asked. Transient, and the caller answers 503.
///
/// The code is single-use and short-lived (20 minutes). It's exchanged inline and the tokens
/// thrown away: nothing stored, no refresh token, no background job. The next check comes when
/// the licence horizon expires and the client activates with a fresh code. So the app must never
/// cache a code: each Worker spends its own, and a reused one comes back "invalid".
///
/// `SETAPP_API_BASE` is only for pointing the test harness at a stub; production sets nothing.
export async function verifySetappAccess(code, env, fetchImpl = fetch) {
  const base = env.SETAPP_API_BASE ?? "https://vendor-api.setapp.com";
  const verdict = (status, userID = null) => ({ status, userID });

  let token;
  try {
    // Per their OpenAPI spec (docs.setapp.com/reference/post_token): form-encoded, client id and
    // secret as HTTP Basic, and a grant type of its own for codes from the framework. Plain
    // `authorization_code` is for Sign in with Setapp codes and refuses ours.
    const response = await fetchImpl(`${base}/auth/v1/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
        "user-agent": SETAPP_USER_AGENT,
        authorization: `Basic ${btoa(`${env.SETAPP_CLIENT_ID}:${env.SETAPP_CLIENT_SECRET}`)}`,
      },
      body: new URLSearchParams({ grant_type: "authorization_code_by_setapp_library", code }).toString(),
    });
    // 400 means a bad code, which retrying won't fix; 5xx and 429 are Setapp having a moment.
    // The client latches one and not the other. 401 is `invalid_client`: our id or secret, never
    // the subscriber's licence (§12), so it's unreachable like the scope errors below.
    if (response.status === 429 || response.status >= 500) return verdict("unreachable");
    if (response.status === 401) return verdict("unreachable");
    if (!response.ok) {
      // A bad code is ours to refuse; anything else in a 400 means our request is wrong, and
      // telling the subscriber `bad_license` for that is the §12 mistake again. Setapp runs
      // league/oauth2-server, which reports a spent, expired or garbled code as
      // `invalid_request` with a hint naming the authorization code, not as `invalid_grant`.
      const body = await response.json().catch(() => ({}));
      const error = body?.error;
      const hint = `${body?.hint ?? ""} ${body?.error_description ?? ""}`;
      // "Authorization code was not issued to this client" names the code too, but it means the
      // app's client id and ours differ: our deploy, never the subscriber's licence.
      const badCode = error === "invalid_grant"
        || (error === "invalid_request" && /authorization code/i.test(hint)
            && !/not issued to this client/i.test(hint));
      if (response.status === 400 && badCode) {
        console.error(`setapp token exchange: bad code: ${error ?? "?"}: ${hint.trim()}`);
        return verdict("invalid");
      }
      console.error(`setapp token exchange refused: ${response.status} ${error ?? "?"}: ${hint.trim()}`);
      return verdict("unreachable");
    }
    const body = await response.json();
    token = body?.access_token;
    if (typeof token !== "string" || !token) {
      console.error("setapp token exchange: 200 with no access_token");
      return verdict("invalid");
    }
  } catch {
    return verdict("unreachable");
  }

  const authed = (path) => fetchImpl(`${base}/resource/v1${path}`, {
    method: path === "/userinfo" ? "GET" : "POST",
    headers: { authorization: `Bearer ${token}`, accept: "application/json", "user-agent": SETAPP_USER_AGENT },
  });

  let userID;
  try {
    const response = await authed("/userinfo");
    if (response.status === 429 || response.status >= 500) return verdict("unreachable");
    // As in `/application/access` below: the token was just minted from our client id and
    // secret (so the code is good), and a 401 or 403 is our scope or deploy. `invalid` would
    // answer 403 `bad_license` and tell a paying subscriber their licence is bad, which §12
    // forbids.
    if (response.status === 401 || response.status === 403) return verdict("unreachable");
    if (!response.ok) {
      console.error(`setapp userinfo: ${response.status}`);
      return verdict("invalid");
    }
    const body = await response.json();
    userID = setappUserID(body?.data?.id);
    if (!userID) {
      console.error(`setapp userinfo: no usable id (${typeof body?.data?.id})`);
      return verdict("invalid");
    }
  } catch {
    return verdict("unreachable");
  }

  try {
    const response = await authed("/application/access");
    if (response.status === 429 || response.status >= 500) return verdict("unreachable");
    // A 403 is our scope problem, not the user's. Unreachable, not a refusal, so a misconfigured
    // deploy can't tell a paying subscriber they've lapsed (§12).
    if (response.status === 401 || response.status === 403) return verdict("unreachable");
    if (!response.ok) {
      console.error(`setapp application/access: ${response.status}`);
      return verdict("invalid");
    }
    const body = await response.json();
    if (body?.data?.granted !== true) console.error(`setapp application/access: granted ${body?.data?.granted}`);
    return body?.data?.granted === true ? verdict("active", userID) : verdict("refused");
  } catch {
    return verdict("unreachable");
  }
}

/// The user id, canonicalised to a decimal string.
///
/// The licence hash is `sha256("setapp:" + this)`, so the string matters, not the value: if
/// Setapp sent `12345` one day and `"12345"` the next, a naive read gives one person two hashes
/// and their Friends identity is refused as someone else's. A number is accepted only as a safe
/// integer, written back in the one spelling this function produces.
///
/// Their docs type the id as a string, and real ones aren't all digits (seen 2026-12-14: refusing
/// them refused every Setapp user). So any other string is an opaque id, kept exactly as sent:
/// case folding or other tidying could merge two people onto one licence. Digits keep their one
/// spelling, as above.
///
/// Anything else (float, huge number, object, empty or control characters) is rejected: a hash is
/// forever, and guessing at an unseen shape is how the wrong one gets baked in.
export function setappUserID(raw) {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (/^[0-9]+$/.test(trimmed)) return String(BigInt(trimmed));
    return trimmed.length > 0 && trimmed.length <= 256 && !/[\u0000-\u001f\u007f]/.test(trimmed) ? trimmed : null;
  }
  if (typeof raw === "number") {
    return Number.isSafeInteger(raw) && raw >= 0 ? String(raw) : null;
  }
  return null;
}
