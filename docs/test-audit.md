# Test audit

## 2026-12-13: cancel page colors

Gaps added to `test/pageTheme.test.ts` cover byte-for-byte default HTML, light and dark colors, ignored `muted` values, missing and invalid colors, and theme output for canceled, finished, too many tries and error responses. The tests call the endpoint handlers directly and stub the recovery operation for POST. The full suite ran and passed; a reviewer also compared ten pages with and without the option byte for byte against main. Palette fallback and odd theme values were added after review.

Gaps skipped include browser rendering and live Color Theory integration. The tests use HTML strings and a matching palette shape.

## 2026-12-02: recovery reads that fail answer failed or an empty list

Promises from the README's Approve or decline and Use lines: `useRecovery` answers `failed` when the read that looks up the link throws, and moves nothing; `listRecoveries` returns `[]` when its read throws; the error before an approval is recorded says nothing was approved. Covered by `test/recovery.test.ts > a read that fails` (2 tests, 70 for recovery, 168 in the suite), on real Payload 3.92 and in-memory MongoDB with the read made to throw. Both fail on the code before the change.

| Promise | Test |
| --- | --- |
| A failed lookup answers `failed` and writes nothing, and the link works on the next press | `… > answers failed from useRecovery, and moves nothing, so the link still works after` |
| A failed read lists nothing | `… > lists nothing from listRecoveries` |

### Gaps skipped, and why

- **The wording of the check-before-recording error.** It is a message, and no caller branches on it.
- **A press that follows a dead link.** `failed` there is covered by the cancel and finished tests of the entries below, not by a new test.
- **A real database outage.** Reads are made to throw; nothing else is mocked.

## 2026-11-29: decline, cancel, approve and use when a write fails

Promises from the README's Approve or decline, Use, Cancel and fails-closed lines: no answer says a recovery is stopped, finished or canceled unless its link no longer works, and an unclear database answer is reported as unclear, with a step the person can take. Each is mapped to `test/recovery.test.ts > a stopped, finished or canceled answer only when the link is dead` (8 tests, 68 for recovery, 166 in the suite), on real Payload 3.92 and in-memory MongoDB, with the same made-up failures as the entry below. All 8 fail on the commit before this change; the other 60 recovery tests pass on both.

| Promise | Test |
| --- | --- |
| A decline that lands with an error is a decline: holder told, link dead. One that fails, with the read after it working or not, is `unsure`, and declining again leaves the link dead | `… > declines when its write lands with an error…` |
| A cancel that lands with an error answers `canceled`, with the event and the approver told. One known not to have landed is an error, and pressing again cancels. One that can't be told is `unsure`, the page says so, and pressing again settles it | `… > cancels when the cancel lands with an error…` |
| A cancel during sending whose note lands with an error stops the approval (`gone`, link dead). One whose note fails is an error, and the approval goes ahead | `… > stops a link being sent when the cancel's note lands…` |
| A cancel after the link was used answers `finished` when its note lands with an error | `… > says finished when the note after a used link lands…` |
| The sender ending a canceled recovery with a write that lands with an error still records the cancel, `was: open` | `… > records the holder's cancel when the sender's write ending it lands…` |
| An approval's first write landing with an error approves. Failing, or landing and put back, answers `notSent` with the recovery open and approvable. Landing with no undo possible answers `notSent` saying to ask again after 15 minutes, and no link works | `… > approves when its first write lands with an error…`, `… > tells the approver to ask again after it settles…` |
| A use that lands with an error resets. In the tested failures of that one write, with the read after it working or not, the answer is `failed`, the link still works, and pressing again resets. Longer runs of database failures aren't covered by this row (see the README) | `… > resets when the link's use lands with an error…` |

### Gaps skipped, and why

- **Cancel during an approval that never finishes.** It ends as expired with no `recovery-canceled` event. The cancel was answered `canceled` and the link never works, so no answer is wrong; recording it would need to know whether the approval was recorded.
- **A cancel that landed with an error while nothing can be read.** It answers `unsure`; pressing again answers `expired`, which the page explains. The `recovery-canceled` event isn't sent for it.
- **A real database failing, or a process stopping part way.** As in the entry below.

## 2026-11-29: a reset link works only once it was sent, recorded and stored

Promises from the README's fails-closed and Cancel lines, each mapped to `test/recovery.test.ts > a link works only once it was sent, recorded and stored` (7 tests, 60 for recovery, 158 in the suite), on real Payload 3.92 and in-memory MongoDB. Database failures are made up: the test wraps the adapter's `updateOne` and the Local API `find` for the recovery collection, failing a named write before it is made, or after it lands, and reads by id from a chosen point on. Nothing else is mocked.

| Promise | Test |
| --- | --- |
| An approval's link doesn't work while it is sent or while its approval is recorded, and works after | `… > doesn't work while the approval's link is being sent or recorded…` |
| `notSent` only when the link doesn't work: each single and double failure of the check before recording, the last write (before or after landing), its undo and the read after it; a link that can't be sent with a failing undo; an approval put back can be approved again, and only the new link works | `… > leaves no working link whenever the approver is told it wasn't approved…` |
| The last write landing with an error still approves, and its link works | `… > approves when the last write lands but answers with an error` |
| `unsure` only when nothing can tell; a decline then stops the link whether it was approved or still being approved | `… > says unsure only when nothing can tell…` |
| A recovery left part way stops new requests for 15 minutes, then the account can ask again | `… > lets the account ask again once a recovery left being approved has settled` |
| A cancel before the approval is recorded: refused, never recorded, `was: open`. After: refused, link never works, `recovery-canceled` after `recovery-approved` with `was: approved`, approver told, cancel link then spent | `… > records a holder's cancel after the approval it stopped…` |
| The mailbox-only link works only once sent and recorded; its last write failing leaves no working link and lets the account ask again; a cancel while it is sent stops it, `was: link` | `… > makes a link sent by the mailbox alone work only once it was sent and recorded` |

### Mutation check

Each guard was changed in turn by a script that restores the file, and the recovery tests run. 7 of 7 caught: an approval's link working from the first write, the mailbox-only link working from the first write, reading the recovery back after a last write that failed, the last write ignoring a cancel, undoing a last write that may have landed when nothing can be read, a cancel ignoring a recovery being approved, and the 15-minute settling time.

### Gaps skipped, and why

- **A real database failing.** The failures are injected at the adapter and Local API; a real outage could fail in other places, but every recovery write and read in these steps goes through the two wrapped calls.
- **A process that stops part way.** Not simulated. A recovery left being approved has a link that doesn't work, and it stops blocking new requests after 15 minutes, which the settling test covers.
- **A decline arriving while an approval is recorded.** Its link never works either way, and the order of the two events isn't promised, so there is nothing more to hold.

## 2026-11-29: the holder's cancel link

Promises from the README's Cancel lines, each mapped to `test/recovery.test.ts > the holder's cancel link` (14 tests, 53 for recovery, 151 in the suite), on real Payload 3.92 and in-memory MongoDB. The endpoint handlers are called directly with a local request. Nothing else is mocked.

| Promise | Test |
| --- | --- |
| Refuses to start without `cancelLink`, or with one that isn't a function | `setup > adds its collection only…` |
| In the first notice, for both routes | `… > comes in the first notice…` |
| Only the hash is stored; no event carries the token | `… > keeps only the token's hash…` |
| Opening the page changes nothing, however often; a malformed token isn't put in the page; only the button cancels | `… > changes nothing when the page is opened…` |
| Stops one recovery and its link; no session, no cookie, no change to state or sessions; other recoveries untouched; the account can ask again | `… > stops that one recovery and grants nothing else…` |
| Reset first says `finished`, cancel first stops the link, both at once agree with what happened | `… > settles a cancel racing the reset link…` |
| Wrong, used, expired and declined links answer `expired`, with the same page | `… > answers a wrong, a used and an expired link…` |
| 10 tries per address, then `tooMany` (429 on the page); a site limiter that throws or answers loosely refuses | `… > is limited per address…` |
| Record, approver's message and event; nothing to tell while open; the cancel stands when mail and log fail | `… > is recorded, and the approver…` |
| No API query on the hash, signed in or not | `… > refuses any API query on the token's hash` |
| A request with no known address is counted against the link it names only; a malformed token isn't counted | `… > counts a cancel with no known address…` |
| No recovery is opened when `cancelLink` returns an empty or non-string value, or throws, by either route | `… > opens no recovery when the site's cancel link…` |
| The page's button posts to the bare path; the page sends `nosniff` | `… > changes nothing when the page is opened…` |
| The request passed to the log and the approver's message has no address or query, and the rest is intact | `… > passes the request on without its address or query` |
| `was` is `link` for a link sent by the mailbox alone; an approval still sending its link when a cancel lands is refused and never logged | `… > records what it was, and an approval never lands after it` |
| A `finished` answer stays true when the reset then fails: the link isn't put back | `… > keeps a finished answer true when the reset then fails…` |

### Mutation check

Each guard was removed in turn by a script that restores the file, and the cancel tests run. 13 of 13 caught: hashing the token, GET calling the cancel, the cancel link in each of the two first notices, a cancel ending sessions, the status condition on the write, the expiry condition, clearing the hash once used, the limiter call, a limiter that fails open, the event, the approver's message, and the collection's read access.

Added in review (2026-11-29), each removed in turn by a script that restores the file: 8 of 8 caught. Counting no-address cancels in one shared bucket, the `cancelLink` result check, the form's bare-path action, leaving the address and query out of the request passed on, the `was` value, the check before logging an approval, the guard that keeps a used link from being put back, and the `nosniff` header.

### Gaps skipped, and why

- **The page in a real browser or behind a real mail scanner.** The handlers are tested directly; GET does no lookup at all.
- **The default English `canceled` message through `payload.sendEmail`.** Same plumbing as the other messages; every test uses `send`.

### For the lead

- The older entry below lists, as of that day, that the holder had no way to cancel a recovery other than telling staff. The cancel link in this entry covers it.

## 2026-11-29: recovery

Promises from the README's Recovery section and the changelog, each mapped to `test/recovery.test.ts` (39 tests, 137 in the suite), on the same real Payload 3.92 and in-memory MongoDB. Nothing is mocked. The site's `send` and `onEvent` in the test config can be switched to throw.

| Promise | Test |
| --- | --- |
| Off unless configured; refuses to start without `link`, with odd hours, a zero limit, a non-function `after`, a non-boolean `approverNeedsTwoStep` or a clashing collection | `setup > adds its collection only…` |
| The same answer for an unknown address, an account without two-step and one with it | `asking… > answers the same…` |
| The holder is told someone asked; nothing changes yet | `asking… > tells the holder…` |
| One recovery per account at a time; 3 requests per window | `asking… > keeps one recovery…` |
| Nothing is opened, and no event left, when the holder can't be told; nothing open and the sent link dead when the request can't be logged | `asking… > opens nothing and logs nothing…` |
| The answer comes before any lookup, the same for a known and an unknown address; the default `after` starts the work without waiting | `asking… > answers before it looks anything up…` |
| Requests counted per account and address together, so another address can't use up the holder's | `asking… > counts requests per account and address…` |
| The whole flow; sessions end; the record says who, whose, when and how | `approval… > runs end to end…` |
| One refusal for nobody signed in, the person themselves, the wrong role, another location, an unknown recovery | `approval… > refuses the same way…` |
| Exact `true` only; a throwing rule refuses; no rule refuses everyone | `approval… > takes only an exact true…`, `approval… > refuses everyone when the site gives no rule` |
| The list shows only what the approver may act on | `approval… > lists only…` |
| The site's rules never see a password hash, salt or sessions | `approval… > gives the site's rules…` |
| Two approvals at once: one wins, one link | `approval… > lets one of two approvals…` |
| No approval after its time; a new request opens a fresh one | `approval… > won't approve once…` |
| Nothing approved when the link can't be sent, the approval can't be logged (the sent link then doesn't work), or there's no email adapter | `approval… > approves nothing…` |
| Declining ends an open or approved recovery and its link, and tells the holder (or records that it couldn't) | `approval… > declines…` |
| An approver without a second step is refused unless `approverNeedsTwoStep` is false | `approval… > refuses an approver who has no second step…` |
| The approver is checked again at use: moved location, or lost their second step | `approval… > checks the approver again…` |
| An account someone else looks after is approved only by the person the site names | `an account someone else looks after > …` |
| The link works once; one of two presses wins | `the emailed link > works once`, `… > lets one of two presses…` |
| The link expires; anything else answers `expired`; only the hash is stored; no token or address in events | `the emailed link > stops working…`, `… > answers expired…` |
| A failed reset leaves the link working; a log failure after the reset leaves it used | `the emailed link > still works after…` |
| `failed` and a working link when a part of the reset wasn't written; the next press finishes it | `the emailed link > says failed and keeps the link working…` |
| The reset stands when the holder can't be told, and the record says so | `the emailed link > resets even when…` |
| Mailbox-only recovery on an exact `false`; anything else needs an approver | `recovery by the mailbox alone > sends the link straight…`, `… > needs an approver…` |
| No mailbox-only recovery right after a password reset; no working link when mail fails | `… > sends nothing right after…`, `… > leaves no working link…` |
| Password resets refused after a recovery by link alone, through Payload's `resetPassword` and `passwordResetAllowed`, and allowed once the time passes; not after an approved one | `… > refuses a password reset after…`, `… > leaves password resets alone…` |
| No mailbox-only link once a password was set through the mailbox, until the second step is given again | `… > needs an approver once a password was set…` |
| A password reset ends other sessions, keeps its own, tells the holder, records it; reset links work once and expire | `after a password reset > ends the other sessions…`, `… > refuses a reset link past its time` |
| `afterPasswordReset` for a site's own form | `after a password reset > for a site's own reset form…` |
| The collection is closed to every API read and write, and out of GraphQL | `closed to the API > …` |

### Mutation check

Each guard was removed in `src/recovery.ts` by a script that restores the file afterwards, and `test/recovery.test.ts` run. 19 of 21 were caught: the own-account check, exact `true`, a throwing `canApprove`, exact `false`, a throwing `needsApproval`, link expiry, clearing the link's hash on use, approval needing an open recovery, the approve-by time, putting an approval back when it isn't sent, the missing-adapter refusal, the block after a password reset, the request limit, undoing a request nobody was told about, a decline ending the link, ending other sessions, stripping accounts before the rules see them, hiding the approver's own recovery from the list, and the reset-then-log-failure check. Not caught, each behind a second guard that is tested: the status check when the link is used (the used link's hash is already cleared), and the look for a recovery already waiting (the unique index on the live key refuses a second one).

Added in review (2026-11-29), each removed in turn by a script that restores the file, and caught: the reset block written with a link-only recovery, the `resetPassword` hook, the password-set check, answering before the work, the per-account-and-address key, the approver's own second step, the recheck at use, the whole-reset check, sending before logging at request and at approval, the decline notice, and `graphQL: false`.

### Gaps skipped, and why

- **The default English messages through `payload.sendEmail`.** Framework plumbing; every test uses `send`. The refusal with no adapter is tested.
- **Timing in milliseconds.** The test shows the answer comes before any lookup, which is what makes the time the same. A wall-clock comparison would be noisy and add nothing.
- **Next's `after` on a real host.** The site's hook is a plain function; the test passes its own.
- **Payload's forgot-password endpoint over HTTP.** Payload's own code. The tests show the reset link works once and expires.
- **`recovery-address` limits.** The same code path as the per-address limits already tested for codes.

### For the lead

- Recovery has been run only on MongoDB, and one recovery per account rests on the unique index on `liveKey`. The README says so.
- The holder has no way to cancel a recovery they didn't ask for, other than telling staff.

## 2026-11-26: the built-in limiter's race, found by the 0.2.0 release run

- Promise: no more than the limit of tries get through per account and window, however they arrive.
- The 0.2.0 Release workflow failed: 6 of 40 tries at once got through. The limiter allowed a try if it was among the window's first five by stamped time, and the time is stamped before the write, so a slow write with an earlier stamp got through after a later try had taken the last place.
- Gap added: "a slow try that stamped its time first…" holds one try's write after its stamp, runs a later try to the end, then releases it. It failed on the old code (2 of 1 place) and passes now. The limiter now counts every try in the window after recording its own and allows it only if the count is within the limit.
- Changed: the 40-at-once test keeps its upper bound and drops "at least one gets through". A burst now usually refuses all of them, which is the fail-closed side the limiter already promised. Sequential limits stay covered by the per-account, `verify()` and per-address tests.

## 2026-11-26: passkeys, after the first two reviews

- Promises added since the last entry: passkey sign-in runs Payload's login steps (operation hooks, read pipeline, failed-attempt reset) and any hook can refuse; trashed accounts can't sign in; with no known address, passkey tries share one limited bucket and a sign-in uses one try; limits must be whole numbers of at least 1; challenge purpose and owner are enforced; two answers at one counter can't both pass.
- Covered, in `test/passkeys.test.ts` (97 tests in the suite): the login-steps test, the trashed-account test, the shared-bucket tests (built-in and site limiter, one try per sign-in), the start-up refusal test (0, -1, 0.5, 1.5, NaN, Infinity, -Infinity and a string for every limit), the purpose and owner tests, and the counter test, which holds two fresh checks at the same point before the counter moves. Each was run without its protection and failed: trash filter, limit validation, one try per sign-in, purpose check, owner check, counter guard.
- Gaps skipped (and why): a sign-in race at one counter is also stopped by the database's write conflict on the account, so only the fresh-check path isolates the counter guard; Payload versions before 3.90 are refused by the peer range, not tested. Real browsers and devices stay for a manual run on a site.
- Still open from the review: checking `Origin` or content type on the endpoints, config validation for `challengeMinutes` and origins, ending the session when `onEvent` throws.

## 2026-11-25: passkeys

- Promises (ADR 0002 and the README section): discoverable, user-verified passkeys; sign-in alone starts a normal Payload session; several named passkeys; a fresh check to add and remove; single-use challenges tied to purpose and account; limits per account and address; one refusal for every sign-in problem; recovery codes and the app still work; reset removes passkeys; events carry no secrets; hidden collections; off unless configured.
- Covered: `test/passkeys.test.ts`, 38 tests, each promise above with its refusals. Mutation check in the changelog.
- Gaps skipped (and why): the counter guard in the database write, the challenge purpose check and the proof owner check each sit behind another check that a test does cover, and a deterministic test of the counter race needs two servers. Library internals (signature, RP ID hash, flags) are the library's own tests. Real browsers and devices are for a manual run on a site.

## 2026-11-22: the old-secret merge

- Promises: an old secret is merged into a record that has none, keeping the record's own fields; a record left by turnOff or a maintainer reset is a deliberate clear, so the old field is left alone; a record with a different secret is kept and the account named; an account with no record moves as before.
- Covered: `test/mfa.test.ts`, one test for each.
- Gaps skipped (and why): the docs-only CI gate is workflow plumbing.

## 2026-11-10: full self-audit

Read the README, `docs/decisions.md`, ADR 0001 and `src/`, and mapped each promise to `test/mfa.test.ts`. The baseline was 29 tests. It's now 44. Every test runs against a real Payload 3.92 with an in-memory MongoDB. Nothing here is mocked except the limiter in the key test and the clock (backdated state).

| Promise | Test |
| --- | --- |
| A code after the password once it's on; REST and GraphQL login can't carry one | `signing in > needs nothing extra…` |
| An app code works once, even inside its drift window | `signing in > uses each app code once…` |
| The code that confirmed setup can't sign in again | `fail-closed… > confirms only a pending app…` (new) |
| `confirm` needs a pending app and its right code | `fail-closed… > confirms only a pending app…` (new) |
| A recovery code is used up | `signing in > uses a recovery code once` |
| An emailed code works once | `signing in > takes an emailed code once…` |
| An emailed code expires | `fail-closed… > refuses an emailed code once it has expired` (new) |
| 3 emailed codes per window per account | `fail-closed… > sends at most three emailed codes…` (new) |
| After a new password, emailed codes are off and an outstanding one is cleared | `signing in > takes an emailed code once…`, `fail-closed… > refuses an emailed code sent before a new password…` (new) |
| The plugin blocks emailed codes by itself after Payload's `resetPassword` | `signing in > blocks emailed codes by itself…` |
| A secret that can't be opened refuses app codes; recovery codes still work; odd state counts as on | `fail-closed… > refuses app codes when the secret can't be opened…` (new) |
| `requiredFor` at sign-in; a throwing rule counts as required; the staff window ends at confirm | `who must use it > refuses a required account…` |
| `requiredFor` on every request for open sessions | `who must use it > signs out, on its next request…` |
| `requiredFor` on every refresh, including a throwing rule | `fail-closed… > refuses a refresh for an account that must have two-step…` (new) |
| Per-session expiry; one device's code doesn't extend another | `sessions… > counts a code per session…` |
| Remembered browser; an edited cookie or a new password ends it | `sessions… > a remembered browser…` |
| A new app ends a remembered browser; a value claiming more than the window is refused | `fail-closed… > ends a remembered browser when a new app is set up…` (new) |
| A remembered sign-in's session counts from the code, not from now | `fail-closed… > a remembered sign-in counts from when the code was given…` (new) |
| 5 code tries per window per account, never by address | `limits > limits per account…` |
| A per-address limit on top, shared across accounts | `fail-closed… > limits per address on top…` (new) |
| The limiter key is built inside; a throwing limiter refuses | `limits > builds the limiter's key itself…` |
| The built-in limit holds under 40 tries at once; old tries are deleted | `races… > the built-in limit…`, `races… > deletes tries older…` |
| A sign-in begun earlier can't undo two-step or reuse a code | `races… > a sign-in that began before…`, `races… > one recovery code signs in once…` |
| Moving the factor needs an app or recovery code, never an emailed one | `changing the factor > won't move two-step…` |
| Turning off with a current code | `changing the factor > turns off…` |
| `turnOff` and `newRecoveryCodesFor` refuse without two-step, refuse a wrong code, and are limited | `fail-closed… > turnOff and newRecoveryCodesFor refuse…` (new) |
| `verify` takes a good code once; one winner under concurrency | `step-up > verify() takes a good code once…` |
| `verify` refuses an account without two-step, and is limited | `fail-closed… > verify() refuses an account without two-step…` (new) |
| `statusFor`, `resetFor` | the statusFor and resetFor section below |
| `sendEmailCode` answers the same for an unknown address | `telling nothing… > sends nothing…` |
| Events carry no code, secret, email or client address in their fields | `telling nothing… > never puts a code or secret…`, `fail-closed… > never puts an email or client address…` (new) |
| The state is hidden from API reads | `telling nothing… > never puts a code or secret…` |
| Both collections are closed to every API read and write | `fail-closed… > keeps both of its collections closed…` (new) |
| The endpoint answers an unknown email like a wrong password, needs a code, sets the cookies | `the login endpoint > answers an unknown email…` |
| The endpoint ignores a trusted flag in the body, refuses a wrong code, sets the remember cookie HttpOnly and SameSite=Lax, and takes it back | `fail-closed… > the login endpoint ignores a trusted flag…` (new) |
| Secrets sealed the way the first site seals them open | `telling nothing… > opens an app secret sealed…` |
| Unmoved legacy state can't sign in; the move is explicit and repeatable | `moving state… > refuses an account with unmoved state…` |
| Refuses to start: short secret, no auth collection, API keys, legacy field declared | `refusing to start > …`, `moving state…` |
| Refuses to start: `rememberHours` not longer than the token, or a clashing collection | `fail-closed… > refuses to start when rememberHours…` (new) |

### Gaps added

The 15 tests in `fail-closed cases and refusals (full self-audit)`, listed as "(new)" above. Most are fail-closed checks or refusals that were promised but only exercised on the happy path, or not at all: an expired emailed code, the emailed-code send limit, the per-address limit, the refresh check for required accounts, the remember window's upper bound, a remembered session dated from its code, the limiter on `verify`, `turnOff` and `newRecoveryCodesFor`, write and delete access on both collections, and the endpoint ignoring a trusted flag in its body.

### Mutation check

Each guard was broken in `src/` (a Python string replace, `src/` copied first and restored after), and the suite run.

24 of 26 caught. The two not caught are guards that a stronger one already covers:

| Guard broken | Result |
| --- | --- |
| Emailed code expiry | caught |
| Emailed-code send limit | caught |
| Emailed codes refused while blocked (`acceptCode`) | caught (by the new direct check) |
| `afterPasswordSet` clears an outstanding emailed code | not caught: the block refuses the code anyway |
| Both of the two above at once | caught |
| App codes refused when the secret can't be opened | caught |
| `confirm` stores the step it used | caught |
| `confirm` refuses a wrong code | caught |
| `confirm` needs a pending app | caught |
| Remember value can't claim more than the window | caught |
| Remember value tied to the secret | caught |
| Remembered session dated from the code | caught |
| Refresh refused for a required account without two-step | caught |
| A throwing `requiredFor` counts as required | caught |
| Limiter on `verify` | caught |
| `verify` needs two-step on | not caught: with no secret, no recovery codes and no emailed code, `acceptCode` refuses every code anyway |
| Limiter on `turnOff` and `newRecoveryCodesFor` | caught |
| `turnOff` and `newRecoveryCodesFor` need two-step on | caught |
| Per-address limit | caught |
| `mfa-state` update closed | caught |
| `mfa-state` delete closed | caught |
| `mfa-attempts` read closed | caught |
| The endpoint keeps its body out of `req.context` | caught |
| Remember cookie is HttpOnly | caught |
| Startup: `rememberHours` longer than the token | caught |
| Startup: refuses a clashing collection | caught |

### Gaps skipped, and why

- **The built-in limiter's window rollover.** Plain count-since-time code; the per-account test shows the refusal, and the delete test shows the window edge.
- **Recovery codes typed in lower case or without dashes.** Convenience, not safety.
- **The per-request check runs only when `requiredFor` is set.** Cost, not safety; the reset check runs either way and is tested.
- **The issuer and label in the app link, `isOnFor`, `statusFor`'s plain reads.** Trivial, or covered by stronger tests.
- **The default email text through `payload.sendEmail`.** Framework plumbing; every test uses `sendEmailCode`.
- **Payload's own lockout, CSRF and cookie rules on the endpoint.** Payload internals.
- **Real HTTP requests to REST, GraphQL and the endpoint.** The tests call `payload.login` with no context, which is the same path. A real browser test belongs with the site wiring.

### Found, not fixed (for the lead)

- **Events carry the request, and the request carries the code and the address.** `onEvent` gets `{ type, user, req, detail }`. `detail` is clean, but `req.context.mfaCode` holds the code just entered, and `req.headers` holds the client address. Checked: after a sign-in with a recovery code, the `recovery-used` event's `req.context` was `{ mfaCode: <that code> }`. On `too-many-tries` that can be a right code that was refused, so still unused. The README says the event "never contains a code, secret or address", which is true of `detail` only. The existing test strips `req` before checking. Not fixed: the fix is either to drop `req` from events or to say plainly that `req` carries both, and that's a design call.
- **`too-many-tries` isn't sent "at most once per window"**, as ADR 0001 decision 11 says. It's sent on every refused sign-in and `verify`, and not at all from `start`, `confirm`, `turnOff` or `newRecoveryCodesFor`. The code and the ADR disagree; one should change.
- **`allowEnrollment` has no upper bound on `hours`.** The README calls it "a short window", and `resetFor` caps its window at 14 days, but `allowEnrollment` takes any number. A promise only written down.
- **`verify` accepts an emailed code.** `start`, `turnOff` and `newRecoveryCodesFor` refuse one, because it only proves the mailbox. For step-up before a sensitive action, that may be too weak. Nothing promises either way; worth deciding.
- **For the lead, bigger:** a test through real HTTP (REST login, GraphQL login and the endpoint behind the site's server) belongs with the site wiring.

## 2026-11-10 (0.1.0)

Each promise in the README and ADR 0001, and the test that proves it (`test/mfa.test.ts`):

| Promise | Test |
| --- | --- |
| A code after the password once on; REST and GraphQL can't carry one | "needs nothing extra until two-step is on…" |
| App codes used once, including within drift | "uses each app code once…" (fails without the step check) |
| Recovery codes used once; events record it without the code | "uses a recovery code once" |
| Emailed codes once; none after a new password | "takes an emailed code once…" |
| Blocked after Payload's own reset, by the plugin | "blocks emailed codes by itself…" |
| Required accounts refused; a throwing rule counts as required; the window ends at confirm | "refuses a required account…" (fails when a throw counts as not required) |
| Open sessions of newly required accounts are signed out | "signs out, on its next request…" |
| Per-session expiry; one device's code doesn't extend another | "counts a code per session…" |
| Remembered browser; edited cookie and new password end it | "a remembered browser…" |
| Per-account limit, never by address | "limits per account…" (fails with the address in the key) |
| Limiter key built inside; a throwing limiter refuses | "builds the limiter's key itself…" |
| Moving the factor needs an app or recovery code, not email | "won't move two-step…" |
| Turning off | "turns off with a current code…" |
| Step-up `verify`; one winner under concurrency | "verify() takes a good code once…" (fails without the version guard) |
| Same answer for unknown addresses | "sends nothing, and says nothing different…" |
| No codes or secrets in events; state hidden from API reads | "never puts a code or secret…" |
| Secrets sealed by the first site today open | "opens an app secret sealed the way…" |
| Endpoint: unknown email like a wrong password; needs a code; sets cookies | "answers an unknown email like a wrong password…" |
| Startup refusals (short secret, no auth collection, API keys) | "with a short app secret…" |
| A sign-in begun earlier can't turn two-step off | "a sign-in that began before two-step was confirmed…" (the reviewer's repro) |
| A recovery code signs in once against an earlier-begun sign-in | "one recovery code signs in once…" (the reviewer's repro) |
| The limiter holds under 40 tries at once, and against a slow write stamped first | "the built-in limit lets at most five…" (fails with count-then-record), "a slow try that stamped its time first…" (fails with first-by-time) |
| Old state: refused until moved, moved by an explicit run (repeatable), then signs in | "refuses an account with unmoved state…" (also proves the raw-secret key) |
| Old tries are deleted | "deletes tries older than the window…" |

Gaps, skipped with reason: the built-in limiter's window rollover (simple count-since-time code, covered by the per-account test's refusal); `rememberHours` versus `tokenExpiration` at startup (a config check, low risk). Bigger: a test against a real browser flow belongs to the site's wiring.

## 2026-11-10: statusFor and resetFor

| Promise | Test |
| --- | --- |
| statusFor gives on, since and recovery left, and nothing else; recovery counts down | `status and a maintainer's reset > reports on…` |
| resetFor clears the secret, recovery codes, emailed code and sessions; the old code, recovery codes and remembered browsers stop working; a required account must enrol once the window ends; `reset` event with the actor; bad window and unknown account refused | `status and a maintainer's reset > resets without a code…` |
| resetFor clears the account's limiter tries, and wins or retries against a racing sign-in | `status and a maintainer's reset > clears the account's limiter tries…` |

| resetFor signs the account out everywhere (unless `endSessions: false`) and keeps the email-code block | `status and a maintainer's reset > signs the account out…` |
| Sessions made before a reset stay refused at request and refresh even when written back by a racing sign-in; `endSessions: false` keeps them | `status and a maintainer's reset > signs the account out…` |
| turnOff keeps the reset time; an undated session is refused, a later one isn't, no reset means no check | `status and a maintainer's reset > signs the account out…` |
| resetFor wins against a racing write that would keep the old secret | `status and a maintainer's reset > wins against a racing write…` |

Gaps added: the five tests above; the last two after the security read (a subagent, using the plugin security checklist) found the version guard, the upper bound and the kept email block caught only elsewhere or not at all. A mutation check now catches 9 of 9 guards in these tests, after one assertion was added: kept recovery codes weren't caught at first, because a required account is refused for enrollment before any code is checked. Gaps skipped: a site's own limiter isn't cleared by resetFor (said in the README).
