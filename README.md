# U-net Demo Age Authority

Standalone demo provider for https://gov.egress.live. This is not a government service.
Signed-in, unassigned users can declare a fictional date for the supermarket demo.
No identity verification is performed. Do not accept this credential for real age checks.
See [SETUP.md](SETUP.md) for the Neon schema, Vercel variables and rollout gates.

## Architecture

- The discovery and ownership routes remain separate. The V2 manifest declares the
  login, retirement, signed self-test, official messaging and direct issuer endpoints.
- The browser QR and Android WebView use the SDK's cookie-bound Direct Login V2.
  The WebView reports launch readiness only after account initialization. A scoped
  session is not an issuance authorization. The native wallet owns consent, holder
  binding, decryption, revocation keys and import. Only public request selectors
  and a hash of the delivery capability reach the web admission route.
- The server calculates the age in Europe/Amsterdam. A first adult declaration saves
  only a fixed demo age, not the submitted date. It cannot replace an operator record,
  a prior declaration, or a suspended subject. Existing operator records still age
  from their synthetic dates at issuance. A February 29 birthday qualifies on
  March 1 in non-leap years. The signed, encrypted credential contains age, service
  account generation and expiry. The shop must verify the range proof separately.
- SDK account locks protect immutable admission and recovery context. The recovery
  journal and signer lane commit the same operation before transmission. Receipt
  and target evidence are independent: neither a 200 nor a relayer hash publishes
  a credential. Only the matching authenticated ACK marks it delivered. Revocation
  disables delivery locally before the worker confirms its on-chain effect.
- A lost submission is reconciled against the exact saved operation. If evidence
  is unavailable or a signed operation expires ambiguously, keep the journal and
  investigate. There is deliberately no "force active", automatic re-sign or
  dashboard-password fallback. The recovery worker can also be invoked with
  `npm run worker` from a trusted process with the same server configuration.

## Local verification

Run `npm ci`, then `npm run build` (includes tests). Run `npm run test:pg` as
a non-administrator with PostgreSQL 18 tools (optionally specify PG_BIN). This
creates and stops its own password-protected loopback cluster and generates
disposable keys. Ledger, control discovery, catalog and Android bridge responses
are fixtures. These tests are not a hosted readiness result or phone acceptance.
`node scripts/migrate.js` emits the reviewed schema from the pinned SDK.

The vendor SDK tarballs match the Demo Supermarket lockfile. The age service
adapts the Safety Center 6ede13e broadcast and transport implementations and
the supermarket's required SCRAM channel-binding adapter. It shares no secrets,
databases, cookie names, subscriptions or synthetic subjects with either.
