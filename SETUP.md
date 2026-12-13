# Age Authority operator checklist

Target: the dedicated demo project for https://gov.egress.live only. Not Safety Center, the shop, a real identity source or a general-purpose age check. This repository does not grant catalog approval or ledger trust. Use only synthetic records and an approved demo-only check.

## 1. Neon

* Use a separate Neon project, PostgreSQL 18, preferably AWS London, with idle suspension on. Check the actual **database** dropdown shows `demo-age-authority`, not just the project name. If this is a shared project, stop and isolate it first.
* Using the owner role in SQL Editor, run [create-role.sql](scripts/create-role.sql) **once**. Keep the one result named `private_runtime_password` in your password manager. It is the password for the new restricted `age_runtime` login, not your existing Neon password. Do not post the result. Do not make this role via Neon's normal privileged role wizard.
* Then run [setup.sql](scripts/setup.sql) on that same database as owner. This step is repeatable. It installs the pinned SDK tables, source and recovery tables, scoped grants, and retirement/source-change triggers. Never grant the web role ownership or the ability to edit birthdays. Confirm as owner with:
```sql
SELECT current_database(), has_column_privilege('age_runtime','age_subjects','enabled','UPDATE') AS can_enable,
 has_column_privilege('age_runtime','age_subjects','synthetic_birth_date','INSERT') AS can_set_birth_date;
```
Expect `demo-age-authority | false | false`. Use the direct hostname from **Connect**. Construct the following URL privately with the runtime login, not the database owner. Keep both parameters:
```text
postgresql://age_runtime:RUNTIME_PASSWORD@DIRECT_HOST.neon.tech/demo-age-authority?sslmode=require&channel_binding=require
```
The code verifies TLS, hostname and SCRAM-SHA-256-PLUS. Do not turn these off. The source table is writable only by the operator. Restrict SQL editor access.

## 2. Vercel readiness

In the **Age Authority** project, set these as server-side environment variables only for the environment serving the exact canonical domain (Vercel Production for this demo project). Do not share secrets with previews. Never paste blank placeholders over current values.

| Variable | Value |
|---|---|
| UNET_PROVIDER_SERVICE_ID | demo-age-authority |
| UNET_PROVIDER_ORIGIN | https://gov.egress.live |
| UNET_PROVIDER_CLAIM_ID, UNET_PROVIDER_CLAIM_CHALLENGE, UNET_PROVIDER_CLAIM_TOKEN | Leave the three working claim values unchanged. |
| UNET_PROVIDER_DATABASE_URL | The private runtime URL from step 1. |
| UNET_PROVIDER_SESSION_SECRET | Fresh random 32 bytes or more, e.g. 64 hex characters from a password manager. |
| CRON_SECRET | A different random 32 bytes or more. |
| DASHBOARD_BROADCAST_PUBLIC_KEY_PEM | Ed25519 **public** verification PEM for the dashboard's official broadcast signer. Obtain from the platform operator or the approved public configuration used by Safety Center. Not the control, API, credential or ledger key. Do not copy any other project's secrets. |
| UNET_AGE_ISSUANCE_ENABLED | false |

The control key is fetched from the pinned issuer.egress.live discovery endpoint, not from chat. No live signer keys are needed for this step. Vercel preset Other (no framework), project root, Node 22.x, npm ci, npm run build, output public. Keep functions in London and the existing domain. Do not cache /api/ or /.well-known/ at Cloudflare. Do not redirect these requests or block OPTIONS. A custom installation command must install dev dependencies for the browser build. The daily authenticated recovery job is a backstop, not a minutely polling loop. Requests and retirement start work directly. For unresolved jobs use the same authenticated sweep through your operator environment, not a second application.

Deploy only after review. Verify both discovery URLs on the canonical HTTPS origin. Refresh the dashboard miniapp permissions if required: identity.scoped, attestations.request, attestations.refresh. Run **service readiness** in the domain dashboard. This sends a signed single-use storage probe and may submit the existing queued governance registration if it passes. Check the Public issuer's routes and registration separately; do not generate or register another signer. A local test is not a live readiness result.

## 3. After governance, before enabling issuance

1. Require active on-chain registration for `issuer:demo-age-authority` and the existing ledger signer. Run `./scripts/issuer-fields.ps1` on the original Windows account to view just public IDs and hash. Do not regenerate keys. Compare to the dashboard. Register the credential verification key/hash with the demo check as required.
2. Use a distinct approved demo age template: age / claim_range_v1, u64 claim path age, inclusive range 18 through 4294967295. Fixed validity 1 to 30 days (suggest 7), replacement after delivery, no silent renewal for the initial pilot. The live catalog must bind the exact service, issuer, request type, schema, verification key ID and accepted credential public key hash. The shop must independently pin this same check and issuer; it must not treat a demo credential as real evidence.
3. Set LEDGER_V2_CHAIN_ID, LEDGER_V2_CONTRACT_ADDRESS, LEDGER_V2_READ_URL and LEDGER_V2_RELAYER_URLS from that network's dashboard export. The read gateway must support exact reconciliation and target evidence, and two distinct HTTPS relayers are required. No validator credentials. Confirm the demo is authorized for this chain.
4. Only when ready to entrust the demo runtime with issuance, use `./scripts/issuer-fields.ps1 -CopyForVercel` locally. This optional helper copies the 12 SDK-generated UNET_ISSUER_* entries to the Windows clipboard after confirmation. Use a private, trusted PC with clipboard history, sharing and sync disabled; paste only into this demo project's environment importer, mark private fields sensitive, and let the helper clear the clipboard. Do not write plaintext files. Ensure PEMs contain actual line breaks or escaped newlines. Never upload the DPAPI file. Set UNET_AGE_REQUEST_TYPE, UNET_AGE_SCHEMA_ID, UNET_AGE_VK_ID to the exact approved values. Change UNET_AGE_ISSUANCE_ENABLED to true and redeploy after review.
5. Sign in with an isolated tester inside U-net. The first screen shows a demo reference. Independently confirm the tester; the reference is not authorization. In Neon as owner, provision a **synthetic** date only, once for that reference:
```sql
UPDATE age_subjects SET synthetic_birth_date=DATE '1990-01-01', enabled=true
WHERE reference='REPLACE_WITH_TESTERS_DEMO_UUID' AND NOT enabled AND synthetic_birth_date IS NULL;
```
Expect exactly one row. Use a different account and a recent synthetic date for the negative test. Never import a customer list, real dates, or shop IDs. Refresh status. Request in the Android wallet and verify actual wallet ACK. Browser QR provides login/status only.
6. Verify issuer revocation (set enabled=false for that exact reference and process the recovery sweep) and independent holder revocation. An unresolved ledger operation is not a verified revocation. The operator must reconcile any expired ambiguous signed operation before opening its lane; never clear a journal or reset the signer. No production trust or wallet changes are part of setup.

References: [Neon roles](https://neon.com/docs/manage/roles), [Vercel Node functions](https://vercel.com/docs/functions/runtimes/node-js), [cron limits](https://vercel.com/docs/cron-jobs/usage-and-pricing).
