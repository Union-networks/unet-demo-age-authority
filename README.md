# U-net Demo Age Authority

Staging-only issuer for the Android supermarket demonstration. The supermarket
is a different service: it verifies current eligibility and must not receive the
shopper's birth date. This is not a government issuer or an identity-proofing service.

The read-only miniapp is served at https://gov.egress.live/ and publishes its
discovery manifest at `/.well-known/unet-miniapp.json`. Vercel serves only
`public/` after `npm run build` checks the age policy and public files. No
dependencies, private environment variables or network calls are needed to build.
The miniapp requests no permissions. The private eligibility predicate is not a
credential or a verifier result. No domain claim, issuer or login is activated
by deployment. For ownership review, the canonical domain serves a separate
server-side function at `/.well-known/unet-provider-claim.json`. Set
`UNET_PROVIDER_CLAIM_ID`, `UNET_PROVIDER_CLAIM_CHALLENGE`, and
`UNET_PROVIDER_CLAIM_TOKEN` in the Vercel environment serving that domain and
redeploy after changing them. The token must have its one-time value, not an
empty template value. If configured, `UNET_PROVIDER_SERVICE_ID` and
`UNET_PROVIDER_ORIGIN` must match the published manifest. Never put the token
in the manifest, static output, source control, or client configuration.

Use only operator-provisioned synthetic birth dates attached to the authenticated
issuer-scoped account. Calculate the threshold at midnight in Europe/Amsterdam.
For this synthetic policy, a February 29 birthday falls on March 1 in non-leap
years. Never accept a birth date or an eligibility flag from the browser.

Before enabling issuance: register the distinct staging issuer, pin the approved
18+ check/profile, integrate normal wallet sign-in and acknowledged delivery,
and verify expiration, issuer revocation and holder revocation. Keep private
keys, real identity documents and operator subject records out of Git.
