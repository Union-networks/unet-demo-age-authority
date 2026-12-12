# U-net Demo Age Authority

Staging-only issuer for the Android supermarket demonstration. The supermarket
is a different service: it verifies current eligibility and must not receive the
shopper's birth date. This is not a government issuer or an identity-proofing service.

The first increment is the private eligibility predicate, not a credential, a
verifier result, a deployed miniapp, or a right to enter the restricted shop.
Run `npm test` with Node.js 20 or later. No dependencies or network are needed.

Use only operator-provisioned synthetic birth dates attached to the authenticated
issuer-scoped account. Calculate the threshold at midnight in Europe/Amsterdam.
For this synthetic policy, a February 29 birthday falls on March 1 in non-leap
years. Never accept a birth date or an eligibility flag from the browser.

Before enabling issuance: register the distinct staging issuer, pin the approved
18+ check/profile, integrate normal wallet sign-in and acknowledged delivery,
and verify expiration, issuer revocation and holder revocation. Keep private
keys, real identity documents and operator subject records out of Git.
