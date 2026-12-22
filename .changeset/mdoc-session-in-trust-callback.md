---
'@credo-ts/core': patch
---

The `credential` verification passed to `getTrustedIssuersForVerification` now includes `mdocVerificationSessionRecord` when verifying an ISO 18013-7 Annex C (`org-iso-mdoc`) DC API response, like `openId4VcVerificationSessionRecord` for OpenID4VP. Trust can then depend on the request the mdoc was presented for.

```ts
const getTrustedIssuersForVerification: GetTrustedIssuersForVerification = async (agentContext, { verification }) => {
  if (verification.type !== 'credential') return undefined

  const check = verification.mdocVerificationSessionRecord?.metadata.get('my-app/check')
  if (check?.type === 'age') {
    return { trustedIssuers: [{ method: 'x509', issuance: governmentIssuerCertificates }] }
  }

  return undefined
}
```
