export const serviceId = 'demo-age-authority';
export const origin = 'https://gov.egress.live';
export const issuerId = 'issuer:' + serviceId;
export const verifier = 'https://verifier.egress.live';
export const control = 'https://issuer.egress.live';
export const eulaVersion = '1.0.0';

export function requireThat(condition, code = 'unavailable') {
  if (!condition) throw new Error(code);
}
export function json(data, status = 200) {
  return Response.json(data, { status, headers: { 'cache-control': 'private, no-store' } });
}
