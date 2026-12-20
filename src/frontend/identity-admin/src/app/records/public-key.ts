// Accept only an explicit public RSA projection. Never submit a private JWK or pasted PEM to the operator API.
export function publicKeyMatches(raw: string | undefined, id: string) {
  if (!raw || raw.length > 4096) return false;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
    const key: Record<string, unknown> = { ...parsed };
    const fields = Object.keys(key);
    if (!fields.every((field) => ['kid', 'kty', 'alg', 'use', 'n', 'e'].includes(field))) return false;
    if (fields.length !== (raw.match(/:/g)?.length ?? 0)) return false;
    return validRsa(key, id);
  } catch {
    return false;
  }
}

function validRsa(key: Record<string, unknown>, id: string) {
  return (
    key['kid'] === id &&
    key['kty'] === 'RSA' &&
    key['alg'] === 'RS256' &&
    (key['use'] === undefined || key['use'] === 'sig') &&
    typeof key['n'] === 'string' &&
    /^[A-Za-z0-9_-]{342,}$/.test(key['n']) &&
    typeof key['e'] === 'string' &&
    /^[A-Za-z0-9_-]+$/.test(key['e'])
  );
}
