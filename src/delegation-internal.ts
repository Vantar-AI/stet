// Delegation chain: the marks that say "this object was made by the checked path" (DELEGATION.md). Security code.
// ONLY src/delegation.ts may import this file (test/delegation-root.test.ts checks that), and the tests' helper
// test/helpers/delegation.ts, which builds roots and results by hand. Nothing here reads an environment variable: there
// is no switch. The npm package ships the bundle of src/cli.ts only, so these functions are not part of any API.
const ROOTS = new WeakSet<object>();
const CHAINS = new WeakSet<object>();

export function deepFreeze<T>(v: T): T {
  if (v && typeof v === "object" && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const k of Object.keys(v)) deepFreeze((v as Record<string, unknown>)[k]);
  }
  return v;
}

/** A frozen plain copy of the view, marked as a root. In src only verifiedRoot calls it, after the certificate check. */
export function markRoot<T extends object>(view: T): T {
  const copy = deepFreeze(JSON.parse(JSON.stringify(view)) as T);
  ROOTS.add(copy);
  return copy;
}
export const isMarkedRoot = (v: unknown): boolean => typeof v === "object" && v !== null && ROOTS.has(v);

/** Freeze the result and mark it. In src only verifyChain calls it, for a result with no problem. */
export function markChain<T extends object>(result: T): T {
  CHAINS.add(deepFreeze(result));
  return result;
}
export const isMarkedChain = (v: unknown): boolean => typeof v === "object" && v !== null && CHAINS.has(v);

/**
 * Bind the mandate object that the caller gets (`handle`) to the sha256 of the mandate bytes and to a second, private
 * parse of the same bytes (`doc`). decideChain decides on `doc`, which no caller holds: a change of `handle` changes
 * nothing. In src only rootMandate calls it.
 */
const MANDATES = new WeakMap<object, { sha256: string; doc: object }>();
export function markMandate<T extends object>(handle: T, sha256: string, doc: T): T {
  MANDATES.set(deepFreeze(handle), { sha256, doc });
  return handle;
}
export const markedMandate = (v: unknown): { sha256: string; doc: object } | undefined => (typeof v === "object" && v !== null ? MANDATES.get(v) : undefined);
