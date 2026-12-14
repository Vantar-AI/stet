// The Buffer of the web verifier bundle. The build (scripts/build-web-verifier.ts) imports it into every
// src file that uses Buffer, so the bundle never reads or writes a global Buffer (review S-005).
// The npm `buffer` polyfill has no "base64url"; Stet uses it (disclose.ts, wba.ts). Node semantics:
// decode accepts both alphabets and no padding; encode uses - and _ and drops the padding.
import { Buffer as B } from "buffer";

const proto = B.prototype as unknown as { toString: (this: B, enc?: string, start?: number, end?: number) => string };
const toStr = proto.toString;
const from = B.from.bind(B) as (v: unknown, enc?: unknown, len?: unknown) => B;
const isEnc = B.isEncoding.bind(B);

(B as unknown as { from: unknown }).from = function (v: unknown, enc?: unknown, len?: unknown): B {
  if (typeof v === "string" && enc === "base64url") return from(v.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  return from(v, enc, len);
};
proto.toString = function (this: B, enc?: string, start?: number, end?: number): string {
  if (enc === "base64url") return toStr.call(this, "base64", start, end).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return toStr.call(this, enc, start, end);
};
(B as unknown as { isEncoding: (e: string) => boolean }).isEncoding = (e: string) => e === "base64url" || isEnc(e);

export const Buffer = B;
export default B;
