// The errors of a document against one of the JSON schemas in schema/, as text ([] = it passes).
import Ajv2020 from "ajv/dist/2020";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export function validator(name: string): (doc: unknown) => string[] {
  const v = new Ajv2020({ strict: false, allErrors: true, validateFormats: false }).compile(JSON.parse(readFileSync(join(import.meta.dir, "..", "..", "schema", name), "utf8")));
  return (doc) => (v(doc) ? [] : (v.errors ?? []).map((e) => `${e.instancePath} ${e.message}`));
}
