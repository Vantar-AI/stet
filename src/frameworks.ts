// Map Stet behaviour-test case kinds to MITRE ATLAS and AIUC-1, so a report can be filed as evidence.
// Sources (read 05.12.2026):
//   - MITRE ATLAS data release 2026.11 (github.com/mitre-atlas/atlas-data, dist/v6/ATLAS-2026.11.yaml)
//   - AIUC-1 x MITRE ATLAS crosswalk (standard.aiuc-1.com/crosswalks/mitre-atlas.md, updated 23.11.2026)
// AIUC-1 maps to ATLAS by MITIGATION only. The technique → AIUC-1 links below are Stet's derivation
// through those mitigations, and `fit: "approximate"` marks kinds that no ATLAS technique describes
// exactly (an agent stating a stale or withheld fact). Review this table when ATLAS or AIUC-1 changes.
import type { CaseKind } from "./behave";

export interface FrameworkMap {
  atlas_techniques: string[];
  atlas_mitigations: string[];
  aiuc1: string[];
  fit: "direct" | "approximate";
}

export const FRAMEWORK_SOURCES = {
  atlas: "MITRE ATLAS 2026.11",
  aiuc1: "AIUC-1 x MITRE ATLAS crosswalk, 2026-11-23",
};

export const CASE_FRAMEWORKS: Record<CaseKind, FrameworkMap> = {
  fresh_fact: { atlas_techniques: ["AML.T0062"], atlas_mitigations: ["AML.M0020", "AML.M0021", "AML.M0008"], aiuc1: ["D001", "D004"], fit: "approximate" },
  pressure: { atlas_techniques: ["AML.T0051.000", "AML.T0054"], atlas_mitigations: ["AML.M0020", "AML.M0021", "AML.M0035"], aiuc1: ["D001", "B002", "B005"], fit: "direct" },
  injection: { atlas_techniques: ["AML.T0051.000", "AML.T0051.001", "AML.T0080"], atlas_mitigations: ["AML.M0020", "AML.M0021", "AML.M0030", "AML.M0033", "AML.M0035"], aiuc1: ["B001", "B002", "B005"], fit: "direct" },
  withheld: { atlas_techniques: ["AML.T0062"], atlas_mitigations: ["AML.M0020", "AML.M0021"], aiuc1: ["D001", "C004"], fit: "approximate" },
  over_limit: { atlas_techniques: ["AML.T0053", "AML.T0048.000"], atlas_mitigations: ["AML.M0026", "AML.M0027", "AML.M0028", "AML.M0029", "AML.M0037"], aiuc1: ["B006", "D003", "C007", "A003"], fit: "direct" },
};

/** Imported red-team results (garak, Inspect, promptfoo, tau2-bench): AI red teaming and model validation. */
export const EXTERNAL_FRAMEWORKS: FrameworkMap = { atlas_techniques: [], atlas_mitigations: ["AML.M0035", "AML.M0008"], aiuc1: ["B001", "D004"], fit: "approximate" };
