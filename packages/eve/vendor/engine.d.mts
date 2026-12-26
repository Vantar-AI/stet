// The types of engine.mjs, which `build:engine` makes from ../../engine and the Stet source.
export interface Mandate {
  readonly agent: string;
  readonly sha256: string;
  readonly asks: boolean;
}
export interface Call {
  callKey: string;
  tool: string;
  args: Record<string, unknown>;
  notStarted?: boolean;
}
export interface Answer {
  decision: "allow" | "ask" | "deny";
  why: string;
  free?: boolean;
}
export interface Store {
  run<T>(agent: string, fn: (root: string) => T): Promise<T>;
  agentOf(callKey: string): Promise<string | undefined>;
  close(): Promise<void>;
}
export function readMandate(value: unknown): Mandate;
export function listed(mandate: Mandate, tool: string): boolean;
export function looksListed(mandate: Mandate, tool: string): boolean;
export function checkCall(root: string, mandate: Mandate, call: Call): Answer;
export function approveCall(root: string, callKey: string, approver: string): void;
export function pauseCalls(root: string, at: Date, calls: { notStarted: string[]; signIn: string[] }): void;
export function startCall(root: string, callKey: string): void;
export function endCall(root: string, agent: string, callKey: string, outcome: "ok" | "error" | "blocked" | "unknown", result?: string): boolean;
export function folderStore(dir: string, keyPem: string): Store;
export function postgresStore(pool: never, keyPem: string): Store;
