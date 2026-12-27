import type { ApprovalConfiguration, ApprovalPolicy, ApprovalResponseContext } from "eve/tools/approval";

import { approveCall, checkCall, listed, looksListed, readMandate } from "../../vendor/engine.mjs";
import { callKeyOf, getStore, isFree, takeNote } from "./runtime.ts";

export interface StetApprovalOptions {
  /** The mandate: what the agent may do. An object, or the text of the file. */
  mandate: unknown;
  /**
   * Who may approve a call that needs a person. "requester": the person whose turn made the call. A list: the principal
   * ids of your channel, with the email that the receipt names, such as { "slack:T01:U02": "anna@example.com" }. With more
   * than one channel write "<authenticator>/<principal id>": two channels can have the same id for different persons. An id with a "/" in it works only in this form.
   * Needed when the mandate has an amount or a rule that asks for a person.
   */
  approvers?: "requester" | Readonly<Record<string, string>>;
  /** A tool that is not in the mandate. "deny" (default): it does not run. "ignore": Stet does not look at it. */
  unlisted?: "deny" | "ignore";
}

// They only find tools and skills. The call they lead to is checked itself.
const FINDERS = new Set(["eve__search", "eve__skill"]);
const MAX_REASONS = 1000;

type Response = ApprovalResponseContext<Record<string, unknown>>;

type Principal = Response["response"]["principal"];

const samePrincipal = (a: Principal, b: Principal): boolean =>
  a.authenticator === b.authenticator && (a.issuer ?? "") === (b.issuer ?? "") && a.principalType === b.principalType && a.principalId === b.principalId;

/** Not a person who signed in. */
const NOBODY = new Set(["anonymous", "app", "bot", "runtime", "service", "unknown"]);

/** The reason has text of the arguments, which the model wrote: no control characters, no long quotes. Markup stays readable as its code, so that "a*b" does not look like "ab". */
export const plain = (why: string): string =>
  why
    .replace(/\p{C}/gu, "")
    .replace(/"[^"]{40,}"/g, '"..."')
    .replace(/[<>[\]`*|~\\]/g, (c) => `\\x${c.charCodeAt(0).toString(16)}`)
    .replace(/:\/\//g, ":\\x2f/")
    .slice(0, 400);

/**
 * For `approval` in agent/agent.ts: Stet looks at each tool call before it runs.
 *
 * It is an object with `request`, `response` and `prompt`, the form that eve has for a tool. eve 1.28 runs it for the
 * whole agent too, but its type for that place names only the function, so the type here says the same. Do not call it.
 */
export function stetApproval(options: StetApprovalOptions): ApprovalPolicy {
  const mandate = readMandate(options.mandate);
  const { approvers, unlisted = "deny" } = options;
  if (unlisted !== "deny" && unlisted !== "ignore") throw new Error('Stet: unlisted must be "deny" or "ignore"');
  if (mandate.asks && approvers === undefined) throw new Error('Stet: this mandate asks a person for some calls. Say who may approve: approvers: "requester", or a list of principal ids with their email');
  if (approvers !== undefined && approvers !== "requester" && (typeof approvers !== "object" || approvers === null || Object.values(approvers).some((x) => typeof x !== "string" || !/^[^\s@]+@[^\s@]+$/.test(x)))) {
    throw new Error("Stet: approvers must be \"requester\" or { principalId: email }");
  }
  const ignored = (tool: string) => unlisted === "ignore" && !listed(mandate, tool);
  const reasonKey = (callId: string, input: unknown) => JSON.stringify([callId, input]);
  const reasons = new Map<string, string>(); // for the prompt, in this process only

  const approval: ApprovalConfiguration<Record<string, unknown>> = {
    prompt: ({ callId, input, toolName }) => {
      const why = reasons.get(reasonKey(callId, input));
      return `Approve ${toolName}?${why ? ` ${why}` : ""}`;
    },
    request: async (ctx) => {
      if (FINDERS.has(ctx.toolName)) return undefined;
      if (ignored(ctx.toolName)) {
        if (!looksListed(mandate, ctx.toolName)) return undefined;
        return { type: "denied", reason: `Stet: ${ctx.toolName} is not in the mandate, but a tool with almost the same name is. Add it to tool_map` };
      }
      try {
        const input = ctx.toolInput;
        if (input !== undefined && (input === null || typeof input !== "object" || Array.isArray(input))) return { type: "denied", reason: "Stet: the arguments are not an object" };
        const store = await getStore();
        const callKey = callKeyOf(ctx.session.id, ctx.callId);
        // Only a code mode program ({ js }) is checked twice before it starts. For another call a second check is a second run.
        const notStarted = takeNote(callKey) && typeof input?.js === "string";
        const answer = await store.run(mandate.agent, (root) => checkCall(root, mandate, { args: { ...input }, callKey, notStarted, tool: ctx.toolName }));
        if (answer.free) isFree(callKey);
        if (answer.decision === "deny") return { type: "denied", reason: `Stet: ${answer.why}` };
        if (answer.decision === "ask") {
          if (approvers === undefined) return { type: "denied", reason: `Stet: ${answer.why}, and nobody is named as approver` };
          if (reasons.size >= MAX_REASONS) reasons.clear();
          reasons.set(reasonKey(ctx.callId, ctx.toolInput), plain(answer.why));
          return "user-approval";
        }
        return undefined; // the tool's own approval still counts
      } catch (error) {
        console.error("[stet] the check failed, the call does not run:", error);
        return { type: "denied", reason: "Stet: the check failed, so this call does not run. The log of the agent says why" };
      }
    },
    response: async (ctx: Response) => {
      const requester = ctx.request.principal;
      const person = ctx.response.principal;
      const no = (reason: string) => ({ reason, status: "rejected" as const });
      const onlyRequester = no("Only the person who asked for this action can answer.");
      const own = ignored(ctx.request.toolName);
      let name = person.principalId;
      if (own || approvers === undefined) {
        // The tool asks, not the mandate: the same rule as eve has without Stet.
        if (requester !== null && !samePrincipal(requester, person)) return onlyRequester;
        if (own) return { status: "allowed" as const };
      } else if (NOBODY.has(person.principalType)) {
        return no("Sign in first: this approval needs a person.");
      } else if (approvers === "requester") {
        if (requester === null || !samePrincipal(requester, person)) return onlyRequester;
      } else {
        const key = [`${person.authenticator}/${name}`, ...(name.includes("/") ? [] : [name])].find((k) => Object.prototype.hasOwnProperty.call(approvers, k));
        if (key === undefined) return no("You are not on the list of approvers for this agent.");
        name = approvers[key]!;
      }
      if (ctx.response.decision === "approve") {
        const store = await getStore();
        await store.run(mandate.agent, (root) => approveCall(root, callKeyOf(ctx.session.id, ctx.request.callId), `person:${name}`));
      }
      return { status: "allowed" as const };
    },
  };
  return approval as unknown as ApprovalPolicy;
}
