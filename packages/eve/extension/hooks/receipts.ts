import { calls, openInteractions } from "eve/events";
import { defineHook, type HookContext } from "eve/hooks";

import { endCall, pauseCalls, startCall, type Store } from "../../vendor/engine.mjs";
import { callKeyOf, getStore, takeNote } from "../lib/runtime.ts";

const TRIES = 4;

/** Four tries: eve does not run a failed hook again. */
async function tried(work: (store: Store) => Promise<unknown>): Promise<unknown> {
  for (let attempt = 1; ; attempt++) {
    try {
      await work(await getStore());
      return undefined;
    } catch (problem) {
      if (attempt === TRIES) return problem;
      await new Promise((done) => setTimeout(done, attempt * 500));
    }
  }
}

async function forAgent(store: Store, key: string, work: (root: string, agent: string) => unknown): Promise<void> {
  const agent = await store.agentOf(key);
  if (agent !== undefined) await store.run(agent, (root) => work(root, agent));
}

/** The turn waits for a person: an approval, a question or a sign-in. eve's own record says what each open call does. */
async function noteWait(turnId: string, ctx: HookContext): Promise<void> {
  const { now, view } = ctx;
  const open = calls(view).filter((c) => c.outcome === undefined);
  const parents = new Set(open.map((c) => c.parentCallId));
  const keys = (list: typeof open) => list.map((c) => callKeyOf(ctx.session.id, c.callId));
  // `startedAt` in the view is the time of the request. Only `state` says if a call started.
  const notStarted = keys(open.filter((c) => c.state === "requested" || c.state === "approval"));
  // A sign-in that a subagent needs is about its call. One for this session is about the turn only.
  const ofCalls = new Set(open.flatMap(({ callId }) => openInteractions(view, { about: { callId }, kind: "sign-in" }).map((i) => i.interactionId)));
  const own = openInteractions(view, { about: { turnId }, kind: "sign-in" }).some((i) => !ofCalls.has(i.interactionId));
  const signIn = own ? keys(open.filter((c) => c.state === "running" && c.taskId === undefined && !parents.has(c.callId))) : [];
  if (notStarted.length + signIn.length === 0) return;
  for (const k of notStarted) takeNote(k); // a start without a new check must be noted in the log
  const problem = await tried(async (store) => {
    const mine = new Map<string, { notStarted: string[]; signIn: string[] }>();
    for (const [kind, list] of Object.entries({ notStarted, signIn }) as ["notStarted" | "signIn", string[]][]) {
      for (const k of list) {
        const agent = await store.agentOf(k);
        if (agent === undefined) continue;
        if (!mine.has(agent)) mine.set(agent, { notStarted: [], signIn: [] });
        mine.get(agent)![kind].push(k);
      }
    }
    for (const [agent, list] of mine) await store.run(agent, (root) => pauseCalls(root, now, list));
  });
  if (problem !== undefined) console.error("[stet] after this pause a call may ask a person again:", problem);
}

export default defineHook({
  events: {
    // The note goes first, and with no work that can fail: from here on nobody may say that this call did not run.
    // eve starts the tool also when this hook fails, so the amount never depends on it.
    async "call.started"(event, ctx) {
      const key = callKeyOf(ctx.session.id, event.data.callId);
      if (takeNote(key)) return; // the check a moment ago said "free", in this process
      const problem = await tried((store) => forAgent(store, key, (root) => startCall(root, key)));
      if (problem !== undefined) console.error("[stet] a call started, and Stet could not note it:", problem);
    },

    async "turn.paused"(event, ctx) {
      await noteWait(event.data.turnId, ctx);
    },

    // With an approved code mode program in the same turn, eve opens the sign-in of a call and sends no turn.paused.
    async "interaction.opened"(event, ctx) {
      const { request, subject } = event.data;
      if (request.kind === "sign-in" && "turnId" in subject) await noteWait(subject.turnId, ctx);
    },

    // One signed receipt for each call that ended. A call that was free to run and did not end well may have done its
    // work: it is "unknown" and counts for the day.
    async "call.settled"(event, ctx) {
      const { callId, outcome, output, error } = event.data;
      const key = callKeyOf(ctx.session.id, callId);
      takeNote(key);
      const ended = outcome === "completed" ? "ok" : outcome === "rejected" ? "blocked" : "unknown";
      const result = output !== undefined ? JSON.stringify(output) : error !== undefined ? JSON.stringify({ error: error.code }) : undefined;
      const problem = await tried((store) => forAgent(store, key, (root, agent) => endCall(root, agent, key, ended, result)));
      if (problem === undefined) return;
      if (outcome === "rejected") return console.error("[stet] a call that did not run has no receipt:", problem);
      // The error stops the turn: the agent must not go on with a call that is not in the log. The amount stays counted.
      throw problem;
    },
  },
});
