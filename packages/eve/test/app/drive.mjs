import { readFileSync, existsSync } from "node:fs";
export const B = "http://localhost:4611/eve/v1/session";
const H = (u) => ({ "content-type": "application/json", "x-user": u });
export const post = async (path, body, u = "anna") => { const r = await fetch(B + path, { method: "POST", headers: H(u), body: JSON.stringify(body) }); return r.json(); };
export const events = async (id, ms = 2500, u = "anna") => { const out = []; try { const r = await fetch(`${B}/${id}/stream`, { headers: H(u), signal: AbortSignal.timeout(ms) }); let b = ""; for await (const c of r.body) { b += new TextDecoder().decode(c); } } catch (e) {} return out; };
export const stream = async (id, ms = 3000, u = "anna") => { let b = ""; try { const r = await fetch(`${B}/${id}/stream`, { headers: H(u), signal: AbortSignal.timeout(ms) }); const d = new TextDecoder(); for await (const c of r.body) b += d.decode(c, { stream: true }); } catch {} return b.split("\n").map((l) => l.replace(/^data: /, "").trim()).filter((l) => l.startsWith("{")).flatMap((l) => JSON.parse(l).facts ?? []); };
export const show0 = (ev) => ev.filter((e) => /interaction|call\.|turn\.(settled|failed)/.test(e.type)).map((e) => { const d = e.data; const i = d.interaction ?? d; return `${e.type} ${d.callId ?? ""} ${d.outcome ?? ""} ${i.request ? JSON.stringify({ kind: i.request.kind, prompt: i.request.prompt }) : ""} ${d.error ? JSON.stringify(d.error).slice(0, 250) : ""}${d.output !== undefined ? " out=" + JSON.stringify(d.output).slice(0, 250) : ""}${d.response ? JSON.stringify(d.response).slice(0, 200) : ""}`; });
export const ask = (ev) => { const o = ev.filter((e) => e.type === "interaction.opened").map((e) => e.data.interactionId ?? e.data.interaction?.interactionId); const s = new Set(ev.filter((e) => e.type === "interaction.settled").map((e) => e.data.interactionId ?? e.data.interaction?.interactionId)); return o.filter((x) => !s.has(x)); };
export const start = async (message, u = "anna", ms) => { const r = await post("", { message }, u); const ev = await stream(r.sessionId, ms, u); return { id: r.sessionId, ev, r }; };
export const approve = async (id, iid, u = "anna", o = "approve", ms) => { const r = await post(`/${id}`, { answers: [{ interactionId: iid, optionId: o }] }, u); return { r, ev: await stream(id, ms, u) }; };
export const bank = () => existsSync(process.env.BANK) ? readFileSync(process.env.BANK, "utf8") : "";

export const show = (ev) => ev.filter((e) => /interaction\.|call\.|turn\.(settled|failed)|content\.completed/.test(e.type)).map((e) => { const d = { ...e.data }; delete d.owner; delete d.turnId; delete d.capability; return `${e.type} ${JSON.stringify(d).slice(0, 330)}`; });
export const last = (r, n = 4) => show(r.ev).slice(-n).join("\n   ");
