// offerDeal and acceptDeal for tests of the format and of stet deal verify: a pass that no gate made. What the gate
// does is tested in test/deal-gate.test.ts, with the real one.
import type { AgentCert } from "../../src/agentcert";
import * as D from "../../src/deal";
import type { DealPass } from "../../src/dealgate";
import type { Approval } from "../../src/approval";
import type { Presentation } from "../../src/disclose";
import { canonical, sha } from "../../src/keys";
import { writeReceipt } from "../../src/receipts";

export function testPass(root: string, cert: AgentCert, role: string, deal: D.Deal, i: 0 | 1, receipts = true, approval?: Approval): DealPass {
  const me = { role, agent: cert.agent.id, cert_sha256: sha(canonical(cert)) };
  const signed = (d: D.Deal) => void (receipts && writeReceipt(root, { kind: "deal", agent: me.agent, tool: i ? "deal_accept" : "deal_offer", facts: [], deal_sha256: D.dealSha(d) }));
  return { cert, role, draft_sha256: sha(canonical(D.draftOf(deal, i, me))), approval, signed } as unknown as DealPass;
}
export function offerDeal(root: string, cert: AgentCert, terms: D.DealTerms, role = "buyer", receipts = true, to?: AgentCert | Presentation): D.Deal {
  const draft = D.draftOffer(cert, terms, to);
  return D.offerDeal(root, draft, testPass(root, cert, role, draft, 0, receipts));
}
export function acceptDeal(root: string, cert: AgentCert, offer: D.Deal, role = "seller", receipts = true, certs: (AgentCert | Presentation)[] = []): D.Deal {
  D.checkOffer(cert, offer, role, certs);
  return D.acceptDeal(root, offer, testPass(root, cert, role, offer, 1, receipts), certs);
}
