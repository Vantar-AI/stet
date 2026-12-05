# Where Stet is going

Today Stet checks the facts in one folder. The goal is bigger: the trust layer for AI agents. Any company can check any agent with one command.

When billions of agents buy, sell, answer and act for people, every action needs four answers:

| Question | Stet piece |
|---|---|
| Which facts did the agent use, and were they checked? | Certificates (v0.1, works today) |
| What did the agent do, and can anyone verify it later? | Receipts |
| What was the agent allowed to do, and for whom? | Mandates |
| Can a third party check all of this without trusting the operator? | Public logs |

## Six levels

| Level | What it adds | Closest thing that exists |
|---|---|---|
| **1. Facts inside one team** (now) | Every fact file carries a certificate. Agents only read valid facts. Every read leaves a signed receipt. | A wiki with review dates |
| **2. One open receipt format** | Any agent framework writes the same signed receipt, so tools, auditors and insurers read one format. | OpenTelemetry for traces |
| **3. Facts between companies** | A company publishes its signed facts (prices, stock, terms, policies) at a well-known URL. Other agents read and verify them instead of scraping or guessing. | DNS and TLS certificates |
| **4. Mandates** | A signed permission: which agent may do what, for whom, up to which amount. A receipt then links the facts used and the mandate used. | A power of attorney, a card spend limit |
| **5. Public transparency logs** | High-risk facts and receipts go into append-only public logs that anyone can audit. | Certificate Transparency |
| **6. Certified agents** | One signed certificate per agent: owner, mandate, facts, receipts key. Issued by Stet, checked by anyone. | A TLS certificate for a website |

## Why it matters most where money moves

- Agents start to pay and trade. Agent payment protocols already use signed mandates (for example Google's AP2). Stet should work with them, not replace them.
- Finance already has to keep a record of which data a decision used: credit, trading, model risk. A Stet receipt makes that record automatic and checkable.
- The EU AI Act requires automatic logs for high-risk AI systems. A shared receipt format is a direct way to meet it.
- Whoever insures agents needs data on how they behave. Receipts over time are that data.

## How it is run

Stet is built and run by Vantar Group LLC.

**Open to check.** The code (CLI, verify library, MCP server, GitHub Action) is MIT. Anyone can read, verify and implement the format.

**Owned to issue.** The Stet Standard, the "Stet Certified" mark, the Stet root key and the registry belong to Vantar Group LLC. Only Stet and licensed Stet auditors issue Stet Certified certificates.

**Public log.** Every certificate we issue, renew or revoke goes into a public, signed, append-only log, so nobody must trust us blindly.

Stet builds on open protocols (MCP, A2A, HTTP Message Signatures, agent payment protocols) and does not replace them.

## Works with

- **MCP and A2A** for how agents call tools and each other.
- **Agent payment protocols** for mandates and payments.
- **Hardware attestation** (for example Lucid Computing) for which model ran and where. Stet adds which facts and which permission it used. Together they give the full chain.

## One rule

Standards grow by use, not by scope. Each level ships only after the level before it has real users. The spec stays small.
