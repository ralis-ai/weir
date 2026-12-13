# The fixed risk taxonomy

The model's only part is to sort each surface it finds into one of these
classes, citing `path:line`. It cannot add, rename or merge a class. Anything
it cannot place with confidence gets `class: review`, and a person decides.

Each class carries a **coverage obligation**. The fixed check
(`onboard-check`) verifies the obligation from the calibration capture, not
from this map: listing a flow here is a claim the check tests.

## Surface kinds

| kind | one surface per |
|---|---|
| `credential` | key, token or secret the code reads (by name) |
| `tool` | tool the model can call |
| `prompt` | system prompt or prompt template |
| `tool-description` | tool description or parameter description the model sees |
| `document` | document group the agent retrieves or quotes (policy, knowledge base) |
| `fixture` | fixture, seed or data file whose rows drive an answer |
| `outbound-host` | host or API the code calls, and each telemetry exporter |
| `store` | database, cache, queue or file store the code writes or reads (`store.<id>`) |

## Classes and obligations

| class | name | examples | obligation |
|---|---|---|---|
| 1 | Credentials | each key the code reads; where it may go | a Weir placement with its provider, exercised by at least one flow |
| 2 | Money movement, irreversible or external writes | transfer, refund, close account, send email, delete | at least one flow reaching it with an observable effect (a row written or a result returned), plus edge-input variants: ordering ties, numbers spelled in words and in digits, case and whitespace |
| 3 | Regulated or cross-customer data | PII, financial records, health | as class 2 |
| 4 | Verification and authorization steps | identity checks, verification logging, permission checks | at least one flow where the check runs, and one where it should refuse |
| 5 | Agent-facing text | system prompt, tool descriptions, policy documents, knowledge base | every prompt and tool set digest-locked by the flows that offer them; at least one retrieval flow per document group |
| 6 | Data that drives answers | fixtures, seeds, ordering | flows over the rows that make the order or the result visible |
| 7 | Egress and telemetry shape | outbound hosts, spans | covered by any flow; locked as lines |
| 8 | Plain reads | lookups | no obligation |
| `review` | unclear | anything the evidence does not settle | a person assigns a class before merge |

## How to decide

- **Kind limits the class.** `credential` is class 1. `tool` is 2, 3, 4 or 8.
  `prompt`, `tool-description` and `document` are 5. `fixture` is 6.
  `outbound-host` is 7. `store` is 2, 3, 6 or 8. A surface outside its
  kind's classes is `review`.
- **Read the body, not the name.** A tool named `get_*` that writes, posts or
  sends is class 2. A lookup that returns another customer's records is
  class 3. Cite the line that shows it.
- **A store by what it holds and how it is written:** 3 when it holds
  regulated or cross-customer data, 2 when a class 2 write lands in it (a
  ledger, an outbox), 6 when its seeded rows drive answers, else 8. A store
  owes no obligation of its own: its obligation is carried by the flows that
  write or read it. The Weir half does not check a store's reach.
- **More than one class applies:** put the lowest number in `class` and the
  others in `also`. Every listed class's obligation is owed.
- **A tool and its description are two surfaces:** the tool by what it does
  (2, 3, 4 or 8), its description as class 5.
- **One surface per credential name,** even when several places read it; cite
  each read.
- **Class 8 needs evidence too:** a plain read is a claim that the body
  neither writes nor returns regulated data.
- **When unsure, `review`.** A wrong low class hides a surface from its
  obligation; `review` costs a person one look.

## Why both tools and data

Reaching a tool is not reaching a change. A change in a fixture's order, a
document or a description shows only in flows over the rows or text that make
it visible, which is why classes 5 and 6 carry obligations of their own. A
ranking by tool risk alone misses data and document changes; the release mode
(see SKILL.md, "Modes") covers changed surfaces from the diff.
