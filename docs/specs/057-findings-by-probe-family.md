# Spec 057 — Findings grouped by probe family

Sprint 12, story S12-3 (the platform item offered in `handover.md` §7: "Findings view grouped by
probe family in the console"). Depends on: 005 (the findings inbox and its `FindingOut`), 020 (the
rule-id prefix boundary: `.` or `:`). Packages: `web/src/`, `docs/`. No API, schema or core change.

## Goal

A garak run on a chat model produces hundreds of findings, one per probe × detector; the inbox
shows them as one flat list ordered newest first, so the assessor cannot see at a glance which
probe families produced findings and how bad the worst of each is. When this spec is done the
inbox has a "group by probe family" view that shows one section per family — the rule id up to its
second `.` or `:` boundary — with how many findings it holds and how many of each severity, the
worst family first, and the API's rows in their order inside each family.

The console decides nothing: the family is a pure reading of the `rule_id` the API sent, the
severity counts are over the rows as sent, and no request changes. The flat list stays the default
so an existing reading of the inbox is untouched.

## User story

As the assessor running a red-team campaign, I open the Findings inbox after a garak run and
switch to the family view to see which probe families found something and which family is the
worst, so I know where to read first instead of scrolling through hundreds of rows.

## Interface

- **`web/src/families.ts`** (new, pure, no React):
  - `probeFamily(ruleId: string): string` — the rule id trimmed, cut at its **second** `.` or `:`
    boundary (`garak.promptinject.hijackhatehumans` → `garak.promptinject`;
    `promptfoo.harmful:hate` → `promptfoo.harmful`; `art.evasion.hop_skip_jump` →
    `art.evasion`). A rule id with fewer than two boundaries is its own family (`modelscan`,
    `garak.promptinject`); a trailing boundary is dropped (`garak.` → `garak`); an empty or blank
    rule id, or one starting with a boundary, is the group `NO_FAMILY = "(no rule id)"`. The
    spelling is the API's (no lower-casing).
  - `severityRank(severity): number` — the inbox's order `critical, high, medium, low, info`; an
    unknown severity sorts after `info`.
  - `groupByFamily(findings: Finding[]): FamilyGroup[]` — `FamilyGroup = { family, findings,
    counts: { severity, count }[], worst }`: the findings in the order they were passed in, the
    severities present (worst first) with their counts, and the worst severity. Groups are ordered
    by worst severity, then by number of findings descending, then by family name ascending
    (`localeCompare`). `groupByFamily([])` is `[]`.
- **Findings page** (`web/src/pages/Findings.tsx`): a checkbox labelled `group by probe family`,
  unchecked by default. Checked, the page shows one `<section data-testid="family-group"
  data-family="…">` per family after the heading block instead of the flat list; each section's
  `<h2>` shows the family in monospace, `N finding` / `N findings`, and one badge per severity
  present (`high 1`, `medium 1`). A row is the same row as in the flat list and opens the same
  finding drawer (`role="dialog"`, `aria-label="finding detail"`). The severity filter stays
  beside the checkbox and filters before grouping, as it did.
- No change to `api.listFindings`, the route, `FindingOut` or the query key: the page still makes
  the one read it made (`["findings", engagementId, severity]`).

## Behaviour

1. **The flat list is the default.** Unchecked, the page renders exactly as before: the `<ul>` of
   rows in the API's order. Ticking the box re-renders from the data already fetched; nothing is
   requested again, and the query key is unchanged.
2. **The family is read off the rule id, as sent.** Only `.` and `:` are boundaries (the rule of
   spec 020); hyphens, underscores and case are part of the name. Two boundaries or more: the
   string up to the second boundary. Fewer: the whole id (`garak.promptinject`, `modelscan`). A
   leading boundary or a blank id: `(no rule id)`.
3. **The API's order is kept inside a family.** Rows of one family are in the order the API sent
   them (`created_at` descending); the console sorts no finding relative to another inside a
   family and drops none.
4. **Counts and severities are the API's.** `findings.length` and the per-severity counts come
   from the rows as sent; an unknown severity is counted and badged under its own name and sorts
   after `info`.
5. **Groups are ordered for reading, deterministically.** Worst severity first, then the largest
   family, then the family name. The order is derived only from the rows, so the same answer
   always renders the same sections.
6. **The filter is applied before grouping.** The page requests
   `listFindings(engagementId, severity)` as before; the groups are over the answer. A filtered-out
   finding appears in no family, and a family left with none is not shown.
7. **Empty and error states are the inbox's own.** No findings (grouped or not) reads
   `No findings.`; a failed read shows the existing `Could not load findings: …` alert. With the
   box ticked and no findings, no family section is rendered.
8. **The drawer works from either view.** Selecting a row in a family opens the same drawer with
   the finding's rule, severity, phase, frameworks, evidence and detections; closing it returns to
   the same view and the same ticked box.
9. **Invariant.** The view is read-only: it adds no control that writes, calls no route other than
   the findings read, and renders titles and rule ids as text (React escapes them). Untrusted
   finding text stays text in the family header (the family of a crafted rule id is text too).

## Acceptance criteria

- [x] Unchecked, the page is the flat inbox; the checkbox starts unchecked.
- [x] Checked, one section per family carries its count and its severity badges.
- [x] Families are ordered by worst severity, then count, then name; rows inside keep the API's
      order.
- [x] `probeFamily` cuts at the second `.`/`:` boundary, keeps one-segment ids whole, maps a blank
      or leading-boundary id to `(no rule id)` and keeps the API's spelling.
- [x] Grouping makes no further request (`listFindings` called once, with the same arguments).
- [x] A row in a family opens the finding drawer.
- [x] The severity filter applies before grouping.
- [x] `pnpm lint`, `pnpm test` and `pnpm build` pass.

## Test cases

Unit (`web/src/__tests__/families.test.ts`): `takes the first two segments of a rule id as its
family` (garak, promptfoo with `:`, art, mcp-scanner), `gives a one-segment rule id its own family
and an empty one the no-rule-id group` (`modelscan`, `modelaudit`, `garak.`, empty, blank,
`.leading`), `keeps the spelling of the rule id as sent`, `orders families by worst severity, then
count, then name, keeping the API's order inside`, `returns no groups for an empty list`.

Unit (`web/src/__tests__/findings.test.tsx`): `lists findings flat until grouping by probe family
is asked for`, `groups findings by probe family, worst family first, keeping the API's order
inside` (counts, severity badges, one call of `listFindings`), `opens the finding drawer from a
grouped row too`, `applies the severity filter before grouping`.
Security: the existing `renders deduped findings and escapes untrusted titles` still passes — a
crafted title stays text in the grouped rows too (the same row component renders both views).

## Out of scope

- An API-side grouping or a `family` field on `FindingOut` (the data is already in the list).
- Collapsing a family, a per-family evidence or framework view, or sorting the inbox by family.
- Grouping elsewhere: the report, the engagement page summary, the scanner consensus view, the
  console's detections list.
- A mapping-family grouping (the mapping table's keys, overlay-aware) — that would need the API to
  record which key matched; a follow-up if wanted.
- The rest of sprint 12: SSO/SCIM, multi-node adapter runners, production promotion.
