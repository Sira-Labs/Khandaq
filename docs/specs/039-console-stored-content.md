# Spec 039 — Stored-content targets and their upload in the console

Sprint 9, story S9-4. Depends on: 026 (engagement setup in the console), 034 (artefact intake:
the upload route and its rules), 038 (the launcher that runs on the stored content). Packages:
`web/src/`, `docs/`. No API change.

## Goal

An offline run can be prepared entirely in the console. When this spec is done:

- The engagement owner adds a `model_artifact` or `dataset` target by the SHA-256 digest the
  statement of work names.
- The scope the console proposes allows such a target by exactly that digest, which is what an
  offline run needs (spec 035: content is run only when an allow rule names its digest).
- The owner uploads the target's content from the console. The API stores it only if it is the
  content the digest names (spec 034); the console shows the answer and whether content is stored.

The console adds no check of its own that anything relies on: every decision (who may upload,
the digest comparison, the size limit, write-once) stays in the API routes of specs 002 and 034.

## User story

As an assessor of a model file I am authorised to examine, I enter the digest from the statement
of work, hand over the file and see that Khandaq accepted exactly that file, without leaving the
console or composing an upload by hand.

## Interface

- **Add-target form** (`SetupPanel`, draft engagement, owner): the type list gains `Model file`
  (`model_artifact`) and `Dataset` (`dataset`). For these two the form asks for
  - `digest` (label "content digest"): `sha256:` followed by 64 hex characters. Upper-case hex
    is lowered; a bare 64-character hex value gets the `sha256:` prefix.
  - `location` (label "location", optional): where the statement of work says the content
    lives. It is recorded on the target only; Khandaq never fetches it.
  and sends `POST /targets` with `{"type", "spec": {"digest", "location"?}}`.
- **Proposed scope** (`scopeFromTargets`): a `model_artifact` or `dataset` target with a digest
  gets the allow rule `{"digest": <its digest>}` under its type. A target without a digest gets
  no rule (the form cannot describe it), as for any target the form cannot describe.
- **Target list**: a stored-content target is shown with its type, its short digest and
  `content stored` or `no content stored` (the launcher's label, spec 038), followed by the
  stored size when there is content.
- **Upload** (`TargetArtefact`, shown for these targets to the owner while the engagement is
  `draft` or `active` and no content is stored): a file field (label `content of <target id>`)
  and an `Upload content` button. It sends `PUT /targets/{id}/artefact` with the file as the
  raw body (`application/octet-stream`) through `api.uploadArtefact`.
- **`api.uploadArtefact(engagementId, targetId, content: Blob)`** returns the API's
  `ArtefactOut` (`target_id`, `sha256`, `bytes`, `stored_at`).

## Behaviour

1. **The digest is typed, not derived.** The console does not compute a digest from a chosen
   file to fill the field: the digest comes from the authorisation, and the file is checked
   against it by the API. A value that is not a SHA-256 digest is refused in the form with a
   message and nothing is sent.
2. **The scope names the digest, never the location.** A rule by location alone would let any
   content in under that name; the console never proposes one.
3. **An upload is the API's decision.** The file's bytes are sent unchanged and nothing about
   them is claimed (no digest header, no file name). On `201`/`200` the target list is read
   again and shows `content stored` with the size the API reports. On a refusal the API's
   reason is shown (`422` the content is not what the digest names, `413` too large, `409`
   closed engagement or wrong kind of target, `403`, `429`), and nothing changes.
4. **Write-once is visible.** Once content is stored there is no upload control for the target:
   the content of a target cannot be replaced (spec 034). A member who is not the owner sees the
   targets and the state and no control, in a draft engagement too.
5. **The file is not kept.** The chosen file is held by the file field until it is sent and the
   field is cleared whatever the API answers; it is not put into the query or mutation cache.
   While a file is being sent no other can be chosen, and choosing a file after a refusal
   removes the refusal, which was about the previous file.
6. **Invariant.** Nothing in this spec lets content reach a run that the API would not have
   stored and the scope lock would not have allowed: the console only calls the existing routes.

## Acceptance criteria

- [x] The form adds a `model_artifact` and a `dataset` target with the digest (normalised) and
      the optional location; an invalid digest is refused in the form and nothing is sent.
- [x] The proposed scope allows a stored-content target by its digest only; a target without a
      digest gets no rule.
- [x] The target list shows the short digest and whether content is stored, with its size.
- [x] The owner uploads a file: the bytes go to `PUT …/artefact` as `application/octet-stream`
      with the CSRF header, and the list then shows the content as stored.
- [x] A refused upload shows the API's reason, and the file field is cleared.
- [x] No upload control for a target with stored content, for a non-owner, or in a closed
      engagement.

## Test cases

Unit (`web/src/__tests__/stored-content.test.tsx`): `adds a model file by its digest`,
`normalises a bare or upper-case digest`, `refuses a value that is not a SHA-256 digest`,
`proposes a scope that names the digest and never the location`, `shows whether content is
stored`, `uploads the chosen file and shows it as stored`, `shows why the API refused the
content and forgets the file`, `takes no other file while one is being sent, and drops a refusal
when the file changes`, `shows a member the targets of a draft and whether content is stored,
without controls`, `offers no upload once content is stored, to a non-owner or in a closed
engagement`.
Unit (`web/src/__tests__/api.test.ts`): `uploadArtefact sends the bytes as an octet stream with
the CSRF token`, `uploadArtefact reports the API's refusal`.
Security: the scope test asserts no rule carries `location`; the upload test asserts the request
has no header or field that claims a digest or a name; the API's own negative tests (spec 034)
are unchanged.

## Out of scope

- Computing a digest in the browser, upload progress, resumable or chunked uploads (the API
  takes one body up to `KHANDAQ_ARTEFACT_MAX_MB`).
- Deleting or replacing stored content: not offered by the API (spec 034).
- ModelAudit and the consensus, AI-BOM, the guardrail harness: the next stories of sprint 9.
