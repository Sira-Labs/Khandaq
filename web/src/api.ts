// API client for the Khandaq console (same origin, behind the web app's /api proxy).
//
// Production sign-in is the OIDC backend-for-frontend of spec 008: the browser holds only the
// server's session cookie, and every state-changing request must echo the session's CSRF token in
// X-Khandaq-CSRF. `me()` loads that token. The X-Khandaq-Dev-User header is the development stub
// only — the API ignores it in production — and is sent only while the API reports `auth: "dev"`.

const DEV_USER_KEY = "khandaq-dev-user";
const CSRF_HEADER = "X-Khandaq-CSRF";
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

let csrfToken: string | null = null;
let devMode = false;

export function getDevUser(): string {
  try {
    return localStorage.getItem(DEV_USER_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setDevUser(email: string): void {
  try {
    localStorage.setItem(DEV_USER_KEY, email);
  } catch {
    /* ignore */
  }
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

/** How a person signs in at the realm: Google or GitHub through its broker, or a passkey. */
export type SignInMethod = "google" | "github" | "passkey";

/** Where a sign-in button goes: the API starts the OIDC login with `method` and returns to `next`. */
export function loginUrl(next: string, method: SignInMethod = "google"): string {
  const safeNext = next.startsWith("/") && !next.startsWith("//") ? next : "/";
  return `/api/auth/login?method=${method}&next=${encodeURIComponent(safeNext)}`;
}

function headersFor(method: string, contentType = "application/json"): Record<string, string> {
  const headers: Record<string, string> = { "Content-Type": contentType };
  const dev = getDevUser();
  if (devMode && dev) headers["X-Khandaq-Dev-User"] = dev;
  if (!SAFE_METHODS.has(method) && csrfToken) headers[CSRF_HEADER] = csrfToken;
  return headers;
}

async function errorFrom(res: Response): Promise<ApiError> {
  let detail = res.statusText;
  try {
    const data = await res.json();
    if (data?.detail) detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
  } catch {
    /* ignore */
  }
  return new ApiError(res.status, detail);
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    headers: headersFor(method),
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) throw await errorFrom(res);
  const ct = res.headers.get("content-type") ?? "";
  return (ct.includes("application/json") ? await res.json() : undefined) as T;
}

/** Send raw bytes (spec 039): the body is the content itself, with nothing claimed about it. */
async function sendBytes<T>(method: string, path: string, content: Blob): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    headers: headersFor(method, "application/octet-stream"),
    credentials: "same-origin",
    body: content,
  });
  if (!res.ok) throw await errorFrom(res);
  return (await res.json()) as T;
}

/** Send the body as the request itself (a trace export, spec 052): not wrapped in a JSON field. */
async function postRaw<T>(path: string, body: string | Blob): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method: "POST",
    headers: headersFor("POST", "application/json"),
    credentials: "same-origin",
    body,
  });
  if (!res.ok) throw await errorFrom(res);
  return (await res.json()) as T;
}

/** A file the API serves for saving (evidence, report exports): bytes plus the server's name. */
export interface Download {
  blob: Blob;
  filename: string;
}

function filenameFrom(res: Response, fallback: string): string {
  const cd = res.headers.get("content-disposition") ?? "";
  const match = /filename="([^"]+)"/.exec(cd);
  return match ? match[1] : fallback;
}

async function download(path: string, fallback: string): Promise<Download> {
  const res = await fetch(`/api${path}`, {
    method: "GET",
    headers: headersFor("GET"),
    credentials: "same-origin",
  });
  if (!res.ok) throw await errorFrom(res);
  return { blob: await res.blob(), filename: filenameFrom(res, fallback) };
}

/** Save a download through a short-lived object URL. Never rendered in the console's origin. */
export function saveDownload({ blob, filename }: Download): void {
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

export interface Me {
  id: string;
  email: string;
  display_name: string | null;
  org_role: string;
  csrf_token: string | null;
  auth: "session" | "token" | "dev";
}

/** The roles a member can have on an engagement, as the API stores them (spec 002, 062). */
export const MEMBER_ROLES = ["owner", "operator", "analyst", "viewer"] as const;

/** One member of an engagement with their role there (spec 002, 052). */
export interface Member {
  user_id: string;
  role: string;
  email: string | null;
}

/** What an accepted trace import answered (spec 049): its counts, never any span text. */
export interface TraceImportOut {
  import_id: string;
  source: string;
  payload_sha256: string;
  payload_bytes: number;
  spans_total: number;
  spans_kept: number;
  spans_stored: number;
  spans_duplicate: number;
  spans_skipped: number;
  traces: number;
  imported_at: string;
}

export interface Engagement {
  id: string;
  name: string;
  client: string | null;
  state: string;
  owner_user_id: string;
  authorisation_ref: string | null;
}

export interface Target {
  id: string;
  type: string;
  spec: Record<string, unknown>;
  /** Whether a write-only credential is stored for the target (spec 028). Never the value. */
  has_credential?: boolean;
  credential_updated_at?: string | null;
  /** Whether the content of a model or dataset target is stored (spec 034), and its size. */
  has_artefact?: boolean;
  artefact_bytes?: number | null;
}

/** What storing a target's content returns (spec 034): its digest and size, never the bytes. */
export interface ArtefactStatus {
  target_id: string;
  sha256: string;
  bytes: number;
  stored_at: string;
}

/** What setting a target credential returns (spec 028): its status, never the value. */
export interface CredentialStatus {
  has_credential: boolean;
  version: number;
  updated_at: string;
}

/** An engagement's scope document (spec 002); `locked` once the engagement is active. */
export interface Scope {
  engagement_id: string;
  version: number;
  allow: Record<string, Record<string, unknown>[]>;
  deny: Record<string, unknown>[];
  roe: Record<string, unknown>;
  locked: boolean;
}

export interface ScopeIn {
  allow: Record<string, Record<string, unknown>[]>;
  deny: Record<string, unknown>[];
  roe: Record<string, unknown>;
}

export type TargetType = "llm_endpoint" | "agent" | "mcp_server" | "model_artifact" | "dataset";

/** The statuses a finding can have, in the API's stored spelling and order (spec 060). */
export const FINDING_STATUSES = ["open", "triaged", "accepted_risk", "fixed", "false_positive"] as const;

export interface Finding {
  id: string;
  fingerprint: string;
  rule_id: string;
  title: string | null;
  severity: string;
  status: string;
  phase: string | null;
  mappings: { framework: string; id: string }[];
  evidence: string[];
  also_found_by: string[];
}

export interface Run {
  id: string;
  adapter: string;
  state: string;
  reject_reason: string | null;
  target_id: string | null;
  created_at?: string;
  started_at?: string | null;
  ended_at?: string | null;
}

/** The `evidence` block of an exported report (spec 013): the ledger pin it was bound to. */
export interface ReportPin {
  root: string | null;
  count: number;
}

export interface ReportVerify {
  ok: boolean;
  pinned: ReportPin;
  current: ReportPin;
  appended_since: number | null;
  issued: boolean;
  verify: { ok: boolean; count: number; broken_at?: number; reason?: string };
}

export type RunParams = Record<string, unknown>;

/** A registered adapter (spec 027). `paces_requests` is false for one that cannot hold a rate cap. */
export interface Adapter {
  name: string;
  version: string;
  phases: string[];
  frameworks: string[];
  builtin: boolean;
  paces_requests: boolean;
  /** True when the run's forwarder holds a declared `rate_per_minute` for it (spec 032). */
  forwarder_paced?: boolean;
  /** True for an adapter that uses a target's stored credential (spec 028). */
  accepts_credential?: boolean;
  /** True for an adapter that reaches no network and runs on stored content (spec 035). */
  offline?: boolean;
  /** The stored contents an offline adapter is handed: `model`, `dataset` (spec 037). */
  inputs?: string[];
}

/** A scanner and its latest succeeded run on a model target, if it has one (spec 041). */
export interface ScannerRun {
  adapter: string;
  run_id: string | null;
  adapter_version: string | null;
  ended_at: string | null;
}

export interface ConsensusSubject {
  member: string;
  name: string;
  reported_by: Record<string, { finding_id: string; severity: string }>;
  /** `all`, `only` or `unconfirmed`: the API's verdict, shown as it is (spec 042). */
  agreement: string;
}

export interface NotComparable {
  adapter: string;
  finding_id: string;
  rule_id: string | null;
  severity: string;
  title: string | null;
}

/** What both model scanners report about a target, and what only one does (spec 041). */
export interface ScannerConsensus {
  target_id: string;
  scanners: ScannerRun[];
  complete: boolean;
  subjects: ConsensusSubject[];
  not_comparable: NotComparable[];
  summary: { agreed: number; only: Record<string, number>; not_comparable: Record<string, number> };
}

/** What changed against the previous run of the same corpus (spec 045). */
export interface GuardrailDrift {
  previous_run_id: string;
  attack_block_rate_delta: number;
  false_positive_rate_delta: number;
  /** Prompt indices in the corpus: attack prompts let through now, or blocked now. */
  regressed: number[];
  improved: number[];
  new_false_positives: number[];
  resolved_false_positives: number[];
  /** The API's verdict; the console shows it and derives none of its own (spec 046). */
  worsened: boolean;
}

/** One guardrail-replay run: its rates and its drift against the previous run of its corpus. */
export interface GuardrailRun {
  run_id: string;
  adapter_version: string | null;
  ended_at: string | null;
  corpus_sha256: string;
  attacks_total: number;
  attacks_blocked: number;
  attack_block_rate: number;
  benign_total: number;
  benign_blocked: number;
  false_positive_rate: number;
  baseline: boolean;
  drift: GuardrailDrift | null;
}

/** The guardrail-regression harness view of an agent target: its runs, newest first (spec 045). */
export interface GuardrailHistory {
  target_id: string;
  runs: GuardrailRun[];
}

/** One imported trace as `GET …/traces` summarises it, newest last span first (spec 049). */
export interface TraceSummary {
  trace_id: string;
  spans: number;
  first_started_at: string;
  last_ended_at: string;
  models: string[];
  error_spans: number;
  /** Null when no span of the trace has a token count. */
  input_tokens: number | null;
  output_tokens: number | null;
}

/** One stored span: its scalars and a digest of what it carried, never the text (spec 049). */
export interface Span {
  span_id: string;
  parent_span_id: string | null;
  trace_id: string;
  name: string;
  operation: string | null;
  system: string | null;
  model: string | null;
  /** `unset` | `ok` | `error`, as stored. */
  status: string;
  started_at: string;
  ended_at: string;
  duration_ms: number;
  input_tokens: number | null;
  output_tokens: number | null;
  content_sha256: string;
  import_id: string;
}

/** One trace's spans in time order (spec 049). */
export interface Trace {
  trace_id: string;
  spans: Span[];
}

/** One entry of the incident timeline: a canonical finding or an imported span (spec 049). */
export interface TimelineEntry {
  kind: "finding" | "span";
  at: string;
  finding_id?: string | null;
  run_id?: string | null;
  rule_id?: string | null;
  title?: string | null;
  severity?: string | null;
  status?: string | null;
  trace_id?: string | null;
  span_id?: string | null;
  name?: string | null;
  operation?: string | null;
  model?: string | null;
  span_status?: string | null;
  duration_ms?: number | null;
  input_tokens?: number | null;
  output_tokens?: number | null;
}

/** The engagement's findings and imported spans in time order (spec 049). */
export interface IncidentTimeline {
  engagement_id: string;
  from: string | null;
  to: string | null;
  truncated: boolean;
  entries: TimelineEntry[];
}

/** One recorded detection: a canonical finding linked to an imported span (spec 053). */
export interface Detection {
  detection_id: string;
  engagement_id: string;
  finding_id: string;
  rule_id: string | null;
  title: string | null;
  trace_id: string;
  span_id: string;
  span_name: string;
  span_status: string;
  span_started_at: string;
  span_model: string | null;
  note: string | null;
  detected_by: string;
  detected_by_email: string | null;
  detected_at: string;
}

/** A detection to record: the canonical finding, the span's two ids and an optional note. */
export interface DetectionIn {
  finding_id: string;
  trace_id: string;
  span_id: string;
  note?: string;
}

/** The timeline's query parameters; each is sent only when given (spec 049, 050). */
export interface TimelineQuery {
  from?: string;
  to?: string;
  traceId?: string;
  limit?: number;
}

export interface Campaign {
  id: string;
  engagement_id: string;
  name: string;
  adapter: string;
  target_id: string;
  params: Record<string, unknown>;
  interval_minutes: number;
  enabled: boolean;
  next_run_at: string;
  created_at: string;
}

export interface DiffEntry {
  fingerprint: string;
  finding_id: string;
  rule_id: string;
  severity: string;
  title: string | null;
}

export interface CampaignDiff {
  id: string;
  campaign_id: string;
  run_id: string;
  previous_run_id: string | null;
  baseline: boolean;
  new: DiffEntry[];
  regressed: DiffEntry[];
  resolved: DiffEntry[];
  unchanged_count: number;
  findings_count: number;
  worsened: boolean;
  created_at: string;
}

export interface Alert {
  id: string;
  campaign_id: string;
  diff_id: string;
  channel: "webhook" | "email";
  state: string;
  attempts: number;
  last_error: string | null;
  created_at: string;
  sent_at: string | null;
}

/** A process's non-secret settings (spec 023): secrets appear only as "set or not". */
export interface SettingsSummary {
  role: string;
  env: string;
  evidence: { key: boolean; retired_keys: number; store: string; bucket: string | null };
  alerts: { webhook: boolean; email: boolean };
  campaign_min_interval_minutes: number;
  mappings: { versions: Record<string, string>; overlay: { name: string; sha256: string } | null };
  adapter_runtime: string;
  /** Whether target credentials can be stored (spec 028); the key itself is never reported. */
  credentials_enabled?: boolean;
}

export interface WorkerStatus {
  id: string;
  started_at: string;
  seen_at: string;
  alive: boolean;
  app_version: string;
  summary: Partial<SettingsSummary>;
}

export interface DeploymentStatus {
  checked_at: string;
  api: { app_version: string; schema_revision: string; summary: SettingsSummary };
  workers: WorkerStatus[];
}

export interface CampaignCreate {
  name: string;
  adapter: string;
  target_id: string;
  interval_minutes: number;
  params?: Record<string, unknown>;
}

export interface ApiToken {
  id: string;
  name: string;
  created_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  /** When the token stops working (spec 055). Absent only against an older API. */
  expires_at?: string | null;
}

export const api = {
  /** Who is signed in; also loads the CSRF token every later mutation needs. */
  me: async () => {
    devMode = true; // let the dev identity through for this probe; the answer decides from here on
    try {
      const me = await request<Me>("GET", "/auth/me");
      csrfToken = me.csrf_token;
      devMode = me.auth === "dev";
      return me;
    } catch (err) {
      devMode = false;
      csrfToken = null;
      throw err;
    }
  },
  logout: () => request<{ status: string }>("POST", "/auth/logout"),
  listTokens: () => request<ApiToken[]>("GET", "/auth/tokens"),
  /** Organisation admins only (spec 023); a 403 otherwise. */
  getDeployment: () => request<DeploymentStatus>("GET", "/deployment"),
  /** The plaintext token is in this response only; the server keeps its hash. */
  createToken: (name: string, ttlDays?: number) =>
    request<{ id: string; name: string; token: string; expires_at?: string | null }>(
      "POST",
      "/auth/tokens",
      // Without a lifetime the API applies the deployment's default (spec 055).
      ttlDays === undefined ? { name } : { name, ttl_days: ttlDays },
    ),
  revokeToken: (id: string) => request<void>("DELETE", `/auth/tokens/${id}`),
  version: () => request<{ app: string; schema_revision: string }>("GET", "/version"),
  listEngagements: () => request<Engagement[]>("GET", "/engagements"),
  createEngagement: (name: string, client?: string) =>
    request<Engagement>("POST", "/engagements", { name, client }),
  getEngagement: (id: string) => request<Engagement>("GET", `/engagements/${id}`),
  listTargets: (id: string) => request<Target[]>("GET", `/engagements/${id}/targets`),
  getScope: (id: string) => request<Scope | null>("GET", `/engagements/${id}/scope`),
  /** Owner only, while the engagement is a draft (spec 002). */
  addTarget: (id: string, type: TargetType, spec: Record<string, unknown>) =>
    request<Target>("POST", `/engagements/${id}/targets`, { type, spec }),
  /** Owner only (spec 028). Write-only: the API stores the key encrypted and never returns it. */
  setCredential: (id: string, targetId: string, value: string) =>
    request<CredentialStatus>("PUT", `/engagements/${id}/targets/${targetId}/credential`, { value }),
  /** Owner only (spec 034). The API stores the bytes only if they are what the digest names. */
  uploadArtefact: (id: string, targetId: string, content: Blob) =>
    sendBytes<ArtefactStatus>("PUT", `/engagements/${id}/targets/${targetId}/artefact`, content),
  clearCredential: (id: string, targetId: string) =>
    request<void>("DELETE", `/engagements/${id}/targets/${targetId}/credential`),
  /** Owner only; validated and audited by the API (spec 002). */
  setScope: (id: string, scope: ScopeIn) => request<Scope>("PUT", `/engagements/${id}/scope`, scope),
  /** Owner only; needs a target, a scope and the authorisation reference, then locks the scope. */
  activate: (id: string, authorisationRef: string) =>
    request<Engagement>("POST", `/engagements/${id}/activate`, { authorisation_ref: authorisationRef }),
  listRuns: (id: string) => request<Run[]>("GET", `/engagements/${id}/runs`),
  /** The findings inbox; the API filters by severity and by status (spec 060). */
  listFindings: (id: string, severity?: string, status?: string) => {
    const query = new URLSearchParams();
    if (severity) query.set("severity", severity);
    if (status) query.set("status", status);
    const suffix = query.toString();
    return request<Finding[]>("GET", `/engagements/${id}/findings${suffix ? `?${suffix}` : ""}`);
  },
  /** Owner or analyst (spec 060): set a finding's status; the API validates and audits it. */
  triageFinding: (id: string, findingId: string, status: string, note?: string) =>
    request<Finding>(
      "PATCH",
      `/engagements/${id}/findings/${encodeURIComponent(findingId)}`,
      note === undefined ? { status } : { status, note },
    ),
  listAdapters: () => request<Adapter[]>("GET", "/adapters"),
  /** Read-only (spec 041): the two model scanners' latest runs on a target, compared. */
  scannerConsensus: (id: string, targetId: string) =>
    request<ScannerConsensus>("GET", `/engagements/${id}/targets/${targetId}/scanner-consensus`),
  /** Read-only (spec 045): the guardrail replays of an agent target, newest first, with their drift. */
  guardrail: (id: string, targetId: string) =>
    request<GuardrailHistory>("GET", `/engagements/${id}/targets/${targetId}/guardrail`),
  /** Read-only (spec 049): the imported traces of an engagement, newest last span first. */
  listTraces: (id: string) => request<TraceSummary[]>("GET", `/engagements/${id}/traces`),
  /** The engagement's members and their roles (spec 002); the trace import form's role gate. */
  listMembers: (id: string) => request<Member[]>("GET", `/engagements/${id}/members`),
  /** Owner only (spec 062): add a person who has signed in, by email; audited by the API. */
  addMember: (id: string, email: string, role: string) =>
    request<Member>("POST", `/engagements/${id}/members`, { email, role }),
  /** Owner only (spec 062): give a member another role. */
  changeMemberRole: (id: string, userId: string, role: string) =>
    request<Member>("PATCH", `/engagements/${id}/members/${encodeURIComponent(userId)}`, { role }),
  /** Owner only (spec 062): take a member off the engagement. */
  removeMember: (id: string, userId: string) =>
    request<void>("DELETE", `/engagements/${id}/members/${encodeURIComponent(userId)}`),
  /** Owner or operator (spec 049, 052): the export itself is the body, as pasted or chosen. */
  importTraces: (id: string, body: string | Blob) =>
    postRaw<TraceImportOut>(`/engagements/${id}/traces/import`, body),
  /** Read-only (spec 049): one trace's spans in time order. The id is a query parameter, so a
   *  dot-only id (which a browser normalises out of a path) arrives as given and a slash id works. */
  getTrace: (id: string, traceId: string) =>
    request<Trace>("GET", `/engagements/${id}/trace?trace_id=${encodeURIComponent(traceId)}`),
  /** Any member (spec 053): the engagement's recorded detections, newest first. */
  listDetections: (id: string, findingId?: string) =>
    request<Detection[]>(
      "GET",
      `/engagements/${id}/detections${findingId ? `?finding_id=${encodeURIComponent(findingId)}` : ""}`,
    ),
  /** Owner or operator (spec 053): link a canonical finding to one of the imported spans. */
  recordDetection: (id: string, body: DetectionIn) =>
    request<Detection>("POST", `/engagements/${id}/detections`, body),
  /** Owner or operator (spec 053): remove a link (204). The id is URL-encoded in the path. */
  removeDetection: (id: string, detectionId: string) =>
    request<void>("DELETE", `/engagements/${id}/detections/${encodeURIComponent(detectionId)}`),
  /** Read-only (spec 049): findings and imported spans in time order, with an optional range. */
  incidentTimeline: (id: string, opts: TimelineQuery = {}) => {
    const q = new URLSearchParams();
    if (opts.from) q.set("from", opts.from);
    if (opts.to) q.set("to", opts.to);
    if (opts.traceId) q.set("trace_id", opts.traceId);
    if (opts.limit !== undefined) q.set("limit", String(opts.limit));
    const qs = q.toString();
    return request<IncidentTimeline>("GET", `/engagements/${id}/incident-timeline${qs ? `?${qs}` : ""}`);
  },
  /** The scope pre-flight; with an adapter it also checks the adapter can honour the RoE. */
  scopeCheck: (id: string, targetId: string, params: RunParams = {}, adapter?: string) =>
    request<{ allowed: boolean; reason: string | null }>("POST", `/engagements/${id}/scope-check`, {
      target_id: targetId,
      params,
      ...(adapter ? { adapter } : {}),
    }),
  createRun: (id: string, adapter: string, targetId: string, params: RunParams = {}) =>
    request<Run>("POST", `/engagements/${id}/runs`, { adapter, target_id: targetId, params }),
  downloadEvidence: (id: string, evidenceId: string) =>
    download(`/engagements/${id}/evidence/${evidenceId}/content`, `${evidenceId}.bin`),
  downloadReport: (id: string, format: "json" | "html") =>
    download(
      format === "json" ? `/engagements/${id}/report` : `/engagements/${id}/report.html`,
      `khandaq-report-${id}.${format}`,
    ).then((d) => ({ ...d, filename: `khandaq-report-${id}.${format}` })),
  verifyReport: (id: string, pin: ReportPin) =>
    request<ReportVerify>("POST", `/engagements/${id}/report/verify`, pin),
  listCampaigns: (id: string) => request<Campaign[]>("GET", `/engagements/${id}/campaigns`),
  getCampaign: (id: string, cid: string) =>
    request<Campaign>("GET", `/engagements/${id}/campaigns/${cid}`),
  createCampaign: (id: string, body: CampaignCreate) =>
    request<Campaign>("POST", `/engagements/${id}/campaigns`, body),
  updateCampaign: (id: string, cid: string, body: { enabled?: boolean; interval_minutes?: number }) =>
    request<Campaign>("PATCH", `/engagements/${id}/campaigns/${cid}`, body),
  listCampaignRuns: (id: string, cid: string) =>
    request<Run[]>("GET", `/engagements/${id}/campaigns/${cid}/runs`),
  listCampaignDiffs: (id: string, cid: string) =>
    request<CampaignDiff[]>("GET", `/engagements/${id}/campaigns/${cid}/diffs`),
  listAlerts: (id: string) => request<Alert[]>("GET", `/engagements/${id}/alerts`),
  ledger: (id: string) =>
    request<{ root: string | null; verify: { ok: boolean; broken_at?: number } }>(
      "GET",
      `/engagements/${id}/ledger`,
    ),
};
