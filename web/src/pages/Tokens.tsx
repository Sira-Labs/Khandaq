import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { api, type ApiToken } from "../api";
import { formatTime } from "../components/RunsPanel";
import { navigate } from "../router";

const DAY_MS = 24 * 60 * 60 * 1000;
/** From this many days before its expiry a token is pointed out (spec 056). */
export const EXPIRY_NOTICE_DAYS = 7;

export type TokenExpiry =
  | { state: "none" } // revoked, or an API that sent no expiry
  | { state: "valid" | "soon" | "expired"; text: string };

/** What the row says about a token's expiry. The time is the API's `expires_at` (spec 055);
 * only "has it passed" and "how long is left" are worked out here, against the given clock. */
export function tokenExpiry(token: ApiToken, now: number = Date.now()): TokenExpiry {
  if (token.revoked_at || !token.expires_at) return { state: "none" };
  const at = Date.parse(token.expires_at);
  if (Number.isNaN(at)) return { state: "none" };
  const when = formatTime(token.expires_at);
  if (at <= now) return { state: "expired", text: `expired ${when}` };
  const left = at - now;
  if (left > EXPIRY_NOTICE_DAYS * DAY_MS) return { state: "valid", text: `expires ${when}` };
  const days = Math.floor(left / DAY_MS);
  const inText = days === 0 ? "in less than a day" : `in ${days} day${days === 1 ? "" : "s"}`;
  return { state: "soon", text: `expires ${when} (${inText})` };
}

/** The lifetime typed into the form: nothing (the deployment's default), a whole number of days
 * from 1 to 365, or not a lifetime. The API validates again (spec 055). */
export function parseLifetime(text: string): { ok: true; days?: number } | { ok: false } {
  const trimmed = text.trim();
  if (trimmed === "") return { ok: true };
  if (!/^[0-9]{1,3}$/.test(trimmed)) return { ok: false };
  const days = Number(trimmed);
  return days >= 1 && days <= 365 ? { ok: true, days } : { ok: false };
}

const EXPIRY_CLASS = { valid: "text-[var(--muted)]", soon: "text-amber-300", expired: "text-red-300" };

/** Your API tokens (spec 019): for automation such as `deploy/smoke.py`. A new token is shown
 * once; the server stores only its hash. Creating and revoking are audited by the API. Each
 * token shows when it stops working, and a new one can be given a lifetime (spec 056). */
export function Tokens() {
  const qc = useQueryClient();
  const tokens = useQuery({ queryKey: ["tokens"], queryFn: api.listTokens });
  const [name, setName] = useState("");
  const [lifetime, setLifetime] = useState("");
  const [created, setCreated] = useState<{ name: string; token: string; expiresAt: string | null } | null>(null);
  const parsed = parseLifetime(lifetime);

  const create = useMutation({
    mutationFn: (days: number | undefined) => api.createToken(name.trim(), days),
    onSuccess: (data) => {
      setCreated({ name: data.name, token: data.token, expiresAt: data.expires_at ?? null });
      setName("");
      setLifetime("");
      qc.invalidateQueries({ queryKey: ["tokens"] });
    },
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeToken(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }),
  });

  return (
    <div className="space-y-6">
      <button className="text-sm text-[var(--muted)]" onClick={() => navigate("/")}>
        ← engagements
      </button>
      <h1 className="text-2xl font-semibold">API tokens</h1>
      <p className="text-sm text-[var(--muted)]">
        A token acts as you, with your roles, for scripts and CI. Keep it secret; revoke it when it
        is no longer needed.
      </p>

      <form
        className="flex flex-wrap items-center gap-2 text-sm"
        onSubmit={(e) => {
          e.preventDefault();
          // Enter submits a form whose button is disabled: nothing is sent then either.
          if (name.trim() && parsed.ok) create.mutate(parsed.days);
        }}
      >
        <input
          aria-label="token name"
          className="rounded border border-white/15 bg-black/30 px-2 py-1"
          placeholder="what is it for?"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <input
          aria-label="lifetime in days"
          aria-invalid={!parsed.ok}
          className="w-36 rounded border border-white/15 bg-black/30 px-2 py-1"
          inputMode="numeric"
          placeholder="days (default)"
          value={lifetime}
          onChange={(e) => setLifetime(e.target.value)}
        />
        <button
          type="submit"
          className="rounded bg-[var(--ember)] px-3 py-1 font-medium text-black disabled:opacity-40"
          disabled={!name.trim() || !parsed.ok || create.isPending}
        >
          Create token
        </button>
      </form>
      {!parsed.ok && (
        <p className="text-sm text-amber-300" data-testid="lifetime-hint">
          A lifetime is a whole number of days from 1 to 365.
        </p>
      )}
      {create.error && (
        <p className="text-sm text-red-400" role="alert">
          Could not create the token: {create.error.message}
        </p>
      )}
      {created && (
        <div className="rounded border border-amber-400/40 bg-amber-400/5 p-3 text-sm" role="status">
          <p className="font-semibold">Token “{created.name}” — copy it now; it will not be shown again.</p>
          <code className="mt-1 block break-all select-all" data-testid="new-token">
            {created.token}
          </code>
          {created.expiresAt && <p className="mt-1">Valid until {formatTime(created.expiresAt)}.</p>}
        </div>
      )}

      <section className="rounded border border-white/10 p-4">
        {tokens.error && (
          <p className="text-sm text-red-400" role="alert">
            Could not load tokens: {tokens.error.message}
          </p>
        )}
        <ul className="space-y-1 text-sm">
          {tokens.data?.map((t) => {
            const expiry = tokenExpiry(t);
            return (
              <li key={t.id} className="flex items-center gap-2" data-testid="token-row">
                <span className="flex-1">{t.name}</span>
                <span className="text-xs text-[var(--muted)]">
                  created {formatTime(t.created_at ?? undefined)}
                  {t.last_used_at ? ` · last used ${formatTime(t.last_used_at)}` : " · never used"}
                </span>
                {expiry.state !== "none" && (
                  <span className={`text-xs ${EXPIRY_CLASS[expiry.state]}`} data-testid="token-expiry">
                    {expiry.text}
                  </span>
                )}
                {t.revoked_at ? (
                  <span className="text-xs text-[var(--muted)]">revoked</span>
                ) : (
                  // Also on a token that reads expired: "expired" is judged by this browser's
                  // clock, and one that runs ahead must not take Revoke from a token the API
                  // still accepts (PR #131 review).
                  <button
                    className="text-xs text-red-300 disabled:opacity-40"
                    disabled={revoke.isPending}
                    onClick={() => revoke.mutate(t.id)}
                  >
                    Revoke
                  </button>
                )}
              </li>
            );
          })}
          {tokens.data?.length === 0 && <li className="text-[var(--muted)]">No tokens.</li>}
        </ul>
        {revoke.error && (
          <p className="mt-2 text-sm text-red-400" role="alert">
            Could not revoke the token: {revoke.error.message}
          </p>
        )}
      </section>
    </div>
  );
}
