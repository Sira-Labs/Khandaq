import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("../api", async (orig) => {
  const actual = await orig<typeof import("../api")>();
  return {
    ...actual,
    api: { ...actual.api, listTokens: vi.fn(), createToken: vi.fn(), revokeToken: vi.fn() },
  };
});

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>;
}

const NOW = Date.parse("2026-12-21T12:00:00Z");
const DAY = 24 * 60 * 60 * 1000;
const iso = (ms: number) => new Date(ms).toISOString();
const token = (id: string, name: string, extra: Record<string, string | null> = {}) => ({
  id,
  name,
  created_at: "2026-10-03T10:00:00Z",
  last_used_at: null,
  revoked_at: null,
  ...extra,
});

describe("token expiry and lifetime (spec 056)", () => {
  it("tells a valid, a soon-expiring and an expired token apart", async () => {
    const { tokenExpiry, EXPIRY_NOTICE_DAYS } = await import("../pages/Tokens");
    const at = (ms: number) => tokenExpiry(token("t", "t", { expires_at: iso(ms) }), NOW);

    expect(at(NOW + 60 * DAY).state).toBe("valid");
    expect(at(NOW + 60 * DAY)).toMatchObject({ text: expect.stringMatching(/^expires /) });
    expect(at(NOW + EXPIRY_NOTICE_DAYS * DAY + 1000).state).toBe("valid");
    expect(at(NOW + EXPIRY_NOTICE_DAYS * DAY)).toMatchObject({ state: "soon", text: expect.stringContaining("(in 7 days)") });
    expect(at(NOW + DAY + 1000)).toMatchObject({ state: "soon", text: expect.stringContaining("(in 1 day)") });
    expect(at(NOW + 1000)).toMatchObject({ state: "soon", text: expect.stringContaining("(in less than a day)") });
    // The API refuses a token at its expiry, not after it (spec 055).
    expect(at(NOW)).toMatchObject({ state: "expired", text: expect.stringMatching(/^expired /) });
    expect(at(NOW - DAY).state).toBe("expired");

    // Revoked stays revoked; no expiry from an older API or a value that is no time.
    expect(tokenExpiry(token("t", "t", { expires_at: iso(NOW - DAY), revoked_at: iso(NOW - 2 * DAY) }), NOW).state).toBe("none");
    expect(tokenExpiry(token("t", "t"), NOW).state).toBe("none");
    expect(tokenExpiry(token("t", "t", { expires_at: null }), NOW).state).toBe("none");
    expect(tokenExpiry(token("t", "t", { expires_at: "soon" }), NOW).state).toBe("none");
  });

  it("reads a lifetime or refuses it", async () => {
    const { parseLifetime } = await import("../pages/Tokens");
    expect(parseLifetime("")).toEqual({ ok: true });
    expect(parseLifetime("   ")).toEqual({ ok: true });
    expect(parseLifetime("1")).toEqual({ ok: true, days: 1 });
    expect(parseLifetime(" 30 ")).toEqual({ ok: true, days: 30 });
    expect(parseLifetime("365")).toEqual({ ok: true, days: 365 });
    for (const bad of ["0", "366", "1000", "-1", "1.5", "7d", "week", "1e2", "+7", "0x10"]) {
      expect(parseLifetime(bad), bad).toEqual({ ok: false });
    }
  });
});

// Relative to the real clock: the page compares with the browser's time.
const TOKENS = [
  token("tok_1", "ci", { expires_at: iso(Date.now() + 60 * DAY) }),
  token("tok_2", "old", { expires_at: iso(Date.now() + 60 * DAY), revoked_at: "2026-09-02T10:00:00Z" }),
  token("tok_3", "nightly", { expires_at: iso(Date.now() + 3 * DAY + 60_000) }),
  token("tok_4", "forgotten", { expires_at: iso(Date.now() - DAY) }),
  token("tok_5", "from an older API"),
];

describe("API tokens page (spec 019)", () => {
  it("lists tokens, shows a new one once, and revokes", async () => {
    const { api } = await import("../api");
    vi.mocked(api.listTokens).mockResolvedValue(TOKENS);
    const until = iso(Date.now() + 90 * DAY);
    vi.mocked(api.createToken).mockResolvedValueOnce({
      id: "tok_6",
      name: "smoke",
      token: "khq_synthetic_secret",
      expires_at: until,
    });
    vi.mocked(api.revokeToken).mockResolvedValueOnce(undefined);
    const { Tokens } = await import("../pages/Tokens");
    render(wrap(<Tokens />));

    const rows = await screen.findAllByTestId("token-row");
    expect(rows).toHaveLength(5);
    const row = (name: string) => rows.find((r) => r.textContent?.startsWith(name)) as HTMLElement;
    const { within } = await import("@testing-library/react");
    // Valid: its expiry and a Revoke button.
    expect(within(row("ci")).getByTestId("token-expiry")).toHaveTextContent(/^expires /);
    expect(within(row("ci")).getByTestId("token-expiry")).not.toHaveTextContent("(in");
    expect(within(row("ci")).getByRole("button", { name: "Revoke" })).toBeInTheDocument();
    // Revoked reads revoked, with no expiry (spec 056 rule 4).
    expect(within(row("old")).getByText("revoked")).toBeInTheDocument();
    expect(within(row("old")).queryByTestId("token-expiry")).toBeNull();
    // Within the notice period: how long is left.
    expect(within(row("nightly")).getByTestId("token-expiry")).toHaveTextContent("(in 3 days)");
    // Expired: said so. It keeps Revoke: a browser clock that runs ahead calls a token
    // expired that the API still accepts.
    expect(within(row("forgotten")).getByTestId("token-expiry")).toHaveTextContent(/^expired /);
    expect(within(row("forgotten")).getByRole("button", { name: "Revoke" })).toBeInTheDocument();
    // An API without expiry: nothing shown, still revocable.
    expect(within(row("from an older API")).queryByTestId("token-expiry")).toBeNull();
    expect(within(row("from an older API")).getByRole("button", { name: "Revoke" })).toBeInTheDocument();
    // The list holds no token value.
    expect(document.body.textContent).not.toContain("khq_");

    fireEvent.change(screen.getByLabelText("token name"), { target: { value: "smoke" } });
    fireEvent.click(screen.getByRole("button", { name: "Create token" }));
    expect(await screen.findByTestId("new-token")).toHaveTextContent("khq_synthetic_secret");
    expect(screen.getByRole("status")).toHaveTextContent("will not be shown again");
    // No lifetime typed: none sent, the API applies the deployment's default.
    expect(api.createToken).toHaveBeenCalledWith("smoke", undefined);
    expect(screen.getByRole("status")).toHaveTextContent(`Valid until ${new Date(until).toLocaleString()}.`);

    fireEvent.click(within(row("forgotten")).getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(api.revokeToken).toHaveBeenCalledWith("tok_4"));
  });

  it("sends the lifetime it is given and refuses what the API would refuse", async () => {
    const { api } = await import("../api");
    vi.mocked(api.listTokens).mockResolvedValue([]);
    vi.mocked(api.createToken).mockReset();
    vi.mocked(api.createToken).mockResolvedValue({ id: "tok_7", name: "once", token: "khq_synthetic_secret" });
    const { Tokens } = await import("../pages/Tokens");
    render(wrap(<Tokens />));
    await screen.findByText("No tokens.");
    const lifetime = screen.getByLabelText("lifetime in days");
    const create = screen.getByRole("button", { name: "Create token" });
    fireEvent.change(screen.getByLabelText("token name"), { target: { value: "once" } });

    for (const bad of ["0", "366", "1.5", "a week"]) {
      fireEvent.change(lifetime, { target: { value: bad } });
      expect(create, bad).toBeDisabled();
      expect(screen.getByTestId("lifetime-hint")).toHaveTextContent("whole number of days from 1 to 365");
      // Enter in a field submits the form even with its button disabled.
      fireEvent.submit(create.closest("form") as HTMLFormElement);
    }
    expect(api.createToken).not.toHaveBeenCalled();

    fireEvent.change(lifetime, { target: { value: "30" } });
    expect(screen.queryByTestId("lifetime-hint")).toBeNull();
    fireEvent.click(create);
    await waitFor(() => expect(api.createToken).toHaveBeenCalledWith("once", 30));
    // A response without an expiry (an older API): the token is shown, no "Valid until".
    expect(await screen.findByTestId("new-token")).toHaveTextContent("khq_synthetic_secret");
    expect(screen.getByRole("status")).not.toHaveTextContent("Valid until");
    // The form is empty again, so the next token gets the default.
    expect(lifetime).toHaveValue("");
  });

  it("shows a refusal", async () => {
    const { api, ApiError } = await import("../api");
    vi.mocked(api.listTokens).mockResolvedValue([]);
    vi.mocked(api.createToken).mockRejectedValueOnce(new ApiError(403, "missing or invalid CSRF token"));
    const { Tokens } = await import("../pages/Tokens");
    render(wrap(<Tokens />));

    await screen.findByText("No tokens.");
    fireEvent.change(screen.getByLabelText("token name"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Create token" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("missing or invalid CSRF token");
  });
});
