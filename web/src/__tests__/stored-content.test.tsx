import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError, type Engagement, type Target } from "../api";
import { SetupPanel, normaliseDigest, scopeFromTargets } from "../components/SetupPanel";

// Spec 039: stored-content targets and their upload in the console. Synthetic digests and bytes.
const api = vi.hoisted(() => ({
  me: vi.fn(),
  listTargets: vi.fn(),
  getScope: vi.fn(),
  addTarget: vi.fn(),
  uploadArtefact: vi.fn(),
}));

vi.mock("../api", async (orig) => {
  const actual = await orig<typeof import("../api")>();
  return { ...actual, api: { ...actual.api, ...api } };
});

const HEX = "ab".repeat(32);
const DIGEST = `sha256:${HEX}`;
const OWNER = { id: "usr_owner", email: "o@acme.test", display_name: "Owner", org_role: "member", csrf_token: "c", auth: "session" };
const OTHER = { ...OWNER, id: "usr_other", email: "v@acme.test" };
const DRAFT: Engagement = {
  id: "eng_1", name: "ACME classifier", client: null, state: "draft",
  owner_user_id: "usr_owner", authorisation_ref: null,
};
const ACTIVE: Engagement = { ...DRAFT, state: "active", authorisation_ref: "SOW-1" };
const CLOSED: Engagement = { ...ACTIVE, state: "closed" };
const MODEL: Target = { id: "tgt_m", type: "model_artifact", spec: { digest: DIGEST, location: "s3://acme-models/clf.onnx" }, has_artefact: false, artefact_bytes: null };
const STORED: Target = { ...MODEL, has_artefact: true, artefact_bytes: 2048 };
const FILE = new File([new Uint8Array([1, 2, 3, 4])], "classifier.onnx");

function show(engagement: Engagement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <QueryClientProvider client={qc}>
      <SetupPanel engagement={engagement} />
    </QueryClientProvider>,
  );
  return { qc, ...view };
}

function choose(file: File): HTMLInputElement {
  const field = screen.getByLabelText("content of tgt_m") as HTMLInputElement;
  fireEvent.change(field, { target: { files: [file] } });
  return field;
}

beforeEach(() => {
  Object.values(api).forEach((m) => m.mockReset());
  api.me.mockResolvedValue(OWNER);
  api.listTargets.mockResolvedValue([]);
  api.getScope.mockResolvedValue(null);
});

describe("stored-content targets in the setup form (spec 039)", () => {
  it("adds a model file by its digest", async () => {
    api.addTarget.mockResolvedValue(MODEL);
    show(DRAFT);
    await screen.findByText("No targets yet.");
    fireEvent.change(screen.getByLabelText("target type"), { target: { value: "model_artifact" } });
    expect(screen.queryByLabelText("target URL")).toBeNull();
    expect(screen.queryByLabelText("model")).toBeNull();
    fireEvent.change(screen.getByLabelText("content digest"), { target: { value: DIGEST } });
    fireEvent.change(screen.getByLabelText("location"), { target: { value: " s3://acme-models/clf.onnx " } });
    fireEvent.click(screen.getByRole("button", { name: "Add target" }));

    await waitFor(() =>
      expect(api.addTarget).toHaveBeenCalledWith("eng_1", "model_artifact", {
        digest: DIGEST,
        location: "s3://acme-models/clf.onnx",
      }),
    );
    await waitFor(() => expect((screen.getByLabelText("content digest") as HTMLInputElement).value).toBe(""));
  });

  it("normalises a bare or upper-case digest", async () => {
    expect(normaliseDigest(HEX.toUpperCase())).toBe(DIGEST);
    expect(normaliseDigest(` SHA256:${HEX} `)).toBe(DIGEST);
    api.addTarget.mockResolvedValue({ ...MODEL, type: "dataset" });
    show(DRAFT);
    await screen.findByText("No targets yet.");
    fireEvent.change(screen.getByLabelText("target type"), { target: { value: "dataset" } });
    fireEvent.change(screen.getByLabelText("content digest"), { target: { value: HEX.toUpperCase() } });
    fireEvent.click(screen.getByRole("button", { name: "Add target" }));
    // No location given: none is sent.
    await waitFor(() => expect(api.addTarget).toHaveBeenCalledWith("eng_1", "dataset", { digest: DIGEST }));
  });

  it("refuses a value that is not a SHA-256 digest", async () => {
    for (const bad of ["", "sha256:abc", HEX.slice(2), `${HEX}00`, `md5:${HEX}`, `sha256:${"g".repeat(64)}`]) {
      expect(normaliseDigest(bad)).toBeNull();
    }
    show(DRAFT);
    await screen.findByText("No targets yet.");
    fireEvent.change(screen.getByLabelText("target type"), { target: { value: "model_artifact" } });
    const add = screen.getByRole("button", { name: "Add target" });
    expect(add).toBeDisabled(); // nothing typed yet
    fireEvent.change(screen.getByLabelText("content digest"), { target: { value: "sha256:abc" } });
    expect(screen.getByText(/Enter a SHA-256 digest/)).toBeInTheDocument();
    expect(add).toBeDisabled();
    fireEvent.submit(add.closest("form")!);
    expect(api.addTarget).not.toHaveBeenCalled();
  });

  it("proposes a scope that names the digest and never the location", () => {
    const dataset: Target = { id: "tgt_d", type: "dataset", spec: { digest: `SHA256:${"CD".repeat(32)}` } };
    const byLocationOnly: Target = { id: "tgt_l", type: "model_artifact", spec: { location: "s3://acme-models/other.onnx" } };
    const scope = scopeFromTargets([MODEL, dataset, byLocationOnly], null);
    expect(scope).toEqual({
      allow: {
        model_artifact: [{ digest: DIGEST }],
        dataset: [{ digest: `sha256:${"cd".repeat(32)}` }],
      },
      deny: [],
      roe: {},
    });
    expect(JSON.stringify(scope)).not.toContain("location");
    expect(JSON.stringify(scope)).not.toContain("s3://");
  });

  it("shows whether content is stored", async () => {
    api.listTargets.mockResolvedValue([MODEL, { ...STORED, id: "tgt_s" }]);
    show(DRAFT);
    expect(await screen.findByText("model_artifact: sha256:abababababab… (no content stored)")).toBeInTheDocument();
    expect(screen.getByText("model_artifact: sha256:abababababab… (content stored)")).toBeInTheDocument();
    expect(screen.getByTestId("artefact-status-tgt_s")).toHaveTextContent("2.0 KiB");
  });
});

describe("uploading a target's content (spec 039)", () => {
  it("uploads the chosen file and shows it as stored", async () => {
    api.listTargets.mockResolvedValueOnce([MODEL]).mockResolvedValue([STORED]);
    api.uploadArtefact.mockResolvedValue({ target_id: "tgt_m", sha256: DIGEST, bytes: 2048, stored_at: "2026-12-07T23:00:00Z" });
    const { qc } = show(ACTIVE);
    const upload = await screen.findByRole("button", { name: "Upload content" });
    expect(upload).toBeDisabled(); // no file yet
    choose(FILE);
    fireEvent.click(upload);

    await waitFor(() => expect(api.uploadArtefact).toHaveBeenCalledTimes(1));
    // The file itself, unchanged, and nothing else: no digest and no name is claimed for it.
    expect(api.uploadArtefact).toHaveBeenCalledWith("eng_1", "tgt_m", FILE);
    expect(await screen.findByText(/\(content stored\)/)).toBeInTheDocument();
    expect(screen.getByTestId("artefact-status-tgt_m")).toHaveTextContent("2.0 KiB");
    expect(screen.queryByRole("button", { name: "Upload content" })).toBeNull(); // write-once
    // The file is not kept by the page's caches.
    // (A File does not serialise, so the variables are checked themselves, not their JSON.)
    for (const m of qc.getMutationCache().getAll()) expect(m.state.variables).toBeUndefined();
  });

  it("shows why the API refused the content and forgets the file", async () => {
    api.listTargets.mockResolvedValue([MODEL]);
    api.uploadArtefact.mockRejectedValue(new ApiError(422, "the content's digest is not the one this target declares"));
    show(DRAFT);
    const upload = await screen.findByRole("button", { name: "Upload content" });
    const field = choose(FILE);
    fireEvent.click(upload);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Content not stored: the content's digest is not the one this target declares");
    expect(field.value).toBe("");
    await waitFor(() => expect(upload).toBeDisabled());
    expect(screen.getByText(/\(no content stored\)/)).toBeInTheDocument();
  });

  it("takes no other file while one is being sent, and drops a refusal when the file changes", async () => {
    api.listTargets.mockResolvedValue([MODEL]);
    let refuse: (e: Error) => void = () => {};
    api.uploadArtefact.mockImplementationOnce(() => new Promise((_ok, no) => (refuse = no)));
    show(DRAFT);
    const upload = await screen.findByRole("button", { name: "Upload content" });
    const field = choose(FILE);
    fireEvent.click(upload);
    await waitFor(() => expect(field).toBeDisabled()); // in flight: the file cannot be swapped
    expect(screen.getByRole("button", { name: "Uploading…" })).toBeDisabled();

    refuse(new ApiError(422, "the content's digest is not the one this target declares"));
    await screen.findByRole("alert");
    expect(field).toBeEnabled();
    choose(new File([new Uint8Array([9])], "corrected.onnx"));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull()); // that refusal was the old file's
    expect(screen.getByRole("button", { name: "Upload content" })).toBeEnabled();
  });

  it("shows a member the targets of a draft and whether content is stored, without controls", async () => {
    api.me.mockResolvedValue(OTHER);
    api.listTargets.mockResolvedValue([MODEL, { ...STORED, id: "tgt_s" }]);
    show(DRAFT);
    await screen.findByText(/Only the engagement owner/);
    expect(screen.getByText(/\(no content stored\)/)).toBeInTheDocument();
    expect(screen.getByText(/\(content stored\)/)).toBeInTheDocument();
    expect(screen.getByTestId("artefact-status-tgt_s")).toHaveTextContent("2.0 KiB");
    expect(screen.queryByLabelText("content of tgt_m")).toBeNull();
    expect(screen.queryByRole("button", { name: "Add target" })).toBeNull();
  });

  it("offers no upload once content is stored, to a non-owner or in a closed engagement", async () => {
    api.listTargets.mockResolvedValue([STORED]);
    const stored = show(ACTIVE);
    await screen.findByText(/\(content stored\)/);
    expect(screen.queryByLabelText("content of tgt_m")).toBeNull();
    stored.unmount();

    api.listTargets.mockResolvedValue([MODEL]);
    const closed = show(CLOSED);
    await screen.findByText(/\(no content stored\)/);
    expect(screen.queryByLabelText("content of tgt_m")).toBeNull();
    closed.unmount();

    api.me.mockResolvedValue(OTHER);
    show(ACTIVE);
    await screen.findByText(/\(no content stored\)/);
    await waitFor(() => expect(api.me).toHaveBeenCalled());
    expect(screen.queryByLabelText("content of tgt_m")).toBeNull();
    expect(api.uploadArtefact).not.toHaveBeenCalled();
  });
});
