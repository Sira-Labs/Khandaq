import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError, type Me, type Member } from "../api";
import { MembersPanel } from "../components/MembersPanel";

// Spec 063: the engagement's members in the console. Synthetic people only; every refusal is
// the API's (spec 062), shown as sent.
const api = vi.hoisted(() => ({
  me: vi.fn(),
  listMembers: vi.fn(),
  addMember: vi.fn(),
  changeMemberRole: vi.fn(),
  removeMember: vi.fn(),
}));

vi.mock("../api", async (orig) => {
  const actual = await orig<typeof import("../api")>();
  return { ...actual, api: { ...actual.api, ...api } };
});

const ME: Me = {
  id: "usr_1",
  email: "owner@example.test",
  display_name: null,
  org_role: "member",
  csrf_token: "csrf",
  auth: "session",
};

const members = (mine: string): Member[] => [
  { user_id: "usr_3", role: "viewer", email: "zoe@example.test" },
  { user_id: "usr_1", role: mine, email: "owner@example.test" },
  { user_id: "usr_2", role: "operator", email: "adam@example.test" },
];

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>;
}

async function panel() {
  render(wrap(<MembersPanel engagementId="eng_1" />));
  const section = await screen.findByRole("region", { name: "Members" });
  await within(section).findByText("adam@example.test");
  return section;
}

const rows = (section: HTMLElement) =>
  within(section)
    .getAllByTestId("member")
    .map((li) => li.textContent ?? "");

describe("Members panel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.me.mockResolvedValue(ME);
    api.listMembers.mockResolvedValue(members("owner"));
  });

  it("lists the members by email with their roles and marks the own row", async () => {
    api.listMembers.mockResolvedValue(members("viewer"));
    const section = await panel();
    await within(section).findByText("(you)");
    expect(rows(section)).toEqual([
      "adam@example.testoperator",
      "owner@example.test (you)viewer",
      "zoe@example.testviewer",
    ]);
  });

  it("shows the user id of a member the API sent no email for", async () => {
    api.listMembers.mockResolvedValue([...members("viewer"), { user_id: "usr_9", role: "analyst", email: null }]);
    const section = await panel();
    expect(within(section).getByText("usr_9")).toBeInTheDocument();
  });

  it("renders an email that looks like markup as text", async () => {
    api.listMembers.mockResolvedValue([
      ...members("owner"),
      { user_id: "usr_8", role: "viewer", email: '<img src=x onerror="alert(1)">@example.test' },
    ]);
    const section = await panel();
    expect(within(section).getByText('<img src=x onerror="alert(1)">@example.test')).toBeInTheDocument();
    expect(section.querySelector("img")).toBeNull();
  });

  it.each(["operator", "analyst", "viewer"])("shows a %s the list and no control", async (role) => {
    api.listMembers.mockResolvedValue(members(role));
    const section = await panel();
    await within(section).findByText("(you)");
    expect(within(section).queryByRole("form", { name: "add member" })).toBeNull();
    expect(within(section).queryAllByRole("combobox")).toHaveLength(0);
    expect(within(section).queryAllByRole("button")).toHaveLength(0);
  });

  it("shows an org read-only user no control, whatever the member row says", async () => {
    api.me.mockResolvedValue({ ...ME, org_role: "read_only" });
    const section = await panel();
    await within(section).findByText("(you)");
    expect(within(section).queryByRole("form", { name: "add member" })).toBeNull();
    expect(within(section).queryAllByRole("button")).toHaveLength(0);
  });

  it("shows an org admin who is no member the controls", async () => {
    api.me.mockResolvedValue({ ...ME, id: "usr_admin", org_role: "admin" });
    api.listMembers.mockResolvedValue(members("viewer"));
    const section = await panel();
    await within(section).findByRole("form", { name: "add member" });
    expect(within(section).queryByText("(you)")).toBeNull();
    expect(within(section).getAllByRole("button", { name: /^remove / })).toHaveLength(3);
  });

  it("lets an owner add a person by email and reads the list again", async () => {
    api.addMember.mockResolvedValue({ user_id: "usr_4", role: "analyst", email: "new@example.test" });
    const section = await panel();
    const form = await within(section).findByRole("form", { name: "add member" });
    const add = within(form).getByRole("button", { name: "Add member" }) as HTMLButtonElement;
    expect((within(form).getByLabelText("role") as HTMLSelectElement).value).toBe("viewer");
    expect(add.disabled).toBe(true);

    fireEvent.change(within(form).getByLabelText("member email"), { target: { value: "  new@example.test " } });
    fireEvent.change(within(form).getByLabelText("role"), { target: { value: "analyst" } });
    api.listMembers.mockResolvedValue([
      ...members("owner"),
      { user_id: "usr_4", role: "analyst", email: "new@example.test" },
    ]);
    fireEvent.click(add);

    await waitFor(() => expect(api.addMember).toHaveBeenCalledWith("eng_1", "new@example.test", "analyst"));
    await within(section).findByText("new@example.test");
    expect((within(form).getByLabelText("member email") as HTMLInputElement).value).toBe("");
    expect(api.addMember).toHaveBeenCalledTimes(1);
  });

  it("sends nothing for a blank email, however the form is submitted", async () => {
    const section = await panel();
    const form = await within(section).findByRole("form", { name: "add member" });
    fireEvent.change(within(form).getByLabelText("member email"), { target: { value: "   " } });
    expect((within(form).getByRole("button", { name: "Add member" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.submit(form);
    expect(api.addMember).not.toHaveBeenCalled();
  });

  it("changes a role at once and shows it when the list is read again", async () => {
    api.changeMemberRole.mockResolvedValue({ user_id: "usr_2", role: "analyst", email: "adam@example.test" });
    const section = await panel();
    const select = (await within(section).findByLabelText("role of adam@example.test")) as HTMLSelectElement;
    expect(select.value).toBe("operator");

    // The role the member has sends nothing.
    fireEvent.change(select, { target: { value: "operator" } });
    expect(api.changeMemberRole).not.toHaveBeenCalled();

    api.listMembers.mockResolvedValue(
      members("owner").map((m) => (m.user_id === "usr_2" ? { ...m, role: "analyst" } : m)),
    );
    fireEvent.change(select, { target: { value: "analyst" } });
    await waitFor(() => expect(api.changeMemberRole).toHaveBeenCalledWith("eng_1", "usr_2", "analyst"));
    await waitFor(() =>
      expect((within(section).getByLabelText("role of adam@example.test") as HTMLSelectElement).value).toBe(
        "analyst",
      ),
    );
  });

  it("removes a member only after the confirmation", async () => {
    api.removeMember.mockResolvedValue(undefined);
    const section = await panel();
    fireEvent.click(await within(section).findByRole("button", { name: "remove zoe@example.test" }));
    expect(within(section).getByText(/Remove zoe@example.test\?/)).toBeInTheDocument();
    expect(api.removeMember).not.toHaveBeenCalled();

    // Cancel sends nothing and brings the row's controls back.
    fireEvent.click(within(section).getByRole("button", { name: "Cancel" }));
    expect(within(section).queryByText(/Remove zoe@example.test\?/)).toBeNull();
    expect(api.removeMember).not.toHaveBeenCalled();

    fireEvent.click(within(section).getByRole("button", { name: "remove zoe@example.test" }));
    api.listMembers.mockResolvedValue(members("owner").filter((m) => m.user_id !== "usr_3"));
    fireEvent.click(within(section).getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(api.removeMember).toHaveBeenCalledWith("eng_1", "usr_3"));
    await waitFor(() => expect(within(section).queryByText("zoe@example.test")).toBeNull());
    expect(api.removeMember).toHaveBeenCalledTimes(1);
  });

  it("shows the API's refusal to demote the last owner and reads the list again", async () => {
    api.changeMemberRole.mockRejectedValue(
      new ApiError(409, "an engagement keeps at least one owner: make another member owner first"),
    );
    const section = await panel();
    const select = (await within(section).findByLabelText("role of owner@example.test")) as HTMLSelectElement;
    const reads = api.listMembers.mock.calls.length;
    fireEvent.change(select, { target: { value: "viewer" } });

    const alert = await within(section).findByRole("alert");
    expect(alert.textContent).toBe(
      "Could not change the role (409): an engagement keeps at least one owner: make another member owner first",
    );
    await waitFor(() => expect(api.listMembers.mock.calls.length).toBeGreaterThan(reads));
    expect((within(section).getByLabelText("role of owner@example.test") as HTMLSelectElement).value).toBe("owner");
  });

  it("shows the API's refusal for an email nobody has signed in with, keeping the email typed", async () => {
    api.addMember.mockRejectedValue(new ApiError(404, "no user with this email has signed in yet"));
    const section = await panel();
    const form = await within(section).findByRole("form", { name: "add member" });
    fireEvent.change(within(form).getByLabelText("member email"), { target: { value: "nobody@example.test" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add member" }));

    const alert = await within(section).findByRole("alert");
    expect(alert.textContent).toBe("Could not add the member (404): no user with this email has signed in yet");
    expect((within(form).getByLabelText("member email") as HTMLInputElement).value).toBe("nobody@example.test");
  });

  it("drops the controls when the re-read list says the caller is no longer an owner", async () => {
    api.removeMember.mockRejectedValue(new ApiError(403, "requires one of: owner"));
    const section = await panel();
    fireEvent.click(await within(section).findByRole("button", { name: "remove zoe@example.test" }));
    api.listMembers.mockResolvedValue(members("viewer"));
    fireEvent.click(within(section).getByRole("button", { name: "Confirm" }));

    const alert = await within(section).findByRole("alert");
    expect(alert.textContent).toBe("Could not remove the member (403): requires one of: owner");
    await waitFor(() => expect(within(section).queryByRole("form", { name: "add member" })).toBeNull());
    expect(within(section).getByText("zoe@example.test")).toBeInTheDocument();
  });

  it("disables the controls while a change runs", async () => {
    let finish: () => void = () => {};
    api.removeMember.mockReturnValue(new Promise<void>((resolve) => (finish = resolve)));
    const section = await panel();
    const form = await within(section).findByRole("form", { name: "add member" });
    fireEvent.change(within(form).getByLabelText("member email"), { target: { value: "x@example.test" } });
    fireEvent.click(within(section).getByRole("button", { name: "remove zoe@example.test" }));
    fireEvent.click(within(section).getByRole("button", { name: "Confirm" }));

    await waitFor(() =>
      expect((within(form).getByRole("button", { name: "Add member" }) as HTMLButtonElement).disabled).toBe(true),
    );
    expect((within(section).getByLabelText("role of adam@example.test") as HTMLSelectElement).disabled).toBe(true);
    expect((within(section).getByRole("button", { name: "Confirm" }) as HTMLButtonElement).disabled).toBe(true);
    expect((within(form).getByLabelText("member email") as HTMLInputElement).disabled).toBe(true);
    expect((within(form).getByLabelText("role") as HTMLSelectElement).disabled).toBe(true);
    expect((within(section).getByRole("button", { name: "Cancel" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.submit(form);
    expect(api.addMember).not.toHaveBeenCalled();

    finish();
    await waitFor(() =>
      expect((within(form).getByRole("button", { name: "Add member" }) as HTMLButtonElement).disabled).toBe(false),
    );
    // What was typed before the change is still there, and the fields take input again.
    const email = within(form).getByLabelText("member email") as HTMLInputElement;
    expect(email.disabled).toBe(false);
    expect(email.value).toBe("x@example.test");
  });

  it("says when the members could not be read and tries again on Retry", async () => {
    api.listMembers.mockRejectedValue(new ApiError(503, "database unavailable"));
    render(wrap(<MembersPanel engagementId="eng_1" />));
    const section = await screen.findByRole("region", { name: "Members" });
    const alert = await within(section).findByRole("alert");
    expect(alert.textContent).toContain("Could not load the members (503): database unavailable");

    api.listMembers.mockResolvedValue(members("owner"));
    fireEvent.click(within(alert).getByRole("button", { name: "Retry" }));
    await within(section).findByText("adam@example.test");
    expect(within(section).queryByRole("alert")).toBeNull();
  });
});
