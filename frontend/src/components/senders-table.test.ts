import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { describe, expect, it, vi } from "vitest";
import { fakeApi, refuse, sender, type Answer } from "../testing";
import SendersTable from "./domain/SendersTable.svelte";

const NET = "net:192.0.2.0/24";

function table(answers: Record<string, Answer> = {}, senders = [sender(), sender({ key: NET, name: "192.0.2.0/24", guessed_name: "192.0.2.0/24" })]) {
  const { api, calls } = fakeApi(answers);
  const onChanged = vi.fn();
  const { rerender } = render(SendersTable, { api, senders, onChanged });
  return { api, calls, onChanged, rerender };
}

const row = (name: string) => screen.getByRole("rowheader", { name: new RegExp(name) }).closest("tr")!;

describe("SendersTable", () => {
  it("lists each sender's mail, authentication, countries and advice, crediting DB-IP", () => {
    table();
    const brevo = within(row("Brevo"));
    expect(brevo.getByText("Email service")).toBeInTheDocument();
    expect(brevo.getByText("1,000")).toBeInTheDocument();
    expect(brevo.getByText("95.0%")).toBeInTheDocument();
    expect(brevo.getByText("95.0% / 100.0%")).toBeInTheDocument();
    expect(brevo.getByText("0.0% / 100.0%")).toBeInTheDocument();
    expect(brevo.getByText("France, Germany, Netherlands +1")).toBeInTheDocument();
    expect(brevo.getByText("SPF passes for sendinblue.com, not the domain.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "IP geolocation by DB-IP" })).toHaveAttribute("href", "https://db-ip.com");
  });

  it("renames a sender and marks it legitimate at once, sending its key whole", async () => {
    const { calls, onChanged } = table({ "PUT /senders": { key: NET, name: "Office", legitimate: true } });
    await fireEvent.click(screen.getByRole("button", { name: "Label 192.0.2.0/24" }));
    await fireEvent.input(screen.getByLabelText("Name"), { target: { value: " Office " } });
    await fireEvent.change(screen.getByLabelText("Its mail is"), { target: { value: "yes" } });
    await fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
    expect(within(row("Office")).getByText("Legitimate")).toBeInTheDocument();
    await vi.waitFor(() => expect(onChanged).toHaveBeenCalled());
    const put = calls.find((call) => call.method === "PUT")!;
    expect(put.path).toBe("/senders");
    expect(put.query).toEqual({ key: NET });
    expect(put.body).toEqual({ name: "Office", legitimate: true });
  });

  it("puts the label back when the server refuses it", async () => {
    table({ "PUT /senders": refuse(500, "boom") });
    await fireEvent.click(screen.getByRole("button", { name: "Label Brevo" }));
    await fireEvent.input(screen.getByLabelText("Name"), { target: { value: "Newsletters" } });
    await fireEvent.change(screen.getByLabelText("Its mail is"), { target: { value: "no" } });
    await fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
    expect(screen.getByText("Not legitimate")).toBeInTheDocument();
    expect(await screen.findByRole("alert")).toHaveTextContent("The label for Brevo was not saved: Something went wrong (boom).");
    expect(screen.queryByText("Newsletters")).not.toBeInTheDocument();
    expect(screen.queryByText("Not legitimate")).not.toBeInTheDocument();
  });

  it("goes back to the label decided before when a second change is refused", async () => {
    let refuseNext = false;
    table({ "PUT /senders": () => (refuseNext ? refuse(500, "boom") : { key: "esp:brevo", name: null, legitimate: false }) });
    await fireEvent.click(screen.getByRole("button", { name: "Label Brevo" }));
    await fireEvent.change(screen.getByLabelText("Its mail is"), { target: { value: "no" } });
    await fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
    await vi.waitFor(() => expect(screen.getByText("Not legitimate")).toBeInTheDocument());
    refuseNext = true;
    await fireEvent.click(screen.getByRole("button", { name: "Label Brevo" }));
    expect(screen.getByLabelText("Its mail is")).toHaveValue("no");
    await fireEvent.change(screen.getByLabelText("Its mail is"), { target: { value: "" } });
    await fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
    await screen.findByRole("alert");
    expect(screen.getByText("Not legitimate")).toBeInTheDocument();
  });

  it("keeps a later save when an earlier one of the same sender is refused", async () => {
    const { api } = table();
    const answers: { resolve: (value: unknown) => void; reject: (reason: unknown) => void }[] = [];
    vi.spyOn(api, "labelSender").mockImplementation(
      () => new Promise((resolve, reject) => answers.push({ resolve: resolve as (value: unknown) => void, reject })),
    );
    await fireEvent.click(screen.getByRole("button", { name: "Label Brevo" }));
    await fireEvent.input(screen.getByLabelText("Name"), { target: { value: "First" } });
    await fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
    await fireEvent.click(screen.getByRole("button", { name: "Label First" }));
    await fireEvent.input(screen.getByLabelText("Name"), { target: { value: "Second" } });
    await fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
    answers[0]!.reject(new Error("boom"));
    expect(await screen.findByRole("alert")).toHaveTextContent("The label for Brevo was not saved");
    expect(screen.getByRole("button", { name: "Label Second" })).toBeInTheDocument();
    answers[1]!.resolve({ key: "esp:brevo", name: "Second", legitimate: null });
  });

  it("shows the server's figures once they arrive after a save", async () => {
    const { rerender } = table({ "PUT /senders": { key: "esp:brevo", name: "Mine", legitimate: true } });
    await fireEvent.click(screen.getByRole("button", { name: "Label Brevo" }));
    await fireEvent.input(screen.getByLabelText("Name"), { target: { value: "Mine" } });
    await fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
    await vi.waitFor(() => expect(screen.getByRole("button", { name: "Label Mine" })).toBeInTheDocument());
    await rerender({ senders: [sender({ name: "Renamed elsewhere", label_name: "Renamed elsewhere" })] });
    expect(screen.getByRole("button", { name: "Label Renamed elsewhere" })).toBeInTheDocument();
  });

  it("puts the focus in the editor as it opens, and back on its button as it closes", async () => {
    table({ "PUT /senders": { key: "esp:brevo", name: null, legitimate: null } });
    const button = screen.getByRole("button", { name: "Label Brevo" });
    await fireEvent.click(button);
    expect(screen.getByLabelText("Name")).toHaveFocus();
    await fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await vi.waitFor(() => expect(button).toHaveFocus());
    await fireEvent.click(button);
    await fireEvent.submit(screen.getByRole("button", { name: "Save" }).closest("form")!);
    await vi.waitFor(() => expect(button).toHaveFocus());
  });

  it("forgets a label, and cancels an edit without sending anything", async () => {
    const labelled = sender({ name: "Mine", label_name: "Mine", legitimate: true });
    const { calls } = table({}, [labelled]);
    await fireEvent.click(screen.getByRole("button", { name: "Label Mine" }));
    expect(screen.getByLabelText("Name")).toHaveValue("Mine");
    expect(screen.getByLabelText("Its mail is")).toHaveValue("yes");
    await fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
    expect(calls).toHaveLength(0);

    await fireEvent.click(screen.getByRole("button", { name: "Label Mine" }));
    await fireEvent.click(screen.getByRole("button", { name: "Forget the label" }));
    expect(within(row("Brevo")).queryByText("Legitimate")).not.toBeInTheDocument();
    await vi.waitFor(() => expect(calls).toEqual([expect.objectContaining({ method: "DELETE", path: "/senders", query: { key: "esp:brevo" } })]));
    await fireEvent.click(screen.getByRole("button", { name: "Label Brevo" }));
    expect(screen.queryByRole("button", { name: "Forget the label" })).not.toBeInTheDocument();
  });

  it("shows the busiest senders first and the rest on request", async () => {
    const many = Array.from({ length: 20 }, (_, index) => sender({ key: `asn:${index}`, name: `AS ${index}`, guessed_name: `AS ${index}`, advice: [] }));
    table({}, many);
    expect(screen.getAllByRole("button", { name: /^Label AS/ })).toHaveLength(15);
    await fireEvent.click(screen.getByRole("button", { name: "Show all 20" }));
    expect(screen.getAllByRole("button", { name: /^Label AS/ })).toHaveLength(20);
    await fireEvent.click(screen.getByRole("button", { name: "Show fewer" }));
    expect(screen.getAllByRole("button", { name: /^Label AS/ })).toHaveLength(15);
  });

  it("says when nobody sent anything", () => {
    table({}, []);
    expect(screen.getByText("No mail in this period.")).toBeInTheDocument();
  });
});
