import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { describe, expect, it } from "vitest";
import { dayPoints } from "../testing";
import DailyChart from "./DailyChart.svelte";

const chart = () => screen.getByRole("img");

describe("DailyChart", () => {
  it("stacks the passes under the failures, with a legend, an axis and a summary", () => {
    const { container } = render(DailyChart, { days: dayPoints(5), label: "Daily messages for example.com" });
    expect(chart()).toHaveAccessibleName(
      "Daily messages for example.com: 500 messages from 1 Jul 2026 to 5 Jul 2026, 90.0% passed DMARC.",
    );
    expect(container.querySelectorAll("path.pass")).toHaveLength(5);
    expect(container.querySelectorAll("path.fail")).toHaveLength(5);
    expect(screen.getByText("Passed DMARC")).toBeInTheDocument();
    expect([...container.querySelectorAll(".tick")].map((tick) => tick.textContent)).toEqual(["0", "50", "100", "1 Jul", "5 Jul"]);
  });

  it("shows a column's figures on hover, and hides them when the pointer leaves", async () => {
    render(DailyChart, { days: dayPoints(5), label: "Daily" });
    // 640 wide less the 48 of padding leaves 592 for five columns: the third starts at 44 + 236.8.
    await fireEvent.pointerMove(chart(), { clientX: 44 + 250 });
    const tip = screen.getByRole("status");
    expect(tip).toHaveTextContent("3 Jul 2026");
    expect(tip).toHaveTextContent("100 messages");
    expect(tip).toHaveTextContent("90 passed (90.0%)");
    expect(tip).toHaveTextContent("10 failed");
    expect(tip).toHaveTextContent("5 quarantined, 2 rejected");
    await fireEvent.pointerMove(chart(), { clientX: 10 });
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    await fireEvent.pointerMove(chart(), { clientX: 600 });
    expect(screen.getByRole("status")).toHaveTextContent("5 Jul 2026");
    await fireEvent.pointerLeave(chart());
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("steps through the days with the keyboard", async () => {
    render(DailyChart, { days: dayPoints(3, 50, 0), label: "Daily" });
    await fireEvent.keyDown(chart(), { key: "ArrowRight" });
    expect(screen.getByRole("status")).toHaveTextContent("1 Jul 2026");
    expect(screen.getByRole("status")).not.toHaveTextContent("quarantined");
    await fireEvent.keyDown(chart(), { key: "ArrowRight" });
    expect(screen.getByRole("status")).toHaveTextContent("2 Jul 2026");
    await fireEvent.keyDown(chart(), { key: "End" });
    await fireEvent.keyDown(chart(), { key: "ArrowRight" });
    expect(screen.getByRole("status")).toHaveTextContent("3 Jul 2026");
    await fireEvent.keyDown(chart(), { key: "Home" });
    await fireEvent.keyDown(chart(), { key: "ArrowLeft" });
    expect(screen.getByRole("status")).toHaveTextContent("1 Jul 2026");
    await fireEvent.keyDown(chart(), { key: "a" });
    expect(screen.getByRole("status")).toBeInTheDocument();
    await fireEvent.keyDown(chart(), { key: "Escape" });
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    await fireEvent.keyDown(chart(), { key: "ArrowLeft" });
    expect(screen.getByRole("status")).toHaveTextContent("3 Jul 2026");
    await fireEvent.blur(chart());
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("lists every day in a table beneath it", () => {
    render(DailyChart, { days: dayPoints(2), label: "Daily" });
    const table = screen.getByRole("table", { name: "Daily" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(rows[1]).toHaveTextContent("1 Jul 2026100901052");
  });

  it("groups a long period into runs of days", async () => {
    const days = Array.from({ length: 365 }, (_, index) => ({
      day: new Date(Date.UTC(2026, 0, 1 + index)).toISOString().slice(0, 10),
      messages: 20000,
      aligned_pass: 20000,
      fail: 0,
      quarantine: 0,
      reject: 0,
    }));
    const { container } = render(DailyChart, { days, label: "Daily" });
    const columns = container.querySelectorAll("path.pass").length;
    expect(columns).toBeLessThan(100);
    expect(container.querySelectorAll("path.fail")).toHaveLength(0);
    expect(screen.getByText("50K")).toBeInTheDocument();
    await fireEvent.keyDown(chart(), { key: "Home" });
    expect(screen.getByRole("status")).toHaveTextContent(/^1 Jan 2026 – \d+ Jan 2026/);
  });

  it("draws a small chart for a card, with its summary and no table", () => {
    const { container } = render(DailyChart, { days: dayPoints(3), label: "Daily", compact: true });
    expect(chart()).toHaveAttribute("height", "56");
    expect(container.querySelector(".tick")).toBeNull();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("says when there is no mail to draw", () => {
    render(DailyChart, { days: dayPoints(3, 0, 0), label: "Daily" });
    expect(screen.getByText("No mail in this period.")).toBeInTheDocument();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
    document.body.innerHTML = "";
    render(DailyChart, { days: [], label: "Daily", compact: true });
    expect(screen.getByText("No mail in this period.")).toBeInTheDocument();
  });

  it("shades the days the reports have not reached yet", async () => {
    const { container } = render(DailyChart, { days: dayPoints(5), label: "Daily", lastReportDay: "2026-07-03" });
    expect(chart()).toHaveAccessibleName(/Reports have arrived up to 3 Jul 2026\.$/);
    const wash = container.querySelector("rect.late")!;
    expect(Number(wash.getAttribute("x"))).toBeCloseTo(44 + (592 / 5) * 3);
    expect(screen.getByText("Not reported yet")).toBeInTheDocument();
    await fireEvent.keyDown(chart(), { key: "End" });
    expect(screen.getByRole("status")).toHaveTextContent("Not reported yet: reports usually arrive a day or two late.");
    await fireEvent.keyDown(chart(), { key: "Home" });
    expect(screen.getByRole("status")).not.toHaveTextContent("Not reported yet");
  });

  it("shades nothing once every day is reported", () => {
    const { container } = render(DailyChart, { days: dayPoints(5), label: "Daily", lastReportDay: "2026-07-05" });
    expect(container.querySelector("rect.late")).toBeNull();
    expect(screen.queryByText("Not reported yet")).not.toBeInTheDocument();
    expect(chart()).toHaveAccessibleName(/passed DMARC\.$/);
  });
});
