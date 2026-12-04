import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { getConsoleLog } from "../lib/ipc";
import { ConsoleView } from "../views/ConsoleView";

vi.mock("../lib/ipc", () => ({ getConsoleLog: vi.fn() }));

const report = [
  "vdpi desktop console v0.7.2 (windows/x86_64)",
  "vdpi engine console v2 (UTC epoch milliseconds)",
  "#1 1796330846157 [info] [startup] desktop application started",
  "#2 1796330846584 [debug] [status] [error] in the message, not the level",
  "#3 1796330846594 [warn] [operation] startup interrupted",
  "#4 1796330846604 [error] [operation] startup failed",
  "unrecognized line retained in All",
  "",
].join("\n");

beforeEach(() => { vi.mocked(getConsoleLog).mockResolvedValue(report); });

it("filters exact log severities and combines them with text search", async () => {
  render(<ConsoleView lang="en" onCopy={vi.fn()} />);
  await screen.findByText("unrecognized line retained in All");
  const levels = within(screen.getByRole("group", { name: "Log levels" }));
  const search = screen.getByRole("searchbox", { name: "Filter logs" });
  expect(levels.getByRole("button", { name: /^All\b/ })).toHaveAttribute("aria-pressed", "true");
  const error = levels.getByRole("button", { name: /^Error\b/ });
  fireEvent.click(error);
  expect(error).toHaveAttribute("aria-pressed", "true");
  expect(screen.getByText("startup failed")).toBeInTheDocument();
  expect(screen.queryByText(/in the message, not the level/)).not.toBeInTheDocument();
  expect(screen.queryByText("unrecognized line retained in All")).not.toBeInTheDocument();
  fireEvent.change(search, { target: { value: "[operation] FAILED" } });
  expect(screen.getByText("No matching log entries.")).toBeInTheDocument();
  fireEvent.change(search, { target: { value: "[operation] STARTUP FAILED" } });
  expect(screen.getByText("startup failed")).toBeInTheDocument();
  fireEvent.click(levels.getByRole("button", { name: /^Warn\b/ }));
  expect(screen.getByText("No matching log entries.")).toBeInTheDocument();
});

it("copies the original report with a severity filter active", async () => {
  const copy = vi.fn().mockResolvedValue(undefined);
  render(<ConsoleView lang="en" onCopy={copy} />);
  await screen.findByText("unrecognized line retained in All");
  fireEvent.click(screen.getByRole("button", { name: /^Debug\b/ }));
  fireEvent.click(screen.getByRole("button", { name: "Copy full logs" }));
  await screen.findByText("Full logs copied");
  expect(getConsoleLog).toHaveBeenLastCalledWith(true);
  expect(copy).toHaveBeenCalledWith(report, "en");
});
