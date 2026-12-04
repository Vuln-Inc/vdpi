import { act, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import App from "../App";
import * as ipc from "../lib/ipc";
import type { DesktopStatusSnapshot } from "../types";

afterEach(() => {
  vi.restoreAllMocks();
  ipc.resetMockIpcState();
});

it("formats session transfer at byte boundaries and clears both counters between sessions", async () => {
  const snapshot = await ipc.getStatus();
  const live = snapshot.live;
  if (!live) throw new Error("expected a live session fixture");
  let sequence = snapshot.snapshotSeq ?? 0;
  const sample = (bytesRx: number, bytesTx: number): DesktopStatusSnapshot => ({
    ...snapshot, snapshotSeq: ++sequence, live: { ...live, bytesRx, bytesTx },
  });
  vi.spyOn(ipc, "getStatus").mockResolvedValue(sample(0, 0));
  const subscription = vi.spyOn(ipc, "subscribeStatus").mockResolvedValue(() => {});
  render(<App />);
  await screen.findByRole("heading", { name: "Protected" });
  await vi.waitFor(() => expect(subscription).toHaveBeenCalled());
  const push = subscription.mock.calls.at(-1)![0];
  const check = (down: string, up: string, total: string) => {
    const telemetry = within(screen.getByLabelText("Live telemetry"));
    expect(telemetry.getByText(`↓ ${down}`)).toBeInTheDocument();
    expect(telemetry.getByText(`↑ ${up}`)).toBeInTheDocument();
    expect(telemetry.getByText(`Total ${total}`)).toBeInTheDocument();
  };
  check("0 B", "0 B", "0 B");
  act(() => push(sample(1023, 1)));
  check("1023 B", "1 B", "1.0 KB");
  act(() => push(sample(1024 ** 2 - 1024, 1024)));
  check("1023.0 KB", "1.0 KB", "1.0 MB");
  act(() => push(sample(1024 ** 2, 512 * 1024)));
  check("1.0 MB", "512.0 KB", "1.5 MB");
  act(() => push({ ...snapshot, snapshotSeq: ++sequence, serviceState: "stopped", live: null }));
  check("0 B", "0 B", "0 B");
  act(() => push(sample(1, 2)));
  check("1 B", "2 B", "3 B");
});
