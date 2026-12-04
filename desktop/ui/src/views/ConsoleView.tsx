import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ResolvedLanguage } from "../i18n/context";
import { tShell } from "../i18n/shell";
import { getConsoleLog } from "../lib/ipc";
import { IconCopy, IconSearch } from "../components/Icons";
import "./ConsoleView.css";

const levels = ["all", "info", "debug", "warn", "error"] as const;
type LogFilter = typeof levels[number];
const levelLabels = {
  all: "consoleLevelAll",
  info: "consoleLevelInfo",
  debug: "consoleLevelDebug",
  warn: "consoleLevelWarn",
  error: "consoleLevelError",
} as const;

function parseLogLine(line: string) {
  const match = /^(?:#(\d+) (\d+) )?\[(info|debug|warn|error)\] \[([^\]]+)\](?: (.*))?$/i.exec(line);
  if (!match) return { line, entry: null };
  const [, sequence, epoch, level, source, message = ""] = match;
  const date = epoch ? new Date(Number(epoch)) : null;
  const timestamp = date && Number.isFinite(date.getTime()) ? date.toISOString() : "";
  return { line, entry: { sequence, timestamp, level: level.toLowerCase() as Exclude<LogFilter, "all">, source, message } };
}

export function ConsoleView({ lang, onCopy }: {
  lang: ResolvedLanguage;
  onCopy: (text: string, lang: ResolvedLanguage) => Promise<void>;
}) {
  const [log, setLog] = useState("");
  const [filter, setFilter] = useState("");
  const [level, setLevel] = useState<LogFilter>("all");
  const [paused, setPaused] = useState(false);
  const [available, setAvailable] = useState(true);
  const [copyState, setCopyState] = useState<"idle" | "busy" | "copied" | "failed">("idle");
  const stream = useRef<HTMLDivElement>(null);
  const follow = useRef(true);

  useEffect(() => {
    if (paused) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const refresh = async () => {
      try {
        const text = await getConsoleLog(false);
        if (active) {
          setLog(text);
          setAvailable(true);
        }
      } catch {
        if (active) setAvailable(false);
      } finally {
        if (active) timer = setTimeout(() => { void refresh(); }, 2000);
      }
    };
    void refresh();
    return () => { active = false; clearTimeout(timer); };
  }, [paused]);

  useLayoutEffect(() => {
    if (follow.current && stream.current) stream.current.scrollTop = stream.current.scrollHeight;
  }, [log, available, level, filter]);

  const copy = async () => {
    setCopyState("busy");
    try {
      await onCopy(await getConsoleLog(true), lang);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  };

  const query = filter.trim().toLowerCase();
  const rows = useMemo(() => log.split(/\r?\n/).filter((line) => line.trim()).map(parseLogLine), [log]);
  const visibleRows = rows.filter(({ line, entry }) =>
    (level === "all" || entry?.level === level) && (!query || line.toLowerCase().includes(query)),
  );
  const state = !available ? "unavailable" : paused ? "paused" : "live";

  return (
    <section className="view-stack console-view" data-view="console" aria-labelledby="console-title">
      <header className="console-view__header">
        <div>
          <h1 id="console-title">{tShell(lang, "navConsole")}</h1>
          <p>{tShell(lang, "consoleDescription")}</p>
        </div>
        <span className="console-view__state" data-state={state}>
          {tShell(lang, state === "unavailable" ? "consoleUnavailable" : paused ? "statusPaused" : "consoleLive")}
        </span>
      </header>
      <div className="console-view__controls" role="group" aria-label={tShell(lang, "consoleControls")}>
        <label className="console-view__search"><IconSearch size={14} />
          <input type="search" data-shortcut="search" className="console-view__filter" value={filter}
            aria-label={tShell(lang, "consoleFilter")} placeholder={tShell(lang, "consoleFilter")}
            onChange={(event) => setFilter(event.target.value)} />
        </label>
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setPaused(!paused)}>
          {tShell(lang, paused ? "consoleResume" : "consolePause")}
        </button>
        <button type="button" className="btn btn-primary btn-sm" disabled={copyState === "busy"} onClick={() => { void copy(); }}>
          <IconCopy size={14} />{tShell(lang, "consoleCopy")}
        </button>
        <span role="status" className="console-view__feedback">
          {copyState === "copied" ? tShell(lang, "consoleCopied") : copyState === "failed" ? tShell(lang, "consoleCopyFailed") : null}
        </span>
      </div>
      <div className="console-view__panel">
        <div className="console-view__levels" role="group" aria-label={tShell(lang, "consoleLevels")}>
          {levels.map((value) => (
            <button type="button" key={value} data-level={value} aria-pressed={level === value}
              onClick={() => setLevel(value)}>{tShell(lang, levelLabels[value])}</button>
          ))}
        </div>
        <div className="console-view__columns console-view__row" aria-hidden="true">
          <span>{tShell(lang, "consoleTime")}</span><span>{tShell(lang, "consoleLevel")}</span>
          <span>{tShell(lang, "consoleSource")}</span><span>{tShell(lang, "consoleMessage")}</span>
        </div>
        <div ref={stream} className="console-view__stream" role="region" tabIndex={0} aria-label={tShell(lang, "navConsole")}
          onScroll={(event) => {
            const { scrollTop, scrollHeight, clientHeight } = event.currentTarget;
            follow.current = scrollHeight - scrollTop - clientHeight < 24;
          }}>
          {!available || visibleRows.length === 0 ? (
            <p className="console-view__empty">{tShell(lang, !available ? "consoleUnavailable" : query || level !== "all" ? "consoleNoMatches" : "consoleEmpty")}</p>
          ) : visibleRows.map(({ line, entry }, index) => entry ? (
            <div className="console-view__row console-view__entry" key={index}>
              {entry.timestamp ? (
                <time dateTime={entry.timestamp} title={`${entry.timestamp} · #${entry.sequence}`}>{entry.timestamp.slice(11, 23)}</time>
              ) : <span />}
              <span className="console-view__badge" data-level={entry.level}>{entry.level}</span>
              <span className="console-view__source">{entry.source}</span><span>{entry.message}</span>
            </div>
          ) : <div className="console-view__note" key={index}>{line}</div>)}
        </div>
      </div>
    </section>
  );
}
