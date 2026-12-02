import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ResolvedLanguage } from "../i18n/context";
import { tShell } from "../i18n/shell";
import { getConsoleLog } from "../lib/ipc";
import "./ConsoleView.css";

export function ConsoleView({ lang, onCopy }: {
  lang: ResolvedLanguage;
  onCopy: (text: string, lang: ResolvedLanguage) => Promise<void>;
}) {
  const [log, setLog] = useState("");
  const [filter, setFilter] = useState("");
  const [paused, setPaused] = useState(false);
  const [available, setAvailable] = useState(true);
  const [copyState, setCopyState] = useState<"idle" | "busy" | "copied" | "failed">("idle");
  const stream = useRef<HTMLPreElement>(null);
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
  }, [log]);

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
  const visibleText = query
    ? log.split("\n").filter((line) => line.toLowerCase().includes(query)).join("\n")
    : log;

  return (
    <section className="view-stack console-view" data-view="console" aria-labelledby="console-title">
      <header className="diag-header">
        <div className="diag-header__text">
          <h1 id="console-title" className="diag-header__title">{tShell(lang, "navConsole")}</h1>
          <p className="diag-header__subtitle">{tShell(lang, "consoleDescription")}</p>
        </div>
        <div className="diag-header__actions">
          <button type="button" className="btn btn-primary btn-sm" disabled={copyState === "busy"} onClick={() => { void copy(); }}>
            {tShell(lang, "consoleCopy")}
          </button>
        </div>
      </header>
      <div className="console-view__controls">
        <input type="search" data-shortcut="search" className="console-view__filter" value={filter}
          aria-label={tShell(lang, "consoleFilter")} placeholder={tShell(lang, "consoleFilter")}
          onChange={(event) => setFilter(event.target.value)} />
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setPaused(!paused)}>
          {tShell(lang, paused ? "consoleResume" : "consolePause")}
        </button>
        <span role="status" className="console-view__feedback">
          {copyState === "copied" ? tShell(lang, "consoleCopied") : copyState === "failed" ? tShell(lang, "consoleCopyFailed") : null}
        </span>
      </div>
      <pre ref={stream} className="console-view__stream" tabIndex={0} aria-label={tShell(lang, "navConsole")}
        onScroll={(event) => {
          const { scrollTop, scrollHeight, clientHeight } = event.currentTarget;
          follow.current = scrollHeight - scrollTop - clientHeight < 24;
        }}>
        {!available ? tShell(lang, "consoleUnavailable") : (visibleText || (query ? tShell(lang, "consoleNoMatches") : ""))}
      </pre>
    </section>
  );
}
