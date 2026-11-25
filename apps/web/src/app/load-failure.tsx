"use client";

import { useEffect, useState } from "react";
import { ApiError, message } from "./client-api";

export function LoadFailure({ error, retry }: { error: unknown; retry: () => void }) {
  const limited = error instanceof ApiError && error.status === 429;
  const [until] = useState(() => Date.now() + (error instanceof ApiError ? error.retryAfter ?? (limited ? 60 : 0) : 0) * 1000);
  const [now, setNow] = useState(() => Date.now());
  const remaining = Math.max(0, Math.ceil((until - now) / 1000));
  useEffect(() => {
    if (until <= Date.now()) return;
    const timer = setInterval(() => {
      const time = Date.now(); setNow(time);
      if (time >= until) clearInterval(timer);
    }, 1000);
    return () => clearInterval(timer);
  }, [until]);
  return <section className="stack panel" aria-label="Workspace loading">
    <p role="alert">{limited ? "Requests are coming in a little too quickly. Wait for the countdown to finish, then try again." : message(error)}</p>
    <button type="button" className="secondary" disabled={remaining > 0} onClick={retry}>{remaining ? `${remaining} seconds remaining` : "Reload"}</button>
  </section>;
}
