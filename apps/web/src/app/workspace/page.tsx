"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { ApiError, message } from "../client-api";
import { loadAccess } from "../portal";

export default function Workspace() {
  const router = useRouter(), [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    loadAccess().then(({ kind }) => {
      if (live) router.replace(kind === "Administration" ? "/admin" : kind === "Support" ? "/staff" : "/customer");
    }, (failure) => {
      if (!live) return;
      if (failure instanceof ApiError && failure.status === 401) router.replace("/session-ended");
      else setError(message(failure));
    });
    return () => { live = false; };
  }, [router]);
  return <main id="main" className="shell-main"><p role={error ? "alert" : "status"}>{error || "Opening your workspace…"}</p></main>;
}
