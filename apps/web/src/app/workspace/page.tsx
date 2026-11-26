"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { ApiError } from "../client-api";
import { LoadFailure } from "../load-failure";
import { loadAccess } from "../portal";

export default function Workspace() {
  const router = useRouter(), [error, setError] = useState<unknown>();
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    let live = true;
    loadAccess().then(({ kind }) => {
      if (live) router.replace(kind === "Administration" ? "/admin" : kind === "Support" ? "/staff" : "/customer");
    }, (failure) => {
      if (!live) return;
      if (failure instanceof ApiError && failure.status === 401) router.replace("/session-ended");
      else setError(failure);
    });
    return () => { live = false; };
  }, [router, revision]);
  return <main id="main" className="shell-main">{error ? <LoadFailure key={revision} error={error} retry={() => { setError(undefined); setRevision((value) => value + 1); }} /> : <p role="status">Opening your workspace…</p>}</main>;
}
