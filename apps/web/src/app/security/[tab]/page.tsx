import { notFound } from "next/navigation";
import { Suspense } from "react";
import { SecurityPanel } from "../security-panel";

export default function Page(props: PageProps<"/security/[tab]">) {
  return <Suspense fallback={<p role="status">Loading…</p>}><Tab {...props} /></Suspense>;
}

async function Tab({ params }: PageProps<"/security/[tab]">) {
  const { tab } = await params;
  if (tab !== "sign-in-methods" && tab !== "sessions" && tab !== "activity") notFound();
  return <SecurityPanel tab={tab} />;
}
