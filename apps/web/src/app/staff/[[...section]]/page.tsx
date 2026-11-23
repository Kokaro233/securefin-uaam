import { notFound } from "next/navigation";
import { Suspense } from "react";
import { StaffWorkspace } from "../../workspaces";

export default function Page(props: PageProps<"/staff/[[...section]]">) {
  return <Suspense fallback={<p role="status">Loading…</p>}><View {...props} /></Suspense>;
}

async function View({ params }: PageProps<"/staff/[[...section]]">) {
  const { section = [] } = await params;
  if (section.length > 2 || (section[0] && section[0] !== "customers")) notFound();
  return <StaffWorkspace section={section[0]} id={section[1]} />;
}
