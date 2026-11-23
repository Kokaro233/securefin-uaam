import { notFound } from "next/navigation";
import { Suspense } from "react";
import { AdminWorkspace } from "../../workspaces";

export default function Page(props: PageProps<"/admin/[[...section]]">) {
  return <Suspense fallback={<p role="status">Loading…</p>}><View {...props} /></Suspense>;
}

async function View({ params }: PageProps<"/admin/[[...section]]">) {
  const { section = [] } = await params;
  if (section.length > 2 || (section[0] && !["users","sessions","audit"].includes(section[0])) ||
      (section.length === 2 && section[0] !== "users")) notFound();
  return <AdminWorkspace section={section[0]} id={section[1]} />;
}
