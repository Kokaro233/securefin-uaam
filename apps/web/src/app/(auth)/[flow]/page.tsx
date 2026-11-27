import { notFound } from "next/navigation";
import { Suspense } from "react";
import { AuthFrame } from "../../ui";
import { AuthForm } from "../auth-form";

export default function AuthPage(props: PageProps<"/[flow]">) {
  return <Suspense fallback={<AuthFrame><p role="status">Loading…</p></AuthFrame>}><Flow {...props} /></Suspense>;
}

async function Flow({ params }: PageProps<"/[flow]">) {
  const { flow } = await params;
  if (flow !== "login" && flow !== "register" && flow !== "verify-email" &&
      flow !== "forgot-password" && flow !== "reset-password") notFound();
  return <AuthFrame flow={flow}><AuthForm key={flow} initial={flow} /></AuthFrame>;
}
