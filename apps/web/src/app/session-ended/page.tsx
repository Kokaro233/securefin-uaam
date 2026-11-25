"use client";

import Image from "next/image";
import Link from "next/link";
import { AuthFrame } from "../ui";
import { useTourAnchor, useTourScene } from "../cipher/cipher";
import type { Scene } from "../cipher/dialogues";

const scene: Scene = { id: "session-ended", step: 6, dialogues: [
  { id: "06A", title: "Session ended", body: "Your session is no longer active. Please sign in again to continue.", anchor: "session-ended.sign-in", action: "G08", kind: "act" },
] };

export default function SessionEnded() {
  useTourScene(scene);
  const signIn = useTourAnchor<HTMLAnchorElement>("session-ended.sign-in");
  return <AuthFrame><section className="stack verification-content" data-auth-view="verification">
    <Image className="verification-art" src="/assets/pixel/shield-ended.png" width={88} height={88} alt="" />
    <h1>Session ended</h1><p>Your session is no longer active. Please sign in again to continue.</p>
    <Link ref={signIn} className="button" href="/login">Back to sign in →</Link>
  </section></AuthFrame>;
}
