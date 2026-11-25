import Image from "next/image";
import Link from "next/link";
import { AuthFrame } from "../ui";

export default function SessionEnded() {
  return <AuthFrame><section className="stack verification-content" data-auth-view="verification">
    <Image className="verification-art" src="/assets/pixel/shield-ended.png" width={88} height={88} alt="" />
    <h1>Session ended</h1><p>Your session is no longer active. Please sign in again to continue.</p>
    <Link className="button" href="/login">Back to sign in →</Link>
  </section></AuthFrame>;
}
