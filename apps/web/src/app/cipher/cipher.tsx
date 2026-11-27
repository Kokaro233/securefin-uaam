"use client";

import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Modal } from "../modal";
import { CipherSprite } from "./sprite";
import type { Scene } from "./dialogues";
import "./cipher.css";

type TourContext = { mode?: "normal" | "demo"; kind: "Customer" | "Support" | "Administration" };
type Registry = { context: (value: TourContext) => () => void; anchor: (id: string, node: HTMLElement | null) => void; scene: (value: Scene) => () => void };
const Context = createContext<Registry | null>(null);
export function useTourAnchor<T extends HTMLElement = HTMLElement>(id: string) {
  const registry = useContext(Context);
  return useCallback((node: T | null) => registry?.anchor(id, node), [id, registry]);
}
export function useTourScene(scene: Scene | undefined) {
  const registry = useContext(Context);
  useEffect(() => scene ? registry?.scene(scene) : undefined, [registry, scene]);
}

export function useTourContext(kind: TourContext["kind"] | undefined, mode?: TourContext["mode"]) {
  const registry = useContext(Context);
  useEffect(() => kind ? registry?.context({ kind, mode }) : undefined, [registry, kind, mode]);
}

type Box = { x: number; y: number; width: number; height: number };
type Position = { bubble: Box; sprite: Box; welcome: Box; target?: Box; line?: string; tail?: string };
const overlap = (a: Box, b: Box) => Math.max(0, Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x)) * Math.max(0, Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y));
const box = (element: Element): Box => { const r = element.getBoundingClientRect(); return { x: r.x, y: r.y, width: r.width, height: r.height }; };
const visible = (element: HTMLElement) => element.isConnected && element.getClientRects().length > 0 && getComputedStyle(element).visibility !== "hidden";

function locate(target: HTMLElement | undefined, bubble: HTMLElement | null, active: boolean, demo: boolean): Position {
  const view = innerWidth < 760 ? window.visualViewport : undefined;
  const vw = view?.width ?? innerWidth, vh = view?.height ?? innerHeight;
  const ox = view?.offsetLeft ?? 0, oy = view?.offsetTop ?? 0;
  const mobile = vw < 760, auth = !!document.querySelector(".auth-layout");
  const verification = !!document.querySelector("[data-auth-view=verification]");
  const size = mobile ? (demo ? 144 : 112) : verification ? Math.min(250, vw * .2) : auth ? Math.min(440, vw * .32) : demo ? Math.min(340, vw * .25) : 220;
  const clampX = (x: number, width: number) => Math.max(ox + 16, Math.min(x, ox + vw - width - 16));
  const clampY = (y: number, height: number) => Math.max(oy + 16, Math.min(y, oy + vh - height - 16));
  const controls = [...document.querySelectorAll<HTMLElement>("main input, main button, main select, main a, .sidebar a, .sidebar button, .topbar a, .topbar button")].filter(visible).map(box);
  const sprite: Box = { x: auth && !mobile ? clampX((verification ? vw * .12 : vw * .255) - size / 2, size) : clampX(vw - size - 24, size), y: clampY(auth && !mobile ? vh * .56 - size * .45 : vh - size - 20, size), width: size, height: size * 1199 / 1312 };
  // I move the idle mascot away from buttons and links instead of moving the page.
  const idleCandidates = [sprite, { ...sprite, x: ox + 16 }, { ...sprite, y: oy + 82 }, { ...sprite, x: ox + 16, y: oy + 82 }];
  const idle = idleCandidates.sort((a, b) => controls.reduce((s, r) => s + overlap(a, r) - overlap(b, r), 0))[0];
  const width = Math.min(330, vw - 32), height = bubble?.offsetHeight || 220;
  const form = document.querySelector(".auth-form")?.getBoundingClientRect();
  const welcomeWidth = Math.min(330, mobile ? vw - 144 : vw * .24);
  const welcomeCandidates = [
    { x: idle.x + idle.width + 20, y: idle.y - height * .4 },
    { x: idle.x + (idle.width - welcomeWidth) / 2, y: idle.y - height - 30 },
    { x: ox + 20, y: oy + 88 },
    { x: (form?.left ?? vw) - welcomeWidth - 24, y: oy + 88 },
  ].map((p) => ({ x: clampX(p.x, welcomeWidth), y: clampY(p.y, height), width: welcomeWidth, height }));
  const welcomeScore = (p: Box) => overlap(p, idle) * 30 + controls.reduce((sum, item) => sum + overlap(p, item) * 20, 0)
    + Math.hypot(p.x - idle.x, p.y - idle.y) * .01;
  const aboveHead = welcomeCandidates[1];
  const welcome = auth && !mobile && !overlap(aboveHead, idle) && controls.every((item) => !overlap(aboveHead, item))
    ? aboveHead : welcomeCandidates.sort((a, b) => welcomeScore(a) - welcomeScore(b))[0];
  if (!active || !target || !visible(target)) return { sprite: idle, welcome, bubble: { x: 16, y: 16, width, height } };
  const r = box(target);
  if (r.y + r.height < oy || r.y > oy + vh || r.x + r.width < ox || r.x > ox + vw) return { sprite: idle, welcome, bubble: { x: 16, y: 16, width, height } };
  const candidates = [
    ...(auth && !mobile ? [{ x: vw * .37, y: Math.max(100, Math.min(r.y - 40, vh * .33)) }] : []),
    { x: r.x - width - 30, y: r.y + r.height / 2 - height / 2 },
    { x: r.x + r.width + 30, y: r.y + r.height / 2 - height / 2 },
    { x: r.x, y: r.y - height - 28 }, { x: r.x, y: r.y + r.height + 28 },
    { x: ox + 16, y: oy + 92 }, { x: ox + vw - width - 16, y: oy + vh - height - 20 },
  ].map((p) => ({ x: clampX(p.x, width), y: clampY(p.y, height), width, height }));
  const score = (p: Box) => overlap(p, r) * 20 + controls.reduce((sum, item) => sum + overlap(p, item), 0) + Math.hypot(p.x - r.x, p.y - r.y) * .01;
  const panel = candidates.sort((a, b) => score(a) - score(b))[0];
  // If the viewport cannot fit a bubble safely, keep the actual form usable.
  if (controls.some((item) => overlap(panel, item) > 0)) return { sprite: idle, welcome, bubble: panel };
  const startX = panel.x + (panel.x < r.x ? panel.width : 0), startY = panel.y + panel.height / 2;
  const endX = panel.x < r.x ? r.x - 6 : r.x + r.width + 6, endY = r.y + r.height / 2;
  const elbow = (startX + endX) / 2;
  const companionHeight = idle.height;
  const nearby = [
    ...[0, .5, 1].flatMap((offset) => [
      { x: panel.x + panel.width + 24, y: panel.y + (panel.height - companionHeight) * offset },
      { x: panel.x - size - 24, y: panel.y + (panel.height - companionHeight) * offset },
      { x: panel.x + (panel.width - size) * offset, y: panel.y + panel.height + 24 },
      { x: panel.x + (panel.width - size) * offset, y: panel.y - companionHeight - 24 },
    ]),
    idle,
  ].map((p) => ({ ...idle, x: clampX(p.x, size), y: clampY(p.y, companionHeight) }));
  const distance = (p: Box) => Math.hypot(p.x + size / 2 - panel.x - panel.width / 2, p.y + companionHeight / 2 - panel.y - panel.height / 2);
  const companion = nearby.filter((p) => !overlap(p, panel) && !overlap(p, r) && controls.every((item) => !overlap(p, item)))
    .sort((a, b) => distance(a) - distance(b))[0] ?? idle;
  const head = { x: companion.x + size / 2, y: companion.y + companionHeight * .22 };
  const horizontal = companion.x >= panel.x + panel.width || companion.x + size <= panel.x;
  const baseX = horizontal ? (head.x > panel.x + panel.width / 2 ? panel.x + panel.width - 2 : panel.x + 2)
    : Math.max(panel.x + 24, Math.min(head.x, panel.x + panel.width - 24));
  const baseY = horizontal ? Math.max(panel.y + 24, Math.min(head.y, panel.y + panel.height - 24))
    : (head.y > panel.y + panel.height / 2 ? panel.y + panel.height - 2 : panel.y + 2);
  const length = Math.hypot(head.x - baseX, head.y - baseY) || 1;
  const tip = { x: baseX + (head.x - baseX) / length * Math.min(36, length), y: baseY + (head.y - baseY) / length * Math.min(36, length) };
  const tail = horizontal ? `${baseX},${baseY - 10} ${tip.x},${tip.y} ${baseX},${baseY + 10}`
    : `${baseX - 10},${baseY} ${tip.x},${tip.y} ${baseX + 10},${baseY}`;
  return { sprite: companion, welcome, bubble: panel, target: r, tail, line: `${startX},${startY} ${elbow},${startY} ${elbow},${endY} ${endX},${endY}` };
}

export function CipherProvider({ children }: { children: ReactNode }) {
  const anchors = useRef(new Map<string, HTMLElement>());
  const [scene, setScene] = useState<Scene>(), [revision, setRevision] = useState(0);
  const [context, setContext] = useState<TourContext>();
  const [enabled, setEnabled] = useState(false), [confirm, setConfirm] = useState(false);
  const [progress, setProgress] = useState({ scene: "", index: 0 });
  const [position, setPosition] = useState<Position>(), [modalOpen, setModalOpen] = useState(false);
  const bubble = useRef<HTMLElement>(null), trigger = useRef<HTMLButtonElement>(null);
  const registry = useMemo<Registry>(() => ({
    context(value) { setContext(value); return () => setContext((current) => current === value ? undefined : current); },
    anchor(id, node) { if (node) anchors.current.set(id, node); else anchors.current.delete(id); setRevision((v) => v + 1); },
    scene(value) { setScene(value); return () => setScene((current) => current === value ? undefined : current); },
  }), []);
  const index = scene?.id === progress.scene ? progress.index : 0;
  const dialogue = scene?.dialogues[index];
  const total = context?.mode !== "demo" && context?.kind === "Customer" && scene?.step && scene.step >= 3 && scene.step <= 7 ? 7 : 10;
  const active = enabled && !!dialogue && !modalOpen && !confirm;
  const welcome = (!!scene?.welcome || ["sign-in", "register", "set-password"].includes(scene?.id ?? "")) && !enabled && !modalOpen && !confirm;
  useLayoutEffect(() => {
    let queued = false, live = true;
    function measure() {
      setModalOpen(!!document.querySelector("dialog[open]"));
      const next = locate(dialogue ? anchors.current.get(dialogue.anchor) : undefined, bubble.current, active, context?.mode === "demo");
      setPosition((current) => JSON.stringify(current) === JSON.stringify(next) ? current : next);
    }
    function update() {
      if (queued) return;
      queued = true;
      queueMicrotask(() => { queued = false; if (live) measure(); });
    }
    const observer = new ResizeObserver(update), mutations = new MutationObserver(update);
    observer.observe(document.body); if (bubble.current) observer.observe(bubble.current);
    const target = dialogue && anchors.current.get(dialogue.anchor); if (target) observer.observe(target);
    mutations.observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ["open", "hidden"] });
    window.addEventListener("resize", update); window.addEventListener("scroll", update, true);
    visualViewport?.addEventListener("resize", update); visualViewport?.addEventListener("scroll", update);
    measure();
    return () => { live = false; observer.disconnect(); mutations.disconnect(); window.removeEventListener("resize", update); window.removeEventListener("scroll", update, true); visualViewport?.removeEventListener("resize", update); visualViewport?.removeEventListener("scroll", update); };
  }, [dialogue, active, revision, context?.mode]);
  useEffect(() => {
    function escape(event: KeyboardEvent) {
      if (event.key === "Escape" && !event.defaultPrevented && !document.querySelector("dialog[open]")) { setEnabled(false); setProgress({ scene: "", index: 0 }); }
    }
    window.addEventListener("keydown", escape); return () => window.removeEventListener("keydown", escape);
  }, []);
  useEffect(() => {
    const start = () => { setEnabled(true); setConfirm(false); setProgress({ scene: "", index: 0 }); };
    window.addEventListener("securefin:start-tour", start);
    return () => window.removeEventListener("securefin:start-tour", start);
  }, []);
  function end() { setEnabled(false); setConfirm(false); setProgress({ scene: "", index: 0 }); }
  return <Context.Provider value={registry}>{children}{position && createPortal(<>
    {welcome && <section ref={bubble} className="cipher-bubble cipher-welcome" aria-label="Cipher's welcome"
      style={{ left: position.welcome.x, top: position.welcome.y, width: position.welcome.width }}>
      <header><h2>{scene?.welcome?.title ?? (scene?.id === "sign-in" ? "Hi, welcome to SecureFin!" : scene?.dialogues[0].title)}</h2></header>
      <p>{scene?.welcome?.body ?? (scene?.id === "sign-in" ? "I'm Cipher, your security guide. Click me to start the security overview and guided tour, and see how SecureFin protects your account." : scene?.dialogues[0].body)}</p>
      <span className="welcome-tail" aria-hidden="true" />
    </section>}
    {active && position.target && position.line && <svg className="cipher-guidance" aria-hidden="true">
      {position.tail && <polygon className="cipher-tail" points={position.tail} />}
      <rect x={position.target.x - 5} y={position.target.y - 5} width={position.target.width + 10} height={position.target.height + 10} rx="8" />
      <polyline points={position.line} />
      <circle cx={position.line.split(" ").at(-1)!.split(",")[0]} cy={position.line.split(" ").at(-1)!.split(",")[1]} r="3.5" />
    </svg>}
    {active && position.target && dialogue && <section key={dialogue.id} ref={bubble} className="cipher-bubble" aria-label="Cipher's guide"
      style={{ left: position.bubble.x, top: position.bubble.y, width: position.bubble.width }}>
      <header><h2>{dialogue.title}</h2><span>{scene?.step ? `STEP ${String(scene.step).padStart(2, "0")} / ${total}` : "HELP"}</span></header>
      <p aria-live="polite">{dialogue.body}</p>
      <footer><span className="cipher-dots" aria-label={`Part ${index + 1} of ${scene!.dialogues.length}`}>{scene!.dialogues.map((d, i) => <i key={d.id} data-current={i === index} />)}</span>
        <button type="button" className="cipher-link" disabled={!index} onClick={() => setProgress({ scene: scene!.id, index: index - 1 })}>← Back</button>
        {dialogue.kind === "act" ? <strong>Your turn!</strong> : <button type="button" className="cipher-link" onClick={() => {
          if (dialogue.kind === "end" || index === scene!.dialogues.length - 1) end(); else setProgress({ scene: scene!.id, index: index + 1 });
        }}>{dialogue.kind === "end" ? "Finish tour" : "Next →"}</button>}
      </footer>
    </section>}
    <div className="cipher-position" style={{ left: position.sprite.x, top: position.sprite.y, width: position.sprite.width }} hidden={modalOpen || confirm}>
      {context?.mode === "demo" && !enabled && <button type="button" className="cipher-bubble cipher-demo-invite" onClick={() => setConfirm(true)}>
        Click me!
        <span className="welcome-tail" aria-hidden="true" />
      </button>}
      <button ref={trigger} type="button" className="cipher-character" aria-label={enabled ? "Pause or end security tour" : "Start security tour"}
        title={enabled ? "Pause or end security tour" : "Start security tour"} onClick={() => setConfirm(true)}>
        <CipherSprite action={active && position.target ? dialogue?.action : "G01"} />
      </button>
    </div>
    {confirm && <Modal title={enabled ? "Pause your tour?" : "Explore with Cipher?"} close={() => setConfirm(false)}>
      <p>{enabled ? "Continue exploring, or finish the tour here." : "Hi! Want me to show you around and explain how SecureFin keeps your account protected?"}</p>
      {!scene && <p className="muted">Guidance for this page will be available as its controls are connected.</p>}
      <div className="actions"><button className="secondary" type="button" onClick={enabled ? end : () => setConfirm(false)}>{enabled ? "End tour" : "Not now"}</button>
        <button type="button" disabled={!scene} onClick={() => { if (context && !enabled) { setConfirm(false); window.dispatchEvent(new CustomEvent("securefin:choose-experience", { detail: { tour: true } })); } else { setEnabled(true); setConfirm(false); } }}>{enabled ? "Continue tour" : "Start tour →"}</button></div>
    </Modal>}
  </>, document.body)}</Context.Provider>;
}
