"use client";

import { useEffect, useRef } from "react";

type Frame = { path: string; rect: [number, number, number, number] } | null;
type Action = { id: string; loop: boolean; frames: Frame[]; durations_ms: number[] };
type Manifest = { master: { path: string; size: [number, number] }; actions: Action[] };
const base = "/assets/cipher/";
let manifest: Promise<Manifest> | undefined;
const images = new Map<string, Promise<HTMLImageElement>>();

function load(path: string) {
  if (!images.has(path)) images.set(path, new Promise((resolve, reject) => {
    const image = new Image(); image.onload = () => resolve(image); image.onerror = reject; image.src = base + path;
  }));
  return images.get(path)!;
}

export function CipherSprite({ action = "G01" }: { action?: string }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const surface = canvas.current, context = surface?.getContext("2d");
    if (!surface || !context) return;
    let stopped = false, timer = 0, generation = 0;
    const reduced = matchMedia("(prefers-reduced-motion: reduce)");
    const master = load("CipherMS.png");
    function still(image: HTMLImageElement) {
      context!.clearRect(0, 0, surface!.width, surface!.height); context!.drawImage(image, 0, 0);
      surface!.dataset.ready = "true";
    }
    async function play() {
      const run = ++generation;
      const original = await master;
      if (stopped || run !== generation) return;
      still(original);
      if (reduced.matches) return;
      manifest ??= fetch(base + "manifest.json").then((response) => {
        if (!response.ok) throw new Error("Animation unavailable");
        return response.json();
      });
      const data = await manifest;
      if (stopped || run !== generation || reduced.matches) return;
      const clip = data.actions.find((item) => item.id === action) ?? data.actions[0];
      const patches = await Promise.all(clip.frames.map((frame) => frame ? load(frame.path) : null));
      if (stopped || run !== generation || reduced.matches) return;
      let index = 0;
      function draw() {
        if (stopped || run !== generation) return;
        if (document.hidden || reduced.matches) { still(original); return; }
        still(original);
        const frame = clip.frames[index], patch = patches[index];
        if (frame && patch) {
          const [x, y, right, bottom] = frame.rect;
          context!.clearRect(x, y, right - x, bottom - y); context!.drawImage(patch, x, y);
        }
        const delay = clip.durations_ms[index];
        index++;
        if (index === clip.frames.length) {
          index = 0;
          if (!clip.loop) { timer = window.setTimeout(() => { if (!stopped) still(original); }, delay); return; }
        }
        timer = window.setTimeout(draw, delay);
      }
      draw();
    }
    function restart() { generation++; window.clearTimeout(timer); if (!document.hidden) void play().catch(fallback); }
    function fallback() { void master.then((original) => { if (!stopped) still(original); }).catch(() => {}); }
    document.addEventListener("visibilitychange", restart); reduced.addEventListener("change", restart);
    void play().catch(fallback);
    return () => { stopped = true; window.clearTimeout(timer); document.removeEventListener("visibilitychange", restart); reduced.removeEventListener("change", restart); };
  }, [action]);
  return <span className="cipher-sprite" aria-hidden="true">
    {/* The original stays underneath while lossless action frames load. */}
    {/* eslint-disable-next-line @next/next/no-img-element */}
    <img src={base + "CipherMS.png"} alt="" width={1312} height={1199} />
    <canvas ref={canvas} width={1312} height={1199} />
  </span>;
}
