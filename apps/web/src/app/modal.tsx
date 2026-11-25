"use client";

import { useEffect, useRef, type ReactNode } from "react";

export function Modal({ title, close, children }: { title: string; close: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null), previous = useRef<Element | null>(null);
  useEffect(() => {
    previous.current = document.activeElement;
    const dialog = ref.current;
    dialog?.showModal();
    return () => { dialog?.close(); if (previous.current instanceof HTMLElement) previous.current.focus(); };
  }, []);
  return <dialog ref={ref} className="modal stack" aria-label={title} onCancel={(event) => { event.preventDefault(); event.stopPropagation(); close(); }}>
    <div className="row"><h2>{title}</h2><button type="button" className="icon-button" aria-label="Close dialog" onClick={close}>×</button></div>
    {children}
  </dialog>;
}
