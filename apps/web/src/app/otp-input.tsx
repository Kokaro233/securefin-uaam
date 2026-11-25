"use client";

export function OtpInput({ value, change, name = "code", disabled, anchor }: {
  value: string; change: (value: string) => void; name?: string; disabled?: boolean;
  anchor?: (node: HTMLInputElement | null) => void;
}) {
  return <span className="otp-input">
    <span className="otp-cells" aria-hidden="true">{Array.from({ length: 6 }, (_, i) => <span key={i} data-filled={!!value[i]}>{value[i] ?? ""}</span>)}</span>
    <input ref={anchor} name={name} className="otp-control" value={value} onChange={(event) => change(event.target.value.replace(/\s/g, ""))}
      inputMode="numeric" pattern="[0-9]{6}" minLength={6} maxLength={6} autoComplete="one-time-code" disabled={disabled} required />
  </span>;
}
