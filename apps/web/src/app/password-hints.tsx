"use client";

export function PasswordHints({ value }: { value: string }) {
  const checks: [string, boolean][] = [
    ["12–128 characters (required)", [...value].length >= 12 && [...value].length <= 128],
    ["Uppercase letter", /[A-Z]/.test(value)], ["Lowercase letter", /[a-z]/.test(value)],
    ["Number", /[0-9]/.test(value)], ["Special character", /[^\p{L}\p{N}\s]/u.test(value)],
  ];
  return <div className="password-hints" id="password-guidance">
    <p>Your password needs 12–128 characters. A mix of uppercase and lowercase letters, numbers and special characters is recommended.</p>
    <ul>{checks.map(([label, met]) => <li key={label} data-met={met}><span aria-hidden="true">{met ? "✓" : "○"}</span><span>{label}<span className="sr-only">: {met ? "included" : "not yet included"}</span></span></li>)}</ul>
    <p>Don&apos;t reuse a password from another website.</p>
  </div>;
}
