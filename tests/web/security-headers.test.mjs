import { test } from 'node:test';
import assert from 'node:assert/strict';
import { securityHeaders } from '../../apps/web/src/app/security-headers.ts';

test('production scripts require the current nonce and do not allow inline execution or eval', () => {
  const a = securityHeaders('first-random-nonce', false, new URL('https://securefin.example'));
  const b = securityHeaders('second-random-nonce', false, new URL('https://securefin.example'));
  const scripts = a['Content-Security-Policy'].split('; ').find((part) => part.startsWith('script-src'));
  assert.match(scripts, /nonce-first-random-nonce/);
  assert.match(scripts, /strict-dynamic/);
  assert.doesNotMatch(scripts, /unsafe-inline|unsafe-eval/);
  assert.doesNotMatch(b['Content-Security-Policy'], /first-random-nonce/);
  assert.equal(a['X-Frame-Options'], 'DENY');
  assert.equal(a['Cache-Control'], 'private, no-store');
  assert.match(a['Content-Security-Policy'], /frame-ancestors 'none'/);
  assert.equal(a['Strict-Transport-Security'], 'max-age=31536000');
});
test('local previews do not set persistent HSTS and only development permits debugging eval', () => {
  for (const url of ['http://127.0.0.1:3000', 'https://127.0.0.1:3000', 'https://localhost:3000', 'https://[::1]:3000']) {
    assert.equal(securityHeaders('nonce', false, new URL(url))['Strict-Transport-Security'], undefined);
  }
  assert.match(securityHeaders('nonce', true, new URL('https://localhost'))['Content-Security-Policy'], /unsafe-eval/);
});
