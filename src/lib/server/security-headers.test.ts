import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { SECURITY_HEADERS, withSecurityHeaders } from './security-headers';

describe('withSecurityHeaders', () => {
    it('adds every security header to a plain response', () => {
        const res = withSecurityHeaders(new Response('ok'));
        for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
            expect(res.headers.get(name)).toBe(value);
        }
    });

    it('sends HSTS for at least six months, as SSL Labs requires for A+', () => {
        const hsts = withSecurityHeaders(new Response('ok')).headers.get(
            'Strict-Transport-Security'
        );
        const maxAge = Number(/max-age=(\d+)/.exec(hsts ?? '')?.[1]);
        expect(maxAge).toBeGreaterThanOrEqual(15_768_000);
    });

    it('keeps a value the route already set', () => {
        const res = withSecurityHeaders(
            new Response('ok', { headers: { 'Referrer-Policy': 'same-origin' } })
        );
        expect(res.headers.get('Referrer-Policy')).toBe('same-origin');
        expect(res.headers.get('X-Frame-Options')).toBe('DENY');
    });

    it('returns the same response when nothing is missing', () => {
        const original = new Response('ok', { headers: { ...SECURITY_HEADERS } });
        expect(withSecurityHeaders(original)).toBe(original);
    });

    it('copies a response whose headers are immutable', async () => {
        const original = Response.redirect('https://samlguy.com/', 302);
        const res = withSecurityHeaders(original);
        expect(res).not.toBe(original);
        expect(res.status).toBe(302);
        expect(res.headers.get('Location')).toBe('https://samlguy.com/');
        expect(res.headers.get('Strict-Transport-Security')).toBe(
            SECURITY_HEADERS['Strict-Transport-Security']
        );
        expect(await res.text()).toBe('');
    });

    it('matches the static-asset headers in _headers', () => {
        const file = readFileSync(resolve(process.cwd(), '_headers'), 'utf-8');
        const block = file.split(/\n(?=\S)/).find((b) => b.startsWith('/*\n')) ?? '';
        const fromFile = Object.fromEntries(
            block
                .split('\n')
                .slice(1)
                .map((line) => line.trim())
                .filter(Boolean)
                .map((line) => {
                    const i = line.indexOf(':');
                    return [line.slice(0, i).trim(), line.slice(i + 1).trim()];
                })
        );
        expect(fromFile).toEqual(SECURITY_HEADERS);
    });
});
