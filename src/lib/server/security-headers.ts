/**
 * Security headers for responses rendered by the Worker.
 *
 * Cloudflare Pages applies `_headers` only to static assets it serves itself, never to
 * responses produced by the Worker (the SSR page and the `/api/*` routes). Those get the
 * same set here, from `hooks.server.ts`. Keep this list in step with `_headers`.
 *
 * Content-Security-Policy is not listed: SvelteKit emits it from `kit.csp` in vite.config.ts.
 */
export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
    'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
};

/**
 * Return `response` carrying every header in SECURITY_HEADERS, leaving any value the route
 * already set. A response with immutable headers is copied rather than mutated.
 */
export function withSecurityHeaders(response: Response): Response {
    const missing = Object.entries(SECURITY_HEADERS).filter(
        ([name]) => !response.headers.has(name)
    );
    if (missing.length === 0) return response;

    let target = response;
    try {
        for (const [name, value] of missing) target.headers.set(name, value);
    } catch {
        target = new Response(response.body, response);
        for (const [name, value] of missing) target.headers.set(name, value);
    }
    return target;
}
