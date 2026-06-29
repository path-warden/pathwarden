// SPA mode: no SSR, no prerender. adapter-static emits a fallback document and the client router
// handles every path under /web. (The console talks to a live backend; there is nothing to prerender.)
export const ssr = false;
export const prerender = false;
