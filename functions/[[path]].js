// Cloudflare Pages Function: serves the static public page and proxies all other
// paths (API, admin, done, healthz) to the running Railway site.
const ORIGIN = "https://cokeboys-pages-dev.up.railway.app";
const ORIGIN_HOST = new URL(ORIGIN).host;

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const p = url.pathname;

  // Static files come from Cloudflare Pages itself.
  if (p === "/" || p === "/index.html" || p === "/favicon.png") {
    return env.ASSETS.fetch(request);
  }

  const target = new URL(p + url.search, ORIGIN);
  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.delete("accept-encoding");
  // Tell the origin which public address the visitor used (pages.dev).
  headers.set("x-forwarded-host", url.host);
  headers.set("x-forwarded-proto", url.protocol.replace(":", ""));
  // Custom header keeps the public address even if Railway replaces X-Forwarded-Host.
  headers.set("x-public-origin", url.origin);
  // Keep rate limits per visitor, not per Cloudflare edge address.
  const clientIp = request.headers.get("cf-connecting-ip");
  if (clientIp) headers.set("x-forwarded-for", clientIp);

  const init = { method: request.method, headers, redirect: "manual" };
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = request.body;
  }

  let res;
  try {
    res = await fetch(target, init);
  } catch (e) {
    return new Response("The site is not reachable right now. Try again soon.", {
      status: 502,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
    });
  }

  const out = new Headers(res.headers);
  // Keep every Set-Cookie header separate.
  out.delete("set-cookie");
  for (const c of res.headers.getSetCookie()) out.append("set-cookie", c);
  // Send the visitor back to pages.dev, not to the Railway address.
  const loc = out.get("location");
  if (loc) out.set("location", loc.replace(ORIGIN, url.origin));
  // The body is already decoded, so drop encoding headers.
  out.delete("content-encoding");
  out.delete("content-length");
  out.delete("transfer-encoding");

  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: out });
}
