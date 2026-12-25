"use strict";
const $ = id => document.getElementById(id);
let pages = null, frame = null, current = null, session = 0;
const bytes = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
async function decrypt(payload, password) {
  if (payload.v !== 1 || payload.alg !== "AES-GCM" ||
      payload.kdf !== "PBKDF2-SHA256" || payload.iter !== 600000) throw Error("Format");
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    {name: "PBKDF2", salt: bytes(payload.salt), iterations: payload.iter, hash: "SHA-256"},
    keyMaterial, {name: "AES-GCM", length: 256}, false, ["decrypt"]);
  const data = await crypto.subtle.decrypt({name: "AES-GCM", iv: bytes(payload.iv)}, key, bytes(payload.ct));
  return JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(data));
}
const bridge = '<script>document.addEventListener("click",function(e){const a=e.target.closest("a[href]");if(!a)return;const h=a.getAttribute("href");if(h.startsWith("#"))return;e.preventDefault();parent.postMessage({kind:"monitor-link",href:h},"*")},true);<\/script>';
const csp = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; img-src data:; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; font-src data:; connect-src \'none\'; object-src \'none\'; base-uri \'none\'; form-action \'none\'">';
function show(path) {
  if (!pages || !Object.hasOwn(pages, path)) return;
  current = path;
  $("notice").textContent = "";
  frame?.remove();
  frame = document.createElement("iframe");
  frame.title = "Unlocked monitor document";
  frame.setAttribute("sandbox", "allow-scripts");
  frame.referrerPolicy = "no-referrer";
  let documentHtml = pages[path];
  $("external-links").replaceChildren();
  // Render only explicitly marked external links from the authenticated index
  // outside the sandbox. Standard anchor navigation works without a popup or postMessage.
  if (path === "index.html") {
    documentHtml = documentHtml.replace(/<p data-external-container="true">([\s\S]*?)<\/p>/g, (_, contents) => {
      const template = document.createElement("template");
      template.innerHTML = contents;
      for (const sourceLink of template.content.querySelectorAll('a[data-external="true"]')) {
        try {
          const url = new URL(sourceLink.getAttribute("href"));
          if (url.protocol !== "https:" || url.username || url.password) continue;
          const link = document.createElement("a");
          link.href = url.href;
          link.textContent = sourceLink.textContent;
          link.target = "_self";
          link.rel = "noopener noreferrer";
          link.referrerPolicy = "no-referrer";
          $("external-links").append(link);
        } catch { /* Invalid external link; do not navigate. */ }
      }
      return "";
    });
  }
  const html = documentHtml.replace(/<head(?:\s[^>]*)?>/i, match => match + csp);
  frame.srcdoc = html.replace(/<\/body>/i, bridge + "</body>");
  $("frame-slot").replaceChildren(frame);
}
window.addEventListener("message", event => {
  if (!pages || event.source !== frame?.contentWindow || event.origin !== "null" ||
      event.data?.kind !== "monitor-link" || typeof event.data.href !== "string") return;
  try {
    const url = new URL(event.data.href, "https://bundle.invalid/" + current);
    const path = decodeURIComponent(url.pathname.slice(1));
    if (url.origin === "https://bundle.invalid" && !url.search && Object.hasOwn(pages, path)) {
      show(path);
    } else {
      $("notice").textContent = "This reference is not included in the published bundle.";
    }
  } catch { $("notice").textContent = "Unavailable reference."; }
});
$("unlock").addEventListener("submit", async event => {
  event.preventDefault();
  const attempt = ++session;
  const button = event.target.querySelector("button");
  button.disabled = true;
  $("status").textContent = "Unlocking…";
  try {
    const response = await fetch("payload.json", {cache: "no-store", credentials: "omit"});
    if (!response.ok) throw Error("Unavailable");
    const bundle = await decrypt(await response.json(), $("password").value);
    if (attempt !== session) return;
    if (!bundle.pages || typeof bundle.pages["index.html"] !== "string") throw Error("Format");
    pages = bundle.pages;
    $("gate").hidden = true;
    $("workspace").hidden = false;
    show("index.html");
    $("status").textContent = "";
  } catch {
    if (attempt === session) $("status").textContent = "Unable to unlock. Check the password and try again.";
  } finally {
    $("password").value = "";
    button.disabled = false;
  }
});
$("home").addEventListener("click", () => show("index.html"));
function reset() {
  ++session;
  frame?.remove(); frame = null; current = null; pages = null;
  $("frame-slot").replaceChildren();
  $("external-links").replaceChildren();
  $("workspace").hidden = true;
  $("gate").hidden = false;
  $("password").value = "";
  $("status").textContent = "";
}
$("lock").addEventListener("click", () => {
  reset();
  $("password").focus();
});
// Prevent history/back-forward cache from retaining the decrypted document.
window.addEventListener("pagehide", reset);
