"use strict";
const $ = id => document.getElementById(id);
let pages = null, frame = null, current = null, session = 0;
let routes=null,routeIds=null;
const payloadDigests = new WeakMap();
const payloadRaw = new WeakMap();
const hasOwn = (object,key) => Object.prototype.hasOwnProperty.call(object,key);
function bounded(promise, milliseconds, label) {
  let timer;
  return Promise.race([promise, new Promise((_,reject) => {
    timer=setTimeout(()=>reject(Error(label)), milliseconds);
  })]).finally(()=>clearTimeout(timer));
}
async function fetchText(name, milliseconds) {
  const abort=new AbortController();
  const timer=setTimeout(()=>abort.abort(),milliseconds);
  try {
    const response=await fetch(name,{cache:"no-store",credentials:"omit",signal:abort.signal});
    if (!response.ok) throw Error("Unavailable");
    return await response.text();
  } finally { clearTimeout(timer); }
}
const bytes = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
function validatePayload(payload) {
  if (payload.v !== 1 || payload.alg !== "AES-GCM" ||
      payload.kdf !== "PBKDF2-SHA256" || payload.iter !== 600000 ||
      bytes(payload.salt).length !== 16 || bytes(payload.iv).length !== 12) throw Error("Format");
}
async function deriveKey(payload, password) {
  validatePayload(payload);
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {name: "PBKDF2", salt: bytes(payload.salt), iterations: payload.iter, hash: "SHA-256"},
    keyMaterial, {name: "AES-GCM", length: 256}, false, ["decrypt"]);
}
async function decryptWithKey(payload, key) {
  validatePayload(payload);
  const data = await crypto.subtle.decrypt({name: "AES-GCM", iv: bytes(payload.iv)}, key, bytes(payload.ct));
  const bundle = JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(data));
  if (!bundle.pages || typeof bundle.pages["index.html"] !== "string") throw Error("Format");
  // Opaque fragment IDs are computed only from authenticated bundle paths.
  // Neither filenames nor experiment names appear in the public address.
  bundle.routes=Object.create(null);bundle.routeIds=Object.create(null);
  for (const path of Object.keys(bundle.pages)) {
    const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(path)));
    const id=Array.from(digest.slice(0,12),x=>x.toString(16).padStart(2,"0")).join("");
    if (hasOwn(bundle.routes,id)) throw Error("Duplicate route");
    bundle.routes[id]=path;bundle.routeIds[path]=id;
  }
  // Legacy opaque filter paths can migrate to an existing authenticated
  // catalogue path, never to a public URL. Older bundles omit this map.
  for (const [alias,target] of Object.entries(bundle.routeAliases || {})) {
    const filterAlias=/^filter-[0-9a-f]{32}\.html$/.test(alias) && /^filter-[0-9a-f]{32}\.html$/.test(target);
    const reportAlias=/^reports\/gb\/([0-9a-f]{20})\/(?:current|archive)\/monitor\.html$/.exec(alias);
    const sameExperiment=reportAlias && target==="reports/gb/"+reportAlias[1]+"/monitor.html";
    if ((!filterAlias && !sameExperiment) ||
        !hasOwn(bundle.pages,target) || hasOwn(bundle.pages,alias)) throw Error("Invalid authenticated route alias");
    const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(alias)));
    const id=Array.from(digest.slice(0,12),x=>x.toString(16).padStart(2,"0")).join("");
    if (hasOwn(bundle.routes,id)) throw Error("Duplicate route");
    bundle.routes[id]=target;
  }
  return bundle;
}
async function parsePayload(raw) {
  const payload = JSON.parse(raw);
  validatePayload(payload);
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
  payloadDigests.set(payload, Array.from(new Uint8Array(hash), x => x.toString(16).padStart(2,"0")).join(""));
  payloadRaw.set(payload,raw);
  return payload;
}
async function fetchPayload() { return parsePayload(await fetchText("payload.json",30000)); }
async function readCheck(key) {
  try {
    const record = JSON.parse(await fetchText("heartbeat.json",5000));
    if (record.v !== 1 || bytes(record.iv).length !== 12) throw Error("Format");
    const plain = await crypto.subtle.decrypt({name:"AES-GCM",iv:bytes(record.iv)},key,bytes(record.ct));
    const check = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(plain));
    if (!/^[0-9a-f]{64}$/.test(check.payloadDigest) ||
        !/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} JST$/.test(check.checked)) throw Error("Format");
    return check;
  } catch { return null; }
}
function attachCheckTime(bundle,payload,check) {
  if (!check || check.payloadDigest!==payloadDigests.get(payload)) return false;
  for (const path of Object.keys(bundle.pages).filter(isCatalogue)) {
    bundle.pages[path] = bundle.pages[path].replace(
      '<span id="monitor-check-time">Not available</span>',
      '<span id="monitor-check-time">'+check.checked+'</span>');
  }
  return true;
}
// Cache only the already-public ciphertext, never the decrypted pages or password.
// The authenticated heartbeat is fetched no-store on every remembered reload.
// Do not rely on stored metadata as integrity proof: recompute SHA-256 and authenticate AES-GCM.
async function cachedPayload(check) {
  if(!check)return null;
  try {
    const stored=await rememberStorage("get",undefined,"payload");
    if (!stored || stored.digest!==check.payloadDigest || typeof stored.raw!=="string")return null;
    const payload=await parsePayload(stored.raw);
    if(payloadDigests.get(payload)!==check.payloadDigest)return null;
    return payload;
  } catch {return null;}
}
async function saveCiphertext(payload,check) {
  if (!check || check.payloadDigest!==payloadDigests.get(payload) || rememberBlocked())return;
  try { await rememberStorage("put",{digest:check.payloadDigest,raw:payloadRaw.get(payload)},"payload"); }
  catch { /* Storage is optional; future reloads fetch the authenticated payload. */ }
}
// Non-exportable, decrypt-only CryptoKey, not the password. IndexedDB is scoped
// to this origin; use a path-qualified database name to avoid sibling page collisions.
const dbName = "protected-monitor:" + new URL(".", location.href).pathname;
// Nonsecret, synchronous opt-out tombstone closes the reload race before
// IndexedDB deletion commits. No key/password is stored here. Path-scoped
// localStorage persists across tabs/reloads; sessionStorage is a fallback.
const forgetMarker=dbName+":explicit-forget";
function rememberBlocked() {
  for (const storage of ["localStorage","sessionStorage"]) {
    try { if (globalThis[storage].getItem(forgetMarker)==="1") return true; } catch {}
  }
  return false;
}
function blockRemember() {
  for (const storage of ["localStorage","sessionStorage"]) {
    try { globalThis[storage].setItem(forgetMarker,"1"); } catch {}
  }
  return rememberBlocked();
}
function unblockRemember() {
  for (const storage of ["localStorage","sessionStorage"]) {
    try { globalThis[storage].removeItem(forgetMarker); } catch {}
  }
  return !rememberBlocked();
}
async function rememberStorage(action,value,recordKey="current") {
  return bounded(rememberStorageImpl(action,value,recordKey),3000,"Storage unavailable");
}
async function rememberStorageImpl(action, value, recordKey) {
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open(dbName, 1);
    request.onupgradeneeded = () => request.result.createObjectStore("keys");
    request.onsuccess = () => resolve(request.result);
    request.onerror = request.onblocked = () => reject(Error("Storage unavailable"));
  });
  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction("keys", action === "get" ? "readonly" : "readwrite");
      const store = transaction.objectStore("keys");
      const request = action === "get" ? store.get(recordKey) :
        action === "put" ? store.put(value, recordKey) : store.delete(recordKey);
      transaction.oncomplete = () => resolve(request.result);
      transaction.onerror = transaction.onabort = () => reject(Error("Storage unavailable"));
    });
  } finally { db.close(); }
}
const bridge = '<script>document.addEventListener("click",function(e){const a=e.target.closest("a[href]");if(!a)return;const h=a.getAttribute("href");if(h.startsWith("#")){const target=document.getElementById(decodeURIComponent(h.slice(1)));if(target){e.preventDefault();target.scrollIntoView({block:"start"});}return;}e.preventDefault();parent.postMessage({kind:"monitor-link",href:h},"*")},true);<\/script>';
const csp = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; img-src data:; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; font-src data:; connect-src \'none\'; object-src \'none\'; base-uri \'none\'; form-action \'none\'">';
const isCatalogue = path => path === "index.html" || /^filter-[0-9a-f]{32}\.html$/.test(path);
function currentRoute() {
  const match=/^#p=([0-9a-f]{24})$/.exec(location.hash);
  return match&&routes&&hasOwn(routes,match[1])?routes[match[1]]:"index.html";
}
function setRoute(path,mode) {
  if (!routeIds || !hasOwn(routeIds,path))return;
  const url=new URL(location.href);
  url.hash=path==="index.html"?"":"p="+routeIds[path];
  if (url.hash!==location.hash) {
    // Some embedded or restricted browsers disallow history mutation.
    // The authenticated report must remain accessible in that case.
    try { history[mode==="replace"?"replaceState":"pushState"](null,"",url); } catch {}
  }
}
function show(path,mode="push") {
  if (!pages || !hasOwn(pages, path)) return;
  setRoute(path,mode);
  if (current===path&&frame)return;
  current = path;
  $("toolbar-options").open = false;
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
  if (isCatalogue(path)) {
    documentHtml = documentHtml.replace(/<p data-external-container="true">([\s\S]*?)<\/p>/g, (_, contents) => {
      const template = document.createElement("template");
      template.innerHTML = contents;
      for (const sourceLink of template.content.querySelectorAll('a[data-external="true"]')) {
        try {
          const url = new URL(sourceLink.getAttribute("href"));
          if (url.protocol !== "https:" || url.username || url.password) continue;
          const link = document.createElement("a");
          link.href = url.href;
          // The URLs and labels remain inside authenticated content. The
          // compact labels improve scanning without changing destinations.
          link.title = sourceLink.textContent;
          link.textContent = ({"LOVECLIM source code (GitHub)": "LOVECLIM model",
            "Monitor generation source (GitHub)": "Monitor source",
            "Monitor publishing repository (GitHub)": "Publishing repo"})[sourceLink.textContent] || sourceLink.textContent;
          link.setAttribute("aria-label", sourceLink.textContent + ", external link");
          const arrow = document.createElement("span");
          arrow.className = "external-arrow"; arrow.setAttribute("aria-hidden", "true");
          arrow.textContent = "↗"; link.append(arrow);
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
    if (url.origin === "https://bundle.invalid" && !url.search && hasOwn(pages, path)) {
      show(path);
    } else if (isCatalogue(current) && url.href === "https://github.com/kanonundgigue/LOVECLIM-monitor#adding-an-experiment-type" && pages[current].includes('data-contribution-guide="true" href="'+url.href+'"')) {
      window.location.assign(url.href);
    } else if (url.origin === "https://doi.org" && !url.username && !url.password && pages[current].includes('href="'+url.href+'"')) {
      window.location.assign(url.href);
    } else {
      $("notice").textContent = "This reference is not included in the published bundle.";
    }
  } catch { $("notice").textContent = "Unavailable reference."; }
});
const unlockButton = $("unlock").querySelector("button");
function reveal(bundle) {
  pages = bundle.pages;
  routes=bundle.routes;routeIds=bundle.routeIds;
  show(currentRoute(),"replace");
  $("gate").hidden = true;
  $("loading").hidden = true;
  $("workspace").hidden = false;
  $("status").textContent = "";
}
$("unlock").addEventListener("submit", async event => {
  event.preventDefault();
  const attempt = ++session;
  const remember = $("remember").checked;
  unlockButton.disabled = true;
  $("status").textContent = "Unlocking…";
  try {
    const payload = await fetchPayload();
    const key = await deriveKey(payload, $("password").value);
    $("password").value = "";
    const bundle = await decryptWithKey(payload, key);
    const check=await readCheck(key);
    attachCheckTime(bundle,payload,check);
    if (attempt !== session) return;
    let storageError = false;
    try {
      if (remember) {
        await rememberStorage("put", {key, salt: payload.salt});
        if (!unblockRemember()) throw Error("Unable to remember after forget");
      } else {
        blockRemember();
        await rememberStorage("delete");
      }
    } catch { storageError = true; blockRemember(); }
    if (attempt !== session) return;
    reveal(bundle);
    if (remember && !storageError) await saveCiphertext(payload,check);
    if (storageError && remember) $("notice").textContent = "This browser could not remember the key.";
    if (storageError && !remember) $("notice").textContent = "Browser storage is unavailable. If this browser was remembered before, clear its site data to forget the key.";
  } catch {
    if (attempt === session) {
      blockRemember();
      try { await rememberStorage("delete"); } catch { /* storage denied */ }
      $("status").textContent = "Unable to unlock. Check the password and try again.";
    }
  } finally {
    if (attempt === session) {
      $("password").value = "";
      unlockButton.disabled = false;
    }
  }
});
function showGate() {
  $("loading").hidden=true;
  $("workspace").hidden=true;
  $("gate").hidden=false;
}
async function restoreRemembered() {
  const attempt = ++session;
  // Start from a neutral loading state. No gate flash on an opted-in reload,
  // and no catalogue iframe until the authenticated requested route is known.
  $("loading").hidden=false;
  $("gate").hidden=true;
  $("workspace").hidden=true;
  if (rememberBlocked()) {
    unlockButton.disabled=true;
    try { await rememberStorage("delete"); }
    catch { if (attempt===session) $("status").textContent="Unable to forget browser storage. Clear this site's data in browser settings."; }
    if (attempt===session) { showGate(); unlockButton.disabled=false; }
    return;
  }
  let record;
  try { record = await rememberStorage("get"); }
  catch { if (attempt===session) showGate(); return; }
  if (attempt !== session) return;
  if (!record) {showGate();return;}
  unlockButton.disabled = true;
  try {
    if (!(record.key instanceof CryptoKey) || record.key.extractable ||
        record.key.algorithm.name !== "AES-GCM" ||
        record.key.usages.length !== 1 || record.key.usages[0] !== "decrypt") throw Error("Stale key");
    let check=await readCheck(record.key);
    if (attempt !== session) return;
    let payload=await cachedPayload(check), bundle=null;
    if (payload) {
      try {
        if(record.salt!==payload.salt) throw Error("Stale cache");
        bundle=await decryptWithKey(payload,record.key);
      } catch {payload=null;bundle=null;}
    }
    const usedCache=!!bundle;
    if (!bundle) payload=await fetchPayload();
    if (attempt !== session) return;
    try {
      if (record.salt !== payload.salt) throw Error("Stale key");
      if (!bundle) bundle=await decryptWithKey(payload,record.key);
      if(!usedCache && (!check || check.payloadDigest!==payloadDigests.get(payload)))check=await readCheck(record.key);
      attachCheckTime(bundle,payload,check);
      if (attempt !== session) return;
      if (rememberBlocked()) { showGate(); return; }
      reveal(bundle);
      if(!usedCache) await saveCiphertext(payload,check);
    } catch {
      if (attempt !== session) return;
      try { await rememberStorage("delete"); }
      catch { if (attempt===session) {showGate();$("status").textContent = "The saved key could not be removed. Clear browser site data to forget it.";} return; }
      if (attempt===session) {showGate();$("status").textContent = "The saved key no longer works. Enter the password again.";}
    }
  } catch {
    if (attempt === session) {showGate();$("status").textContent = "The monitor is unavailable. Please try again.";}
  } finally {
    if (attempt === session) unlockButton.disabled = false;
  }
}
$("home").addEventListener("click", () => {
  $("toolbar-options").open = false;
  show("index.html");
});
const toolbarOptions = $("toolbar-options");
toolbarOptions.addEventListener("keydown", event => {
  if (event.target === toolbarOptions.querySelector("summary") && ["Enter", " "].includes(event.key)) {
    event.preventDefault(); if (!event.repeat) toolbarOptions.open = !toolbarOptions.open;
  }
  if (event.key === "Escape" && toolbarOptions.open) {
    event.preventDefault(); toolbarOptions.open = false;
    toolbarOptions.querySelector("summary").focus();
  }
});
document.addEventListener("pointerdown", event => {
  if (!toolbarOptions.contains(event.target)) toolbarOptions.open = false;
});
// The iframe is separate; also dismiss the small menu when focus moves into it.
window.addEventListener("blur", () => { toolbarOptions.open = false; });
function restoreRoute() { if (pages) show(currentRoute(),"replace"); }
window.addEventListener("popstate",restoreRoute);
window.addEventListener("hashchange",restoreRoute);
function reset(showPassword=true) {
  ++session;
  frame?.remove(); frame = null; current = null; pages = null; routes=null; routeIds=null;
  $("frame-slot").replaceChildren();
  $("external-links").replaceChildren();
  toolbarOptions.open = false;
  $("workspace").hidden = true;
  $("gate").hidden = !showPassword;
  $("loading").hidden = showPassword;
  $("password").value = "";
  $("remember").checked = false;
  $("status").textContent = "";
  unlockButton.disabled = false;
}
$("lock").addEventListener("click", async () => {
  // Persist explicit forget intent before any asynchronous operation, so a
  // reload preceding IDB commit still cannot silently unlock. If synchronous
  // storage is blocked, show the gate only after deletion completes.
  const marker=blockRemember();
  reset(marker);
  const attempt=session;
  unlockButton.disabled = true;
  try { await rememberStorage("delete"); await rememberStorage("delete",undefined,"payload"); }
  catch { if (attempt===session) $("status").textContent = "Unable to forget browser storage. Clear this site's data in browser settings."; }
  finally { if (attempt===session) { showGate(); unlockButton.disabled = false; } }
  if (attempt===session) $("password").focus();
});
// No plaintext document survives navigation. An opted-in key can reopen it via
// IndexedDB after a reload or return; a normal session always requires the password.
window.addEventListener("pagehide", () => reset(false));
window.addEventListener("pageshow", restoreRemembered);
