(function(){
  "use strict";

  const ALL_ID = "__all__";
  // Everything in memory: { version, profiles: [{id, name, folders, links}], activeProfileId, security? }
  // Each profile is saved to its OWN .json file (same format, with a single profile).
  // A profile whose file is known but not read yet (waiting for Chrome's access prompt) has _pending.
  let vault = null;
  // The active profile: everything below reads data.folders / data.links
  let data = { folders: [], links: [] };
  let handles = {};              // { profileId: FileSystemFileHandle } — each profile's file
  let dirty = new Set();         // ids of profiles with changes not written to their file yet
  let saveError = false;
  let activeFolder = ALL_ID;
  let editingLinkId = null;
  let removeCredFlag = false;
  let saveTimer = null;
  let hasFSAccess = "showSaveFilePicker" in window;

  let masterKey = null;          // CryptoKey held in memory for the session
  let revealedCreds = {};        // { linkId: {user, pass} } decrypted temporarily
  let shownPasswords = {};       // { linkId: true } — whether the password is unmasked
  let shownNotes = {};           // { linkId: true } — whether the note is expanded
  let searchScope = "links";     // "links": search the links of the selected folder · "folders": search folder names
  try{ if(localStorage.getItem("searchScope") === "folders") searchScope = "folders"; }catch(e){}

  const $ = (id) => document.getElementById(id);
  const folderList = $("folderList");
  const linkList = $("linkList");
  const statusDot = $("statusDot");
  const fileNameEl = $("fileName");

  function uid(){ return Date.now().toString(36) + Math.random().toString(36).slice(2,7); }

  function newProfile(name){
    return { id: uid(), name, folders: [{ id: uid(), name: "General" }], links: [] };
  }

  function newVault(){
    const p = newProfile("Perso");
    return { version: 2, profiles: [p], activeProfileId: p.id };
  }

  // Accepts a vault file (with profiles) or an older single-profile file
  // ({folders, links}), which becomes one profile named `legacyName`.
  function normalizeVault(parsed, legacyName){
    const notOurs = "Unrecognized file format (not a Vault file).";
    if(!parsed || typeof parsed !== "object") throw new Error(notOurs);
    let v;
    if(Array.isArray(parsed.profiles)){
      if(parsed.profiles.some(p => !p || (!Array.isArray(p.folders) && !Array.isArray(p.links)))) throw new Error(notOurs);
      v = {
        version: 2,
        profiles: parsed.profiles.map(p => ({ id: p.id || uid(), name: p.name || "Profile", folders: p.folders || [], links: p.links || [] })),
        activeProfileId: parsed.activeProfileId,
        security: parsed.security
      };
    }else if(Array.isArray(parsed.folders) || Array.isArray(parsed.links)){
      v = {
        version: 2,
        profiles: [{ id: uid(), name: legacyName || "Perso", folders: parsed.folders || [], links: parsed.links || [] }],
        security: parsed.security,
        legacy: true
      };
    }else{
      throw new Error(notOurs);
    }
    if(!v.profiles.length) v.profiles.push(newProfile("Perso"));
    if(!v.profiles.some(p => p.id === v.activeProfileId)) v.activeProfileId = v.profiles[0].id;
    if(!v.security) delete v.security;
    return v;
  }

  function setVault(v){
    delete v.legacy;
    vault = v;
    masterKey = null; revealedCreds = {}; shownPasswords = {};
    selectProfile(v.activeProfileId);
    updateLockButtons();
  }

  function selectProfile(id){
    const p = vault.profiles.find(x => x.id === id) || vault.profiles[0];
    vault.activeProfileId = p.id;
    data = p;
    activeFolder = ALL_ID;
  }

  // The file content of one profile: same format as a vault file, with this profile only
  function profileFileContent(p){
    const out = { version: 2, profiles: [{ id: p.id, name: p.name, folders: p.folders, links: p.links }], activeProfileId: p.id };
    if(vault.security) out.security = vault.security;
    return out;
  }

  // All the profiles of an imported file, as a single profile (most files hold just one)
  function flattenImport(imp){
    if(imp.profiles.length === 1) return imp.profiles[0];
    return { id: uid(), name: imp.profiles[0].name, folders: imp.profiles.flatMap(p => p.folders), links: imp.profiles.flatMap(p => p.links) };
  }

  // Which other profile already uses this file (null if none)
  async function profileUsingFile(handle, exceptId){
    for(const p of vault.profiles){
      const h = handles[p.id];
      if(p.id === exceptId || !h) continue;
      try{ if(await h.isSameEntry(handle)) return p; }catch(e){ console.error(e); }
    }
    return null;
  }

  function allLinks(){ return vault.profiles.flatMap(p => p.links); }

  function fileBaseName(name){ return String(name || "").replace(/\.json$/i, "") || "Imported"; }

  function setStatus(state){ statusDot.className = "dot " + state; }

  // ===== Crypto (identifiants) =====
  function b64enc(buf){ return btoa(String.fromCharCode(...new Uint8Array(buf))); }
  function b64dec(str){ return Uint8Array.from(atob(str), c=>c.charCodeAt(0)).buffer; }

  async function deriveKey(password, saltB64){
    const salt = new Uint8Array(b64dec(saltB64));
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name:"PBKDF2", salt, iterations:250000, hash:"SHA-256" },
      baseKey, { name:"AES-GCM", length:256 }, false, ["encrypt","decrypt"]
    );
  }
  async function encryptJSON(key, obj){
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const enc = new TextEncoder();
    const ct = await crypto.subtle.encrypt({name:"AES-GCM", iv}, key, enc.encode(JSON.stringify(obj)));
    return { iv: b64enc(iv), data: b64enc(ct) };
  }
  async function decryptJSON(key, payload){
    const iv = new Uint8Array(b64dec(payload.iv));
    const ct = b64dec(payload.data);
    const pt = await crypto.subtle.decrypt({name:"AES-GCM", iv}, key, ct);
    return JSON.parse(new TextDecoder().decode(pt));
  }

  let pwResolver = null;
  function promptMasterPassword(mode){
    return new Promise((resolve)=>{
      pwResolver = resolve;
      const needsConfirm = mode === "create" || mode === "change";
      $("pwModalTitle").textContent =
        mode === "unlock" ? "Master password" :
        mode === "import" ? "Master password of the imported file" :
        mode === "change" ? "Set new master password" :
        "Create a master password";
      $("pwHint").style.display = needsConfirm ? "block" : "none";
      $("pwConfirmField").style.display = needsConfirm ? "block" : "none";
      $("pwInput").value = ""; $("pwConfirmInput").value = "";
      $("pwOverlay").dataset.mode = mode;
      $("pwOverlay").classList.add("show");
      setTimeout(()=>$("pwInput").focus(), 30);
    });
  }
  $("pwSaveBtn").addEventListener("click", ()=>{
    const mode = $("pwOverlay").dataset.mode;
    const pw = $("pwInput").value;
    if(!pw){ alert("Password required."); return; }
    if((mode === "create" || mode === "change") && pw !== $("pwConfirmInput").value){ alert("Passwords do not match."); return; }
    $("pwOverlay").classList.remove("show");
    if(pwResolver){ pwResolver(pw); pwResolver = null; }
  });
  $("pwCancel").addEventListener("click", ()=>{
    $("pwOverlay").classList.remove("show");
    if(pwResolver){ pwResolver(null); pwResolver = null; }
  });

  async function ensureMasterKey(){
    if(masterKey) return masterKey;
    if(vault.security){
      const pw = await promptMasterPassword("unlock");
      if(pw === null) return null;
      const key = await deriveKey(pw, vault.security.salt);
      try{ await decryptJSON(key, vault.security.verifier); }
      catch(e){ alert("Incorrect password."); return ensureMasterKey(); }
      masterKey = key;
      updateLockButtons();
      return key;
    }else{
      const pw = await promptMasterPassword("create");
      if(pw === null) return null;
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const saltB64 = b64enc(salt);
      const key = await deriveKey(pw, saltB64);
      vault.security = { salt: saltB64, verifier: await encryptJSON(key, {check:"ok"}) };
      masterKey = key;
      updateLockButtons();
      scheduleSave(true);
      return key;
    }
  }

  async function changeMasterPassword(){
    // Unlock with the current password (also verifies it's correct)
    const oldKey = await ensureMasterKey();
    if(!oldKey) return;

    // Decrypt every stored credential with the current key before rotating
    const toReencrypt = [];
    const unreadable = [];
    for(const l of allLinks()){
      if(l.cred){
        try{
          toReencrypt.push({ link: l, plain: await decryptJSON(oldKey, l.cred) });
        }catch(e){
          unreadable.push(l);
        }
      }
    }
    if(unreadable.length){
      const proceed = confirm(
        unreadable.length + " credential(s) could not be decrypted with the current password " +
        "and will be permanently discarded if you continue.\n\nDiscard them and proceed?"
      );
      if(!proceed) return;
    }

    const newPw = await promptMasterPassword("change");
    if(newPw === null) return;

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const saltB64 = b64enc(salt);
    const newKey = await deriveKey(newPw, saltB64);

    for(const {link, plain} of toReencrypt){
      link.cred = await encryptJSON(newKey, plain);
    }
    for(const l of unreadable){ delete l.cred; delete l.pendingCred; }
    vault.security = { salt: saltB64, verifier: await encryptJSON(newKey, {check:"ok"}) };

    masterKey = newKey;
    revealedCreds = {};
    shownPasswords = {};
    updateLockButtons();
    scheduleSave(true);
    render();
    alert(
      "Master password updated. " + toReencrypt.length + " credential(s) re-encrypted" +
      (unreadable.length ? (", " + unreadable.length + " discarded (unreadable).") : ".")
    );
  }

  // Single entry point: first use creates the master password, later uses let you change it.
  async function openPasswordMaster(){
    if(!vault.security){
      const key = await ensureMasterKey(); // prompts "create" since vault.security is empty
      if(key) alert("Master password set.");
    }else{
      await changeMasterPassword();
    }
  }
  $("btnPasswordMaster").addEventListener("click", openPasswordMaster);

  function pendingCredCount(){
    return allLinks().filter(l => l.pendingCred && !l.cred).length;
  }

  function updatePendingBanner(){
    const n = pendingCredCount();
    const btn = $("btnEncryptPending");
    if(n > 0){
      btn.style.display = "inline-block";
      btn.textContent = "🔐 Encrypt " + n + " imported credential" + (n>1?"s":"");
    }else{
      btn.style.display = "none";
    }
  }

  async function encryptAllPending(){
    const pending = allLinks().filter(l => l.pendingCred && !l.cred);
    if(pending.length === 0) return;
    const key = await ensureMasterKey();
    if(!key) return;
    for(const l of pending){
      l.cred = await encryptJSON(key, l.pendingCred);
      delete l.pendingCred;
    }
    scheduleSave(true);
    render();
  }
  $("btnEncryptPending").addEventListener("click", encryptAllPending);

  $("btnLock").addEventListener("click", ()=>{
    masterKey = null;
    revealedCreds = {};
    shownPasswords = {};
    updateLockButtons();
    render();
  });

  function updateLockButtons(){
    $("btnLock").style.display = masterKey ? "inline-block" : "none";
    $("btnUnlock").style.display = vault.security && !masterKey ? "inline-block" : "none";
  }
  $("btnUnlock").addEventListener("click", async ()=>{
    if(await ensureMasterKey()) render();
  });

  // ===== Persistence (File System Access API) — one .json file per profile =====
  const JSON_TYPES = [{ description: "Vault data", accept: {"application/json": [".json"]} }];

  function safeFileName(name){ return String(name || "profile").replace(/[\\/:*?"<>|]+/g, "_").trim() || "profile"; }

  // Header: the active profile's file and its state
  function updateFileStatus(){
    const h = handles[data.id];
    if(!hasFSAccess){ fileNameEl.textContent = "File System Access unavailable"; setStatus(""); return; }
    if(data._pending){
      fileNameEl.textContent = h.name + " — click anywhere to reconnect";
      setStatus("dirty");
    }else if(data._missing){
      fileNameEl.textContent = data._missing.name + " " + data._missing.reason + " — Locate file… or Save to a new file";
      setStatus("error");
    }else if(!h){
      fileNameEl.textContent = (dirty.has(data.id) ? "Not saved yet — " : "No file — ") + "click Save to choose where to save " + data.name;
      setStatus(dirty.has(data.id) ? "dirty" : "");
    }else{
      fileNameEl.textContent = h.name;
      setStatus(saveError ? "error" : dirty.has(data.id) ? "dirty" : "saved");
    }
  }

  // First Save of a profile asks where to write its file; after that, its changes are saved automatically.
  async function saveFile(){
    if(data._pending) return;
    if(!handles[data.id]){
      if(!hasFSAccess){ alert("Saving to a file isn't available here: use Export instead."); return; }
      let handle;
      try{
        handle = await window.showSaveFilePicker({ suggestedName: "vault-" + safeFileName(data.name) + ".json", types: JSON_TYPES });
      }catch(e){ if(e.name !== "AbortError") console.error(e); return; }
      const other = await profileUsingFile(handle, data.id);
      if(other){ alert(handle.name + " is already the file of the profile \"" + other.name + "\".\nChoose another file name for \"" + data.name + "\"."); return; }
      handles[data.id] = handle;
      delete data._missing;
      await idbSet("file:" + data.id, handle);
    }
    dirty.add(data.id);
    await persist();
  }

  // ===== Import into the active profile: replace or merge =====
  let pendingImport = null; // { imp, handle } waiting for the user's choice

  async function importFile(){
    if(data._pending) return;
    if(!hasFSAccess){ $("importInput").click(); return; }
    let handle;
    try{
      [handle] = await window.showOpenFilePicker({ types: JSON_TYPES });
    }catch(e){ if(e.name !== "AbortError") console.error(e); return; }
    const file = await handle.getFile();
    readImport(file, handle);
  }

  async function readImport(file, handle){
    let imp;
    try{
      imp = normalizeVault(JSON.parse(await file.text()), fileBaseName(file.name));
    }catch(err){
      alert(err instanceof SyntaxError ? "Invalid JSON file." : err.message);
      return;
    }
    // Already the file of another profile: import its content, but don't link it here
    const other = handle ? await profileUsingFile(handle, data.id) : null;
    askImportMode(imp, file.name, other ? null : handle, other);
  }

  // Active profile without a file yet: the imported file becomes its file (saved automatically).
  // Must run first in a click handler: Chrome only asks for write access after a click.
  async function connectImportedFile(handle){
    if(handles[data.id] || !handle) return;
    try{
      if(await handle.requestPermission({mode:"readwrite"}) !== "granted") return;
    }catch(e){ console.error(e); return; }
    handles[data.id] = handle;
    delete data._missing;
    await idbSet("file:" + data.id, handle);
  }

  function askImportMode(imp, sourceName, handle, usedBy){
    pendingImport = { imp, handle };
    const h = handles[data.id];
    $("importFileName").textContent = sourceName + " into " + data.name;
    const becomesFile = !h && !!handle;
    const note = becomesFile ? sourceName + " will become the file of the profile " + data.name + " and be saved automatically."
      : usedBy ? sourceName + " is the file of the profile " + usedBy.name + ": its content is copied, the file stays with " + usedBy.name + "."
      : "";
    $("importFileNote").textContent = note;
    $("importFileNote").style.display = note ? "block" : "none";
    $("importMergeHint").textContent = "Its folders and links are added to the profile " + data.name + ". Links already present are skipped.";
    $("importReplaceHint").textContent = "The folders and links of the profile " + data.name + " are replaced" +
      (h ? ", and " + h.name + " is overwritten." : ".") + " Other profiles don't change.";
    $("importOverlay").classList.add("show");
  }

  function closeImportModal(){
    $("importOverlay").classList.remove("show");
    pendingImport = null;
  }

  // Imported credentials encrypted with another master password are decrypted
  // with it and become pendingCred, to be re-encrypted with this vault's password.
  // Returns false if the user cancels the import.
  async function adoptImportedCreds(imp){
    const withCred = imp.profiles.flatMap(p => p.links).filter(l => l.cred);
    if(!withCred.length) return true;
    if(!vault.security){ if(imp.security) vault.security = imp.security; return true; }
    if(imp.security && imp.security.salt === vault.security.salt) return true;
    while(true){
      const pw = imp.security ? await promptMasterPassword("import") : null;
      if(pw === null){
        if(!confirm(withCred.length + " saved credential(s) in this file can't be read without its master password.\n\nImport the links without them?")) return false;
        withCred.forEach(l => { delete l.cred; });
        return true;
      }
      const key = await deriveKey(pw, imp.security.salt);
      try{ await decryptJSON(key, imp.security.verifier); }
      catch(e){ alert("Incorrect password."); continue; }
      for(const l of withCred){
        try{ l.pendingCred = await decryptJSON(key, l.cred); }catch(e){ console.error(e); }
        delete l.cred;
      }
      return true;
    }
  }

  // Vault unlocked: encrypt the imported credentials of a profile right away
  async function encryptPendingOf(p){
    if(!masterKey) return;
    for(const l of p.links){
      if(l.pendingCred && !l.cred){ l.cred = await encryptJSON(masterKey, l.pendingCred); delete l.pendingCred; }
    }
  }

  function mergeProfileInto(target, src, stats){
    const folderMap = {};
    const sameName = (a, b) => String(a).trim().toLowerCase() === String(b).trim().toLowerCase();
    for(const f of src.folders){
      let t = target.folders.find(x => x.id === f.id) || target.folders.find(x => sameName(x.name, f.name));
      if(!t){ t = { id: f.id || uid(), name: f.name }; target.folders.push(t); stats.folders++; }
      folderMap[f.id] = t.id;
    }
    const takenIds = new Set(allLinks().map(l => l.id));
    for(const l of src.links){
      if(target.links.some(x => x.id === l.id)){ stats.skipped++; continue; }
      const copy = { ...l, folderId: folderMap[l.folderId] || null };
      if(!copy.id || takenIds.has(copy.id)) copy.id = uid();
      takenIds.add(copy.id);
      target.links.push(copy);
      stats.links++;
    }
  }

  async function mergeImport(imp){
    if(!(await adoptImportedCreds(imp))) return;
    const target = data;
    const stats = { folders: 0, links: 0, skipped: 0 };
    mergeProfileInto(target, flattenImport(imp), stats);
    await encryptPendingOf(target);
    scheduleSave();
    render();
    alert(
      "Merge into " + target.name + " done: " + stats.links + " link(s) and " + stats.folders + " folder(s) added." +
      (stats.skipped ? "\n" + stats.skipped + " link(s) already present were skipped." : "")
    );
  }

  async function replaceWithImport(imp){
    if(!(await adoptImportedCreds(imp))) return;
    const target = data;
    const src = flattenImport(imp);
    target.folders = src.folders;
    target.links = src.links;
    target.links.forEach(l => { delete revealedCreds[l.id]; delete shownPasswords[l.id]; });
    activeFolder = ALL_ID;
    await encryptPendingOf(target);
    scheduleSave();
    render();
  }

  // Export: a copy of the active profile's file
  function exportFile(){
    if(data._pending) return;
    const blob = new Blob([JSON.stringify(profileFileContent(data), null, 2)], {type:"application/json"});
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = safeFileName(data.name) + ".json";
    a.click();
    URL.revokeObjectURL(url);
  }

  // Writes every changed profile to its own file (profiles without a file wait for Save)
  async function persist(){
    clearTimeout(saveTimer); saveTimer = null;
    saveError = false;
    for(const id of [...dirty]){
      const p = vault.profiles.find(x => x.id === id);
      if(!p){ dirty.delete(id); continue; }
      const h = handles[id];
      if(!h || p._pending) continue;
      try{
        const writable = await h.createWritable();
        await writable.write(JSON.stringify(profileFileContent(p), null, 2));
        await writable.close();
        dirty.delete(id);
      }catch(e){ console.error(e); saveError = true; }
    }
    await saveRegistry();
    updateFileStatus();
  }

  // A change in the active profile (all=true: in every profile, e.g. the master password)
  function scheduleSave(all){
    if(all) vault.profiles.forEach(p => { if(!p._pending) dirty.add(p.id); });
    else dirty.add(data.id);
    updateFileStatus();
    clearTimeout(saveTimer);
    saveTimer = setTimeout(persist, 600);
  }

  // Closing the window with changes not written to a file: ask first
  window.addEventListener("beforeunload", (e)=>{
    if(!dirty.size) return;
    persist(); // autosave still pending: write what can be written now
    e.preventDefault();
    e.returnValue = "";
  });

  // ===== IndexedDB: the profile list and each profile's file handle, across sessions =====
  function idbOpen(){
    return new Promise((resolve, reject)=>{
      const req = indexedDB.open("repertoire-liens-db", 1);
      req.onupgradeneeded = () => req.result.createObjectStore("handles");
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function idbSet(key, value){
    const db = await idbOpen();
    return new Promise((resolve, reject)=>{
      const tx = db.transaction("handles", "readwrite");
      tx.objectStore("handles").put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }
  async function idbGet(key){
    const db = await idbOpen();
    return new Promise((resolve, reject)=>{
      const tx = db.transaction("handles", "readonly");
      const req = tx.objectStore("handles").get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  }
  async function idbDelete(key){
    const db = await idbOpen();
    return new Promise((resolve, reject)=>{
      const tx = db.transaction("handles", "readwrite");
      tx.objectStore("handles").delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  // Profile names (the content lives in each profile's file), active profile and master-password check
  async function saveRegistry(){
    if(!hasFSAccess) return;
    try{
      await idbSet("registry", {
        profiles: vault.profiles.map(p => ({ id: p.id, name: p.name })),
        activeProfileId: vault.activeProfileId,
        security: vault.security || null
      });
    }catch(e){ console.error(e); }
  }

  // Reads a profile's file into it. An older file holding several profiles (single vault file)
  // fills this profile with its first one; the others are added as profiles still to save.
  async function loadProfileFile(p, handle){
    let imp;
    try{
      imp = normalizeVault(JSON.parse(await (await handle.getFile()).text()), p.name);
    }catch(e){
      console.error(e);
      await forgetProfileFile(p, handle, e);
      return false;
    }
    const src = imp.profiles.find(x => x.id === p.id) || imp.profiles[0];
    const pendingBefore = src.links.filter(l => l.pendingCred).length;
    if(!(await adoptImportedCreds({ profiles: [src], security: imp.security }))) return false;
    p.folders = src.folders;
    p.links = src.links;
    if(p._migrate) p.name = src.name;
    delete p._pending; delete p._migrate;
    handles[p.id] = handle;
    delete p._missing;
    if(src.links.filter(l => l.pendingCred).length !== pendingBefore) dirty.add(p.id); // re-encrypted with this vault's password
    for(const extra of imp.profiles){
      if(extra === src) continue;
      const same = vault.profiles.find(x => x.name.trim().toLowerCase() === extra.name.trim().toLowerCase());
      if(same){
        // Same name, still empty and without a file: it gets this content
        if(!handles[same.id] && !same.links.length){ same.folders = extra.folders; same.links = extra.links; dirty.add(same.id); }
        continue;
      }
      const q = { id: vault.profiles.some(x => x.id === extra.id) ? uid() : extra.id, name: extra.name, folders: extra.folders, links: extra.links };
      vault.profiles.push(q);
      dirty.add(q.id);
    }
    if(dirty.size){ clearTimeout(saveTimer); saveTimer = setTimeout(persist, 600); }
    await saveRegistry();
    return true;
  }

  // The profile's file was deleted, renamed, moved or can't be read: forget it, so the profile
  // isn't stuck waiting for it. The user can locate it again or save to a new file.
  async function forgetProfileFile(p, handle, err){
    const notFound = err && (err.name === "NotFoundError" || err.name === "NotReadableError");
    p._missing = { name: handle.name, reason: notFound ? "not found (deleted, renamed or moved)" : "could not be read (" + (err && err.message || err) + ")" };
    delete p._pending; delete p._migrate;
    delete handles[p.id];
    dirty.delete(p.id);
    if(!p.folders.length) p.folders.push({ id: uid(), name: "General" });
    try{ await idbDelete("file:" + p.id); }catch(e){ console.error(e); }
    await saveRegistry();
  }

  // Choose the profile's file again (renamed or moved). Links added meanwhile are kept.
  async function locateProfileFile(p){
    if(!hasFSAccess) return;
    let handle;
    try{
      [handle] = await window.showOpenFilePicker({ types: JSON_TYPES });
    }catch(e){ if(e.name !== "AbortError") console.error(e); return; }
    const other = await profileUsingFile(handle, p.id);
    if(other){ alert(handle.name + " is already the file of the profile \"" + other.name + "\"."); return; }
    try{
      if(await handle.requestPermission({mode:"readwrite"}) !== "granted") return;
    }catch(e){ console.error(e); return; }
    const addedLinks = p.links.slice(), addedFolders = p.folders.slice();
    if(!(await loadProfileFile(p, handle))){ render(); alert("Could not read " + handle.name + ": " + (p._missing ? p._missing.reason : "unknown error") + "."); return; }
    await idbSet("file:" + p.id, handle);
    if(addedLinks.length){
      const stats = { folders: 0, links: 0, skipped: 0 };
      mergeProfileInto(p, { folders: addedFolders, links: addedLinks }, stats);
      if(stats.links) dirty.add(p.id);
    }
    if(dirty.has(p.id)){ clearTimeout(saveTimer); saveTimer = setTimeout(persist, 600); }
    render();
  }
  $("btnLocate").addEventListener("click", () => locateProfileFile(data));
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-missing]");
    if(!b) return;
    if(b.dataset.missing === "locate") locateProfileFile(data);
    else if(b.dataset.missing === "new") saveFile();
  });

  // Chrome's access state for a profile's file; a file that no longer exists is forgotten
  async function permissionOf(p){
    const h = handles[p.id];
    try{ return await h.queryPermission({mode:"readwrite"}); }
    catch(e){
      console.error(e);
      if(e.name === "NotFoundError") await forgetProfileFile(p, h, e);
      return "denied";
    }
  }

  // Asks Chrome for access to a profile's file (needs a click), then reads it.
  // Choosing "Allow on every visit" in Chrome's prompt makes later launches silent.
  async function reconnect(p){
    const h = handles[p.id];
    if(!h || !p._pending) return;
    try{
      if(await h.requestPermission({mode:"readwrite"}) !== "granted"){ render(); return; }
    }catch(e){
      console.error(e);
      if(e.name === "NotFoundError") await forgetProfileFile(p, h, e); // the file is gone
      render(); return;
    }
    await loadProfileFile(p, h);
    // Access is often granted for all the files at once: read the other profiles too
    for(const q of vault.profiles){
      if(q !== p && q._pending && await permissionOf(q) === "granted") await loadProfileFile(q, handles[q.id]);
    }
    render();
  }

  // While the active profile waits for access, a click anywhere (except on the profile bar) reconnects it
  document.addEventListener("click", (e)=>{
    if(!data._pending || e.target.closest(".profile-bar")) return;
    e.preventDefault(); e.stopPropagation();
    reconnect(data);
  }, true);

  // On launch: the profile list, then each profile's file (read now if Chrome still allows it)
  async function restoreProfiles(){
    if(!hasFSAccess) return;
    try{
      const reg = await idbGet("registry");
      if(reg && reg.profiles && reg.profiles.length){
        const v = { version: 2, profiles: reg.profiles.map(r => ({ id: r.id, name: r.name, folders: [], links: [] })), activeProfileId: reg.activeProfileId };
        if(reg.security) v.security = reg.security;
        setVault(v);
        for(const p of vault.profiles){
          const h = await idbGet("file:" + p.id);
          if(h){ handles[p.id] = h; p._pending = true; }
          else if(!p.folders.length) p.folders.push({ id: uid(), name: "General" });
        }
      }else{
        // Earlier version: one file for the whole vault
        const h = await idbGet("lastFile");
        if(!h) return;
        handles[data.id] = h; data._pending = true; data._migrate = true;
        await idbSet("file:" + data.id, h);
        await idbDelete("lastFile");
        await saveRegistry();
      }
      render();
      for(const p of vault.profiles){
        if(p._pending && await permissionOf(p) === "granted") await loadProfileFile(p, handles[p.id]);
      }
      render();
    }catch(e){ console.error(e); }
  }

  // ===== Rendering =====
  function render(){ $("btnLocate").style.display = data._missing && hasFSAccess ? "inline-block" : "none"; renderScope(); updateLockButtons(); updateFileStatus(); renderProfiles(); renderFolders(); renderFolderSelect(); renderLinks(); updatePendingBanner(); scheduleHostSync(); openCapturedLogin(); }

  // ===== Sites already in Vault, and sign-ins captured in web pages =====
  // knownHosts tells the background which sites already have a link (no offer for them).
  // pendingCapture is a sign-in the user chose to save from a web page's offer.
  const hasExtStorage = !!(window.chrome && chrome.storage && chrome.storage.local);
  let restored = false;        // profiles read from IndexedDB: knownHosts can be written
  let hostSyncTimer = null;
  let captured = null;         // { url, title, user, pass } waiting to open in "New link"

  function hostOf(url){
    try{ return new URL(url).hostname.toLowerCase().replace(/^www\./, ""); }catch(e){ return ""; }
  }

  function scheduleHostSync(){
    if(!restored || !hasExtStorage) return;
    clearTimeout(hostSyncTimer);
    hostSyncTimer = setTimeout(syncKnownHosts, 300);
  }

  async function loginHash(host, user){
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(host + "\n" + String(user || "").trim().toLowerCase()));
    return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, "0")).join("");
  }

  // knownHosts: sites with a link. knownLogins: site + username of saved credentials, as hashes
  // (built while the vault is unlocked; while locked, entries of unchanged links are kept).
  async function syncKnownHosts(){
    try{
      const { knownHosts = {}, knownLogins = {} } = await chrome.storage.local.get(["knownHosts", "knownLogins"]);
      const hosts = {}, logins = {};
      for(const p of vault.profiles){
        if(p._pending || (p._missing && !p.links.length)){ hosts[p.id] = knownHosts[p.id] || []; logins[p.id] = knownLogins[p.id] || {}; continue; }
        hosts[p.id] = [...new Set(p.links.map(l => hostOf(l.url)).filter(Boolean))];
        const prev = knownLogins[p.id] || {}, m = {};
        for(const l of p.links){
          if(!l.cred) continue;
          const host = hostOf(l.url);
          if(prev[l.id] && prev[l.id].iv === l.cred.iv && prev[l.id].host === host){ m[l.id] = prev[l.id]; continue; }
          if(!masterKey) continue;
          try{
            const c = revealedCreds[l.id] || await decryptJSON(masterKey, l.cred);
            if(c.user) m[l.id] = { h: await loginHash(host, c.user), iv: l.cred.iv, host };
          }catch(e){}
        }
        logins[p.id] = m;
      }
      await chrome.storage.local.set({ knownHosts: hosts, knownLogins: logins });
    }catch(e){ console.error(e); }
  }

  async function takeCapture(){
    if(!restored || !hasExtStorage || !chrome.storage.session) return;
    try{
      const { pendingCapture } = await chrome.storage.session.get("pendingCapture");
      if(!pendingCapture) return;
      await chrome.storage.session.remove("pendingCapture");
      captured = pendingCapture;
      openCapturedLogin();
    }catch(e){ console.error(e); }
  }

  // Opens the link form filled with the captured sign-in, once the active profile's file is read.
  // Same site + same username already saved: nothing. Site saved without credentials: that link
  // is opened to add them. Otherwise: a new link.
  let capturing = false;
  async function openCapturedLogin(){
    if(!captured || capturing || data._pending || $("linkOverlay").classList.contains("show") || $("pwOverlay").classList.contains("show")) return;
    const c = captured; captured = null; capturing = true;
    try{
      const host = hostOf(c.url);
      const user = String(c.user || "").trim().toLowerCase();
      if(!host) return;
      const same = [];
      for(const p of vault.profiles){ if(!p._pending) p.links.forEach(l => { if(hostOf(l.url) === host) same.push({ p, l }); }); }
      if(same.length && !user) return;
      const withCred = same.filter(x => x.l.cred);
      if(withCred.length){
        const key = await ensureMasterKey(); // needed to read the saved usernames
        if(!key) return;
        for(const { l } of withCred){
          try{
            const cr = revealedCreds[l.id] || await decryptJSON(key, l.cred);
            if(String(cr.user || "").trim().toLowerCase() === user){ render(); return; } // already saved
          }catch(e){}
        }
      }
      const bare = same.find(x => !x.l.cred && !x.l.pendingCred);
      if(bare){
        if(bare.p !== data){ selectProfile(bare.p.id); saveRegistry(); }
        render();
        openLinkModal(bare.l.id);
        $("linkModalTitle").textContent = "Add sign-in — " + host;
      }else{
        render();
        openLinkModal(null);
        $("linkModalTitle").textContent = "Save sign-in — " + host;
        $("linkTitleInput").value = c.title || host;
        $("linkUrlInput").value = c.url;
      }
      $("linkUserInput").value = c.user || "";
      $("linkPassInput").value = c.pass || "";
    }finally{ capturing = false; }
  }

  if(hasExtStorage && chrome.storage.onChanged){
    chrome.storage.onChanged.addListener((changes, area) => {
      if(area === "session" && changes.pendingCapture && changes.pendingCapture.newValue) takeCapture();
    });
  }

  // ===== Profiles (Perso, …): each one has its own .json file =====
  function renderProfiles(){
    const sel = $("profileSelect");
    sel.innerHTML = vault.profiles.map(p => `<option value="${p.id}">${escapeHtml(p.name)}</option>`).join("");
    sel.value = vault.activeProfileId;
    $("btnDeleteProfile").disabled = vault.profiles.length < 2;
  }

  function profileNameTaken(name, exceptId){
    return vault.profiles.some(p => p.id !== exceptId && p.name.trim().toLowerCase() === name.toLowerCase());
  }

  $("profileSelect").addEventListener("change", (e)=>{
    selectProfile(e.target.value);
    saveRegistry(); // remembers the last profile
    render();
    if(data._pending) reconnect(data); // the selection is a click: Chrome can show its access prompt
  });

  $("btnAddProfile").addEventListener("click", ()=>{
    const name = (prompt("New profile name (e.g. Perso):") || "").trim();
    if(!name) return;
    if(profileNameTaken(name)){ alert("A profile named \"" + name + "\" already exists."); return; }
    const p = newProfile(name);
    vault.profiles.push(p);
    selectProfile(p.id);
    scheduleSave(); render();
  });

  $("btnRenameProfile").addEventListener("click", ()=>{
    const name = (prompt("Rename profile:", data.name) || "").trim();
    if(!name || name === data.name) return;
    if(profileNameTaken(name, data.id)){ alert("A profile named \"" + name + "\" already exists."); return; }
    data.name = name;
    scheduleSave(); render();
  });

  $("btnDeleteProfile").addEventListener("click", ()=>{
    if(vault.profiles.length < 2){ alert("You can't delete the only profile."); return; }
    const n = data.links.length;
    if(!confirm("Delete the profile \"" + data.name + "\" with its " + data.folders.length + " folder(s) and " + n + " link(s)?" +
      (handles[data.id] ? "\n\nIts file " + handles[data.id].name + " stays on your disk (you can import it again)." : "\n\nThis can't be undone."))) return;
    const id = data.id;
    vault.profiles = vault.profiles.filter(p => p.id !== id);
    delete handles[id]; dirty.delete(id);
    idbDelete("file:" + id).catch(console.error);
    data.links.forEach(l => { delete revealedCreds[l.id]; delete shownPasswords[l.id]; });
    selectProfile(vault.profiles[0].id);
    saveRegistry(); render();
    if(data._pending) reconnect(data);
  });

  function renderFolders(){
    folderList.innerHTML = "";
    const fq = searchScope === "folders" ? $("search").value.trim().toLowerCase() : "";
    const items = [{id: ALL_ID, name: "All links"}, ...data.folders.filter(f => !fq || f.name.toLowerCase().includes(fq))];
    let draggedId = null;
    const clearDrop = ()=> folderList.querySelectorAll(".drop-before,.drop-after").forEach(el=>el.classList.remove("drop-before","drop-after"));
    items.forEach((f) => {
      const count = f.id === ALL_ID ? data.links.length : data.links.filter(l => l.folderId === f.id).length;
      const div = document.createElement("div");
      div.className = "folder-item" + (activeFolder === f.id ? " active" : "");
      div.innerHTML = `
        <span class="tab"></span>
        ${f.id !== ALL_ID ? `<span class="drag-grip" aria-hidden="true">⠿</span>` : ""}
        <span class="folder-name" data-rename="${f.id}">${escapeHtml(f.name)}</span>
        <span class="folder-count">${count}</span>
        <span class="folder-actions">${f.id !== ALL_ID ? `
          <button class="icon-btn" data-rename-btn="${f.id}" title="Rename">✎</button>
          <button class="icon-btn" data-del="${f.id}" title="Delete">&times;</button>
        ` : ""}</span>
      `;
      div.addEventListener("click", (e) => {
        if(e.target.closest("[data-del],[data-rename-btn]")) return;
        activeFolder = f.id; render();
      });
      if(f.id !== ALL_ID){
        div.draggable = true;
        div.title = "Drag to reorder folders";
        div.tabIndex = 0;
        div.setAttribute("aria-label", f.name + ". Drag or use Alt+Up/Down to reorder.");
        div.addEventListener("keydown", e=>{
          if(e.target !== div || !e.altKey || !["ArrowUp","ArrowDown"].includes(e.key)) return;
          e.preventDefault();
          const i = data.folders.findIndex(x=>x.id===f.id);
          const j = i + (e.key === "ArrowUp" ? -1 : 1);
          if(j<0 || j>=data.folders.length || fq) return;
          [data.folders[i],data.folders[j]] = [data.folders[j],data.folders[i]];
          scheduleSave(); render();
          folderList.children[j+1]?.focus();
        });
        div.addEventListener("dragstart", e=>{
          if(e.target.closest("button")){ e.preventDefault(); return; }
          draggedId = f.id;
          e.dataTransfer.effectAllowed = "move";
          e.dataTransfer.setData("text/plain", f.id);
          div.classList.add("dragging");
        });
        div.addEventListener("dragover", e=>{
          if(!draggedId || draggedId===f.id) return;
          e.preventDefault(); e.dataTransfer.dropEffect = "move";
          clearDrop();
          const r = div.getBoundingClientRect();
          div.classList.add(e.clientY < r.top+r.height/2 ? "drop-before" : "drop-after");
        });
        div.addEventListener("dragleave", e=>{
          if(!div.contains(e.relatedTarget)) div.classList.remove("drop-before","drop-after");
        });
        div.addEventListener("drop", e=>{
          if(!draggedId || draggedId===f.id) return;
          e.preventDefault();
          const r = div.getBoundingClientRect();
          const after = e.clientY >= r.top+r.height/2;
          const from = data.folders.findIndex(x=>x.id===draggedId);
          if(from<0) return;
          const [moved] = data.folders.splice(from,1);
          const target = data.folders.findIndex(x=>x.id===f.id);
          data.folders.splice(target+(after?1:0),0,moved);
          draggedId = null; clearDrop(); scheduleSave(); render();
        });
        div.addEventListener("dragend", ()=>{
          draggedId = null; div.classList.remove("dragging"); clearDrop();
        });
      }
      folderList.appendChild(div);
    });
    folderList.querySelectorAll("[data-del]").forEach(btn=>{
      btn.addEventListener("click", (e)=>{
        e.stopPropagation();
        const id = btn.dataset.del;
        if(confirm("Delete this folder and move its links to 'All'?")){
          data.folders = data.folders.filter(f=>f.id!==id);
          data.links.forEach(l=>{ if(l.folderId===id) l.folderId = null; });
          if(activeFolder===id) activeFolder = ALL_ID;
          scheduleSave(); render();
        }
      });
    });
    function renameFolder(id){
      const f = data.folders.find(x=>x.id===id);
      if(!f) return;
      const name = prompt("Rename folder:", f.name);
      if(name && name.trim() && name.trim() !== f.name){
        f.name = name.trim();
        scheduleSave(); render();
      }
    }
    folderList.querySelectorAll("[data-rename-btn]").forEach(btn=>{
      btn.addEventListener("click", (e)=>{ e.stopPropagation(); renameFolder(btn.dataset.renameBtn); });
    });
    folderList.querySelectorAll("[data-rename]").forEach(span=>{
      span.addEventListener("dblclick", (e)=>{
        e.stopPropagation();
        if(span.dataset.rename !== ALL_ID) renameFolder(span.dataset.rename);
      });
    });
  }

  // Folder list of the link modal, for the profile chosen in it (the active profile by default)
  function renderFolderSelect(profile){
    const p = profile || data;
    $("linkFolderInput").innerHTML = p.folders.length
      ? p.folders.map(f=>`<option value="${f.id}">${escapeHtml(f.name)}</option>`).join("")
      : `<option value="">General (new folder)</option>`;
  }

  function renderProfileSelect(){
    $("linkProfileInput").innerHTML = vault.profiles.map(p =>
      `<option value="${p.id}"${p._pending && p !== data ? " disabled" : ""}>${escapeHtml(p.name)}${p._pending && p !== data ? " (file not reconnected)" : ""}</option>`
    ).join("");
    $("linkProfileInput").value = data.id;
  }

  function chosenProfile(){ return vault.profiles.find(p => p.id === $("linkProfileInput").value) || data; }

  // Another profile chosen: its folders, starting on a folder with the same name as the current one
  $("linkProfileInput").addEventListener("change", ()=>{
    const p = chosenProfile();
    const cur = data.folders.find(f => f.id === $("linkFolderInput").value);
    renderFolderSelect(p);
    const same = cur && p.folders.find(f => f.name.trim().toLowerCase() === cur.name.trim().toLowerCase());
    if(same) $("linkFolderInput").value = same.id;
    const hint = $("linkMoveHint");
    if(p !== data){
      hint.textContent = (editingLinkId ? "The link will move to the profile " : "The link will be added to the profile ") + p.name +
        (handles[p.id] || !hasFSAccess ? "." : ". That profile has no file yet: open it and click Save to keep it.");
      hint.style.display = "block";
    }else hint.style.display = "none";
  });

  function renderLinks(){
    // In "Folders" mode the search filters the folder list, not the links
    const q = searchScope === "links" ? $("search").value.trim().toLowerCase() : "";
    let items = data.links.filter(l => activeFolder === ALL_ID || l.folderId === activeFolder);
    if(q){
      items = items.filter(l =>
        (l.title||"").toLowerCase().includes(q) ||
        (l.url||"").toLowerCase().includes(q) ||
        (l.tags||[]).some(t=>t.toLowerCase().includes(q)) ||
        (l.note||"").toLowerCase().includes(q)
      );
    }
    items.sort((a,b)=> (b.createdAt||0) - (a.createdAt||0));

    linkList.innerHTML = "";
    if(items.length === 0){
      linkList.innerHTML = `
        <div class="empty-state">
          <div class="big">${data._pending ? "Reconnecting the file of " + escapeHtml(data.name) : data._missing && !q ? "File " + escapeHtml(data._missing.name) + " " + escapeHtml(data._missing.reason) : "No links here"}</div>
          ${data._missing && !q && !data._pending ? `<p>If you renamed or moved it, choose it again. Otherwise start a new file for ${escapeHtml(data.name)} (or import a backup with Import…).</p>
          <div style="display:flex;gap:8px"><button class="btn primary" data-missing="locate">Locate file…</button><button class="btn" data-missing="new">Save to a new file</button></div>` : ""}
          <p${data._missing && !q && !data._pending ? ' style="display:none"' : ""}>${data._pending ? "Click anywhere to reconnect <b>" + escapeHtml(handles[data.id].name) + "</b>.<br>In Chrome's prompt, choose <b>Allow on every visit</b> so it reconnects by itself next time." : data.links.length === 0 && !q ? "Start by importing a file into " + escapeHtml(data.name) + " or adding your first link, then click Save." : "No results for this search or folder."}</p>
        </div>`;
      return;
    }
    items.forEach(l => {
      let hostname = "";
      try{ hostname = new URL(l.url).hostname; }catch(e){ hostname = ""; }
      const revealed = revealedCreds[l.id];
      const card = document.createElement("div");
      card.className = "link-card";
      card.innerHTML = `
        <div class="favicon">${hostname ? `<img src="https://www.google.com/s2/favicons?sz=64&domain=${hostname}" alt="">` : "?"}</div>
        <div class="link-info">
          <a class="link-title" href="${escapeAttr(l.url)}" data-open="${l.id}" rel="noopener noreferrer">${escapeHtml(l.title || l.url)}</a>
          <div class="link-url">${escapeHtml(l.url)}</div>
          ${(l.tags && l.tags.length) ? `<div class="link-tags">${l.tags.map(t=>`<span class="tag">${escapeHtml(t)}</span>`).join("")}</div>` : ""}
          ${(l.note && shownNotes[l.id]) ? `<div class="link-note">${escapeHtml(l.note)}</div>` : ""}
          ${revealed ? `
          <div class="cred-row">
            <span class="cred-item">👤 <b>${escapeHtml(revealed.user || "—")}</b></span>
            <button class="icon-btn" data-copyuser="${l.id}" style="color:var(--accent)">copy</button>
            <span class="cred-item">🔒 <b>${shownPasswords[l.id] ? escapeHtml(revealed.pass || "—") : "•".repeat(Math.max((revealed.pass||"").length, 1))}</b></span>
            <button class="icon-btn" data-togglepass="${l.id}" style="color:var(--accent)">${shownPasswords[l.id] ? "hide" : "show"}</button>
            <button class="icon-btn" data-copypass="${l.id}" style="color:var(--accent)">copy</button>
          </div>` : ""}
        </div>
        <div class="link-actions">
          ${l.note ? `<button class="btn small" data-tognote="${l.id}">📝 ${shownNotes[l.id] ? "Hide note" : "Show note"}</button>` : ""}
          ${(l.cred || l.pendingCred) ? `<button class="btn small" data-cred="${l.id}">🔑 ${revealed ? "Hide" : (l.pendingCred && !l.cred ? "Encrypt & view" : "Credentials")}</button>` : ""}
          ${l.cred ? `<button class="btn small" data-fill="${l.id}" title="Fill username/password on the active tab">⚡ Fill</button>` : ""}
          <button class="btn small" data-edit="${l.id}">Edit</button>
        </div>
      `;
      linkList.appendChild(card);
    });
    linkList.querySelectorAll("[data-open]").forEach(a=>{
      a.addEventListener("click", (e)=>{
        e.preventDefault();
        openLinkKeepFocus(a.href);
      });
    });
    linkList.querySelectorAll("[data-edit]").forEach(btn=> btn.addEventListener("click", ()=> openLinkModal(btn.dataset.edit)));
    linkList.querySelectorAll("[data-cred]").forEach(btn=>{
      btn.addEventListener("click", async ()=>{
        const id = btn.dataset.cred;
        if(revealedCreds[id]){ delete revealedCreds[id]; delete shownPasswords[id]; render(); return; }
        const link = data.links.find(l=>l.id===id);
        const key = await ensureMasterKey();
        if(!key) return;
        try{
          if(link.pendingCred && !link.cred){
            link.cred = await encryptJSON(key, link.pendingCred);
            revealedCreds[id] = link.pendingCred;
            delete link.pendingCred;
            scheduleSave();
          }else{
            revealedCreds[id] = await decryptJSON(key, link.cred);
          }
        }catch(e){ alert("Could not decrypt (wrong password?)."); return; }
        render();
      });
    });
    linkList.querySelectorAll("[data-fill]").forEach(btn=>{
      btn.addEventListener("click", ()=> fillOnActivePage(btn.dataset.fill));
    });
    linkList.querySelectorAll("[data-copyuser]").forEach(btn=>{
      btn.addEventListener("click", ()=> navigator.clipboard.writeText(revealedCreds[btn.dataset.copyuser]?.user || ""));
    });
    linkList.querySelectorAll("[data-copypass]").forEach(btn=>{
      btn.addEventListener("click", ()=> navigator.clipboard.writeText(revealedCreds[btn.dataset.copypass]?.pass || ""));
    });
    linkList.querySelectorAll("[data-togglepass]").forEach(btn=>{
      btn.addEventListener("click", ()=>{
        const id = btn.dataset.togglepass;
        shownPasswords[id] = !shownPasswords[id];
        render();
      });
    });
    linkList.querySelectorAll("[data-tognote]").forEach(btn=>{
      btn.addEventListener("click", ()=>{
        const id = btn.dataset.tognote;
        shownNotes[id] = !shownNotes[id];
        render();
      });
    });
  }

  // ===== Search scope: links of the selected folder, or folder names =====
  function renderScope(){
    document.querySelectorAll(".scope [data-scope]").forEach(b=>{
      const on = b.dataset.scope === searchScope;
      b.classList.toggle("on", on);
      b.setAttribute("aria-pressed", on);
    });
    $("search").placeholder = searchScope === "folders" ? "Search a folder…" : "Search a link, a tag…";
  }
  document.querySelectorAll(".scope [data-scope]").forEach(b=>{
    b.addEventListener("click", ()=>{
      searchScope = b.dataset.scope;
      try{ localStorage.setItem("searchScope", searchScope); }catch(e){}
      render();
      $("search").focus();
    });
  });

  function escapeHtml(s){ return (s||"").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
  function escapeAttr(s){ return escapeHtml(s); }

  // Navigate the current active tab to this URL, then re-focus this
  // extension window so it doesn't get pushed behind the browser.
  async function openLinkKeepFocus(url){
    try{
      if(chrome?.tabs && chrome?.windows){
        const tabs = await chrome.tabs.query({ active: true, windowType: "normal" });
        if(tabs[0]){
          await chrome.tabs.update(tabs[0].id, { url });
        }else{
          await chrome.tabs.create({ url, active: false });
        }
        const win = await chrome.windows.getCurrent();
        await chrome.windows.update(win.id, { focused: true });
      }else{
        window.open(url, "_blank");
      }
    }catch(e){
      console.error(e);
      window.open(url, "_blank");
    }
  }

  // ===== Autofill on the active browser tab =====
  async function fillOnActivePage(linkId){
    const link = data.links.find(l=>l.id===linkId);
    if(!link || !link.cred) return;

    let creds = revealedCreds[linkId];
    if(!creds){
      const key = await ensureMasterKey();
      if(!key) return;
      try{ creds = await decryptJSON(key, link.cred); }
      catch(e){ alert("Could not decrypt (wrong password?)."); return; }
      revealedCreds[linkId] = creds;
      render();
    }

    if(!chrome?.scripting || !chrome?.tabs){
      alert("Autofill isn't available in this context (requires the extension's scripting permission).");
      return;
    }

    // Last focused *normal* window: skips this extension's own popup window
    let tab = null;
    try{
      const win = await chrome.windows.getLastFocused({ windowTypes: ["normal"] });
      [tab] = await chrome.tabs.query({ active: true, windowId: win.id });
    }catch(e){ console.error(e); }
    if(!tab){ alert("No active browser tab found."); return; }

    try{
      const [result] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: fillFormFieldsInPage,
        args: [creds.user || "", creds.pass || ""]
      });
      if(result && result.result === "no-fields"){
        alert("No username/password fields were found on this page.");
      }
    }catch(e){
      console.error(e);
      alert("Could not fill this page (" + (tab.url || "unknown URL") + "):\n" + (e && e.message ? e.message : e));
    }
  }

  // Runs inside the target page — must be self-contained (no outer-scope references).
  function fillFormFieldsInPage(user, pass){
    function setValue(el, val){
      const proto = Object.getPrototypeOf(el);
      const setter = Object.getOwnPropertyDescriptor(proto, "value") && Object.getOwnPropertyDescriptor(proto, "value").set;
      if(setter) setter.call(el, val); else el.value = val;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    }
    const isVisible = (el) => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);

    const passInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(isVisible);

    const userSelectors = [
      'input[autocomplete="username"]',
      'input[type="email"]',
      'input[name*="user" i]',
      'input[id*="user" i]',
      'input[name*="email" i]',
      'input[id*="email" i]',
      'input[name*="login" i]',
      'input[id*="login" i]'
    ];
    let userInput = null;
    for(const sel of userSelectors){
      const candidate = Array.from(document.querySelectorAll(sel)).find(isVisible);
      if(candidate){ userInput = candidate; break; }
    }
    if(!userInput && passInputs.length){
      const scope = passInputs[0].closest("form") || document;
      userInput = Array.from(scope.querySelectorAll('input[type="text"], input:not([type])')).find(isVisible) || null;
    }

    if(userInput && user) setValue(userInput, user);
    passInputs.forEach(el => { if(pass) setValue(el, pass); });

    if(!userInput && passInputs.length === 0) return "no-fields";
    return "ok";
  }

  // ===== Link modal =====
  function openLinkModal(id){
    editingLinkId = id || null;
    removeCredFlag = false;
    const link = id ? data.links.find(l=>l.id===id) : null;
    $("linkModalTitle").textContent = link ? "Edit link" : "New link";
    $("linkTitleInput").value = link ? link.title : "";
    $("linkUrlInput").value = link ? link.url : "";
    $("linkTagsInput").value = link ? (link.tags||[]).join(", ") : "";
    $("linkNoteInput").value = link ? (link.note || "") : "";
    $("linkUserInput").value = "";
    $("linkPassInput").value = "";
    $("credRemoveWrap").style.display = "none";

    if(link && link.cred){
      const rev = revealedCreds[link.id];
      if(rev){
        $("linkUserInput").value = rev.user || "";
        $("linkPassInput").value = rev.pass || "";
      }else{
        $("linkUserInput").placeholder = "•••• (saved — leave blank to keep)";
        $("linkPassInput").placeholder = "•••• (saved — leave blank to keep)";
      }
      $("credRemoveWrap").style.display = "block";
    }else{
      $("linkUserInput").placeholder = "Utilisateur";
      $("linkPassInput").placeholder = "Mot de passe";
    }

    renderProfileSelect();
    renderFolderSelect();
    $("linkMoveHint").style.display = "none";
    $("linkDeleteBtn").style.display = link ? "inline-block" : "none";
    $("linkFolderInput").value = link ? (link.folderId || data.folders[0]?.id) : (activeFolder !== ALL_ID ? activeFolder : data.folders[0]?.id);
    $("linkOverlay").classList.add("show");
    $("linkTitleInput").focus();
  }
  function closeLinkModal(){ $("linkOverlay").classList.remove("show"); editingLinkId = null; }

  $("btnAddLink").addEventListener("click", ()=>{
    if(data.folders.length === 0){ alert("Create a folder first."); return; }
    openLinkModal(null);
  });
  $("linkCancel").addEventListener("click", closeLinkModal);
  $("linkDeleteBtn").addEventListener("click", ()=>{
    const id = editingLinkId;
    const link = data.links.find(l => l.id === id);
    if(!link || !confirm("Delete the link \"" + (link.title || link.url) + "\"?")) return;
    data.links = data.links.filter(l => l.id !== id);
    delete revealedCreds[id]; delete shownPasswords[id]; delete shownNotes[id];
    closeLinkModal();
    scheduleSave(); render();
  });
  $("linkOverlay").addEventListener("click", (e)=>{ if(e.target.id==="linkOverlay") closeLinkModal(); });
  $("btnRemoveCred").addEventListener("click", ()=>{
    removeCredFlag = true;
    $("linkUserInput").value = ""; $("linkUserInput").placeholder = "Username";
    $("linkPassInput").value = ""; $("linkPassInput").placeholder = "Password";
    $("credRemoveWrap").style.display = "none";
  });

  $("linkSaveBtn").addEventListener("click", async ()=>{
    let url = $("linkUrlInput").value.trim();
    const title = $("linkTitleInput").value.trim();
    if(!url){ alert("URL is required."); return; }
    if(!/^https?:\/\//i.test(url)) url = "https://" + url;
    const tags = $("linkTagsInput").value.split(",").map(t=>t.trim()).filter(Boolean);
    const note = $("linkNoteInput").value.trim();
    const target = chosenProfile();
    if(target._pending && target !== data){ alert("The file of " + target.name + " isn't reconnected yet: open that profile once first."); return; }
    let folderId = $("linkFolderInput").value;
    const userVal = $("linkUserInput").value;
    const passVal = $("linkPassInput").value;

    const existing = editingLinkId ? data.links.find(l=>l.id===editingLinkId) : null;
    let cred = existing ? existing.cred : undefined;

    if(removeCredFlag){
      cred = undefined;
      if(editingLinkId) delete revealedCreds[editingLinkId];
    }else if(userVal || passVal){
      const key = await ensureMasterKey();
      if(!key) return;
      cred = await encryptJSON(key, { user: userVal, pass: passVal });
      if(editingLinkId) revealedCreds[editingLinkId] = { user: userVal, pass: passVal };
    }

    if(!folderId){ // the chosen profile has no folder yet
      const f = { id: uid(), name: "General" };
      target.folders.push(f);
      folderId = f.id;
    }
    if(editingLinkId){
      existing.title = title || url; existing.url = url; existing.tags = tags; existing.note = note; existing.folderId = folderId; existing.cred = cred;
      if(target !== data){ // move to the other profile
        data.links = data.links.filter(l => l !== existing);
        target.links.push(existing);
      }
    }else{
      target.links.push({ id: uid(), title: title || url, url, tags, note, folderId, cred, createdAt: Date.now() });
    }
    closeLinkModal();
    if(target !== data) dirty.add(target.id); // the other profile's file is written too
    scheduleSave();
    render();
  });

  // ===== Folder modal =====
  $("btnAddFolder").addEventListener("click", ()=>{
    $("folderNameInput").value = "";
    $("folderOverlay").classList.add("show");
    $("folderNameInput").focus();
  });
  $("folderCancel").addEventListener("click", ()=> $("folderOverlay").classList.remove("show"));
  $("folderOverlay").addEventListener("click", (e)=>{ if(e.target.id==="folderOverlay") $("folderOverlay").classList.remove("show"); });
  $("folderSaveBtn").addEventListener("click", ()=>{
    const name = $("folderNameInput").value.trim();
    if(!name) return;
    data.folders.push({ id: uid(), name });
    $("folderOverlay").classList.remove("show");
    scheduleSave(); render();
  });

  // ===== Top bar =====
  $("btnImport").addEventListener("click", importFile);
  $("btnExport").addEventListener("click", exportFile);
  $("btnSave").addEventListener("click", saveFile);
  $("search").addEventListener("input", ()=>{ renderFolders(); renderLinks(); });

  $("search").addEventListener("keydown", (e)=>{
    if(e.key !== "Enter" || searchScope !== "folders") return;
    const fq = $("search").value.trim().toLowerCase();
    const f = fq && data.folders.find(x => x.name.toLowerCase().includes(fq));
    if(f){ activeFolder = f.id; render(); }
  });

  $("importInput").addEventListener("change", async (e)=>{
    const file = e.target.files[0];
    e.target.value = "";
    if(file) readImport(file, null);
  });

  $("importReplaceBtn").addEventListener("click", async ()=>{
    const p = pendingImport; closeImportModal();
    if(!p) return;
    await connectImportedFile(p.handle);
    await replaceWithImport(p.imp);
  });
  $("importMergeBtn").addEventListener("click", async ()=>{
    const p = pendingImport; closeImportModal();
    if(!p) return;
    await connectImportedFile(p.handle);
    await mergeImport(p.imp);
  });
  $("importCancel").addEventListener("click", closeImportModal);

  // Init
  setVault(newVault());
  render();
  restoreProfiles().finally(()=>{
    restored = true;
    scheduleHostSync();
    takeCapture();
  });

})();
