// Click any element with data-copy="…" to put that value on the clipboard.
document.addEventListener("click", async (e) => {
  const el = e.target.closest("[data-copy]");
  if (!el) return;
  const text = el.dataset.copy;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // navigator.clipboard only exists in a secure context (https or localhost); fall back
    // for plain-http access through another hostname.
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.append(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    if (!ok) return;
  }
  el.classList.add("copied");
  clearTimeout(el.copiedTimer);
  el.copiedTimer = setTimeout(() => el.classList.remove("copied"), 1200);
});
