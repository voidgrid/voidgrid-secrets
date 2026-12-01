// "show" buttons fetch a secret's value only when clicked, so a value
// never reaches the browser (or the audit log) just by opening a page.
// Forms with data-confirm ask before submitting.
"use strict";

const MASK = "••••••••";

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-reveal-url]");
  if (!button) {
    return;
  }
  const target = document.getElementById(button.dataset.target);
  if (button.dataset.shown === "true") {
    target.textContent = MASK;
    button.textContent = "show";
    button.dataset.shown = "false";
    return;
  }
  button.disabled = true;
  try {
    const response = await fetch(button.dataset.revealUrl, {
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      cache: "no-store",
    });
    if (!response.ok) {
      target.textContent = "could not load the value (" + response.status + ")";
      return;
    }
    const body = await response.json();
    target.textContent = body.value;
    button.textContent = "hide";
    button.dataset.shown = "true";
  } finally {
    button.disabled = false;
  }
});

// Group quick-select on the token editor: ticking a group ticks its
// secrets, and a group shows ticked when all its secrets are (partly
// ticked when only some are). The server only ever receives the secrets.
function syncGroups() {
  document.querySelectorAll("[data-group-members]").forEach((box) => {
    const ids = box.dataset.groupMembers.split(",").filter(Boolean);
    const ticks = ids.map((id) => {
      const secret = document.querySelector('[data-secret="' + id + '"]');
      return secret ? secret.checked : false;
    });
    const on = ticks.filter(Boolean).length;
    box.checked = ids.length > 0 && on === ids.length;
    box.indeterminate = on > 0 && on < ids.length;
  });
}

// The header checkbox on the grant table ticks or unticks every secret;
// it shows ticked when all are, partly ticked when only some are.
function syncSelectAll() {
  const all = document.querySelector("[data-select-all]");
  if (!all) {
    return;
  }
  const boxes = document.querySelectorAll("[data-secret]");
  const on = Array.from(boxes).filter((b) => b.checked).length;
  all.checked = boxes.length > 0 && on === boxes.length;
  all.indeterminate = on > 0 && on < boxes.length;
}

document.addEventListener("change", (event) => {
  const box = event.target;
  if (box.matches("[data-select-all]")) {
    document.querySelectorAll("[data-secret]").forEach((b) => {
      b.checked = box.checked;
    });
    box.indeterminate = false;
    syncGroups();
  }
  if (box.matches("[data-secret], [data-group-members]")) {
    syncSelectAll();
  }
  if (box.matches("[data-group-members]")) {
    box.dataset.groupMembers.split(",").filter(Boolean).forEach((id) => {
      const secret = document.querySelector('[data-secret="' + id + '"]');
      if (secret) {
        secret.checked = box.checked;
      }
    });
    box.indeterminate = false;
  }
  if (box.matches("[data-secret], [data-group-members]")) {
    syncGroups();
  }
});

document.addEventListener("DOMContentLoaded", () => {
  syncGroups();
  syncSelectAll();
});

document.addEventListener("submit", (event) => {
  const message = event.target.dataset.confirm;
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

// Live search: an input with data-filter="TABLE-ID" hides the table's rows
// (those carrying data-search) that don't contain what's typed, ignoring
// case. A "TABLE-ID-empty" element is shown when nothing matches.
function applyFilter(box) {
  const query = box.value.trim().toLowerCase();
  const table = document.getElementById(box.dataset.filter);
  if (!table) {
    return;
  }
  let shown = 0;
  table.querySelectorAll("tr[data-search]").forEach((row) => {
    const match = row.dataset.search.toLowerCase().includes(query);
    row.hidden = !match;
    if (match) {
      shown++;
    }
  });
  const none = document.getElementById(box.dataset.filter + "-empty");
  if (none) {
    none.hidden = shown > 0;
  }
}

document.addEventListener("input", (event) => {
  if (event.target.matches("[data-filter]")) {
    applyFilter(event.target);
  }
});

// A browser may restore a typed search on reload without an input event.
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-filter]").forEach(applyFilter);
});
