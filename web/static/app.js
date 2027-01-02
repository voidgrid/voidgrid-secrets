// "show" buttons fetch a secret's value only when clicked, so a value
// never reaches the browser (or the audit log) just by opening a page.
// Forms with data-confirm ask before submitting.
"use strict";

// A button's own data-confirm goes before its form's.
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

// The "select all shown" box ticks or unticks every secret the search
// leaves visible; it shows ticked when all of those are, partly ticked
// when only some are.
function shownSecrets() {
  return Array.from(document.querySelectorAll("[data-secret]")).filter((b) => !b.closest("tr[hidden]"));
}

function syncSelectAll() {
  const count = document.querySelector("[data-selected-count]");
  if (count) {
    count.textContent = document.querySelectorAll("[data-secret]:checked").length + " selected";
  }
  const all = document.querySelector("[data-select-all]");
  if (!all) {
    return;
  }
  const boxes = shownSecrets();
  const on = boxes.filter((b) => b.checked).length;
  all.checked = boxes.length > 0 && on === boxes.length;
  all.indeterminate = on > 0 && on < boxes.length;
}

document.addEventListener("change", (event) => {
  const box = event.target;
  if (box.matches("[data-select-all]")) {
    shownSecrets().forEach((b) => {
      b.checked = box.checked;
    });
    box.indeterminate = false;
    syncGroups();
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
    syncSelectAll();
  }
});

document.addEventListener("DOMContentLoaded", () => {
  syncGroups();
  syncSelectAll();
});

document.addEventListener("submit", (event) => {
  const message = event.submitter?.dataset.confirm || event.target.dataset.confirm;
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

// Where a value comes from: shows the value box only for choices that take
// one, and the size box only for choices that have one.
function syncSource() {
  const select = document.querySelector("[data-source]");
  if (!select) {
    return;
  }
  const option = select.selectedOptions[0];
  document.querySelectorAll("[data-for-value]").forEach((e) => {
    e.hidden = !option.hasAttribute("data-takes-value");
  });
  document.querySelectorAll("[data-for-size]").forEach((e) => {
    e.hidden = !option.hasAttribute("data-takes-size");
  });
}

document.addEventListener("change", (event) => {
  if (event.target.matches("[data-source]")) {
    syncSource();
  }
  // Each kind has its own unit, so a size doesn't carry over.
  if (event.target.matches("[data-source], [data-kind]")) {
    event.target.form.elements.size.value = "";
  }
});
document.addEventListener("DOMContentLoaded", syncSource);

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
    syncSelectAll();
  }
});

// A browser may restore a typed search on reload without an input event.
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-filter]").forEach(applyFilter);
  syncSelectAll();
});

// "copy" buttons put an element's text on the clipboard. The clipboard API
// only exists over HTTPS or on localhost, so plain HTTP falls back to the
// older copy command. If both fail the text is left selected.
function selectText(element) {
  const range = document.createRange();
  range.selectNodeContents(element);
  const selection = window.getSelection();
  selection.removeAllRanges();
  selection.addRange(range);
}

async function copyText(element) {
  if (window.isSecureContext && navigator.clipboard) {
    try {
      await navigator.clipboard.writeText(element.textContent);
      return true;
    } catch {
      // Fall through to the older command.
    }
  }
  selectText(element);
  return document.execCommand("copy");
}

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) {
    return;
  }
  const target = document.getElementById(button.dataset.copy);
  const status = document.getElementById(button.dataset.copy + "-status");
  if (await copyText(target)) {
    button.textContent = "copied";
    status.textContent = "";
  } else {
    selectText(target);
    status.textContent = "could not copy - the token is selected, press Ctrl+C";
  }
});
