// The approval page's one script. It asks the browser for the passkey and
// sends the answer to the server. It keeps nothing: no cookie, no storage.
"use strict";

const b64 = {
  decode(text) {
    const base = text.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base + "===".slice((base.length + 3) % 4);
    return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  },
  encode(buffer) {
    const bytes = new Uint8Array(buffer);
    let text = "";
    for (const byte of bytes) text += String.fromCharCode(byte);
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
};

async function post(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    credentials: "omit",
  });
  const answer = await response.json().catch(() => ({}));
  if (!response.ok) throw Object.assign(new Error(answer.detail || "refused"), { code: answer.code });
  return answer;
}

function show(element, text) {
  const status = element.closest(".end").querySelector("[data-status]");
  status.textContent = text;
  status.hidden = false;
}

// The code of a refusal and the time now, as screens 6 and 6b show them.
function when(code) {
  const now = new Date();
  const pad = (number) => String(number).padStart(2, "0");
  return `${code.replace(/^countersign::/, "")} · ${pad(now.getHours())}:${pad(now.getMinutes())}`;
}

// The element of `elements` whose `data-<key>` names `code`, or else the
// one that names "any".
function pick(elements, key, code) {
  const list = [...elements];
  return list.find((element) => element.dataset[key] === code) || list.find((element) => element.dataset[key] === "any");
}

// Shows the screen that the page holds in a template for a refused
// approval's code in place of the screen on show. The address stays the
// same, so no link can open this screen.
function refused(code) {
  const template = pick(document.querySelectorAll("template[data-for]"), "for", code);
  const screen = template.content.cloneNode(true);
  const reasons = screen.querySelectorAll("[data-reason]");
  const reason = pick(reasons, "reason", code);
  for (const other of reasons) if (other !== reason) other.remove();
  if (reason) reason.hidden = false;
  for (const element of screen.querySelectorAll("[data-when]")) element.textContent = when(code);
  const body = document.querySelector(".body");
  for (const child of [...body.children]) if (child.tagName !== "TEMPLATE") child.remove();
  body.prepend(screen);
  wire(body);
  window.scrollTo(0, 0);
}

async function approve(button) {
  const id = button.dataset.approve;
  button.disabled = true;
  try {
    const begun = await post(`/r/${id}/approve/begin`, {});
    const options = begun.options.publicKey;
    options.challenge = b64.decode(options.challenge);
    for (const allowed of options.allowCredentials || []) allowed.id = b64.decode(allowed.id);
    const credential = await navigator.credentials.get({ publicKey: options });
    const response = credential.response;
    await post(`/r/${id}/approve/finish`, {
      challenge: begun.challenge,
      credential: {
        id: credential.id,
        rawId: b64.encode(credential.rawId),
        type: credential.type,
        response: {
          authenticatorData: b64.encode(response.authenticatorData),
          clientDataJSON: b64.encode(response.clientDataJSON),
          signature: b64.encode(response.signature),
          userHandle: response.userHandle ? b64.encode(response.userHandle) : null,
        },
        extensions: {},
      },
    });
    location.assign(`/r/${id}`);
  } catch (error) {
    if (error.code) {
      refused(error.code);
    } else {
      show(button, "The passkey prompt was closed. Nothing was approved.");
      button.disabled = false;
    }
  }
}

async function enrol(form) {
  const button = form.querySelector("button");
  const code = form.elements.code.value;
  button.disabled = true;
  try {
    const begun = await post("/enrol/begin", { code });
    const options = begun.options.publicKey;
    options.challenge = b64.decode(options.challenge);
    options.user.id = b64.decode(options.user.id);
    for (const excluded of options.excludeCredentials || []) excluded.id = b64.decode(excluded.id);
    const credential = await navigator.credentials.create({ publicKey: options });
    const response = credential.response;
    await post("/enrol/finish", {
      check: begun.check,
      code,
      credential: {
        id: credential.id,
        rawId: b64.encode(credential.rawId),
        type: credential.type,
        response: {
          attestationObject: b64.encode(response.attestationObject),
          clientDataJSON: b64.encode(response.clientDataJSON),
          transports: response.getTransports ? response.getTransports() : [],
        },
        extensions: {},
      },
    });
    show(button, "Your passkey is ready. Approval links now work on this Mac.");
  } catch (error) {
    show(button, error.code ? error.message : "The passkey prompt was closed. No passkey was made.");
    button.disabled = false;
  }
}

// Connects the buttons in `root`. The content of a template is not in
// `root` until a screen is shown from it.
function wire(root) {
  for (const button of root.querySelectorAll("[data-approve]")) {
    button.addEventListener("click", () => approve(button));
  }
  for (const button of root.querySelectorAll("[data-reload]")) {
    button.addEventListener("click", () => location.reload());
  }
}

document.addEventListener("DOMContentLoaded", () => {
  wire(document);
  for (const form of document.querySelectorAll("[data-enrol]")) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      enrol(form);
    });
  }
});
