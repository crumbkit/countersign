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

// The code of a refusal and the time now in the server's time zone, as
// screens 6 and 6b show them. Without a zone it is the time on this device.
function when(code, zone) {
  const options = { hour: "2-digit", minute: "2-digit", hourCycle: "h23" };
  if (zone) options.timeZone = zone;
  let time;
  try {
    time = new Intl.DateTimeFormat("en-GB", options).format(new Date());
  } catch {
    delete options.timeZone;
    time = new Intl.DateTimeFormat("en-GB", options).format(new Date());
  }
  return `${code.replace(/^countersign::/, "")} · ${time}`;
}

// The element of `elements` whose `data-<key>` lists `code` or
// `<step>:<code>`.
function pick(elements, key, code, step) {
  const tokens = [code, `${step}:${code}`];
  return [...elements].find((element) => element.dataset[key].split(" ").some((listed) => tokens.includes(listed)));
}

// Answers a refusal from `step` of an approval that `button` started.
// A template that lists the refusal holds the screen to show in place of
// the one on show. A refusal that the button's `data-reloads-on` lists
// means the request no longer waits, so the page is loaded again and
// shows the request's state. Any other refusal shows the server's
// sentence under the button, as enrolment does, and the button works
// again.
function refused(button, error, step) {
  const id = button.dataset.approve;
  const code = error.code;
  const template = pick(document.querySelectorAll("template[data-for]"), "for", code, step);
  if (!template) {
    if (button.dataset.reloadsOn.split(" ").includes(code)) {
      location.assign(`/r/${id}`);
    } else {
      show(button, error.message);
      button.disabled = false;
    }
    return;
  }
  const screen = template.content.cloneNode(true);
  const reasons = screen.querySelectorAll("[data-reason]");
  const reason = pick(reasons, "reason", code, step);
  for (const other of reasons) if (other !== reason) other.remove();
  if (reason) reason.hidden = false;
  for (const element of screen.querySelectorAll("[data-when]")) element.textContent = when(code, element.dataset.zone);
  const body = document.querySelector(".body");
  for (const child of [...body.children]) if (child.tagName !== "TEMPLATE") child.remove();
  body.prepend(screen);
  wire(body);
  window.scrollTo(0, 0);
}

async function approve(button) {
  const id = button.dataset.approve;
  button.disabled = true;
  let step = "begin";
  try {
    const begun = await post(`/r/${id}/approve/begin`, {});
    const options = begun.options.publicKey;
    options.challenge = b64.decode(options.challenge);
    for (const allowed of options.allowCredentials || []) allowed.id = b64.decode(allowed.id);
    const credential = await navigator.credentials.get({ publicKey: options });
    const response = credential.response;
    step = "finish";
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
      refused(button, error, step);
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
