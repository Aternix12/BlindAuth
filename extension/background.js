// Universal MV3 WebExtension Bridge for BlindAuth (Brave, Chrome, Edge, Arc, Vivaldi, Firefox).
// Connects to the local `blind-auth nmh` Native Messaging host and executes origin-pinned,
// zero-secret-leakage form fills strictly inside the verified top frame (frameIds: [0]).

const HOST_NAME = "com.aternix.blind_auth";
const api = typeof browser !== "undefined" ? browser : chrome;

let port = null;
let reconnectTimer = null;

function connectNative() {
  if (port) return;
  try {
    port = api.runtime.connectNative(HOST_NAME);
  } catch (err) {
    scheduleReconnect();
    return;
  }

  port.onMessage.addListener(async (msg) => {
    if (!msg || !msg.request_id || !msg.cmd) return;
    try {
      const payload = await handleCommand(msg.cmd, msg.payload || {});
      port.postMessage({
        request_id: msg.request_id,
        ok: true,
        payload,
        error: null,
      });
    } catch (err) {
      port.postMessage({
        request_id: msg.request_id,
        ok: false,
        payload: null,
        error: err && err.message ? String(err.message) : String(err),
      });
    }
  });

  port.onDisconnect.addListener(() => {
    port = null;
    scheduleReconnect();
  });
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectNative();
  }, 3000);
}

api.runtime.onStartup.addListener(connectNative);
api.runtime.onInstalled.addListener(connectNative);
api.alarms.create("blind-auth-keepalive", { periodInMinutes: 1 });
api.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "blind-auth-keepalive") {
    connectNative();
  }
});
connectNative();

async function handleCommand(cmd, payload) {
  switch (cmd) {
    case "get_active_tab":
      return getTargetTab(payload);
    case "fill_login":
      return fillLogin(payload);
    case "fill_otp":
      return fillOtp(payload);
    case "switch_2fa_method":
      return switch2faMethod(payload);
    case "navigate_magic_link":
      return navigateMagicLink(payload);
    default:
      throw new Error(`Unknown extension command: ${cmd}`);
  }
}

async function getTargetTab({ pageHint, expectedOrigin }) {
  const allTabs = await api.tabs.query({});
  const webTabs = allTabs.filter(
    (t) => t.url && (t.url.startsWith("https://") || t.url.startsWith("http://"))
  );
  if (webTabs.length === 0) {
    throw new Error("No open HTTP/HTTPS browser tabs found");
  }

  let chosen = null;
  if (pageHint) {
    const hintStr = String(pageHint);
    chosen = webTabs.find(
      (t) => String(t.id) === hintStr || (t.url && t.url.includes(hintStr))
    );
  }
  if (!chosen && expectedOrigin) {
    const lc = String(expectedOrigin).toLowerCase();
    chosen = webTabs.find((t) => t.url && t.url.toLowerCase().includes(lc));
  }
  if (!chosen) {
    const activeTabs = await api.tabs.query({ active: true, lastFocusedWindow: true });
    chosen = activeTabs.find(
      (t) => t.url && (t.url.startsWith("https://") || t.url.startsWith("http://"))
    );
  }
  if (!chosen) {
    chosen =
      webTabs.find((t) => /signin|sign-in|login|accounts\.google\.com/i.test(t.url)) ||
      webTabs[0];
  }

  return {
    tabId: String(chosen.id),
    url: chosen.url,
    title: chosen.title || "",
  };
}

function parseOrigin(urlStr, allowLocalhostHttp) {
  const u = new URL(urlStr);
  const host = u.hostname.toLowerCase();
  const isLocal = host === "localhost" || host === "127.0.0.1" || host === "::1";
  if (u.protocol !== "https:" && !(allowLocalhostHttp && u.protocol === "http:" && isLocal)) {
    throw new Error(`Refusing non-HTTPS origin: ${u.origin}`);
  }
  return u.origin.toLowerCase();
}

const MULTI_PART_TLDS = new Set([
  "com.au", "net.au", "org.au", "gov.au", "edu.au", "asn.au", "id.au",
  "co.uk", "org.uk", "gov.uk", "ac.uk", "co.nz", "org.nz", "govt.nz",
  "co.jp", "ne.jp", "or.jp", "co.kr", "com.br", "com.mx", "com.sg",
  "com.hk", "com.tw", "com.cn", "co.in", "co.za", "com.my", "com.ph",
]);

function registrableDomain(hostname) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join(".");
  if (MULTI_PART_TLDS.has(last2) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return last2;
}

function verifyTabOrigin(tabUrl, expectedOrigin, expectedHost, allowLocalhostHttp) {
  const actualOrigin = parseOrigin(tabUrl, allowLocalhostHttp);
  const expectedNorm = String(expectedOrigin || "").toLowerCase();
  if (actualOrigin === expectedNorm) return actualOrigin;
  // Allow same-registrable-domain step transition & same-site auth iframes
  // (e.g. `idmsa.apple.com` embedded inside `business.apple.com` -> both `apple.com`!).
  const actualHost = new URL(tabUrl).hostname.toLowerCase();
  const refHost = (
    expectedHost ||
    (() => {
      try {
        return new URL(expectedNorm).hostname;
      } catch {
        return "";
      }
    })()
  ).toLowerCase();
  if (refHost) {
    if (actualHost === refHost || actualHost.endsWith("." + refHost)) {
      return actualOrigin;
    }
    const actualSite = registrableDomain(actualHost);
    const refSite = registrableDomain(refHost);
    if (actualSite && refSite && actualSite === refSite) {
      return actualOrigin;
    }
  }
  throw new Error(`Origin mismatch: active tab ${actualOrigin} != expected ${expectedNorm}`);
}

async function execFrame(tabId, frameId, func, args) {
  const results = await api.scripting.executeScript({
    target: { tabId, frameIds: [frameId] },
    func,
    args,
  });
  return results && results[0] ? results[0].result : null;
}

// Probe frame 0 first, then verified same-site child iframes (e.g. idmsa.apple.com inside
// business.apple.com). Uses webNavigation.getAllFrames so foreign chrome-extension:// subframes
// (e.g. Dashlane) are skipped cleanly instead of throwing `Cannot access a chrome-extension:// URL`!
async function resolveAuthFrame(tabId, expectedOrigin, expectedHost, allowLocalhostHttp) {
  const topState = await execFrame(tabId, 0, domProbeAndFillStep, [{ mode: "probe_only" }]);
  if (
    topState &&
    (topState.hasPassword ||
      topState.hasUsername ||
      topState.hasOtp ||
      topState.hasEmailOtpPrompt ||
      topState.hasChallenge)
  ) {
    return { frameId: 0, state: topState };
  }

  // Preferred path: enumerate frames individually via webNavigation so foreign extension iframes
  // never poison the executeScript call!
  if (api.webNavigation && api.webNavigation.getAllFrames) {
    try {
      const frames = await api.webNavigation.getAllFrames({ tabId });
      for (const f of frames || []) {
        if (!f || f.frameId === 0 || !f.url) continue;
        if (!f.url.startsWith("https://") && !(allowLocalhostHttp && f.url.startsWith("http://"))) {
          continue;
        }
        try {
          verifyTabOrigin(f.url, expectedOrigin, expectedHost, allowLocalhostHttp);
        } catch {
          continue;
        }
        try {
          const st = await execFrame(tabId, f.frameId, domProbeAndFillStep, [{ mode: "probe_only" }]);
          if (st && (st.hasPassword || st.hasUsername || st.hasOtp || st.hasEmailOtpPrompt || st.hasChallenge)) {
            return { frameId: f.frameId, state: st };
          }
        } catch {
          continue;
        }
      }
      return { frameId: 0, state: topState };
    } catch {
      // Fall through to allFrames fallback
    }
  }

  try {
    const allRes = await api.scripting.executeScript({
      target: { tabId, allFrames: true },
      func: domProbeAndFillStep,
      args: [{ mode: "probe_only" }],
    });
    for (const item of allRes || []) {
      if (!item || item.frameId === 0 || !item.result || !item.result.frameUrl) continue;
      try {
        verifyTabOrigin(item.result.frameUrl, expectedOrigin, expectedHost, allowLocalhostHttp);
      } catch {
        continue;
      }
      const st = item.result;
      if (st.hasPassword || st.hasUsername || st.hasOtp || st.hasEmailOtpPrompt || st.hasChallenge) {
        return { frameId: item.frameId, state: st };
      }
    }
  } catch {
    // Fall back to top frame state
  }
  return { frameId: 0, state: topState };
}

async function fillLogin({
  tabId,
  expectedOrigin,
  expectedHost,
  allowLocalhostHttp,
  username,
  password,
  trustDevice = true,
}) {
  const numericTabId = Number(tabId);
  let tab = await api.tabs.get(numericTabId);
  verifyTabOrigin(tab.url, expectedOrigin, expectedHost, allowLocalhostHttp);

  let { frameId, state } = await resolveAuthFrame(
    numericTabId,
    expectedOrigin,
    expectedHost,
    allowLocalhostHttp
  );

  if (!state) {
    throw new Error("Could not inspect top frame DOM");
  }

  // Expand hidden email-login button or account chooser row if needed
  if (!state.hasPassword && !state.hasUsername && !state.hasOtp && !state.hasChallenge) {
    const toggled = await execFrame(numericTabId, frameId, domProbeAndFillStep, [
      { mode: "click_chooser", username: username || "" },
    ]);
    if (toggled && toggled.clicked) {
      for (let i = 0; i < 15; i++) {
        await sleep(350);
        tab = await api.tabs.get(numericTabId);
        verifyTabOrigin(tab.url, expectedOrigin, expectedHost, allowLocalhostHttp);
        ({ frameId, state } = await resolveAuthFrame(
          numericTabId,
          expectedOrigin,
          expectedHost,
          allowLocalhostHttp
        ));
        if (state && (state.hasPassword || state.hasUsername || state.hasOtp || state.hasChallenge)) {
          break;
        }
      }
    }
  }

  if (state.hasChallenge) {
    return {
      status: "needs_human_challenge",
      landedUrl: tab.url,
      detail: state.challengeReason || "Human verification challenge detected",
    };
  }

  // Handle multi-step login (email/username -> Next -> password / email-otp)
  if (state.hasUsername && !state.hasPassword) {
    await execFrame(numericTabId, frameId, domProbeAndFillStep, [
      { mode: "fill_username", username: username || "", trustDevice },
    ]);

    for (let i = 0; i < 20; i++) {
      await sleep(400);
      tab = await api.tabs.get(numericTabId);
      verifyTabOrigin(tab.url, expectedOrigin, expectedHost, allowLocalhostHttp);
      try {
        state = await execFrame(numericTabId, frameId, domProbeAndFillStep, [
          { mode: "probe_only" },
        ]);
      } catch {
        ({ frameId, state } = await resolveAuthFrame(
          numericTabId,
          expectedOrigin,
          expectedHost,
          allowLocalhostHttp
        ));
      }
      if (state && (state.hasPassword || state.hasChallenge || state.hasOtp || state.hasEmailOtpPrompt || state.hasError)) {
        break;
      }
    }

    if (state && state.hasEmailOtpPrompt && !state.hasPassword) {
      return {
        status: "needs_email_otp",
        landedUrl: tab.url,
        detail: "Site requested an email verification code or magic link",
      };
    }
    if (state && state.hasChallenge) {
      return {
        status: "needs_human_challenge",
        landedUrl: tab.url,
        detail: state.challengeReason || "Human challenge appeared after username step",
      };
    }
    if (state && state.hasError && !state.hasPassword) {
      return {
        status: "invalid_credentials",
        landedUrl: tab.url,
        detail: state.errorText || "Username rejected by site",
      };
    }
  }

  if (!state || !state.hasPassword) {
    if (state && state.hasEmailOtpPrompt) {
      return {
        status: "needs_email_otp",
        landedUrl: tab.url,
        detail: "Page is requesting an email verification code or magic link",
      };
    }
    if (state && state.hasOtp) {
      return {
        status: "needs_otp",
        landedUrl: tab.url,
        detail: "Page is requesting a 2FA / TOTP code",
      };
    }
    return {
      status: "no_login_form",
      landedUrl: tab.url,
      detail: "No visible password field found in verified top frame or same-site login iframe",
    };
  }

  if (state.passwordIsVisibleText) {
    throw new Error("Refusing to fill password into a non-masked text input");
  }

  tab = await api.tabs.get(numericTabId);
  verifyTabOrigin(tab.url, expectedOrigin, expectedHost, allowLocalhostHttp);
  if (frameId !== 0 && state.frameUrl) {
    verifyTabOrigin(state.frameUrl, expectedOrigin, expectedHost, allowLocalhostHttp);
  }
  const preSubmitUrl = tab.url;

  await execFrame(numericTabId, frameId, domProbeAndFillStep, [
    { mode: "fill_password", username: username || "", password: password || "", trustDevice },
  ]);

  return waitForPostSubmit(numericTabId, frameId, preSubmitUrl, true);
}

async function fillOtp({ tabId, expectedOrigin, expectedHost, allowLocalhostHttp, otp, trustDevice = true }) {
  const numericTabId = Number(tabId);
  const tab = await api.tabs.get(numericTabId);
  verifyTabOrigin(tab.url, expectedOrigin, expectedHost, allowLocalhostHttp);

  const { frameId, state } = await resolveAuthFrame(
    numericTabId,
    expectedOrigin,
    expectedHost,
    allowLocalhostHttp
  );
  if (!state) {
    throw new Error("Could not inspect top frame DOM for OTP");
  }
  if (state.hasCaptcha) {
    return {
      status: "needs_human_challenge",
      landedUrl: tab.url,
      detail: state.challengeReason || "CAPTCHA detected on 2FA page",
    };
  }
  if (!state.hasOtp) {
    return {
      status: "no_login_form",
      landedUrl: tab.url,
      detail: "No visible TOTP / 2FA input field found",
    };
  }

  await execFrame(numericTabId, frameId, domProbeAndFillStep, [
    { mode: "fill_otp", otp: otp || "", trustDevice },
  ]);

  return waitForPostSubmit(numericTabId, frameId, tab.url, false);
}

async function switch2faMethod({ tabId, expectedOrigin, expectedHost, allowLocalhostHttp, preferTotp, preferEmail }) {
  const numericTabId = Number(tabId);
  let tab = await api.tabs.get(numericTabId);
  verifyTabOrigin(tab.url, expectedOrigin, expectedHost, allowLocalhostHttp);

  let { frameId, state: initial } = await resolveAuthFrame(
    numericTabId,
    expectedOrigin,
    expectedHost,
    allowLocalhostHttp
  );
  if (!initial || initial.hasCaptcha) return null;

  for (let step = 0; step < 2; step++) {
    const res = await execFrame(numericTabId, frameId, domProbeAndFillStep, [
      { mode: "switch_2fa", preferTotp: Boolean(preferTotp), preferEmail: Boolean(preferEmail) },
    ]);
    if (!res || !res.clicked) break;
    for (let i = 0; i < 12; i++) {
      await sleep(350);
      tab = await api.tabs.get(numericTabId);
      verifyTabOrigin(tab.url, expectedOrigin, expectedHost, allowLocalhostHttp);
      const st = await execFrame(numericTabId, frameId, domProbeAndFillStep, [{ mode: "probe_only" }]);
      if (st && st.hasOtp && !st.hasEmailOtpPrompt) {
        return { status: "needs_otp", landedUrl: tab.url, detail: "Switched 2FA method to authenticator app" };
      }
      if (st && st.hasEmailOtpPrompt) {
        return { status: "needs_email_otp", landedUrl: tab.url, detail: "Switched 2FA method to email verification" };
      }
    }
  }
  return null;
}

async function navigateMagicLink({ tabId, expectedOrigin, expectedHost, allowLocalhostHttp, url }) {
  const numericTabId = Number(tabId);
  verifyTabOrigin(url, expectedOrigin, expectedHost, allowLocalhostHttp);
  const startTab = await api.tabs.get(numericTabId);
  await api.tabs.update(numericTabId, { url });
  return waitForPostSubmit(numericTabId, 0, startTab.url, false);
}

function classify2faUrl(urlStr) {
  const lc = (urlStr || "").toLowerCase();
  if (/(\/two-factor\/webauthn|\/two-factor\/security-key|\/challenge\/sk|\/challenge\/dp|\/passkey|\/webauthn)/.test(lc)) {
    return "needs_human_challenge";
  }
  if (/(\/two-factor\/app|\/two-factor\/otp|\/challenge\/totp|\/mfa|\/2fa|\/two-factor)/.test(lc)) {
    return "needs_otp";
  }
  if (/(\/verify-email|\/email-otp|\/magic-link)/.test(lc)) {
    return "needs_email_otp";
  }
  return null;
}

async function waitForPostSubmit(tabId, frameId, startUrl, wasPasswordStep) {
  const strip = (u) => (u || "").split("#")[0].split("?")[0];
  let lastUrl = startUrl;

  for (let i = 0; i < 16; i++) {
    await sleep(300);
    let tab;
    try {
      tab = await api.tabs.get(tabId);
    } catch {
      break;
    }
    lastUrl = tab.url || lastUrl;

    let state = null;
    try {
      state = await execFrame(tabId, frameId, domProbeAndFillStep, [{ mode: "probe_only" }]);
    } catch {
      if (frameId !== 0) {
        return {
          status: "authenticated",
          landedUrl: lastUrl,
          detail: "Embedded login iframe closed after authentication",
        };
      }
      continue;
    }
    if (!state) continue;

    if (state.hasError) {
      return {
        status: "invalid_credentials",
        landedUrl: lastUrl,
        detail: state.errorText || "Site reported invalid credentials",
      };
    }
    if (state.hasCaptcha) {
      return {
        status: "needs_human_challenge",
        landedUrl: lastUrl,
        detail: state.challengeReason || "CAPTCHA detected",
      };
    }
    if (state.hasEmailOtpPrompt && !state.hasPassword) {
      return {
        status: "needs_email_otp",
        landedUrl: lastUrl,
        detail: "Site requested an email verification code or magic link",
      };
    }
    if (wasPasswordStep && state.hasOtp && !state.hasPassword) {
      return {
        status: "needs_otp",
        landedUrl: lastUrl,
        detail: "2FA / TOTP verification requested",
      };
    }
    if (state.hasChallenge) {
      return {
        status: "needs_human_challenge",
        landedUrl: lastUrl,
        detail: state.challengeReason || "Passkey or device challenge detected",
      };
    }
    const urlStatus = classify2faUrl(lastUrl);
    if (urlStatus) {
      return {
        status: urlStatus,
        landedUrl: lastUrl,
        detail: "Landed on 2FA / verification screen",
      };
    }
    if (strip(lastUrl) !== strip(startUrl) && !state.hasPassword && !state.hasOtp) {
      return {
        status: "authenticated",
        landedUrl: lastUrl,
        detail: "Navigated away from login form",
      };
    }
    if (
      wasPasswordStep &&
      i >= 2 &&
      !state.hasPassword &&
      !state.hasOtp &&
      !state.hasEmailOtpPrompt &&
      !state.hasChallenge &&
      !state.hasError
    ) {
      return {
        status: "authenticated",
        landedUrl: lastUrl,
        detail: "Login form cleared",
      };
    }
    if (!wasPasswordStep && !state.hasOtp && !state.hasPassword && !state.hasEmailOtpPrompt) {
      return {
        status: "authenticated",
        landedUrl: lastUrl,
        detail: "2FA form cleared",
      };
    }
  }

  return {
    status: "submitted",
    landedUrl: lastUrl,
    detail: "Credentials submitted; inspect page state to confirm completion",
  };
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// Self-contained isolated-world function executed in verified top frame or same-site login iframe.
async function domProbeAndFillStep(req) {
  const waitMs = (ms) => new Promise((r) => setTimeout(r, ms));
  const isVisible = (el) => {
    if (!el || el.disabled || el.getAttribute("aria-hidden") === "true" || el.getAttribute("aria-disabled") === "true") {
      return false;
    }
    const style = window.getComputedStyle(el);
    if (
      !style ||
      style.display === "none" ||
      style.visibility === "hidden" ||
      parseFloat(style.opacity || "1") === 0
    ) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 4 && r.height > 4;
  };

  // Framework-safe native value setter (React, Vue, Angular, Lit, Ember/Apple idmsa, Google Wiz)
  const setNativeValue = (el, val) => {
    el.focus();
    const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
    if (proto && proto.set) {
      proto.set.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new KeyboardEvent("keydown", { key: "a", bubbles: true, composed: true }));
    el.dispatchEvent(
      new InputEvent("input", { bubbles: true, composed: true, data: val, inputType: "insertText" })
    );
    el.dispatchEvent(new KeyboardEvent("keyup", { key: "a", bubbles: true, composed: true }));
    el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  };

  const inputs = Array.from(document.querySelectorAll("input")).filter(isVisible);
  const pwInput = inputs.find((i) => (i.type || "").toLowerCase() === "password");
  let passwordIsVisibleText = false;
  if (!pwInput) {
    const revealed = inputs.find((i) => {
      const ac = (i.autocomplete || "").toLowerCase();
      const nm = `${i.name || ""} ${i.id || ""} ${i.getAttribute("aria-label") || ""}`.toLowerCase();
      return (i.type || "text").toLowerCase() === "text" && (ac.includes("password") || /\bpassword\b/.test(nm));
    });
    if (revealed) passwordIsVisibleText = true;
  }

  const splitOtp = inputs.filter((i) => {
    const t = (i.type || "text").toLowerCase();
    return (t === "text" || t === "tel" || t === "number") && i.maxLength === 1;
  });
  let otpInput = null;
  if (splitOtp.length < 6) {
    otpInput = inputs.find((i) => {
      if (i === pwInput) return false;
      const ac = (i.autocomplete || "").toLowerCase();
      const meta = `${i.name || ""} ${i.id || ""} ${i.placeholder || ""} ${i.getAttribute("aria-label") || ""}`.toLowerCase();
      return (
        ac === "one-time-code" ||
        /\b(otp|totp|2fa|mfa|verification.?code|authenticator|pin|passcode)\b/.test(meta)
      );
    });
  }
  const hasOtp = splitOtp.length >= 6 || Boolean(otpInput);

  const userInput =
    inputs.find((i) => {
      if (i === pwInput || i === otpInput || splitOtp.includes(i)) return false;
      const t = (i.type || "text").toLowerCase();
      if (!["email", "text", "tel"].includes(t)) return false;
      const ac = (i.autocomplete || "").toLowerCase();
      const meta = `${i.name || ""} ${i.id || ""} ${i.placeholder || ""} ${i.getAttribute("aria-label") || ""}`.toLowerCase();
      return (
        t === "email" ||
        ac.includes("username") ||
        ac.includes("email") ||
        /(email|user|login|identifier|account|apple.?id)/i.test(meta)
      );
    }) ||
    (pwInput
      ? inputs.find(
          (i) =>
            i !== pwInput &&
            i !== otpInput &&
            ["email", "text"].includes((i.type || "text").toLowerCase())
        )
      : null);

  const scope = (pwInput && pwInput.form) || (userInput && userInput.form) || document;
  const btnLabel = (b) =>
    (b.innerText || b.value || b.getAttribute("aria-label") || b.id || "").replace(/\s+/g, " ").trim();
  const isBtnEnabled = (el) => {
    if (!el) return false;
    if (el.disabled) return false;
    if (el.getAttribute("aria-disabled") === "true") return false;
    if (el.classList && (el.classList.contains("disabled") || el.classList.contains("disable"))) {
      return false;
    }
    return true;
  };
  const findSubmitBtn = (requireEnabled = true) => {
    // Re-query live DOM after filling inputs (Apple idmsa `#sign-in` & React/Ember buttons often
    // stay disabled/hidden until input/keyup events settle!)
    const ok = (el) => Boolean(el) && isVisible(el) && (!requireEnabled || isBtnEnabled(el));
    const explicit = [
      document.querySelector("button#sign-in"),
      document.querySelector("#sign-in"),
      document.querySelector("#sign-in-button"),
      document.querySelector('button[data-testid="sign-in"]'),
    ].find(ok);
    if (explicit) return explicit;

    const scopedBtns = Array.from(
      scope.querySelectorAll('button, input[type="submit"], [role="button"]')
    ).filter(ok);
    const allBtns =
      scope === document
        ? scopedBtns
        : Array.from(
            document.querySelectorAll('button, input[type="submit"], [role="button"]')
          ).filter(ok);

    for (const pool of [scopedBtns, allBtns]) {
      const hit =
        pool.find((b) => (b.type || "").toLowerCase() === "submit") ||
        pool.find((b) =>
          /^(next|sign in|sign-in|log in|login|continue|verify|submit|confirm)$/i.test(btnLabel(b))
        ) ||
        pool.find((b) => /(sign.?in|log.?in|next|continue|verify)/i.test(btnLabel(b)));
      if (hit) return hit;
    }
    return null;
  };

  const clickRealistic = (el) => {
    const r = el.getBoundingClientRect();
    const cx = r.left + r.width / 2;
    const cy = r.top + r.height / 2;
    const opts = { bubbles: true, cancelable: true, composed: true, view: window, clientX: cx, clientY: cy, button: 0, buttons: 1 };
    el.focus();
    el.dispatchEvent(new PointerEvent("pointerdown", { ...opts, pointerId: 1, pointerType: "mouse", isPrimary: true }));
    el.dispatchEvent(new MouseEvent("mousedown", opts));
    el.dispatchEvent(new PointerEvent("pointerup", { ...opts, pointerId: 1, pointerType: "mouse", isPrimary: true, buttons: 0 }));
    el.dispatchEvent(new MouseEvent("mouseup", { ...opts, buttons: 0 }));
    el.click();
  };

  const pressEnter = (el) => {
    if (!el) return;
    el.focus();
    for (const evType of ["keydown", "keypress", "keyup"]) {
      el.dispatchEvent(
        new KeyboardEvent(evType, { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true, composed: true })
      );
    }
  };

  const submitNow = async (fallbackInput) => {
    // Wait up to ~1.2s for Apple idmsa `#sign-in` / Ember / React submit buttons to become ENABLED
    let btn = null;
    for (let attempt = 0; attempt < 12; attempt++) {
      await waitMs(attempt === 0 ? 120 : 100);
      btn = findSubmitBtn(true);
      if (btn) break;
    }
    if (!btn) {
      btn = findSubmitBtn(false);
    }
    if (btn) {
      clickRealistic(btn);
      // Apple idmsa `#sign-in` sometimes stays enabled if its handler expects Enter or a second click after blur
      await waitMs(220);
      const stillIdle = btn.isConnected && isVisible(btn) && isBtnEnabled(btn) && !btn.classList.contains("loading");
      if (stillIdle) {
        if (fallbackInput) pressEnter(fallbackInput);
        await waitMs(120);
        if (btn.isConnected && isVisible(btn) && isBtnEnabled(btn)) {
          btn.click();
        }
      }
    } else if (fallbackInput && fallbackInput.form) {
      fallbackInput.form.requestSubmit
        ? fallbackInput.form.requestSubmit()
        : fallbackInput.form.submit();
    } else if (fallbackInput) {
      pressEnter(fallbackInput);
    }
  };

  const tickTrust = () => {
    if (!req.trustDevice) return;
    for (const cb of document.querySelectorAll('input[type="checkbox"]')) {
      if (cb.disabled || cb.checked) continue;
      const lbl =
        cb.closest("label")?.innerText ||
        document.querySelector(`label[for="${cb.id}"]`)?.innerText ||
        cb.getAttribute("aria-label") ||
        cb.name ||
        "";
      if (/(remember|trust this|keep me signed|stay signed|don.?t ask again|30 days)/i.test(lbl)) {
        cb.click();
      }
    }
  };

  if (req.mode === "click_chooser") {
    const clickables = Array.from(
      document.querySelectorAll('button, a, [role="button"], [role="link"], li[data-identifier], div[data-identifier]')
    ).filter(isVisible);
    if (req.username) {
      const uLc = String(req.username).toLowerCase();
      const acctEl = clickables.find((el) => {
        const di = (el.getAttribute("data-identifier") || "").toLowerCase();
        const txt = (el.innerText || "").toLowerCase();
        return di === uLc || (txt.includes(uLc) && txt.length < 180);
      });
      if (acctEl) {
        acctEl.click();
        return { clicked: true };
      }
    }
    const toggle = clickables.find((el) =>
      /^(log in with email|sign in with email|continue with email|use email|use password|sign in with password|next)$/i.test(
        (el.innerText || el.getAttribute("aria-label") || "").trim()
      )
    );
    if (toggle) {
      toggle.click();
      return { clicked: true };
    }
    return { clicked: false };
  }

  if (req.mode === "switch_2fa") {
    const clickables = Array.from(
      document.querySelectorAll('a, button, [role="button"], [role="link"], [role="menuitem"], summary')
    ).filter(isVisible);
    const label = (el) => (el.innerText || el.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim();
    if (req.preferTotp) {
      const el = clickables.find((c) =>
        /(authenticator app|totp|verification code from.*authenticator|use an authenticator|enter a code from your authenticator|authenticator code|one-time code)/i.test(
          label(c)
        )
      );
      if (el) {
        el.click();
        return { clicked: true };
      }
    }
    if (req.preferEmail) {
      const el = clickables.find((c) =>
        /(email.*code|send.*email|verify.*email|get a verification code at.*@|email verification|sign in with email)/i.test(
          label(c)
        )
      );
      if (el) {
        el.click();
        return { clicked: true };
      }
    }
    const more = clickables.find((c) =>
      /^(more options|try another way|use another method|other ways to verify|choose another way|verify another way|having trouble|different verification)/i.test(
        label(c)
      )
    );
    if (more) {
      more.click();
      return { clicked: true };
    }
    return { clicked: false };
  }

  if (req.mode === "fill_username" && userInput) {
    if (req.username && (!userInput.value || !userInput.value.trim())) {
      setNativeValue(userInput, req.username);
    }
    tickTrust();
    await submitNow(userInput);
    return { ok: true };
  }

  if (req.mode === "fill_password" && pwInput) {
    if (userInput && req.username && (!userInput.value || !userInput.value.trim())) {
      setNativeValue(userInput, req.username);
    }
    setNativeValue(pwInput, req.password);
    tickTrust();
    await submitNow(pwInput);
    return { ok: true };
  }

  if (req.mode === "fill_otp" && hasOtp) {
    const code = String(req.otp || "");
    tickTrust();
    if (splitOtp.length >= 6) {
      for (let i = 0; i < Math.min(splitOtp.length, code.length); i++) {
        setNativeValue(splitOtp[i], code[i]);
      }
      await submitNow(splitOtp[splitOtp.length - 1]);
    } else if (otpInput) {
      setNativeValue(otpInput, code);
      await submitNow(otpInput);
    }
    return { ok: true };
  }

  const bodyText = (document.body ? document.body.innerText : "").toLowerCase();
  const hasEmailOtpPrompt =
    !pwInput &&
    /(sent a (verification |security |login |sign-in )?(code|link) to|check your (email|inbox)|enter the code (we )?sent to|emailed (you )?a (code|link)|code has been sent to.*@)/i.test(
      bodyText
    );
  let hasCaptcha = false;
  let hasChallenge = false;
  let challengeReason = null;
  if (
    document.querySelector(
      'iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare.com"], .cf-turnstile, .g-recaptcha'
    )
  ) {
    hasCaptcha = true;
    hasChallenge = true;
    challengeReason = "CAPTCHA / anti-bot widget detected";
  } else if (
    /(tap yes on your phone|check your phone|use your passkey|touch your security key|verify it.?s you with your device|confirm with passkey|use a security key|two-factor authentication.*security key|waiting for passkey)/i.test(
      bodyText
    )
  ) {
    hasChallenge = true;
    challengeReason = "Passkey, security key, or device push approval requested by site";
  }

  let hasError = false;
  let errorText = null;
  const alerts = Array.from(
    document.querySelectorAll('[role="alert"], .error, .alert-danger, .flash-error, [aria-live="assertive"]')
  ).filter(isVisible);
  for (const el of alerts) {
    const txt = (el.innerText || "").trim();
    if (
      /(wrong password|incorrect password|invalid password|incorrect username|invalid credentials|couldn.?t find your|authentication failed|incorrect code|invalid code|two-factor code.*invalid)/i.test(
        txt
      )
    ) {
      hasError = true;
      errorText = txt.slice(0, 140);
      break;
    }
  }

  return {
    frameUrl: window.location.href,
    hasUsername: Boolean(userInput),
    hasPassword: Boolean(pwInput),
    passwordIsVisibleText,
    hasOtp,
    hasEmailOtpPrompt,
    hasCaptcha,
    hasChallenge,
    challengeReason,
    hasError,
    errorText,
  };
}
