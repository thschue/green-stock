// Keycloak login in the browser: Authorization Code flow with PKCE against a public
// client. The access token stays in memory; the service only verifies it.
const $ = (id) => document.getElementById(id);
const show = (id, visible = true) => { $(id).hidden = !visible; };

let cfg;
let accessToken;
let idToken;

const redirectUri = () => window.location.origin + "/";
const endpoint = (name) => `${cfg.issuer}/protocol/openid-connect/${name}`;

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomString() {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

async function login() {
  const verifier = randomString();
  const state = randomString();
  sessionStorage.setItem("pkce_verifier", verifier);
  sessionStorage.setItem("pkce_state", state);
  const challenge = base64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const params = new URLSearchParams({
    client_id: cfg.clientId,
    response_type: "code",
    scope: "openid profile",
    redirect_uri: redirectUri(),
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  window.location.assign(`${endpoint("auth")}?${params}`);
}

async function finishLogin(params) {
  const verifier = sessionStorage.getItem("pkce_verifier");
  const state = sessionStorage.getItem("pkce_state");
  sessionStorage.removeItem("pkce_verifier");
  sessionStorage.removeItem("pkce_state");
  window.history.replaceState({}, "", redirectUri());
  if (!verifier || params.get("state") !== state) {
    throw new Error("Login could not be completed (state mismatch). Please try again.");
  }
  const response = await fetch(endpoint("token"), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: cfg.clientId,
      code: params.get("code"),
      redirect_uri: redirectUri(),
      code_verifier: verifier,
    }),
  });
  if (!response.ok) {
    throw new Error(`Keycloak rejected the login (${response.status}).`);
  }
  const tokens = await response.json();
  accessToken = tokens.access_token;
  idToken = tokens.id_token;
}

function logout() {
  const params = new URLSearchParams({ client_id: cfg.clientId, post_logout_redirect_uri: redirectUri() });
  if (idToken) params.set("id_token_hint", idToken);
  accessToken = undefined;
  window.location.assign(`${endpoint("logout")}?${params}`);
}

async function showHello() {
  const headers = accessToken ? { Authorization: `Bearer ${accessToken}` } : {};
  const response = await fetch("/api/hello", { headers });
  if (response.status === 401) {
    accessToken = undefined;
    show("login");
    return;
  }
  const hello = await response.json();
  $("greeting").textContent = `☕ ${hello.message}`;
  show("login-note", !cfg.authEnabled);
  show("logout-button", cfg.authEnabled);
  show("hello");
}

async function start() {
  cfg = await (await fetch("/api/config")).json();
  document.querySelectorAll(".service").forEach((el) => { el.textContent = cfg.service; });
  $("version").textContent = cfg.version;
  $("login-button").addEventListener("click", login);
  $("logout-button").addEventListener("click", logout);

  const params = new URLSearchParams(window.location.search);
  if (cfg.authEnabled && params.has("code")) {
    await finishLogin(params);
  }
  if (cfg.authEnabled && !accessToken) {
    show("login");
    return;
  }
  await showHello();
}

start().catch((err) => {
  $("error").textContent = err.message;
  show("error");
  if (cfg && cfg.authEnabled) show("login");
});
