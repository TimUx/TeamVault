// Entry point. The parts live in js/ and are loaded before this file.

/** Builds the app page. ui carries what its parts share: functions and state. */
function renderApp(app) {
  document.body.classList.add("app-wide");
  const n = el(appShellHTML());
  const backdrop = document.createElement("div");
  backdrop.className = "sidebar-backdrop";
  backdrop.id = "sidebarBackdrop";
  app.appendChild(backdrop);
  app.appendChild(n);
  const live = document.createElement("div");
  live.id = "a11yLive";
  live.className = "visually-hidden";
  live.setAttribute("aria-live", "polite");
  live.setAttribute("aria-atomic", "true");
  app.appendChild(live);

  const ui = { n, backdrop };
  setupSession(ui);
  setupOffline(ui);
  setupAccount(ui);
  setupSecrets(ui);
  setupDetail(ui);
  setupTransfer(ui);
  setupDirectory(ui);
  setupSharing(ui);
  setupBatch(ui);
  setupUsers(ui);
  setupAdmin(ui);
  setupRecovery(ui);
  ui.initAppSession().catch((e) => showConnectionProblem("TeamVault kann nicht geladen werden", e.message));
  ui.bindSecretAutoRefresh();
}

async function boot() {
  initTheme();
  bindCompanyPolicy();
  bindStrengthDisplay();
  ensureHeaderControls();
  paintAbout();
  const path = tvRelPath();
  let status;
  try {
    status = await api("/api/setup/status");
  } catch (e) {
    // Server unreachable: keep login/app usable so a stored offline copy can be unlocked.
    if (e.code !== "unreachable" || !["/", "/login", "/app"].includes(path)) throw e;
    status = { initialized: true };
  }
  const app = document.getElementById("app");
  app.innerHTML = "";
  if (!status.initialized) {
    if (path !== "/setup" && path !== "/") tvGo("/setup");
    renderWizard(app);
    paintAbout();
    return;
  }
  if (path === "/setup") {
    app.appendChild(el(`<div class="panel"><h1>Bereits eingerichtet</h1><a class="btn-accent" href="${tvPath("/login")}" style="display:inline-block;text-decoration:none;padding:.6rem 1rem;">Zum Login</a></div>`));
    paintAbout();
    return;
  }
  if (path === "/onboard") { renderOnboard(app); paintAbout(); return; }
  if (path === "/onboard-2fa") { renderTotpOnboard(app); paintAbout(); return; }
  if (path === "/onboard-password") { renderPasswordOnboard(app); paintAbout(); return; }
  if (path === "/onboard-passkey") { renderPasskeyOnboard(app); paintAbout(); return; }
  if (path === "/app") { renderApp(app); paintAbout(); return; }
  renderLogin(app);
  paintAbout();
}

boot().catch((e) => showConnectionProblem("TeamVault kann nicht geladen werden", e.message));
