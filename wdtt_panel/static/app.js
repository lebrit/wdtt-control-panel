(() => {
  "use strict";

  const meta = (name) => document.querySelector(`meta[name="${name}"]`).content;
  const BASE = meta("base-path");
  const CSRF = meta("csrf-token");
  const PUBLIC_HOST = meta("public-host");
  const PANEL_VERSION = meta("panel-version");
  const state = { overview: null, users: [], selectedUsers: new Set(), userSort: { key: "", direction: "asc" }, logs: [], logsMeta: null, editing: null, userRefreshTimer: null, xray: { inbounds: [], outbounds: [], routing_rules: [], routes: [], friendly_rules: [], geofiles: [] }, xrayGateway: null, warp: null, cascade: null, vkHashes: [], telegram: null };

  const $ = (selector) => document.querySelector(selector);
  const $$ = (selector) => [...document.querySelectorAll(selector)];

  function renderSidebarState() {
    const collapsed = document.body.classList.contains("sidebar-collapsed");
    $("#sidebar-toggle-icon").textContent = collapsed ? "›" : "‹";
    $("#sidebar-toggle").setAttribute("aria-label", collapsed ? "Развернуть боковое меню" : "Свернуть боковое меню");
    $("#sidebar-toggle").setAttribute("title", collapsed ? "Развернуть боковое меню" : "Свернуть боковое меню");
    $("#sidebar-toggle").setAttribute("aria-expanded", String(!collapsed));
  }

  function restoreSidebarState() {
    try { document.body.classList.toggle("sidebar-collapsed", localStorage.getItem("wdtt-sidebar-collapsed") === "1"); }
    catch (_) { /* Browser storage can be disabled. */ }
    renderSidebarState();
  }

  function renderTheme() {
    const light = document.body.classList.contains("light-theme");
    $("#theme-toggle-label").textContent = light ? "Тёмная тема" : "Светлая тема";
    $("#theme-toggle").setAttribute("aria-pressed", String(light));
  }

  function restoreTheme() {
    try { document.body.classList.toggle("light-theme", localStorage.getItem("wdtt-theme") === "light"); }
    catch (_) { /* Browser storage can be disabled. */ }
    renderTheme();
  }

  // Group paths are deliberately allowlisted: unknown fragments never activate a host action.
  const legacyViewPaths = {dashboard:"overview", users:"users", xray:"network", logs:"diagnostics", system:"system"};
  const legacyPathTabs = {overview:"dashboard", dashboard:"dashboard", users:"users", devices:"users", profiles:"users",
    network:"xray", xray:"xray", diagnostics:"logs", logs:"logs", system:"system"};
  const legacyAnchors = {
    xray:{runtime:"network-runtime", routing:"xray-managed-editor", warp:"network-warp", geo:"network-geo", profiles:"network-profiles", plan:"network-plan"},
    logs:{metrics:"diagnostics-metrics", logs:"diagnostics-logs", events:"diagnostics-events"},
    system:{service:"system-service", backups:"system-backups", update:"system-update", settings:"system-settings", certificate:"system-certificate"}
  };
  function activateTab(tabName, persist = true) {
    const button = $$(".nav-item").find((item) => item.dataset.tab === tabName) || $(".nav-item");
    const name = button.dataset.tab;
    $$(".nav-item").forEach((item) => {
      item.classList.toggle("active",item === button);
      if (item === button) item.setAttribute("aria-current","page"); else item.removeAttribute("aria-current");
    });
    $$(".tab").forEach((tab) => tab.classList.toggle("active", tab.id === `tab-${name}`));
    $("#page-title").textContent = button.textContent;
    if (persist) {
      try { localStorage.setItem("wdtt-active-tab", name); }
      catch (_) { /* Browser storage can be disabled. */ }
    }
    if (name === "logs") { loadLogs(); loadAudit(); }
    if (name === "xray") Promise.all([loadXray(), loadWarp(), loadCascadeRouting()]);
    if (name === "system") { loadBackups(); loadBackupSchedule(); loadPanelVersion(); loadTelegramSettings(); loadCleanupSettings(); }
  }

  function routeLegacy(persist = true) {
    const [group,sub] = location.hash.slice(1).split("/");
    const tabName = Object.hasOwn(legacyPathTabs,group) ? legacyPathTabs[group] : "dashboard";
    const current = $(".nav-item.active")?.dataset.tab;
    if (current !== tabName || !persist) activateTab(tabName,persist);
    const anchor = Object.hasOwn(legacyAnchors[tabName] || {},sub) ? legacyAnchors[tabName][sub] : null;
    $$(".section-jumps a").forEach(a => {
      if (a.hash === location.hash) a.setAttribute("aria-current","location"); else a.removeAttribute("aria-current");
    });
    if (anchor) requestAnimationFrame(() => document.getElementById(anchor)?.scrollIntoView({block:"start"}));
    else if (current !== tabName) window.scrollTo({top:0});
  }
  function restoreActiveTab() {
    if (location.hash) { routeLegacy(false); return; }
    let tabName = "dashboard";
    try { tabName = localStorage.getItem("wdtt-active-tab") || tabName; }
    catch (_) { /* Browser storage can be disabled. */ }
    activateTab(tabName, false);
  }

  function setUserAutoRefresh(persist = true) {
    const select = $("#user-auto-refresh-interval");
    const seconds = Number(select.value) || 0;
    if (state.userRefreshTimer) clearInterval(state.userRefreshTimer);
    state.userRefreshTimer = null;
    $("#user-auto-refresh-status").textContent = seconds ? `Каждые ${seconds} сек.` : "Выключено";
    if (seconds) state.userRefreshTimer = setInterval(() => loadUsers().catch(() => {}), seconds * 1000);
    if (persist) {
      try { localStorage.setItem("wdtt-user-auto-refresh", String(seconds)); }
      catch (_) { /* Browser storage can be disabled. */ }
    }
  }

  function restoreUserAutoRefresh() {
    const select = $("#user-auto-refresh-interval");
    try {
      const saved = Number(localStorage.getItem("wdtt-user-auto-refresh"));
      if ([0, 5, 10, 30, 60].includes(saved)) select.value = String(saved);
    } catch (_) { /* Browser storage can be disabled. */ }
    setUserAutoRefresh(false);
  }
  const formatBytes = (bytes) => {
    const value = Number(bytes || 0);
    if (value < 1024) return `${value} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let size = value;
    let unit = -1;
    do { size /= 1024; unit += 1; } while (size >= 1024 && unit < units.length - 1);
    return `${size.toFixed(size >= 10 ? 1 : 2)} ${units[unit]}`;
  };
  const formatDate = (stamp) => stamp ? new Date(stamp * 1000).toLocaleString("ru-RU") : "Бессрочно";
  const formatActivityDate = (stamp) => stamp ? new Date(stamp * 1000).toLocaleString("ru-RU") : "ещё не было";
  const escapeHtml = (value) => String(value ?? "").replace(/[&<>'"]/g, (char) => ({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;",'"':"&quot;"}[char]));

  function dateInputValue(date) {
    const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
    return local.toISOString().slice(0, 10);
  }

  function addCalendarMonths(date, months) {
    const result = new Date(date);
    const day = result.getDate();
    result.setDate(1);
    result.setMonth(result.getMonth() + months);
    result.setDate(Math.min(day, new Date(result.getFullYear(), result.getMonth() + 1, 0).getDate()));
    return result;
  }

  function setExpiryPreset(prefix, months, base = null) {
    const input = $(`#${prefix}-expires`);
    const start = base || (input.dataset.baseStamp ? new Date(Number(input.dataset.baseStamp) * 1000) : new Date());
    input.value = dateInputValue(addCalendarMonths(start, months));
    input.dataset.months = String(months);
    $$(`[data-expiry-preset^="${prefix}:"]`).forEach((button) => button.classList.toggle("active", button.dataset.expiryPreset === `${prefix}:${months}`));
    const traffic = $(`#${prefix}-traffic`) || $(`#${prefix}-primary`);
    if (traffic) traffic.value = String(35 * months);
  }

  function expirationPayload(prefix) {
    const input = $(`#${prefix}-expires`);
    if (input.dataset.months) return { months: Number(input.dataset.months) };
    const stamp = Math.floor(new Date(`${input.value}T23:59:59`).getTime() / 1000);
    return { expires_at: stamp };
  }

  function clearExpiryPreset(prefix) {
    const input = $(`#${prefix}-expires`);
    input.dataset.months = "";
    $$(`[data-expiry-preset^="${prefix}:"]`).forEach((button) => button.classList.remove("active"));
  }

  async function api(route, options = {}) {
    const init = { method: options.method || "GET", headers: { "Accept": "application/json" } };
    if (init.method === "POST") {
      init.headers["Content-Type"] = "application/json";
      init.headers["X-CSRF-Token"] = CSRF;
      init.body = JSON.stringify(options.body || {});
    }
    const response = await fetch(`${BASE}api/${route}`, init);
    const data = await response.json().catch(() => ({ error: `HTTP ${response.status}` }));
    if (!response.ok || data.ok === false) throw new Error(data.error || "Ошибка запроса");
    return data.result ?? data;
  }

  async function previewManagedPlan() {
    const button = $("#managed-plan-preview");
    const result = $("#managed-plan-result");
    const status = $("#managed-plan-status");
    result.value = "";
    status.textContent = "";
    setBusy(button, true);
    try {
      const raw = $("#managed-plan-json").value;
      const response = await fetch(BASE + "api/xray/route-plan", {
        method: "POST",
        headers: {"Accept": "application/json", "Content-Type": "application/json", "X-CSRF-Token": CSRF},
        body: raw
      });
      const data = await response.json();
      if (!response.ok || data.ok !== true || data.result?.mutates_host !== false) {
        throw new Error("План отклонён. Проверьте JSON, режим standalone, имена выходов и порты.");
      }
      if (raw !== $("#managed-plan-json").value) throw new Error("План изменён. Выполните проверку снова.");
      result.value = JSON.stringify(data.result, null, 2);
      status.textContent = "План проверен. Система и работающие сервисы не изменены.";
    } catch (error) {
      status.textContent = error.message || "Не удалось проверить план";
    } finally { setBusy(button, false); }
  }

  function toast(message, error = false) {
    const node = $("#toast");
    node.textContent = message;
    node.classList.toggle("error", error);
    node.hidden = false;
    clearTimeout(node.timer);
    node.timer = setTimeout(() => { node.hidden = true; }, 4200);
  }

  function setBusy(button, busy) {
    if (!button) return;
    button.disabled = busy;
    if (busy) button.dataset.label = button.textContent;
    button.textContent = busy ? "Выполнение..." : (button.dataset.label || button.textContent);
  }

  function renderVkHashLibrary() {
    const hashes = state.vkHashes;
    $("#vk-hashes-list").innerHTML = hashes.length ? hashes.map((hash) => `<div class="hash-library-row"><code>${escapeHtml(hash)}</code><button type="button" class="danger" data-delete-vk-hash="${escapeHtml(hash)}">Удалить</button></div>`).join("") : '<p class="muted">Библиотека пока пуста.</p>';
  }

  function renderVkHashPickers() {
    const options = state.vkHashes.map((hash) => `<option value="${escapeHtml(hash)}">${escapeHtml(hash)}</option>`).join("");
    ["#edit-saved-hash", "#bulk-saved-hash"].forEach((selector) => {
      const select = $(selector);
      select.innerHTML = `<option value="">Выберите хеш из библиотеки</option>${options}`;
    });
  }

  async function loadVkHashes() {
    const result = await api("vk-hashes");
    state.vkHashes = result.hashes || [];
    renderVkHashPickers();
    renderVkHashLibrary();
  }

  function appendSavedHash(selectId, inputId) {
    const select = $(selectId);
    const hash = select.value;
    select.value = "";
    if (!hash) return;
    const input = $(inputId);
    const hashes = input.value.trim() ? input.value.trim().split(/[,\s]+/).filter(Boolean) : [];
    if (hashes.includes(hash)) return;
    if (hashes.length >= 4) { toast("WDTT поддерживает не более четырех VK-хешей", true); return; }
    input.value = [...hashes, hash].join(",");
  }

  async function saveVkHashes(event) {
    event.preventDefault();
    if (event.submitter?.value === "cancel") { $("#vk-hashes-dialog").close(); return; }
    const input = $("#new-vk-hashes");
    if (!input.value.trim()) { toast("Укажите хотя бы один VK-хеш", true); return; }
    const button = $("#save-vk-hashes");
    setBusy(button, true);
    try {
      await api("vk-hashes", { method: "POST", body: { hashes: input.value } });
      input.value = "";
      await loadVkHashes();
      toast("Библиотека VK-хешей обновлена");
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function deleteVkHash(hash) {
    try {
      await api("vk-hashes/delete", { method: "POST", body: { hash } });
      await loadVkHashes();
      toast("Хеш удалён из библиотеки");
    } catch (error) { toast(error.message, true); }
  }

  async function exportVkHashes() {
    try {
      const result = await api("vk-hashes/export");
      downloadText(result.name, result.content);
      toast(`Экспортировано VK-хешей: ${result.count || 0}`);
    } catch (error) { toast(error.message, true); }
  }

  async function importVkHashes(file) {
    if (!file) return;
    try {
      const result = await api("vk-hashes/import", { method: "POST", body: { name: file.name, content: await file.text() } });
      state.vkHashes = result.hashes || [];
      renderVkHashPickers();
      renderVkHashLibrary();
      toast(`Импортировано новых VK-хешей: ${result.imported || 0}`);
    } catch (error) { toast(error.message, true); }
    finally { $("#vk-hashes-upload").value = ""; }
  }

  function renderTelegramSettings() {
    const settings = state.telegram || {};
    const enabled = Boolean(settings.enabled);
    $("#telegram-enabled").checked = enabled;
    $("#telegram-admin-id").value = settings.admin_id || "";
    $("#telegram-bot-token").value = "";
    $("#telegram-bot-token").placeholder = settings.bot_token_set ? `Сохранён: ${settings.bot_token_hint}` : "123456:ABC...";
    $("#telegram-status").className = `badge ${enabled ? "ok" : "warn"}`;
    $("#telegram-status").textContent = enabled ? "включён" : "выключен";
    $("#telegram-info").textContent = enabled
      ? `Бот привязан к Admin ID ${settings.admin_id}. Пустой token при сохранении оставит текущий ключ.`
      : "Бот выключен. Для включения укажите Bot Token и Admin ID.";
  }

  async function loadTelegramSettings() {
    try {
      state.telegram = await api("telegram");
      renderTelegramSettings();
    } catch (error) {
      $("#telegram-info").textContent = error.message;
      $("#telegram-status").className = "badge bad";
      $("#telegram-status").textContent = "ошибка";
    }
  }

  async function saveTelegramSettings() {
    const button = $("#save-telegram");
    setBusy(button, true);
    try {
      state.telegram = await api("telegram/save", { method: "POST", body: {
        enabled: $("#telegram-enabled").checked,
        admin_id: $("#telegram-admin-id").value.trim(),
        bot_token: $("#telegram-bot-token").value.trim(),
      }});
      renderTelegramSettings();
      toast("Настройки Telegram сохранены");
      await loadOverview();
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function testTelegramSettings() {
    const button = $("#test-telegram");
    setBusy(button, true);
    try {
      await api("telegram/test", { method: "POST", body: { message: `WDTT Control Panel ${PANEL_VERSION}: тест Telegram` } });
      toast("Тестовое сообщение отправлено в Telegram");
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  function healthRow(label, ok, value) {
    return `<div class="health-item"><span><i class="status-dot ${ok === true ? "ok" : ok === false ? "bad" : ""}"></i>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></div>`;
  }

  async function loadOverview() {
    const overview = await api("overview");
    state.overview = overview;
    const service = overview.service || {};
    const stats = overview.stats || {};
    const active = service.active === true, stopped = service.active === false;
    const num = value => (typeof value === "number" || (typeof value === "string" && /^\d+(?:\.\d+)?$/.test(value))) &&
      Number.isFinite(Number(value)) && Number(value) >= 0 ? Number(value) : null;
    const show = value => num(value) ?? "—";
    const metric = value => num(value) != null && num(value) <= 100 ? num(value).toFixed(1)+"%" : "Нет данных";
    const usage = (used,total) => num(used) != null && num(total) != null ? formatBytes(num(used))+" / "+formatBytes(num(total)) : "Нет данных";
    const statusClass = active ? "ok" : stopped ? "bad" : "";
    const serviceText = active ? "Сервис работает" : stopped ? "Сервис остановлен" : "Нет данных о службе";
    $("#service-label").textContent = serviceText;
    $("#service-detail").textContent = active ? [stats.nat ? "NAT: "+stats.nat : "NAT: нет данных",stats.uptime ? "uptime "+stats.uptime : ""].filter(Boolean).join(" · ") :
      stopped ? "Активные туннели недоступны" : "Состояние не подтверждено";
    $("#service-dot").className = "status-dot large "+statusClass;
    $("#sidebar-dot").className = "status-dot "+statusClass;
    $("#sidebar-status").textContent = active ? "WDTT активен" : stopped ? "WDTT остановлен" : "Нет данных";
    $("#active-conns").textContent = show(stats.active);
    $("#total-conns").textContent = show(stats.total)+" всего";
    $("#user-count").textContent = show(overview.users);
    $("#device-count").textContent = show(overview.devices)+" устройств · онлайн: "+show(overview.online_devices);
    const up = num(stats.up_gb), down = num(stats.down_gb);
    $("#traffic-total").textContent = up != null && down != null ? (up+down).toFixed(2)+" GB" : "Нет данных";
    $("#traffic-split").textContent = up != null && down != null ? "↑"+up.toFixed(2)+" / ↓"+down.toFixed(2) : "Нет данных";
    const system = overview.system || {}, memory = system.memory || {}, disk = overview.disk || {};
    $("#cpu-load").textContent = metric(system.cpu_percent);
    $("#system-load").textContent = num(system.load_average?.[0]) != null ? "load "+num(system.load_average[0]).toFixed(2) : "Нет данных";
    $("#memory-load").textContent = metric(memory.percent);
    $("#memory-detail").textContent = usage(memory.used,memory.total);
    $("#disk-load").textContent = metric(disk.percent);
    $("#disk-detail").textContent = usage(disk.used,disk.total);
    // These are observations from the same existing GET, never inferred from the current view.
    $("#diagnostic-cpu").textContent = metric(system.cpu_percent);
    $("#diagnostic-memory").textContent = metric(memory.percent);
    $("#diagnostic-disk").textContent = metric(disk.percent);
    $("#diagnostic-service").textContent = serviceText;
    $("#diagnostic-time").textContent = "Получено в "+new Date().toLocaleTimeString("ru-RU");
    const unit = typeof service.exists === "boolean" ? service.exists : null;
    const binary = typeof service.binary === "boolean" ? service.binary : null;
    const forwarding = ["0","1"].includes(String(service.ip_forward)) ? String(service.ip_forward) === "1" : null;
    $("#health-list").innerHTML = [
      healthRow("systemd unit",unit,unit === true ? "найден" : unit === false ? "не найден" : "Нет данных"),
      healthRow("wdtt-server",binary,binary === true ? "установлен" : binary === false ? "отсутствует" : "Нет данных"),
      healthRow("IPv4 forwarding",forwarding,forwarding === true ? "включен" : forwarding === false ? "выключен" : "Нет данных"),
    ].join("");
    renderCertificate(overview.certificate || {});
    await loadHistory();
  }

  function renderCertificate(cert) {
    const rows = [];
    rows.push(`<div class="detail-row"><span>Режим</span><strong>${escapeHtml(cert.mode || "неизвестно")}</strong></div>`);
    rows.push(`<div class="detail-row"><span>Файл</span><strong>${cert.exists ? "найден" : "не найден"}</strong></div>`);
    rows.push(`<div class="detail-row"><span>HTTPS локально</span><strong>${cert.local_tls_ok ? "работает" : "не отвечает"}</strong></div>`);
    rows.push(`<div class="detail-row"><span>Порт</span><strong>${cert.listening ? "слушается" : "не слушается"}</strong></div>`);
    if (cert.expires_at) rows.push(`<div class="detail-row"><span>Истекает</span><strong>${escapeHtml(formatDate(cert.expires_at))}</strong></div>`);
    if (cert.days_left !== undefined && cert.days_left !== null) rows.push(`<div class="detail-row"><span>Осталось</span><strong>${escapeHtml(cert.days_left)} дней</strong></div>`);
    if (cert.error) rows.push(`<div class="detail-row"><span>Ошибка</span><strong>${escapeHtml(cert.error)}</strong></div>`);
    if (cert.mode === "self-signed") rows.push(`<p class="muted">Self-signed сертификат шифрует соединение, но браузер покажет предупреждение, пока сертификат не добавлен в доверенные.</p>`);
    $("#certificate-info").innerHTML = rows.join("") || `<p class="muted">Данные сертификата недоступны.</p>`;
  }

  async function loadHistory() {
    const history = await api("history");
    drawChart(history.points || []);
  }

  function drawChart(points) {
    const canvas = $("#activity-chart");
    const ratio = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(600, rect.width * ratio);
    canvas.height = 280 * ratio;
    const ctx = canvas.getContext("2d");
    ctx.scale(ratio, ratio);
    const width = canvas.width / ratio, height = 280;
    ctx.clearRect(0, 0, width, height);
    ctx.strokeStyle = "#1f2b3c"; ctx.lineWidth = 1;
    for (let y = 30; y < height; y += 52) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(width, y); ctx.stroke(); }
    if (!points.length) {
      ctx.fillStyle = "#718198"; ctx.font = "12px sans-serif"; ctx.fillText("История появится после нескольких обновлений", 18, 34); return;
    }
    const values = points.map((item) => Number(item[1] || 0));
    const max = Math.max(4, ...values);
    const gradient = ctx.createLinearGradient(0, 0, 0, height);
    gradient.addColorStop(0, "rgba(89,225,194,.3)"); gradient.addColorStop(1, "rgba(89,225,194,0)");
    ctx.beginPath();
    points.forEach((item, index) => {
      const x = points.length === 1 ? width / 2 : index * (width / (points.length - 1));
      const y = height - 28 - (Number(item[1] || 0) / max) * (height - 52);
      index ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.lineTo(width, height); ctx.lineTo(0, height); ctx.closePath(); ctx.fillStyle = gradient; ctx.fill();
    ctx.beginPath();
    points.forEach((item, index) => {
      const x = points.length === 1 ? width / 2 : index * (width / (points.length - 1));
      const y = height - 28 - (Number(item[1] || 0) / max) * (height - 52);
      index ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.strokeStyle = "#59e1c2"; ctx.lineWidth = 2; ctx.stroke();
  }

  async function loadUsers() {
    const result = await api("users");
    state.users = [...(result.admins || []), ...(result.users || [])];
    const available = new Set((result.users || []).map((user) => user.password));
    state.selectedUsers.forEach((password) => { if (!available.has(password)) state.selectedUsers.delete(password); });
    state.userLimit = result.limit || 10;
    $("#user-limit").textContent = `${(result.users || []).length} / ${state.userLimit}`;
    renderUsers();
  }

  function userStatus(user) {
    if (user.connected) return ["ok", "подключен"];
    if (user.expired) return ["bad", "истек"];
    if (user.is_deactivated) return ["warn", "выключен"];
    if (user.device_id) return ["warn", "не в сети"];
    return ["ok", "свободен"];
  }

  function lastUserActivity(user) {
    return Math.max(
      Number(user.last_handshake || 0),
      Number(user.last_upload_at || 0),
      Number(user.last_download_at || 0),
    );
  }

  function lastUserActivityKind(user) {
    const stamp = lastUserActivity(user);
    if (!stamp) return "ещё не было";
    if (stamp === Number(user.last_download_at || 0)) return "загрузка";
    if (stamp === Number(user.last_upload_at || 0)) return "отправка";
    return "подключение";
  }

  function userSortValue(user, key) {
    if (key === "label") return user.label || "";
    if (key === "access") return user.password || "";
    if (key === "status") {
      if (user.connected) return 0;
      if (!user.expired && !user.is_deactivated && !user.device_id) return 1;
      if (!user.expired && !user.is_deactivated) return 2;
      if (user.is_deactivated) return 3;
      return 4;
    }
    if (key === "expires") return user.expires_at || Number.MAX_SAFE_INTEGER;
    if (key === "device") return `${user.device?.device_id || user.device_id || ""} ${user.device?.ip || ""}`;
    if (key === "traffic") return Number(user.down_bytes || 0) + Number(user.up_bytes || 0);
    if (key === "activity") return lastUserActivity(user);
    return "";
  }

  function sortedUsers(users) {
    const { key, direction } = state.userSort;
    if (!key) return users;
    const factor = direction === "desc" ? -1 : 1;
    return [...users].sort((left, right) => {
      const first = userSortValue(left, key);
      const second = userSortValue(right, key);
      const comparison = typeof first === "number" && typeof second === "number"
        ? first - second : String(first).localeCompare(String(second), "ru", { numeric: true, sensitivity: "base" });
      return comparison * factor || String(left.password).localeCompare(String(right.password), "ru", { numeric: true });
    });
  }

  function renderUserSortControls() {
    $$("[data-user-sort]").forEach((button) => {
      const active = button.dataset.userSort === state.userSort.key;
      button.classList.toggle("active", active);
      button.setAttribute("aria-pressed", String(active));
      const indicator = button.querySelector(".sort-indicator");
      if (indicator) indicator.textContent = active ? (state.userSort.direction === "asc" ? "↑" : "↓") : "↕";
    });
  }

  function renderUsers() {
    const query = $("#user-search").value.toLowerCase();
    const users = sortedUsers(state.users.filter((user) => JSON.stringify(user).toLowerCase().includes(query)));
    $("#users-body").innerHTML = users.map((user) => {
      const [statusClass, status] = userStatus(user);
      const quotaManaged = user.role !== "admin" && user.traffic_managed;
      const quotaUsed = Number(user.traffic_quota_used_bytes || 0);
      const quotaLimit = Number(user.traffic_limit_bytes || 0);
      const quotaPercent = quotaLimit ? Math.min(100, Math.round(quotaUsed * 100 / quotaLimit)) : 0;
      const warning = quotaManaged && !user.traffic_unlimited && quotaPercent >= 80
        ? `<small class="quota-warning ${quotaPercent >= 100 ? "quota-danger" : ""}">${quotaPercent >= 100 ? "Лимит исчерпан" : `Использовано ${quotaPercent}%`}</small>` : "";
      const quotaText = quotaManaged ? (user.traffic_unlimited ? "Без лимита" : `${formatBytes(user.traffic_remaining_bytes)} из ${formatBytes(quotaLimit)} осталось`) : "";
      const traffic = user.traffic_supported === false ? "Появится после включения" : `${formatBytes(user.down_bytes)} ↓ / ${formatBytes(user.up_bytes)} ↑${quotaText ? `<br><small>${escapeHtml(quotaText)}</small>${warning}` : ""}`;
      const device = user.device ? `${escapeHtml(user.device.device_id || user.device_id)}<br><small>${escapeHtml(user.device.ip || "")}</small>` : "Не привязан";
      const title = user.label || user.password;
      const selectable = user.role !== "admin";
      const lastActivity = lastUserActivity(user);
      return `<tr>
        <td>${selectable ? `<input type="checkbox" data-select-user="${escapeHtml(user.password)}" aria-label="Выбрать ${escapeHtml(title)}" ${state.selectedUsers.has(user.password) ? "checked" : ""}>` : ""}</td>
        <td>${user.label ? `<strong>${escapeHtml(user.label)}</strong>` : "<span class=\"muted\">—</span>"}</td>
        <td><strong class="mono">${escapeHtml(user.password)}</strong><br><small>${escapeHtml(user.vk_hash)}</small></td>
        <td><span class="badge ${statusClass}">${status}</span></td>
        <td>${escapeHtml(formatDate(user.expires_at))}</td>
        <td class="mono">${device}</td><td>${traffic}</td>
        <td><strong>${escapeHtml(formatActivityDate(lastActivity))}</strong><br><small>${escapeHtml(lastUserActivityKind(user))}</small></td>
        <td><button class="user-actions-trigger" data-actions-toggle="${escapeHtml(user.password)}">Действия</button></td></tr>`;
    }).join("") || `<tr><td colspan="9" class="muted">Пользователи не найдены.</td></tr>`;
    closeUserActions();
    renderUserSortControls();
    renderSelectedUsersControls();
  }

  function ensureUserActionsPopover() {
    let popover = $("#user-actions-popover");
    if (!popover) {
      popover = document.createElement("div");
      popover.id = "user-actions-popover";
      popover.className = "user-actions-popover";
      popover.hidden = true;
      document.body.appendChild(popover);
    }
    return popover;
  }

  function closeUserActions() {
    const popover = $("#user-actions-popover");
    if (!popover) return;
    popover.hidden = true;
    popover.dataset.password = "";
  }

  function openUserActions(button, user) {
    if (!user) return;
    const popover = ensureUserActionsPopover();
    popover.dataset.password = user.password;
    popover.innerHTML = `
      <button data-activity="${escapeHtml(user.password)}">Активность</button>
      ${user.role === "admin" ? "" : `<button data-copy="${escapeHtml(user.password)}" title="Скопировать wdtt:// ссылку">Ссылка</button>`}
      ${user.role === "admin" ? "" : `
      <button data-personal="${escapeHtml(user.password)}">Личная страница</button>
      <button data-renew="${escapeHtml(user.password)}">Продлить</button>
      ${user.traffic_unlimited ? "" : `<button data-extra="${escapeHtml(user.password)}">Добавить трафик</button>`}
      <button data-edit="${escapeHtml(user.password)}">Изменить</button>
      ${user.device_id ? `<button data-unbind="${escapeHtml(user.password)}">Отвязать</button>` : ""}
      <button data-reset="${escapeHtml(user.password)}">Сброс трафика</button>
      <button data-delete="${escapeHtml(user.password)}">Удалить</button>`}
    `;
    popover.hidden = false;
    popover.style.visibility = "hidden";
    const rect = button.getBoundingClientRect();
    const menu = popover.getBoundingClientRect();
    let left = rect.left - menu.width - 8;
    if (left < 8) left = rect.right + 8;
    left = Math.min(Math.max(8, left), window.innerWidth - menu.width - 8);
    const top = Math.min(Math.max(8, rect.top), window.innerHeight - menu.height - 8);
    popover.style.left = `${left}px`;
    popover.style.top = `${top}px`;
    popover.style.visibility = "";
  }

  async function handleUserActionButton(button) {
    const find = (password) => state.users.find((item) => item.password === password);
    if (button.dataset.activity) openUserActivity(find(button.dataset.activity));
    if (button.dataset.edit) openUserDialog(find(button.dataset.edit));
    if (button.dataset.renew) openQuotaDialog(find(button.dataset.renew), "renew");
    if (button.dataset.extra) openQuotaDialog(find(button.dataset.extra), "extra");
    if (button.dataset.unbind) userAction("users/unbind", button.dataset.unbind, "Отвязать устройство? Следующее подключение создаст новую привязку.");
    if (button.dataset.reset) userAction("users/reset-traffic", button.dataset.reset, "Сбросить счетчики трафика пользователя?");
    if (button.dataset.delete) userAction("users/delete", button.dataset.delete, "Удалить пользователя и его устройство без возможности отмены?");
    if (button.dataset.copy) {
      const user = find(button.dataset.copy);
      await navigator.clipboard.writeText(quickLink(user));
      toast("Ссылка wdtt:// скопирована");
    }
    if (button.dataset.personal) {
      const user = find(button.dataset.personal);
      await navigator.clipboard.writeText(user.personal_url);
      toast("Ссылка на личную страницу скопирована");
    }
  }

  function renderSelectedUsersControls() {
    const selected = state.selectedUsers.size;
    const action = $("#bulk-user-action").value;
    $("#selected-users").textContent = `Выбрано: ${selected}`;
    $("#bulk-user-days-control").hidden = action !== "set_expiration";
    $("#apply-bulk-user-action").disabled = !selected || !action;
    const query = $("#user-search").value.toLowerCase();
    const visible = state.users.filter((user) => user.role !== "admin" && JSON.stringify(user).toLowerCase().includes(query));
    const all = $("#select-all-users");
    all.checked = visible.length > 0 && visible.every((user) => state.selectedUsers.has(user.password));
    all.indeterminate = visible.some((user) => state.selectedUsers.has(user.password)) && !all.checked;
  }

  function openUserDialog(user = null) {
    state.editing = user;
    $("#dialog-title").textContent = user ? "Изменить пользователя" : "Новый пользователь";
    $("#current-password").value = user?.password || "";
    $("#edit-password").value = user?.password || "";
    $("#edit-password").placeholder = user ? "Пароль доступа" : "Пусто = создать автоматически";
    $("#edit-hashes").value = user?.vk_hash || "";
    $("#edit-label").value = user?.role === "admin" ? "" : (user?.label || "");
    $("#edit-ports").value = user?.ports || "56000,56001,9000";
    $("#edit-unlimited").checked = Boolean(user && !user.expires_at);
    $("#edit-unlimited").disabled = Boolean(user);
    $("#edit-disabled").checked = Boolean(user?.is_deactivated);
    const accessPlan = $("#edit-access-plan");
    accessPlan.hidden = Boolean(user);
    accessPlan.querySelectorAll("input,button").forEach((item) => { item.disabled = Boolean(user); });
    $("#edit-traffic-unlimited").checked = false;
    $("#edit-traffic").disabled = false;
    setExpiryPreset("edit", 1, new Date());
    $("#user-dialog").showModal();
  }

  function openQuotaDialog(user, mode) {
    if (!user) return;
    $("#quota-password").value = user.password;
    $("#quota-mode").value = mode;
    $("#quota-title").textContent = mode === "renew" ? `Продлить: ${user.label || user.password}` : `Добавить трафик: ${user.label || user.password}`;
    $("#quota-renew-fields").hidden = mode !== "renew";
    $("#quota-extra-fields").hidden = mode !== "extra";
    $("#quota-comment").value = "";
    $("#quota-extra").value = "10";
    const baseStamp = user.expires_at > Date.now() / 1000 ? user.expires_at : Math.floor(Date.now() / 1000);
    $("#quota-expires").dataset.baseStamp = String(baseStamp);
    setExpiryPreset("quota", 1);
    $("#quota-dialog").showModal();
  }

  async function saveQuota(event) {
    event.preventDefault();
    if (event.submitter?.value === "cancel") { $("#quota-dialog").close(); return; }
    const button = $("#save-quota");
    const mode = $("#quota-mode").value;
    const payload = {
      password: $("#quota-password").value,
      operation_id: (crypto.randomUUID ? crypto.randomUUID() : `quota-${Date.now()}-${Math.random().toString(16).slice(2)}`),
      comment: $("#quota-comment").value,
    };
    if (mode === "renew") Object.assign(payload, expirationPayload("quota"), { traffic_primary_gib: Number($("#quota-primary").value) });
    else payload.gib = Number($("#quota-extra").value);
    setBusy(button, true);
    try {
      await api(mode === "renew" ? "users/renew" : "users/add-traffic", { method: "POST", body: payload });
      $("#quota-dialog").close();
      toast(mode === "renew" ? "Срок и основной трафик обновлены" : "Дополнительный трафик добавлен");
      await Promise.all([loadUsers(), loadOverview()]);
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  function openUserActivity(user) {
    if (!user) return;
    const device = user.device || {};
    const title = user.label || user.password;
    const rows = [
      ["Метка", user.label || "—"],
      ["Пароль", user.password],
      ["Статус", userStatus(user)[1]],
      ["Устройство", device.device_id || user.device_id || "не привязано"],
      ["IP устройства", device.ip || "—"],
      ["Последнее подключение", formatActivityDate(user.last_handshake)],
      ["Последняя отправка", formatActivityDate(user.last_upload_at)],
      ["Последняя загрузка", formatActivityDate(user.last_download_at)],
      ["Отправлено всего", formatBytes(user.up_bytes)],
      ["Загружено всего", formatBytes(user.down_bytes)],
    ];
    $("#user-activity-title").textContent = `Активность: ${title}`;
    $("#user-activity-details").innerHTML = rows.map(([label, value]) => `<div class="detail-row"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></div>`).join("");
    $("#user-activity-dialog").showModal();
  }

  async function saveUser(event) {
    event.preventDefault();
    if (event.submitter?.value === "cancel") { $("#user-dialog").close(); return; }
    const button = $("#save-user");
    setBusy(button, true);
    const payload = {
      password: $("#edit-password").value,
      label: $("#edit-label").value,
      vk_hash: $("#edit-hashes").value,
      ports: $("#edit-ports").value,
      is_deactivated: $("#edit-disabled").checked,
    };
    if (state.editing) payload.current_password = state.editing.password;
    else Object.assign(payload, $("#edit-unlimited").checked ? { unlimited: true } : expirationPayload("edit"), {
      traffic_primary_gib: Number($("#edit-traffic").value),
      traffic_unlimited: $("#edit-traffic-unlimited").checked,
    });
    try {
      await api(state.editing ? "users/update" : "users/create", { method: "POST", body: payload });
      $("#user-dialog").close();
      toast(state.editing ? "Пользователь обновлен" : "Пользователь создан");
      await Promise.all([loadUsers(), loadOverview()]);
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  function openAutoUserDialog() {
    const remaining = Math.max(0, (state.userLimit || 10) - state.users.filter((user) => user.role !== "admin").length);
    if (!remaining) { toast(`Достигнут лимит ${state.userLimit || 10} пользователей`, true); return; }
    $("#auto-label").value = "";
    $("#auto-user-dialog").showModal();
    $("#auto-label").focus();
  }

  async function saveAutoUser(event) {
    event.preventDefault();
    if (event.submitter?.value === "cancel") { $("#auto-user-dialog").close(); return; }
    const label = $("#auto-label").value.trim();
    if (!label) { toast("Укажите метку пользователя", true); return; }
    const button = $("#save-auto-user");
    setBusy(button, true);
    try {
      const user = await api("users/create-auto", { method: "POST", body: { label } });
      $("#bulk-result-links").value = quickLink(user);
      $("#auto-user-dialog").close();
      $("#bulk-result-dialog").showModal();
      toast("Пользователь создан автоматически");
      await Promise.all([loadUsers(), loadOverview()]);
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  function openBulkUserDialog() {
    const remaining = Math.max(0, (state.userLimit || 10) - state.users.filter((user) => user.role !== "admin").length);
    if (!remaining) { toast(`Достигнут лимит ${state.userLimit || 10} пользователей`, true); return; }
    $("#bulk-count").max = Math.min(100, remaining);
    $("#bulk-count").value = Math.min(2, remaining);
    $("#bulk-traffic-unlimited").checked = false;
    $("#bulk-traffic").disabled = false;
    $("#bulk-expires").disabled = false;
    setExpiryPreset("bulk", 1, new Date());
    $("#bulk-user-dialog").showModal();
  }

  async function saveBulkUsers(event) {
    event.preventDefault();
    if (event.submitter?.value === "cancel") { $("#bulk-user-dialog").close(); return; }
    const button = $("#save-bulk-users");
    setBusy(button, true);
    const payload = {
      count: Number($("#bulk-count").value),
      vk_hash: $("#bulk-hashes").value,
      hash_mode: $("#bulk-hash-mode").value,
      label_prefix: $("#bulk-label-prefix").value,
      ports: $("#bulk-ports").value,
      ...($("#bulk-unlimited").checked ? { unlimited: true } : expirationPayload("bulk")),
      traffic_primary_gib: Number($("#bulk-traffic").value),
      traffic_unlimited: $("#bulk-traffic-unlimited").checked,
      is_deactivated: $("#bulk-disabled").checked,
    };
    try {
      const result = await api("users/create-bulk", { method: "POST", body: payload });
      const users = result.users || [];
      $("#bulk-result-links").value = users.map(quickLink).join("\n");
      $("#bulk-user-dialog").close();
      $("#bulk-result-dialog").showModal();
      toast(`Создано пользователей: ${users.length}`);
      await Promise.all([loadUsers(), loadOverview()]);
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function copyBulkLinks() {
    try {
      await navigator.clipboard.writeText($("#bulk-result-links").value);
      toast("Все ссылки wdtt:// скопированы");
    } catch (error) { toast(`Не удалось скопировать: ${error.message}`, true); }
  }

  async function userAction(route, password, confirmText) {
    if (confirmText && !confirm(confirmText)) return;
    try {
      await api(route, { method: "POST", body: { password } });
      toast("Операция выполнена");
      await Promise.all([loadUsers(), loadOverview()]);
    } catch (error) { toast(error.message, true); }
  }

  async function applyBulkUserAction() {
    const action = $("#bulk-user-action").value;
    const passwords = [...state.selectedUsers];
    if (!action || !passwords.length) return;
    const descriptions = {
      activate: "Активировать",
      deactivate: "Деактивировать",
      set_expiration: `Установить срок ${Number($("#bulk-user-days").value)} дней для`,
      reset_traffic: "Сбросить трафик у",
      unbind: "Отвязать устройства у",
      delete: "Удалить",
    };
    const destructive = action === "delete" ? " Это действие нельзя отменить." : "";
    if (!confirm(`${descriptions[action]} пользователей: ${passwords.length}?${destructive}`)) return;
    const button = $("#apply-bulk-user-action");
    setBusy(button, true);
    try {
      const payload = { action, passwords };
      if (action === "set_expiration") payload.days = Number($("#bulk-user-days").value);
      const result = await api("users/bulk-action", { method: "POST", body: payload });
      state.selectedUsers.clear();
      $("#bulk-user-action").value = "";
      toast(`Выполнено: ${result.count || passwords.length}`);
      await Promise.all([loadUsers(), loadOverview()]);
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  function quickLink(user) {
    const ports = (user.ports || "56000,56001,9000").split(",");
    return `wdtt://${PUBLIC_HOST}:${ports[0]}:${ports[1]}:${ports[2]}:${user.password}:${user.vk_hash}`;
  }

  async function loadLogs() {
    try {
      const source = encodeURIComponent($("#log-source").value);
      const limit = encodeURIComponent($("#log-limit").value);
      const result = await api(`logs?source=${source}&limit=${limit}`);
      state.logs = result.lines || [];
      state.logsMeta = result;
      renderLogs();
    } catch (error) { $("#logs-output").textContent = error.message; }
  }

  function renderLogs() {
    const filter = $("#log-filter").value;
    const lines = filter ? state.logs.filter((line) => line.includes(filter)) : state.logs;
    $("#logs-output").textContent = lines.join("\n") || "Нет строк для выбранного фильтра.";
    const meta = state.logsMeta || {};
    const states = (meta.units || []).map((item) => `${item.unit}: ${item.active ? "работает" : "не активна"}`).join(" · ");
    $("#logs-summary").textContent = `${meta.title || "Журнал"}: загружено ${state.logs.length} строк${filter ? `, после фильтра ${lines.length}` : ""}${states ? ` · ${states}` : ""}`;
  }

  function downloadLogs() {
    const meta = state.logsMeta || {};
    if (!state.logs.length) { toast("Сначала загрузите журнал", true); return; }
    const header = [`# ${meta.title || "WDTT diagnostics"}`, `# Exported: ${new Date().toISOString()}`, ""].join("\n");
    downloadText(`wdtt-diagnostics-${meta.source || "logs"}.log`, `${header}${state.logs.join("\n")}\n`, "text/plain;charset=utf-8");
  }

  async function loadCleanupSettings() {
    try {
      const result = await api("cleanup/settings");
      $("#cleanup-keep-days").value = result.keep_days || 14;
      $("#cleanup-retention-status").textContent = result.saved ? `Автоматическое хранение systemd journal: ${result.keep_days} дней. Действует для всех служб сервера.` : "Срок автоматического хранения journal ещё не задан.";
    } catch (error) { $("#cleanup-retention-status").textContent = error.message; }
  }

  async function saveCleanupSettings() {
    const button = $("#save-cleanup-settings");
    const keepDays = Number($("#cleanup-keep-days").value);
    if (!Number.isInteger(keepDays) || keepDays < 1 || keepDays > 365) { toast("Укажите от 1 до 365 дней", true); return; }
    setBusy(button, true);
    try {
      await api("cleanup/settings", { method: "POST", body: { keep_days: keepDays } });
      await loadCleanupSettings();
      toast("Срок хранения journal сохранён");
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  function cleanupPayload() {
    const targets = [];
    if ($("#cleanup-service-logs").checked) targets.push("service_logs");
    if ($("#cleanup-journal").checked) targets.push("journal");
    if ($("#cleanup-package-cache").checked) targets.push("package_cache");
    if ($("#cleanup-failed-units").checked) targets.push("failed_units");
    return { keep_days: Number($("#cleanup-keep-days").value) || 14, targets };
  }

  function renderCleanupResult(result) {
    const items = result.items || [];
    const rows = [
      ["Режим", result.applied ? "Очистка выполнена" : "Предпросмотр"],
      [result.applied ? "Освобождено" : "Можно очистить", formatBytes(result.estimated_freed_bytes || 0)],
      ["Journal хранится", `${result.keep_days || 14} дней`],
    ];
    items.forEach((item) => {
      const freedLabel = result.applied ? `освобождено ${formatBytes(item.freed_bytes || 0)}` : `можно очистить ${formatBytes(item.freed_bytes || 0)}`;
      const remaining = result.applied && item.remaining_bytes !== undefined ? `осталось ${formatBytes(item.remaining_bytes || 0)}` : "";
      if (item.target === "service_logs") {
        const files = item.files || [];
        const existing = files.filter((file) => file.exists).length;
        const skipped = files.filter((file) => file.skipped || file.error).length;
        const details = [freedLabel, `${existing} файлов`];
        if (remaining) details.push(remaining);
        if (skipped) details.push(`пропущено: ${skipped}`);
        if (item.error) details.push(item.error);
        rows.push(["Журналы служб", details.join(" · ")]);
      } else if (item.target === "package_cache") {
        rows.push(["Кэш пакетов", item.error || [freedLabel, remaining, item.command].filter(Boolean).join(" · ")]);
      } else if (item.target === "journal") {
        const journalDetails = [freedLabel, remaining, item.detail].filter(Boolean).join(" · ");
        rows.push(["Systemd journal", item.error || (item.available === false ? item.detail || "недоступен" : journalDetails || "готов")]);
      } else if (item.target === "failed_units") {
        rows.push(["Failed-units", item.error || (item.available === false ? "недоступно" : "готово")]);
      }
    });
    $("#cleanup-info").innerHTML = rows.map(([label, value]) => `<div class="detail-row"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></div>`).join("");
  }

  async function cleanupSystem(apply, button) {
    const payload = cleanupPayload();
    if (!payload.targets.length) { toast("Выберите хотя бы один раздел очистки", true); return; }
    if (apply && !confirm("Очистить выбранные журналы и системный кэш? База WDTT, резервные копии и настройки не будут затронуты.")) return;
    setBusy(button, true);
    try {
      const result = await api(apply ? "cleanup/apply" : "cleanup/preview", { method: "POST", body: payload });
      renderCleanupResult(result);
      toast(apply ? "Очистка завершена" : "Оценка очистки готова");
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function serviceAction(action, button) {
    if (action === "stop" && !confirm("Остановить WDTT и разорвать активные туннели?")) return;
    setBusy(button, true);
    try {
      await api("service", { method: "POST", body: { service_action: action } });
      toast(`Сервис: ${action}`);
      setTimeout(loadOverview, 900);
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function loadBackups() {
    try {
      const result = await api("backups");
      $("#backups-list").innerHTML = (result.backups || []).map((item) => {
        const type = item.type === "full" ? "Полная панель" : "Пользователи WDTT";
        return `<div class="backup-row"><span><strong>${escapeHtml(item.name)}</strong><br><small>${escapeHtml(type)} · ${escapeHtml(formatDate(item.created_at))} · ${formatBytes(item.size)}</small></span><div class="row-actions"><button data-download-backup="${escapeHtml(item.name)}">Скачать</button><button data-restore="${escapeHtml(item.name)}" data-backup-type="${escapeHtml(item.type || "users")}">Восстановить</button><button data-delete-backup="${escapeHtml(item.name)}" class="danger">Удалить</button></div></div>`;
      }).join("") || `<p class="muted">Резервные копии появятся после первого сохранения.</p>`;
    } catch (error) { toast(error.message, true); }
  }

  async function loadBackupSchedule() {
    try {
      const result = await api("backups/schedule");
      const schedule = result.settings || {};
      $("#backup-schedule-frequency").value = schedule.frequency || "disabled";
      $("#backup-schedule-time").value = schedule.time || "03:30";
      $("#backup-schedule-type").value = schedule.type || "full";
      $("#backup-schedule-keep").value = schedule.keep || 14;
      $("#backup-schedule-status").textContent = schedule.frequency === "disabled"
        ? "Автоматические копии выключены."
        : `${schedule.frequency === "daily" ? "Каждый день" : "По воскресеньям"} в ${schedule.time}; хранится последних: ${schedule.keep}.`;
    } catch (error) { $("#backup-schedule-status").textContent = error.message; }
  }

  async function saveBackupSchedule() {
    const button = $("#save-backup-schedule");
    setBusy(button, true);
    try {
      await api("backups/schedule", { method: "POST", body: {
        frequency: $("#backup-schedule-frequency").value,
        time: $("#backup-schedule-time").value,
        type: $("#backup-schedule-type").value,
        keep: Number($("#backup-schedule-keep").value),
      }});
      toast("Расписание резервных копий сохранено");
      await loadBackupSchedule();
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function createBackup(type) {
    const button = type === "full" ? $("#create-full-backup") : $("#create-users-backup");
    setBusy(button, true);
    try {
      const result = await api("backups/create", { method: "POST", body: { type } });
      toast(`${type === "full" ? "Полная копия" : "Копия пользователей"} создана: ${result.name}`);
      await loadBackups();
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function loadPanelVersion() {
    const info = $("#panel-version-info");
    const updateButton = $("#update-panel");
    try {
      const result = await api("panel/version");
      const latest = result.latest || "недоступна";
      info.innerHTML = [
        `<div class="detail-row"><span>Установлена</span><strong>v${escapeHtml(result.current || PANEL_VERSION)}</strong></div>`,
        `<div class="detail-row"><span>На GitHub</span><strong>${result.latest ? `v${escapeHtml(latest)}` : escapeHtml(latest)}</strong></div>`,
        result.error ? `<div class="detail-row"><span>Проверка</span><strong>${escapeHtml(result.error)}</strong></div>` : "",
      ].join("");
      updateButton.hidden = !result.update_available;
      updateButton.textContent = result.update_available ? `Обновить до v${result.latest}` : "Обновить панель";
      $("#panel-version-pill").textContent = result.update_available
        ? `v${result.current} → v${result.latest}`
        : `v${result.current || PANEL_VERSION}`;
    } catch (error) {
      info.innerHTML = `<p class="muted">Не удалось проверить GitHub: ${escapeHtml(error.message)}</p>`;
      updateButton.hidden = true;
    }
  }

  async function updatePanel() {
    const button = $("#update-panel");
    if (!confirm("Обновить панель до новой версии? Web-панель перезапустится, WDTT продолжит работу.")) return;
    setBusy(button, true);
    try {
      await api("panel/update", { method: "POST" });
      toast("Обновление запущено. Панель перезагрузится автоматически.");
      setTimeout(() => location.reload(), 15000);
    } catch (error) {
      toast(error.message, true);
      setBusy(button, false);
    }
  }

  async function loadAudit() {
    const result = await api("audit");
    $("#audit-body").innerHTML = (result.items || []).map((item) => `<tr><td>${escapeHtml(formatDate(item[0]))}</td><td>${escapeHtml(item[1])}</td><td class="mono">${escapeHtml(item[2])}</td><td>${escapeHtml(item[3])}</td><td><span class="badge ${item[4] === "ok" ? "ok" : "bad"}">${escapeHtml(item[4])}</span></td></tr>`).join("");
  }

  async function restoreBackup(name, type) {
    const scope = type === "full" ? "пользователи и настройки панели" : "пользователи WDTT";
    if (!confirm(`Восстановить ${name}? Будут заменены: ${scope}. Перед этим будет создана полная резервная копия текущего состояния.`)) return;
    try {
      const result = await api("backups/restore", { method: "POST", body: { name } });
      toast(result.warnings?.length ? `Копия восстановлена, но есть предупреждения: ${result.warnings[0]}` : "Резервная копия восстановлена");
      await Promise.all([loadUsers(), loadOverview(), loadBackups()]);
    } catch (error) { toast(error.message, true); }
  }

  function downloadText(name, content, type = "application/json") {
    const url = URL.createObjectURL(new Blob([content], { type }));
    const link = document.createElement("a");
    link.href = url; link.download = name; document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function downloadBackup(name) {
    try {
      const result = await api(`backups/export?name=${encodeURIComponent(name)}`);
      downloadText(result.name, result.content);
    } catch (error) { toast(error.message, true); }
  }

  async function uploadBackup(file) {
    if (!file) return;
    try {
      const result = await api("backups/import", { method: "POST", body: { name: file.name, content: await file.text() } });
      toast(`Backup загружен: ${result.name}`);
      await loadBackups();
    } catch (error) { toast(error.message, true); }
  }

  async function renewCertificate() {
    const button = $("#renew-certificate"); setBusy(button, true);
    try { await api("certificate/renew", { method: "POST" }); toast("Проверка сертификата запущена"); setTimeout(loadOverview, 7000); }
    catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function downloadCertificate() {
    try {
      const result = await api("certificate/export");
      downloadText(result.name, result.content, "application/x-pem-file");
    } catch (error) { toast(error.message, true); }
  }

  const xrayInboundTemplate = (kind) => {
    const port = 10000 + state.xray.inbounds.length;
    const ordinal = state.xray.inbounds.filter((item) => item.protocol === kind).length + 1;
    const base = { tag: `${kind}-in-${ordinal}`, listen: "0.0.0.0", port, protocol: kind, settings: {} };
    if (["vless", "vmess"].includes(kind)) return { ...base, settings: { clients: [] }, streamSettings: { network: "tcp", security: "none" } };
    if (kind === "trojan") return { ...base, settings: { clients: [] }, streamSettings: { network: "tcp", security: "none" } };
    if (kind === "shadowsocks") return { ...base, settings: { clients: [], network: "tcp,udp" } };
    return { ...base, settings: { auth: "noauth", udp: true } };
  };

  const xrayOutboundTemplate = (kind) => {
    const ordinal = state.xray.outbounds.filter((item) => item.protocol === kind).length + 1;
    const tag = `${kind}-out-${ordinal}`;
    if (kind === "vless") return { tag, protocol: "vless", settings: { vnext: [{ address: "example.com", port: 443, users: [{ id: "00000000-0000-4000-8000-000000000000", encryption: "none" }] }] }, streamSettings: { network: "tcp", security: "tls" } };
    if (kind === "vmess") return { tag, protocol: "vmess", settings: { vnext: [{ address: "example.com", port: 443, users: [{ id: "00000000-0000-4000-8000-000000000000", security: "auto", alterId: 0 }] }] } };
    if (kind === "trojan") return { tag, protocol: "trojan", settings: { servers: [{ address: "example.com", port: 443, password: "change-me" }] }, streamSettings: { security: "tls" } };
    if (kind === "shadowsocks") return { tag, protocol: "shadowsocks", settings: { servers: [{ address: "example.com", port: 443, method: "aes-128-gcm", password: "change-me" }] } };
    if (["socks", "http"].includes(kind)) return { tag, protocol: kind, settings: { servers: [{ address: "127.0.0.1", port: 1080 }] } };
    if (kind === "wireguard") return { tag, protocol: "wireguard", settings: { secretKey: "", address: ["10.0.0.2/32"], peers: [] } };
    return { tag, protocol: kind, settings: {} };
  };

  function xrayItemRow(kind, item, index) {
    return `<article class="xray-json-row"><div><strong>${escapeHtml(item.tag || `${kind} ${index + 1}`)}</strong><small>${escapeHtml(item.protocol || item.type || "JSON")}</small></div><textarea class="mono" data-xray-json="${kind}" data-xray-index="${index}" spellcheck="false">${escapeHtml(JSON.stringify(item, null, 2))}</textarea><button data-xray-remove="${kind}" data-xray-index="${index}" class="danger">Удалить</button></article>`;
  }

  async function deleteBackup(name) {
    if (!confirm(`Удалить ${name} без возможности восстановления?`)) return;
    try {
      await api("backups/delete", { method: "POST", body: { name } });
      toast("Резервная копия удалена");
      await loadBackups();
    } catch (error) { toast(error.message, true); }
  }

  function renderXrayItems() {
    $("#xray-inbounds").innerHTML = state.xray.inbounds.map((item, index) => xrayItemRow("inbounds", item, index)).join("") || `<p class="muted">Входящие не добавлены. Xray не откроет новые порты, пока вы не создадите inbound.</p>`;
    $("#xray-outbounds").innerHTML = state.xray.outbounds.map((item, index) => xrayItemRow("outbounds", item, index)).join("") || `<p class="muted">Используются встроенные direct и block. Добавьте VLESS, Trojan, Shadowsocks, SOCKS, HTTP или WireGuard.</p>`;
    $("#xray-rules").innerHTML = state.xray.routing_rules.map((item, index) => xrayItemRow("routing_rules", item, index)).join("") || `<p class="muted">Правил нет: Xray использует стандартную маршрутизацию.</p>`;
  }

  function xrayTargets(selected = "") {
    const targets = [
      { tag: "direct", label: "Напрямую — без прокси" },
      { tag: "block", label: "Заблокировать" },
    ];
    const known = new Set(targets.map((item) => item.tag));
    const add = (tag, label) => {
      if (!tag || known.has(tag)) return;
      known.add(tag); targets.push({ tag, label });
    };
    (state.xray.outbounds || []).forEach((item) => add(item.tag, item.tag === "warp" ? "Cloudflare WARP" : `${item.tag} — экспертный ${item.protocol || "маршрут"}`));
    add("warp", "Cloudflare WARP — создайте профиль выше");
    if (state.cascade?.settings?.enabled) add("eu-vless", "EU VLESS — каскад");
    (state.xray.routes || []).filter((item) => item.enabled !== false).forEach((item) => add(item.tag, item.name || item.tag));
    if (selected && !known.has(selected)) targets.push({ tag: selected, label: `${selected} — не настроен` });
    return targets.map((item) => `<option value="${escapeHtml(item.tag)}" ${item.tag === selected ? "selected" : ""}>${escapeHtml(item.label)}</option>`).join("");
  }

  function collectFriendlyRoutes() {
    return JSON.parse(JSON.stringify(state.xray.routes || []));
  }

  function collectFriendlyRules() {
    return JSON.parse(JSON.stringify(state.xray.friendly_rules || []));
  }

  function xrayTargetLabel(tag) {
    if (tag === "direct") return "Напрямую";
    if (tag === "block") return "Блокировка";
    if (tag === "warp") return "Cloudflare WARP";
    if (tag === "eu-vless") return "EU VLESS — каскад";
    const route = (state.xray.routes || []).find((item) => item.tag === tag);
    const outbound = (state.xray.outbounds || []).find((item) => item.tag === tag);
    return route?.name || outbound?.tag || tag;
  }

  function ruleValues(value) {
    if (Array.isArray(value)) return value.filter(Boolean);
    return String(value || "").split(/[\s,;]+/).filter(Boolean);
  }

  function ruleSummary(rule) {
    const domains = ruleValues(rule.domains).length;
    const domainLabel = domains % 10 === 1 && domains % 100 !== 11 ? "домен" : (domains % 10 >= 2 && domains % 10 <= 4 && (domains % 100 < 10 || domains % 100 >= 20) ? "домена" : "доменов");
    const parts = [
      [domains, domainLabel], [ruleValues(rule.ip_cidrs).length, "IP/CIDR"],
      [ruleValues(rule.geosite).length, "GeoSite"], [ruleValues(rule.geoip).length, "GeoIP"],
    ].filter(([count]) => count).map(([count, label]) => `${count} ${label}`);
    return parts.join(" · ") || "Условия не указаны";
  }

  function renderCompactFriendlyRoutes() {
    const warpReady = (state.xray.outbounds || []).some((item) => item.tag === "warp");
    const cascadeReady = Boolean(state.cascade?.settings?.enabled);
    const standard = [
      ["Напрямую", "direct", "IP этого сервера", "ok", "готов"],
      ["Блокировка", "block", "Запретить выбранный трафик", "warn", "готов"],
      ["Cloudflare WARP", "warp", warpReady ? "Доступен для правил" : "Создайте профиль выше", warpReady ? "ok" : "warn", warpReady ? "готов" : "не настроен"],
    ];
    if (cascadeReady) standard.push(["EU VLESS — каскад", "eu-vless", "Выход через EU-сервер из раздела «Каскад»", "ok", "готов"]);
    const builtinRoutes = standard.map(([name, tag, note, stateClass, stateLabel]) => `<article class="friendly-card builtin-route"><div><strong>${name}</strong><small><code>${tag}</code> · ${note}</small></div><span class="badge ${stateClass}">${stateLabel}</span></article>`);
    const routes = (state.xray.routes || []).map((route, index) => `<article class="friendly-card" data-friendly-route="${index}"><div><strong>${escapeHtml(route.name || route.tag || "VLESS маршрут")}</strong><small><code>${escapeHtml(route.tag || "")}</code> · VLESS</small></div><div class="inline-actions"><span class="badge ${route.enabled === false ? "warn" : "ok"}">${route.enabled === false ? "выключен" : "готов"}</span><button data-edit-friendly-route="${index}" class="secondary">Редактировать</button><button data-remove-friendly-route="${index}" class="danger">Удалить</button></div></article>`).join("");
    $("#xray-friendly-routes").innerHTML = [...builtinRoutes, routes || `<p class="muted">Дополнительных VLESS‑маршрутов нет.</p>`].join("");
  }

  function renderCompactFriendlyRules() {
    $("#xray-friendly-rules").innerHTML = (state.xray.friendly_rules || []).map((rule, index) => `<article class="friendly-card" data-friendly-rule="${index}"><div><strong>${escapeHtml(rule.name || `Правило ${index + 1}`)}</strong><small>${escapeHtml(ruleSummary(rule))} · через ${escapeHtml(xrayTargetLabel(rule.outbound || "direct"))}</small></div><div class="inline-actions"><span class="badge ${rule.enabled === false ? "warn" : "ok"}">${rule.enabled === false ? "выключено" : "включено"}</span><button data-edit-friendly-rule="${index}" class="secondary">Редактировать</button><button data-move-friendly-rule="up" data-friendly-rule-index="${index}" class="secondary" ${index === 0 ? "disabled" : ""}>↑</button><button data-move-friendly-rule="down" data-friendly-rule-index="${index}" class="secondary" ${index === state.xray.friendly_rules.length - 1 ? "disabled" : ""}>↓</button><button data-remove-friendly-rule="${index}" class="danger">Удалить</button></div></article>`).join("") || `<p class="muted">Правил пока нет. Добавьте правило или используйте заготовку популярных сервисов.</p>`;
  }

  const GOOGLE_AI_DOMAINS = [
    "gemini.google.com", "assistant.google.com", "bard.google.com", "robinfrontend-pa.googleapis.com", "generativelanguage.googleapis.com", "content-gemini.googleapis.com", "aistudio.google.com", "ai.google.dev", "accounts.google.com", "oauth2.googleapis.com", "google.com", "www.google.com", "googleapis.com", "www.googleapis.com", "ogs.google.com", "gstatic.com", "www.gstatic.com", "ssl.gstatic.com", "connectivitycheck.gstatic.com", "googleusercontent.com", "lh3.googleusercontent.com", "yt3.googleusercontent.com", "alkalicore-pa.clients6.google.com", "clients6.google.com", "signaler-pa.clients6.google.com", "waa-pa.clients6.google.com", "ogads-pa.clients6.google.com", "geller-pa.googleapis.com", "searchlabspartnerservice-pa.googleapis.com", "federatedcompute-pa.googleapis.com", "prod-lt-playstoregatewayadapter-pa.googleapis.com", "suggestqueries.google.com", "nearbysharing-pa.googleapis.com", "mobilemaps-pa-gz.googleapis.com", "geomobileservices-pa.googleapis.com", "firebaseinstallations.googleapis.com", "firebaselogging.googleapis.com", "play.googleapis.com", "play-fe.googleapis.com", "play.google.com", "android.apis.google.com", "mtalk.google.com", "cloudconfig.googleapis.com", "youtubei.googleapis.com", "app-measurement.com", "region1.app-measurement.com", "encrypted-tbn0.gstatic.com", "encrypted-tbn1.gstatic.com", "encrypted-tbn2.gstatic.com", "encrypted-tbn3.gstatic.com",
  ];
  const GOOGLE_AI_IP_CIDRS = ["64.233.160.0/19", "66.102.0.0/20", "66.249.80.0/20", "72.14.192.0/18", "74.125.0.0/16", "108.177.0.0/17", "142.250.0.0/15", "142.251.0.0/16", "172.217.0.0/16", "172.253.0.0/16", "173.194.0.0/16", "209.85.128.0/17", "216.58.192.0/19", "216.239.32.0/19"];
  const OPENAI_DOMAINS = ["chatgpt.com", "chat.openai.com", "desktop.chat.openai.com", "ios.chat.openai.com", "android.chat.openai.com", "mobile.chat.openai.com", "ab.chatgpt.com", "openai.com", "api.openai.com", "cdn.openai.com", "auth.openai.com", "auth0.openai.com", "setup.auth.openai.com", "oaistatic.com", "auth-cdn.oaistatic.com", "persistent.oaistatic.com", "oaiusercontent.com", "files.oaiusercontent.com", "uploads.oaiusercontent.com", "ws.chatgpt.com", "webrtc.chatgpt.com", "realtime.chatgpt.com", "videos.openai.com", "challenges.cloudflare.com", "statsig.com", "statsigapi.net", "api.statsig.com", "events.statsigapi.net", "featuregates.org", "featureassets.org", "intercom.io", "intercomcdn.com", "js.intercomcdn.com", "ct.sendgrid.net", "cdn.openaimerge.com", "cdn.workos.com", "forwarder.workos.com", "setup.workos.com"];
  const META_DOMAINS = ["facebook.com", "fb.com", "facebook.net", "fbcdn.net", "fbsbx.com", "instagram.com", "cdninstagram.com", "threads.net"];
  const X_LINKEDIN_DOMAINS = ["x.com", "twitter.com", "t.co", "twimg.com", "twittercdn.com", "linkedin.com", "licdn.com", "lnkd.in"];
  const MESSENGER_DOMAINS = ["discord.com", "discordapp.com", "discordapp.net", "discord.media", "discordstatus.com", "signal.org", "signal.me", "signal.art", "viber.com", "viber.me", "vibercdn.com"];
  const INDEPENDENT_MEDIA_DOMAINS = ["meduza.io", "bbc.com", "bbc.co.uk", "bbci.co.uk", "dw.com", "currenttime.tv", "svoboda.org", "rferl.org", "theins.ru", "importantstories.io", "zona.media", "novayagazeta.eu", "holod.media", "verstka.media"];

  const ROUTE_PRESETS = {
    ru_blocked: {
      name: "Ресурсы из GeoSite/GeoIP ru-blocked",
      domains: [],
      geosite: ["ru-blocked"],
      geoip: ["ru-blocked"],
    },
    google_ai: {
      name: "Google AI — WARP",
      domains: GOOGLE_AI_DOMAINS,
      ip_cidrs: GOOGLE_AI_IP_CIDRS,
    },
    ai: {
      name: "AI‑сервисы",
      domains: [...GOOGLE_AI_DOMAINS, ...OPENAI_DOMAINS, "claude.ai", "anthropic.com", "perplexity.ai", "x.ai"],
      ip_cidrs: GOOGLE_AI_IP_CIDRS,
    },
    meta: {
      name: "Meta: Facebook, Instagram, Threads",
      domains: META_DOMAINS,
    },
    x_linkedin: {
      name: "X (Twitter) и LinkedIn",
      domains: X_LINKEDIN_DOMAINS,
    },
    messengers: {
      name: "Discord, Signal и Viber",
      domains: MESSENGER_DOMAINS,
    },
    media: {
      name: "Независимые медиа",
      domains: INDEPENDENT_MEDIA_DOMAINS,
    },
    video: {
      name: "Видео",
      domains: ["youtube.com", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "twitch.tv", "ttvnw.net", "jtvnw.net", "vimeo.com"],
    },
    social: {
      name: "Соцсети и сообщества",
      domains: [...MESSENGER_DOMAINS, ...X_LINKEDIN_DOMAINS, ...META_DOMAINS, "reddit.com", "redd.it", "redditmedia.com"],
    },
    music: {
      name: "Музыкальные сервисы",
      domains: ["spotify.com", "scdn.co", "soundcloud.com", "sndcdn.com", "bandcamp.com"],
    },
  };
  ROUTE_PRESETS.popular = {
    name: "Популярные сервисы",
    domains: [...new Set(Object.values(ROUTE_PRESETS).flatMap((preset) => preset.domains))],
    ip_cidrs: [...new Set(Object.values(ROUTE_PRESETS).flatMap((preset) => preset.ip_cidrs || []))],
  };

  function openXrayRouteDialog(index = -1) {
    const route = index >= 0 ? state.xray.routes[index] : { name: "", tag: "", vless_uri: "", enabled: true };
    $("#xray-route-dialog-title").textContent = index >= 0 ? "Редактировать VLESS‑маршрут" : "Новый VLESS‑маршрут";
    $("#xray-route-index").value = index >= 0 ? String(index) : "";
    $("#xray-route-name").value = route.name || ""; $("#xray-route-tag").value = route.tag || "";
    $("#xray-route-vless").value = route.vless_uri || ""; $("#xray-route-enabled").checked = route.enabled !== false;
    $("#xray-route-dialog").showModal();
  }

  function openXrayRuleDialog(index = -1) {
    const rule = index >= 0 ? state.xray.friendly_rules[index] : { name: "", outbound: "direct", enabled: true };
    $("#xray-rule-dialog-title").textContent = index >= 0 ? "Редактировать правило" : "Новое правило";
    $("#xray-rule-index").value = index >= 0 ? String(index) : "";
    $("#xray-rule-name").value = rule.name || ""; $("#xray-rule-outbound").innerHTML = xrayTargets(rule.outbound || "direct");
    $("#xray-rule-domains").value = ruleValues(rule.domains).join("\n"); $("#xray-rule-ip-cidrs").value = ruleValues(rule.ip_cidrs).join("\n");
    $("#xray-rule-geosite").value = ruleValues(rule.geosite).join("\n"); $("#xray-rule-geoip").value = ruleValues(rule.geoip).join("\n");
    $("#xray-rule-enabled").checked = rule.enabled !== false;
    $("#xray-rule-preset").value = "";
    $("#xray-rule-dialog").showModal();
  }

  function saveXrayRouteDialog(event) {
    event.preventDefault();
    const rawIndex = $("#xray-route-index").value; const index = rawIndex === "" ? -1 : Number(rawIndex);
    const route = { name: $("#xray-route-name").value.trim(), tag: $("#xray-route-tag").value.trim(), type: "vless", vless_uri: $("#xray-route-vless").value.trim(), enabled: $("#xray-route-enabled").checked };
    if (!route.name || !route.tag || !route.vless_uri) { toast("Укажите название, tag и полную VLESS‑ссылку", true); return; }
    if ((state.xray.routes || []).some((item, itemIndex) => item.tag === route.tag && itemIndex !== index) || ["direct", "block", "warp", "eu-vless"].includes(route.tag)) { toast("Такой tag уже занят или зарезервирован", true); return; }
    if (index >= 0) state.xray.routes[index] = route; else state.xray.routes.push(route);
    $("#xray-route-dialog").close(); renderCompactFriendlyRoutes(); renderCompactFriendlyRules();
    toast("Маршрут сохранён. Нажмите «Сохранить и применить».");
  }

  function saveXrayRuleDialog(event) {
    event.preventDefault();
    const rawIndex = $("#xray-rule-index").value; const index = rawIndex === "" ? -1 : Number(rawIndex);
    const rule = { name: $("#xray-rule-name").value.trim(), outbound: $("#xray-rule-outbound").value, enabled: $("#xray-rule-enabled").checked, domains: $("#xray-rule-domains").value.trim(), ip_cidrs: $("#xray-rule-ip-cidrs").value.trim(), geosite: $("#xray-rule-geosite").value.trim(), geoip: $("#xray-rule-geoip").value.trim() };
    if (!rule.name || (!rule.domains && !rule.ip_cidrs && !rule.geosite && !rule.geoip)) { toast("Укажите название и хотя бы один домен, IP/CIDR или Geo‑набор", true); return; }
    if (index >= 0) state.xray.friendly_rules[index] = rule; else state.xray.friendly_rules.push(rule);
    $("#xray-rule-dialog").close(); renderCompactFriendlyRules();
    invalidateRouteReview(); toast("Правило в черновике. Нажмите «Проверить изменения».");
  }

  function renderFriendlyRoutes() {
    const standard = [
      `<article class="friendly-route builtin-route"><div><strong>Напрямую</strong><small>Маршрут <code>direct</code>: сайт открывается с IP этого сервера.</small></div><span class="badge ok">готов</span></article>`,
      `<article class="friendly-route builtin-route"><div><strong>Блокировка</strong><small>Маршрут <code>block</code>: доступ к указанным сайтам запрещается.</small></div><span class="badge warn">готов</span></article>`,
    ];
    const warp = (state.xray.outbounds || []).some((item) => item.tag === "warp");
    standard.push(`<article class="friendly-route builtin-route"><div><strong>Cloudflare WARP</strong><small>${warp ? "Готов к выбору в правилах." : "Сначала создайте WARP‑профиль в карточке выше."}</small></div><span class="badge ${warp ? "ok" : "warn"}">${warp ? "готов" : "не настроен"}</span></article>`);
    const routes = (state.xray.routes || []).map((route, index) => `<article class="friendly-route" data-friendly-route="${index}"><div class="section-head"><div><strong>${escapeHtml(route.name || route.tag || "VLESS маршрут")}</strong><small>VLESS‑подключение. Его можно выбрать в правилах ниже.</small></div><label class="checkbox"><input data-route-field="enabled" type="checkbox" ${route.enabled === false ? "" : "checked"}> Включён</label></div><div class="form-grid compact-grid"><label>Название<input data-route-field="name" maxlength="80" value="${escapeHtml(route.name || "")}"></label><label>Tag<input data-route-field="tag" maxlength="64" value="${escapeHtml(route.tag || "")}"></label><label class="wide">VLESS‑ссылка<textarea data-route-field="vless_uri" class="compact-textarea mono" spellcheck="false">${escapeHtml(route.vless_uri || "")}</textarea></label></div><div class="row-actions"><button data-remove-friendly-route="${index}" class="danger">Удалить маршрут</button></div></article>`).join("");
    $("#xray-friendly-routes").innerHTML = [...standard, routes || `<p class="muted">Дополнительных маршрутов пока нет. Для WARP достаточно создать профиль; для сервера вставьте VLESS‑ссылку выше.</p>`].join("");
  }

  function renderFriendlyRules() {
    const select = $("#xray-rule-outbound");
    const selected = select.value || ((state.xray.outbounds || []).some((item) => item.tag === "warp") ? "warp" : "direct");
    select.innerHTML = xrayTargets(selected);
    $("#xray-friendly-rules").innerHTML = (state.xray.friendly_rules || []).map((rule, index) => `<article class="friendly-rule" data-friendly-rule="${index}"><div class="section-head"><div><strong>${escapeHtml(rule.name || `Правило ${index + 1}`)}</strong><small>Проверяется раньше экспертных JSON‑правил.</small></div><label class="checkbox"><input data-rule-field="enabled" type="checkbox" ${rule.enabled === false ? "" : "checked"}> Включено</label></div><div class="form-grid compact-grid"><label>Название<input data-rule-field="name" maxlength="80" value="${escapeHtml(rule.name || "")}"></label><label>Направлять через<select data-rule-field="outbound">${xrayTargets(rule.outbound || "direct")}</select></label><label>Домены<textarea data-rule-field="domains" class="compact-textarea" spellcheck="false">${escapeHtml(Array.isArray(rule.domains) ? rule.domains.join("\n") : (rule.domains || ""))}</textarea></label><label>IP или CIDR<textarea data-rule-field="ip_cidrs" class="compact-textarea mono" spellcheck="false">${escapeHtml(Array.isArray(rule.ip_cidrs) ? rule.ip_cidrs.join("\n") : (rule.ip_cidrs || ""))}</textarea></label><label>GeoSite‑категории<textarea data-rule-field="geosite" class="compact-textarea mono" spellcheck="false">${escapeHtml(Array.isArray(rule.geosite) ? rule.geosite.join("\n") : (rule.geosite || ""))}</textarea></label><label>GeoIP‑категории<textarea data-rule-field="geoip" class="compact-textarea mono" spellcheck="false">${escapeHtml(Array.isArray(rule.geoip) ? rule.geoip.join("\n") : (rule.geoip || ""))}</textarea></label></div><div class="row-actions"><button data-move-friendly-rule="up" data-friendly-rule-index="${index}" class="secondary" ${index === 0 ? "disabled" : ""}>Выше</button><button data-move-friendly-rule="down" data-friendly-rule-index="${index}" class="secondary" ${index === state.xray.friendly_rules.length - 1 ? "disabled" : ""}>Ниже</button><button data-remove-friendly-rule="${index}" class="danger">Удалить правило</button></div></article>`).join("") || `<p class="muted">Правил пока нет. Например, выберите «Cloudflare WARP», укажите <code>youtube.com</code> и сохраните конфигурацию.</p>`;
  }

  function renderXrayGeofiles() {
    const knownSource = item => ["https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/", "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/"].some(base => item.url === base + item.filename && ["geoip.dat", "geosite.dat"].includes(item.filename));
    $("#xray-geofiles").innerHTML = state.xray.geofiles.map((item) => `<div class="backup-row"><span><strong>${escapeHtml(item.tag)}</strong><br><small>${escapeHtml(item.filename)} · ${item.sha256 ? `SHA-256 ${escapeHtml(item.sha256.slice(0,12))}…` : "Контрольная сумма не проверена"} · ${item.available ? formatBytes(item.size) : "ещё не загружен"} · ${item.updated_at ? formatDate(item.updated_at) : "ожидает обновления"}</small></span><div class="inline-actions"><label class="checkbox"><input data-xray-geo="enabled" data-xray-tag="${escapeHtml(item.tag)}" type="checkbox" ${item.enabled === false ? "" : "checked"}> Вкл.</label><label class="checkbox"><input data-xray-geo="auto_update" data-xray-tag="${escapeHtml(item.tag)}" type="checkbox" ${item.auto_update ? "checked" : ""}> Авто</label><button data-refresh-xray-geofile="${escapeHtml(item.tag)}" ${knownSource(item) ? "" : "disabled"}>Обновить</button></div></div>`).join("") || `<p class="muted">GeoFiles не настроены.</p>`;
  }

  function renderXrayMode() {
    const raw = $("#xray-mode").value === "raw";
    $("#xray-managed-editor").hidden = raw;
    $("#xray-raw-editor").hidden = !raw;
    ["#xray-gateway-enabled", "#xray-gateway-source-cidr", "#xray-gateway-inbound-port"].forEach((selector) => { $(selector).disabled = raw; });
  }

  function renderVlessProfiles(result) {
    state.vlessProfiles = result.profiles || [];
    $("#vless-profiles").innerHTML = state.vlessProfiles.map((profile, index) => `<div class="backup-row"><span><strong>${escapeHtml(profile.label)}</strong><br><small>VLESS + TLS · TCP ${profile.port}</small></span><div class="row-actions"><button data-copy-vless="${index}" class="secondary">Копировать ссылку</button><button data-delete-vless="${index}" class="danger" aria-label="Удалить профиль ${escapeHtml(profile.label)}">Удалить</button></div></div>`).join("") || `<p class="muted">Нет VLESS-профилей.</p>`;
  }

  async function loadVlessProfiles() {
    try { renderVlessProfiles(await api("xray/vless")); }
    catch (error) { $("#vless-profiles").textContent = error.message; }
  }

  async function saveVlessProfile(event) {
    event.preventDefault();
    if (event.submitter?.value === "cancel") { $("#vless-dialog").close(); return; }
    const button = $("#save-vless-profile"); setBusy(button, true);
    try {
      renderVlessProfiles(await api("xray/vless/create", { method: "POST", body: { label: $("#vless-label").value.trim(), port: Number($("#vless-port").value) } }));
      $("#vless-dialog").close();
      toast("VLESS-профиль создан");
      await loadXray();
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  let routeReview = null, routeOperationBusy = false;
  function routeOperation(value) {
    routeOperationBusy = value;
    for (const id of ["#preview-xray-rules","#preview-xray-rollback","#save-xray-geo"]) $(id).disabled = value;
    $("#apply-xray-rules").disabled = value || !routeReview;
  }
  function invalidateRouteReview() {
    routeReview = null;
    $("#apply-xray-rules").disabled = true;
    $("#xray-route-review").textContent = "Изменения правил пока не проверены.";
  }
  async function reviewXrayRules(rollback = false) {
    if (routeOperationBusy) return;
    invalidateRouteReview();
    const draft = JSON.stringify(collectFriendlyRules());
    const payload = rollback ? {rollback:true} : {friendly_rules:JSON.parse(draft)};
    routeOperation(true);
    try {
      const result = await api("xray/routes/preview", {method:"POST",body:payload});
      if (draft !== JSON.stringify(collectFriendlyRules())) return;
      if (typeof result.confirm !== "string" || typeof result.expected_state !== "string") throw new Error("Проверка недоступна");
      routeReview = {payload, draft, result};
      $("#xray-route-review").textContent = JSON.stringify({scope:result.scope, restart:result.requires_restart, before:result.before, after:result.after}, null, 2);
    } catch (error) { toast(error.message, true); }
    finally { routeOperation(false); }
  }
  async function applyXrayRules() {
    if (routeOperationBusy) return;
    const reviewed = routeReview;
    if (!reviewed || reviewed.draft !== JSON.stringify(collectFriendlyRules())) { invalidateRouteReview(); return; }
    if (!confirm("Применить проверенные правила к отдельному WDTT Xray? Возможен краткий перерыв. Предыдущий набор будет сохранён.")) return;
    invalidateRouteReview();
    routeOperation(true);
    try {
      await api("xray/save", {method:"POST",body:{...reviewed.payload,route_edit:true,confirm:reviewed.result.confirm,expected_state:reviewed.result.expected_state}});
      toast("Правила применены"); await loadXray();
    } catch (error) { toast(error.message,true); }
    finally { routeOperation(false); }
  }
  async function saveGeoCatalog() {
    if (routeOperationBusy) return;
    if (!confirm("Сохранить источник и график GeoFiles? Правила не меняются, автоматическое обновление может перезапустить отдельный WDTT Xray.")) return;
    invalidateRouteReview();
    routeOperation(true);
    try {
      const saved = await api("xray/geofiles/settings", {method:"POST",body:{source:$("#xray-geo-source").value,auto_update:$("#xray-geo-auto").checked,interval:$("#xray-geofile-interval").value}});
      toast(saved.recovery_ready === false ? "График сохранён, но требуется включить безопасное восстановление на выделенном сервере" : "График GeoFiles сохранён"); await loadXray();
    } catch(error) { toast(error.message,true); }
    finally { routeOperation(false); }
  }

  async function loadXray() {
    try {
      const result = await api("xray");
      invalidateRouteReview();
      state.xray = result.settings || { inbounds: [], outbounds: [], routing_rules: [], routes: [], friendly_rules: [], geofiles: [] };
      state.xray.inbounds ||= []; state.xray.outbounds ||= []; state.xray.routing_rules ||= []; state.xray.routes ||= []; state.xray.friendly_rules ||= []; state.xray.geofiles = result.geofiles || state.xray.geofiles || [];
      $("#xray-enabled").checked = Boolean(state.xray.enabled);
      $("#xray-mode").value = state.xray.mode || "managed";
      $("#xray-log-level").value = state.xray.log_level || "warning";
      $("#xray-access-log").checked = Boolean(state.xray.access_log);
      $("#xray-gateway-enabled").checked = Boolean(state.xray.gateway_enabled);
      $("#xray-gateway-source-cidr").value = state.xray.gateway_source_cidr || "10.66.0.0/16";
      $("#xray-gateway-inbound-port").value = state.xray.gateway_inbound_port || 12346;
      state.xrayGateway = result.gateway || null;
      $("#xray-raw-config").value = state.xray.raw_config || "";
      $("#xray-status").className = `badge ${result.active ? "ok" : (state.xray.enabled ? "bad" : "warn")}`;
      $("#xray-status").textContent = result.active ? "работает" : (state.xray.enabled ? "ошибка" : (result.installed ? "выключен" : "не установлен"));
      $("#xray-runtime-info").textContent = result.installed ? `${result.version || "Xray установлен"} · ${result.config_exists ? "конфигурация создана" : "конфигурация ещё не создана"}` : "Нажмите «Установить Xray», затем создайте конфигурацию.";
      $("#install-xray").textContent = result.installed ? (result.version || "Xray установлен") : "Установить Xray";
      $("#xray-log").textContent = (result.logs || []).join("\n") || "Нет записей.";
      const gateway = state.xrayGateway || {};
      $("#xray-gateway-info").textContent = !state.xray.gateway_enabled ? "Шлюз выключен: правила WARP не получают трафик WDTT." : (gateway.rules_active ? `Шлюз активен: трафик ${gateway.source_cidr || state.xray.gateway_source_cidr} попадает в Xray; правила и журнал работают.` : "Шлюз включён, но правила TPROXY ещё не активны. Нажмите «Сохранить и применить».");
      const geo = state.xray.geofiles.find(item=>item.tag === "geoip");
      $("#xray-geo-source").value = geo?.url?.includes("Loyalsoldier") ? "community" : "ru";
      $("#xray-geofile-interval").value = geo?.update_interval || "6h";
      $("#xray-geo-auto").checked = Boolean(geo?.auto_update);
      renderXrayMode(); renderCompactFriendlyRoutes(); renderCompactFriendlyRules(); renderXrayItems(); renderXrayGeofiles();
      await loadVlessProfiles();
    } catch (error) { toast(error.message, true); }
  }

  function collectXrayItems(kind) {
    return $$(`[data-xray-json="${kind}"]`).map((node, index) => {
      try { return JSON.parse(node.value); }
      catch (error) { throw new Error(`${kind} ${index + 1}: неверный JSON`); }
    });
  }

  async function saveXray() {
    if (!confirm("Сохранить полную конфигурацию выделенного WDTT Xray и применить? Это может изменить входящие, исходящие и шлюз.")) return;
    const button = $("#save-xray"); setBusy(button, true);
    try {
      const mode = $("#xray-mode").value;
      const payload = {
        enabled: $("#xray-enabled").checked, mode, log_level: $("#xray-log-level").value, access_log: $("#xray-access-log").checked, gateway_enabled: mode !== "raw" && $("#xray-gateway-enabled").checked, gateway_source_cidr: $("#xray-gateway-source-cidr").value.trim(), gateway_inbound_port: Number($("#xray-gateway-inbound-port").value), geofiles: state.xray.geofiles,
        routes: collectFriendlyRoutes(), friendly_rules: collectFriendlyRules(),
      };
      if (mode === "raw") payload.raw_config = $("#xray-raw-config").value;
      else {
        payload.inbounds = collectXrayItems("inbounds"); payload.outbounds = collectXrayItems("outbounds"); payload.routing_rules = collectXrayItems("routing_rules");
      }
      await api("xray/save", { method: "POST", body: payload });
      toast("Конфигурация Xray сохранена и применена"); await loadXray();
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function installXray() {
    const button = $("#install-xray"); setBusy(button, true);
    try { await api("xray/install", { method: "POST" }); toast("Установка Xray запущена в фоне"); setTimeout(loadXray, 12000); }
    catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function refreshXrayGeofile(tag) {
    try { await api("xray/geofiles/refresh", { method: "POST", body: { tag } }); toast(`GeoFile ${tag} обновлен`); await loadXray(); }
    catch (error) { toast(error.message, true); }
  }

  function renderWarp(result) {
    state.warp = result;
    const ready = Boolean(result.profile_exists), running = Boolean(result.active);
    $("#warp-status").className = `badge ${running ? "ok" : (ready ? "warn" : "bad")}`;
    $("#warp-status").textContent = running ? "работает" : (ready ? "профиль создан" : (result.installed ? "ожидает профиль" : "не установлен"));
    const connection = result.endpoint ? `${result.endpoint} · ${(result.addresses || []).join(", ")}` : "";
    $("#warp-info").textContent = result.error || (ready ? `${connection}. ${result.configured ? "Исходящий добавлен в Xray." : "Исходящий ещё не добавлен в Xray."}` : "Установите компонент, затем создайте Cloudflare WARP-профиль.");
    $("#install-warp").textContent = result.installed ? "WARP установлен" : "Установить WARP";
  }

  async function loadWarp() {
    try { renderWarp(await api("warp")); } catch (error) { toast(error.message, true); }
  }

  function renderCascade(result) {
    state.cascade = result;
    const settings = result.settings || {};
    $("#cascade-enabled").checked = Boolean(settings.enabled);
    $("#cascade-source-cidr").value = settings.source_cidr || "10.66.0.0/16";
    $("#cascade-inbound-port").value = settings.inbound_port || 12345;
    $("#cascade-geosite-category").value = settings.geosite_category || "ru-blocked";
    $("#cascade-geoip-category").value = settings.geoip_category || "ru-blocked";
    $("#cascade-domains").value = (settings.domains || []).join("\n");
    $("#cascade-ip-cidrs").value = (settings.ip_cidrs || []).join("\n");
    $("#cascade-eu-vless").value = settings.eu_vless_uri || "";
    if (!settings.enabled) $("#cascade-info").textContent = result.rules_active ? "Каскад отключён в настройках, но правила TPROXY ещё активны: требуется проверка." : "Каскад выключен; правила TPROXY не обнаружены.";
    else $("#cascade-info").textContent = `${result.rules_active ? "Правила TPROXY активны" : "Правила ещё не применены"} · EU: ${result.eu_summary || "не задан"} · Xray: ${result.xray_active ? "работает" : "не запущен"}.`;
  }

  async function loadCascadeRouting() {
    try { renderCascade(await api("cascade")); } catch (error) { toast(error.message, true); }
  }

  async function installWarp() {
    if (!confirm("Установить необязательный сторонний wgcf на выделенный сервер WDTT? Это не официальный клиент Cloudflare.")) return;
    const button = $("#install-warp"); setBusy(button, true);
    try { await api("warp/install", { method: "POST" }); toast("Установка Cloudflare WARP запущена"); setTimeout(loadWarp, 10000); }
    catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function createWarpProfile(recreate = false) {
    if (!recreate && !confirm("Создать аккаунт/профиль через неофициальный wgcf с принятием условий Cloudflare? Регион выхода не гарантируется.")) return;
    if (recreate && !confirm("Пересоздать WARP-аккаунт и профиль? Старый профиль перестанет работать.")) return;
    const button = recreate ? $("#recreate-warp") : $("#create-warp"); setBusy(button, true);
    try { await api(recreate ? "warp/recreate" : "warp/create", { method: "POST", body: recreate ? { recreate: true } : {} }); toast(recreate ? "WARP-профиль пересоздан" : "WARP-профиль создан"); await Promise.all([loadWarp(), loadXray()]); }
    catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function restartWarp() {
    const button = $("#restart-warp"); setBusy(button, true);
    try { await api("warp/restart", { method: "POST" }); toast("WARP в Xray перезапущен"); await Promise.all([loadWarp(), loadXray()]); }
    catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function pingWarp() {
    const button = $("#ping-warp"); setBusy(button, true);
    try {
      const result = await api("warp/ping", { method: "POST" });
      if (!result.ok) throw new Error(result.error || "WARP не подтвердил соединение");
      const location = result.colo ? `, Cloudflare ${result.colo}` : "";
      const ip = result.ip ? `, IP ${result.ip}` : "";
      $("#warp-info").textContent = `WARP доступен: ${result.latency_ms} мс${location}${ip}.`;
      toast(`WARP отвечает за ${result.latency_ms} мс`);
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function saveCascade() {
    const button = $("#save-cascade"); setBusy(button, true);
    try {
      await api("cascade/save", { method: "POST", body: {
        enabled: $("#cascade-enabled").checked,
        source_cidr: $("#cascade-source-cidr").value.trim(),
        inbound_port: Number($("#cascade-inbound-port").value),
        geosite_category: $("#cascade-geosite-category").value.trim(),
        geoip_category: $("#cascade-geoip-category").value.trim(),
        domains: $("#cascade-domains").value,
        ip_cidrs: $("#cascade-ip-cidrs").value,
        eu_vless_uri: $("#cascade-eu-vless").value.trim(),
      }});
      toast("Каскад RU → EU сохранён"); await Promise.all([loadCascadeRouting(), loadXray()]);
    } catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  async function restartCascade() {
    const button = $("#restart-cascade"); setBusy(button, true);
    try { await api("cascade/restart", { method: "POST" }); toast("Xray-каскад перезапущен"); await Promise.all([loadCascadeRouting(), loadXray()]); }
    catch (error) { toast(error.message, true); }
    finally { setBusy(button, false); }
  }

  function bindEvents() {
    $$(".nav-item").forEach((button) => button.addEventListener("click", () => {
      const hash = "#"+legacyViewPaths[button.dataset.tab];
      if (location.hash === hash) routeLegacy(); else location.hash = hash;
    }));
    window.addEventListener("hashchange",() => routeLegacy());
    $("#sidebar-toggle").addEventListener("click", () => {
      document.body.classList.toggle("sidebar-collapsed");
      try { localStorage.setItem("wdtt-sidebar-collapsed", document.body.classList.contains("sidebar-collapsed") ? "1" : "0"); }
      catch (_) { /* Browser storage can be disabled. */ }
      renderSidebarState();
    });
    $("#theme-toggle").addEventListener("click", () => {
      document.body.classList.toggle("light-theme");
      try { localStorage.setItem("wdtt-theme", document.body.classList.contains("light-theme") ? "light" : "dark"); }
      catch (_) { /* Browser storage can be disabled. */ }
      renderTheme();
    });
    $("#manage-vk-hashes").addEventListener("click", async () => {
      try { await loadVkHashes(); $("#vk-hashes-dialog").showModal(); }
      catch (error) { toast(error.message, true); }
    });
    $("#new-user").addEventListener("click", () => openUserDialog());
    $("#auto-user").addEventListener("click", openAutoUserDialog);
    $("#bulk-users").addEventListener("click", openBulkUserDialog);
    $("#user-form").addEventListener("submit", saveUser);
    $("#auto-user-form").addEventListener("submit", saveAutoUser);
    $("#bulk-user-form").addEventListener("submit", saveBulkUsers);
    $("#quota-form").addEventListener("submit", saveQuota);
    $$('[data-expiry-preset]').forEach((button) => button.addEventListener("click", () => {
      const [prefix, rawMonths] = button.dataset.expiryPreset.split(":");
      setExpiryPreset(prefix, Number(rawMonths));
    }));
    ["edit", "bulk", "quota"].forEach((prefix) => $(`#${prefix}-expires`).addEventListener("change", () => clearExpiryPreset(prefix)));
    $("#edit-traffic-unlimited").addEventListener("change", (event) => { $("#edit-traffic").disabled = event.target.checked; });
    $("#bulk-traffic-unlimited").addEventListener("change", (event) => { $("#bulk-traffic").disabled = event.target.checked; });
    $("#edit-unlimited").addEventListener("change", (event) => { $("#edit-expires").disabled = event.target.checked || Boolean(state.editing); });
    $("#bulk-unlimited").addEventListener("change", (event) => { $("#bulk-expires").disabled = event.target.checked; });
    $("#vk-hashes-form").addEventListener("submit", saveVkHashes);
    $("#export-vk-hashes").addEventListener("click", exportVkHashes);
    $("#import-vk-hashes").addEventListener("click", () => $("#vk-hashes-upload").click());
    $("#vk-hashes-upload").addEventListener("change", (event) => importVkHashes(event.target.files[0]));
    $("#edit-saved-hash").addEventListener("change", () => appendSavedHash("#edit-saved-hash", "#edit-hashes"));
    $("#bulk-saved-hash").addEventListener("change", () => appendSavedHash("#bulk-saved-hash", "#bulk-hashes"));
    $("#vk-hashes-list").addEventListener("click", (event) => {
      const button = event.target.closest("[data-delete-vk-hash]");
      if (button) deleteVkHash(button.dataset.deleteVkHash);
    });
    $("#copy-bulk-links").addEventListener("click", copyBulkLinks);
    $("#user-search").addEventListener("input", renderUsers);
    $("#user-auto-refresh-interval").addEventListener("change", () => setUserAutoRefresh());
    $$("[data-user-sort]").forEach((button) => button.addEventListener("click", () => {
      const key = button.dataset.userSort;
      if (state.userSort.key === key) state.userSort.direction = state.userSort.direction === "asc" ? "desc" : "asc";
      else state.userSort = { key, direction: "asc" };
      renderUsers();
    }));
    $("#bulk-user-action").addEventListener("change", renderSelectedUsersControls);
    $("#apply-bulk-user-action").addEventListener("click", applyBulkUserAction);
    $("#select-all-users").addEventListener("change", (event) => {
      const query = $("#user-search").value.toLowerCase();
      state.users.filter((user) => user.role !== "admin" && JSON.stringify(user).toLowerCase().includes(query)).forEach((user) => {
        if (event.target.checked) state.selectedUsers.add(user.password);
        else state.selectedUsers.delete(user.password);
      });
      renderUsers();
    });
    $("#users-body").addEventListener("change", (event) => {
      const input = event.target.closest("[data-select-user]");
      if (!input) return;
      if (input.checked) state.selectedUsers.add(input.dataset.selectUser);
      else state.selectedUsers.delete(input.dataset.selectUser);
      renderSelectedUsersControls();
    });
    $("#users-body").addEventListener("click", async (event) => {
      const button = event.target.closest("button"); if (!button) return;
      if (button.dataset.actionsToggle) {
        const user = state.users.find((item) => item.password === button.dataset.actionsToggle);
        openUserActions(button, user);
        return;
      }
      closeUserActions();
      await handleUserActionButton(button);
    });
    document.addEventListener("click", async (event) => {
      const action = event.target.closest("#user-actions-popover button");
      if (action) {
        closeUserActions();
        await handleUserActionButton(action);
        return;
      }
      if (!event.target.closest("[data-actions-toggle]") && !event.target.closest("#user-actions-popover")) {
        closeUserActions();
      }
    });
    window.addEventListener("resize", closeUserActions);
    window.addEventListener("scroll", closeUserActions, true);
    $("#load-logs").addEventListener("click", loadLogs);
    $("#download-logs").addEventListener("click", downloadLogs);
    $("#cleanup-preview").addEventListener("click", (event) => cleanupSystem(false, event.currentTarget));
    $("#cleanup-apply").addEventListener("click", (event) => cleanupSystem(true, event.currentTarget));
    $("#save-cleanup-settings").addEventListener("click", saveCleanupSettings);
    $("#create-vless-profile").addEventListener("click", () => {
      $("#vless-label").value = "";
      $("#vless-port").value = state.vlessProfiles?.[0]?.port || 8444;
      $("#vless-dialog").showModal();
      $("#vless-label").focus();
    });
    $("#vless-form").addEventListener("submit", saveVlessProfile);
    $("#vless-profiles").addEventListener("click", async (event) => {
      const copy = event.target.closest("[data-copy-vless]");
      const remove = event.target.closest("[data-delete-vless]");
      const profile = state.vlessProfiles?.[Number(copy?.dataset.copyVless ?? remove?.dataset.deleteVless)];
      if (!profile) return;
      if (copy) {
        try { await navigator.clipboard.writeText(profile.uri); toast("VLESS-ссылка скопирована"); }
        catch (_) { $("#bulk-result-links").value = profile.uri; $("#bulk-result-dialog").showModal(); }
        return;
      }
      if (remove && confirm(`Удалить VLESS-профиль «${profile.label}»?`)) {
        setBusy(remove, true);
        try { renderVlessProfiles(await api("xray/vless/delete", { method: "POST", body: { id: profile.id } })); await loadXray(); toast("VLESS-профиль удалён"); }
        catch (error) { toast(error.message, true); }
        finally { setBusy(remove, false); }
      }
    });
    $("#log-source").addEventListener("change", loadLogs);
    $("#log-limit").addEventListener("change", loadLogs);
    $("#log-filter").addEventListener("change", renderLogs);
    $$('[data-service]').forEach((button) => button.addEventListener("click", () => serviceAction(button.dataset.service, button)));
    $("#load-backups").addEventListener("click", loadBackups);
    $("#create-full-backup").addEventListener("click", () => createBackup("full"));
    $("#create-users-backup").addEventListener("click", () => createBackup("users"));
    $("#save-backup-schedule").addEventListener("click", saveBackupSchedule);
    $("#save-telegram").addEventListener("click", saveTelegramSettings);
    $("#test-telegram").addEventListener("click", testTelegramSettings);
    $("#update-panel").addEventListener("click", updatePanel);
    $("#renew-certificate").addEventListener("click", renewCertificate);
    $("#download-certificate").addEventListener("click", downloadCertificate);
    $("#upload-backup").addEventListener("click", () => $("#backup-upload").click());
    $("#backup-upload").addEventListener("change", (event) => uploadBackup(event.target.files[0]));
    $("#backups-list").addEventListener("click", (event) => {
      const restore = event.target.closest("[data-restore]"); if (restore) restoreBackup(restore.dataset.restore, restore.dataset.backupType);
      const download = event.target.closest("[data-download-backup]"); if (download) downloadBackup(download.dataset.downloadBackup);
      const deleted = event.target.closest("[data-delete-backup]"); if (deleted) deleteBackup(deleted.dataset.deleteBackup);
    });
    $("#save-xray").addEventListener("click", saveXray);
    $("#preview-xray-rules").addEventListener("click", () => reviewXrayRules());
    $("#preview-xray-rollback").addEventListener("click", () => reviewXrayRules(true));
    $("#apply-xray-rules").addEventListener("click", applyXrayRules);
    $("#save-xray-geo").addEventListener("click", saveGeoCatalog);
    $("#managed-plan-preview").addEventListener("click", previewManagedPlan);
    $("#managed-plan-json").addEventListener("input", () => { $("#managed-plan-result").value = ""; $("#managed-plan-status").textContent = ""; });
    $("#install-xray").addEventListener("click", installXray);
    $("#install-warp").addEventListener("click", installWarp);
    $("#create-warp").addEventListener("click", () => createWarpProfile());
    $("#ping-warp").addEventListener("click", pingWarp);
    $("#restart-warp").addEventListener("click", restartWarp);
    $("#recreate-warp").addEventListener("click", () => createWarpProfile(true));
    $("#save-cascade").addEventListener("click", saveCascade);
    $("#restart-cascade").addEventListener("click", restartCascade);
    $("#xray-mode").addEventListener("change", renderXrayMode);
    $("#add-xray-vless-route").addEventListener("click", () => {
      openXrayRouteDialog(); return;
      state.xray.routes = collectFriendlyRoutes();
      const name = $("#xray-route-name").value.trim();
      const tag = $("#xray-route-tag").value.trim();
      const vlessUri = $("#xray-route-vless").value.trim();
      if (!tag || !vlessUri) { toast("Укажите tag и полную VLESS‑ссылку", true); return; }
      if (state.xray.routes.some((item) => item.tag === tag) || ["direct", "block", "warp", "eu-vless"].includes(tag)) { toast("Такой tag уже занят или зарезервирован", true); return; }
      state.xray.routes.push({ name: name || tag, tag, type: "vless", vless_uri: vlessUri, enabled: true });
      $("#xray-route-name").value = ""; $("#xray-route-tag").value = ""; $("#xray-route-vless").value = "";
      renderFriendlyRoutes(); renderFriendlyRules();
      toast("Маршрут добавлен. Нажмите «Сохранить и применить».");
    });
    $("#add-xray-friendly-rule").addEventListener("click", () => {
      openXrayRuleDialog(); return;
      state.xray.routes = collectFriendlyRoutes(); state.xray.friendly_rules = collectFriendlyRules();
      const rule = {
        name: $("#xray-rule-name").value.trim(), enabled: true, outbound: $("#xray-rule-outbound").value,
        domains: $("#xray-rule-domains").value.trim(), ip_cidrs: $("#xray-rule-ip-cidrs").value.trim(),
        geosite: $("#xray-rule-geosite").value.trim(), geoip: $("#xray-rule-geoip").value.trim(),
      };
      if (!rule.domains && !rule.ip_cidrs && !rule.geosite && !rule.geoip) { toast("Добавьте домен, IP/CIDR или Geo‑категорию", true); return; }
      rule.name ||= `Правило ${state.xray.friendly_rules.length + 1}`;
      state.xray.friendly_rules.push(rule);
      ["#xray-rule-name", "#xray-rule-domains", "#xray-rule-ip-cidrs", "#xray-rule-geosite", "#xray-rule-geoip"].forEach((selector) => { $(selector).value = ""; });
      renderFriendlyRules(); toast("Правило добавлено. Нажмите «Сохранить и применить».");
    });
    $("#xray-friendly-routes").addEventListener("change", () => {
      return;
      state.xray.routes = collectFriendlyRoutes(); renderFriendlyRules();
    });
    $("#xray-friendly-routes").addEventListener("click", (event) => {
      return;
      const button = event.target.closest("[data-remove-friendly-route]"); if (!button) return;
      const index = Number(button.dataset.removeFriendlyRoute); const route = state.xray.routes[index];
      if (!route || !confirm(`Удалить маршрут «${route.name || route.tag}»?`)) return;
      state.xray.routes = collectFriendlyRoutes(); state.xray.friendly_rules = collectFriendlyRules();
      const tag = state.xray.routes[index].tag; state.xray.routes.splice(index, 1);
      let reassigned = 0;
      state.xray.friendly_rules.forEach((rule) => { if (rule.outbound === tag) { rule.outbound = "direct"; reassigned += 1; } });
      renderFriendlyRoutes(); renderFriendlyRules();
      toast(reassigned ? "Маршрут удалён; связанные правила переключены на direct." : "Маршрут удалён. Нажмите «Сохранить и применить».");
    });
    $("#xray-friendly-rules").addEventListener("click", (event) => {
      return;
      const remove = event.target.closest("[data-remove-friendly-rule]");
      const move = event.target.closest("[data-move-friendly-rule]");
      if (!remove && !move) return;
      state.xray.friendly_rules = collectFriendlyRules();
      if (remove) state.xray.friendly_rules.splice(Number(remove.dataset.removeFriendlyRule), 1);
      if (move) {
        const index = Number(move.dataset.friendlyRuleIndex); const next = move.dataset.moveFriendlyRule === "up" ? index - 1 : index + 1;
        if (next >= 0 && next < state.xray.friendly_rules.length) [state.xray.friendly_rules[index], state.xray.friendly_rules[next]] = [state.xray.friendly_rules[next], state.xray.friendly_rules[index]];
      }
      renderFriendlyRules();
    });
    $("#xray-route-form").addEventListener("submit", saveXrayRouteDialog);
    $("#xray-rule-form").addEventListener("submit", saveXrayRuleDialog);
    $("#apply-xray-rule-preset").addEventListener("click", () => {
      const preset = ROUTE_PRESETS[$("#xray-rule-preset").value];
      if (!preset) { toast("Выберите готовую настройку", true); return; }
      $("#xray-rule-name").value = preset.name;
      $("#xray-rule-domains").value = preset.domains.join("\n");
      $("#xray-rule-ip-cidrs").value = (preset.ip_cidrs || []).join("\n"); $("#xray-rule-geosite").value = (preset.geosite || []).join("\n"); $("#xray-rule-geoip").value = (preset.geoip || []).join("\n");
      const outbound = $("#xray-rule-outbound");
      if ((state.xray.outbounds || []).some((item) => item.tag === "warp")) outbound.value = "warp";
      else if (outbound.value === "direct" && outbound.querySelector('option[value="eu-vless"]')) outbound.value = "eu-vless";
      toast("Поля правила заполнены. При необходимости отредактируйте их перед сохранением.");
    });
    $("#xray-friendly-routes").addEventListener("click", (event) => {
      const edit = event.target.closest("[data-edit-friendly-route]");
      const remove = event.target.closest("[data-remove-friendly-route]");
      if (edit) { openXrayRouteDialog(Number(edit.dataset.editFriendlyRoute)); return; }
      if (!remove) return;
      const index = Number(remove.dataset.removeFriendlyRoute); const route = state.xray.routes[index];
      if (!route || !confirm(`Удалить маршрут «${route.name || route.tag}»?`)) return;
      state.xray.routes.splice(index, 1);
      let reassigned = 0;
      state.xray.friendly_rules.forEach((rule) => { if (rule.outbound === route.tag) { rule.outbound = "direct"; reassigned += 1; } });
      renderCompactFriendlyRoutes(); renderCompactFriendlyRules();
      toast(reassigned ? "Маршрут удалён; связанные правила переключены на direct." : "Маршрут удалён. Нажмите «Сохранить и применить».");
    });
    $("#xray-friendly-rules").addEventListener("click", (event) => {
      const edit = event.target.closest("[data-edit-friendly-rule]");
      const remove = event.target.closest("[data-remove-friendly-rule]");
      const move = event.target.closest("[data-move-friendly-rule]");
      if (edit) { openXrayRuleDialog(Number(edit.dataset.editFriendlyRule)); return; }
      if (remove) state.xray.friendly_rules.splice(Number(remove.dataset.removeFriendlyRule), 1);
      if (move) {
        const index = Number(move.dataset.friendlyRuleIndex); const next = move.dataset.moveFriendlyRule === "up" ? index - 1 : index + 1;
        if (next >= 0 && next < state.xray.friendly_rules.length) [state.xray.friendly_rules[index], state.xray.friendly_rules[next]] = [state.xray.friendly_rules[next], state.xray.friendly_rules[index]];
      }
      if (remove || move) renderCompactFriendlyRules();
    });
    $("#add-xray-inbound").addEventListener("click", () => { state.xray.inbounds.push(xrayInboundTemplate($("#xray-inbound-template").value)); renderXrayItems(); });
    $("#add-xray-outbound").addEventListener("click", () => { state.xray.outbounds.push(xrayOutboundTemplate($("#xray-outbound-template").value)); renderXrayItems(); });
    $("#add-xray-rule").addEventListener("click", () => { state.xray.routing_rules.push({ type: "field", outboundTag: "direct", domain: ["geosite:ru"] }); renderXrayItems(); });
    $$(".xray-json-list").forEach((list) => list.addEventListener("click", (event) => {
      const remove = event.target.closest("[data-xray-remove]"); if (!remove) return;
      state.xray[remove.dataset.xrayRemove].splice(Number(remove.dataset.xrayIndex), 1); renderXrayItems();
    }));
    $("#refresh-all-xray-geofiles").addEventListener("click", async () => {
      try { const result = await api("xray/geofiles/refresh-all", { method: "POST" }); if (result.errors?.length) throw new Error(result.errors.map(x=>x.error).join("; ")); toast(`Обновлено GeoFiles: ${(result.refreshed || []).length}`); await loadXray(); }
      catch (error) { toast(error.message, true); }
    });
    $("#xray-geofiles").addEventListener("click", (event) => { const button = event.target.closest("[data-refresh-xray-geofile]"); if (button) refreshXrayGeofile(button.dataset.refreshXrayGeofile); });
    $("#xray-geofiles").addEventListener("change", (event) => {
      const input = event.target; const tag = input.dataset.xrayTag; const key = input.dataset.xrayGeo; if (!tag || !key) return;
      const item = state.xray.geofiles.find((entry) => entry.tag === tag); if (item) item[key] = input.checked;
    });
    $$("dialog button[value='cancel']").forEach((button) => button.addEventListener("click", () => button.closest("dialog").close()));
    $("#logout-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      await fetch(`${BASE}logout`, { method: "POST", headers: { "X-CSRF-Token": CSRF } });
      location.reload();
    });
    window.addEventListener("resize", () => { if (state.overview) loadHistory().catch(() => {}); });
  }

  // Probe only the panel. Never start the privileged workflows on an ambiguous response.
  async function attachedRequest(route, body, receiptClock = null, timeout = 15000) {
    const init = {cache:"no-store", redirect:"error", headers:{Accept:"application/json"}};
    if (AbortSignal.timeout) init.signal = AbortSignal.timeout(timeout);
    if (body) {
      init.method = "POST";
      init.headers["Content-Type"] = "application/json";
      init.headers["X-CSRF-Token"] = CSRF;
      init.body = JSON.stringify(body);
    }
    const expectedUrl = new URL(`${BASE}api/attached/${route}`,location.href);
    const loopback = ["127.0.0.1", "[::1]", "localhost"].includes(expectedUrl.hostname);
    const sameOrigin = expectedUrl.origin === location.origin && !expectedUrl.username && !expectedUrl.password && !expectedUrl.hash;
    const secureReceiptOrigin = sameOrigin && window.isSecureContext === true &&
      (expectedUrl.protocol === "https:" || (expectedUrl.protocol === "http:" && loopback));
    // Every authenticated attached request, including reads and exports, uses
    // this guard; no profile token, cookie, CSRF or plan crosses remote HTTP.
    if (!secureReceiptOrigin) throw new Error("Untrusted attached origin");
    const response = await fetch(expectedUrl.href, init);
    let trustedResponse = false;
    try {
      const actualUrl = new URL(response.url);
      trustedResponse = !response.redirected && response.type === "basic" && actualUrl.href === expectedUrl.href;
    } catch (_) { /* no authoritative URL */ }
    if (!trustedResponse) throw new Error("Untrusted attached response");
    const data = await response.json();
    if (receiptClock !== null) {
      // Same-origin HTTPS panel/WSGI Date, not a local browser wall clock.
      // An absent/malformed Date is deliberately not substituted with Date.now.
      const date = response.headers.get("Date");
      // A server Date is evidence only from the same exact, nonredirected
      // authenticated origin. HTTP is allowed solely for secure-context local
      // test/development loopback, not arbitrary remote plain HTTP.
      const parsed = typeof date === "string" && /^[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(date) ? Date.parse(date) : NaN;
      receiptClock.serverDate = parsed;
      receiptClock.endMono = performance.now();
    }
    if (route === "capabilities" && response.status === 404 && data.error === "API endpoint не найден" &&
        Object.keys(data).length === 1) return null;
    if (!response.ok || data.ok !== true || !data.result || typeof data.result !== "object") {
      const error = new Error("Запрос отклонён");
      error.status = response.status;
      error.code = data?.code;
      throw error;
    }
    return data.result;
  }

  function managedControllerUI() {
    const reasonText = {
      controller_not_configured:"Контроллер не подключён.",
      controller_config_invalid:"Настройки контроллера не прошли проверку владельца.",
      controller_platform_unsupported:"Локальный проверенный контроллер не поддерживается в этой среде.",
      controller_unavailable:"Связь с контроллером не подтверждена.",
      handoff_unverified:"Передача пользовательского трафика не подтверждена. Только просмотр и проверка.",
      health_gate_failed:"Локальная проверка контроллера не прошла.",
      rollback_failed:"Контроллер сообщил об ошибке восстановления. Нужна проверка владельцем.",
      busy:"Контроллер занят. Обновите состояние позже.",
      stale_state:"Ревизия изменилась. Обновите состояние и проверьте план заново.",
      candidate_mismatch:"Проверенный план не совпал. Обновите и повторите проверку.",
      invalid_request:"Поля запроса или план не соответствуют контракту.",
      invalid_plan:"План отклонён контроллером.",
      invalid_policy:"Политика контроллера недоступна.",
      approval_required:"Нужно явное подтверждение.",
      no_previous:"Предыдущий план не сохранён.",
      outcome_unknown:"Результат операции неизвестен. Обновите состояние, не повторяйте автоматически.",
      ready:"Контроллер доступен. Локальная проверка не заменяет проверку трафика."
    };
    const msg = code => reasonText[code] || reasonText.controller_unavailable;
    const hex = v => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
    const rev = v => Number.isSafeInteger(v) && v >= 1;
    const plain = o => !!o && typeof o === "object" && !Array.isArray(o);
    const shapePlan = p => plain(p) && typeof p.default === "string" && Array.isArray(p.rules);
    const currentOk = o => plain(o) && rev(o.revision) && hex(o.state_hash) && shapePlan(o.plan) && Array.isArray(o.connectors) &&
      o.connectors.every(c=>plain(c)&&typeof c.name==="string"&&typeof c.kind==="string");
    const capOk = o => plain(o) && ["provided","apply","preview","rollback","handoff_verified"].every(k=>typeof o[k]==="boolean") &&
      o.scope==="qwdtt-owned-tcp" && o.health_scope==="local_listener";
    const samePlan = (a,b) => JSON.stringify(a)===JSON.stringify(b);
    const stamp = () => ({mono:performance.now(),wall:Date.now()});
    const age = s => s ? Math.max(performance.now()-s.mono,Date.now()-s.wall) : Infinity;
    const ttl = 120000;
    const draft = $("#q-managed-draft");
    let hint = null, active = false, busy = false, generation = 0, viewGeneration = 0, cap = null, current = null, reviewed = null,
      received = null, expiryTimer = null, note = msg("controller_not_configured"), uncertain = false;

    const available = () => hint?.configured === true;
    const fresh = () => !!received && Number.isFinite(age(received)) && age(received)>=0 && age(received)<ttl;
    const previewAllowed = () => active && available() && cap?.provided === true && cap?.preview === true && currentOk(current) && fresh() && !busy && !uncertain;
    const applyAllowed = () => previewAllowed() && cap.handoff_verified === true && cap.apply === true && reviewed?.data?.changes === true &&
      (reviewed.operation !== "rollback" || cap.rollback === true) && reviewed.raw === draft.value;
    function clearReview() {
      reviewed = null;
      $("#q-managed-review").hidden = true;
      $("#q-managed-diff").textContent = "";
      $("#q-managed-review-id").textContent = "";
    }
    function render() {
      $("#q-managed-badge").textContent = busy ? "Проверка…" : !available() ? "Не подключён" :
        !cap?.provided ? "Нет данных" : cap.handoff_verified && cap.apply ? "Управление" : "Только просмотр";
      $("#q-managed-message").textContent = note;
      $("#q-managed-refresh").hidden = !available();
      $("#q-managed-refresh").disabled = busy;
      $("#q-managed-workspace").hidden = !available() || !current;
      // Do not display two editors for the same network page. The stock pure planner
      // remains reachable from overview and is the fallback when the controller is unavailable.
      $("#q-routing-plan-slot").hidden = !!(available() && cap?.provided && cap?.preview && current);
      $("#q-managed-preview").disabled = !previewAllowed();
      $("#q-managed-rollback-preview").disabled = !previewAllowed();
      draft.disabled = busy || !available() || !current;
      const applyBtn = $("#q-managed-apply");
      applyBtn.hidden = !applyAllowed();
      applyBtn.disabled = !applyAllowed();
      applyBtn.textContent = reviewed?.operation === "rollback" ? "Восстановить проверенный план" : "Применить проверенный план";
      $("#q-managed-cancel").disabled = busy;
    }
    function expire() {
      clearTimeout(expiryTimer);
      if (!received) return;
      const left = ttl-age(received);
      if (left>0 && Number.isFinite(left)) expiryTimer=setTimeout(expire,Math.ceil(left));
      else { received=null; clearReview(); note=msg("stale_state"); render(); }
    }
    function showCurrent(value) {
      current = value;
      $("#q-managed-revision").textContent = String(value.revision);
      $("#q-managed-connectors").textContent = value.connectors.map(c=>c.name+" ("+c.kind+")").join(" · ") || "Нет данных";
      draft.value = JSON.stringify(value.plan,null,2);
    }
    async function refresh(manual = false) {
      if (!active || !available() || busy || (!manual && (current || uncertain))) return;
      const started = stamp(), token = generation;
      busy=true; cap=null; current=null; received=null; clearReview(); clearTimeout(expiryTimer);
      note="Проверяем локальный контроллер…"; render();
      try {
        const c = await attachedRequest("managed/capabilities",undefined,null,12000);
        if(token!==generation) return;
        if(!capOk(c)) throw Error();
        cap=c;
        note=msg(c.reason_code);
        if(c.provided && c.preview) {
          const value=await attachedRequest("managed/current",undefined,null,12000);
          if(token!==generation) return;
          if(!currentOk(value) || age(started)>=ttl) throw Error();
          showCurrent(value); received=started; uncertain=false; expire();
        }
      } catch(error) {
        if(token===generation) {cap=null;current=null;received=null;note=msg(error.code);}
      } finally {busy=false;render();}
    }
    async function preview(rollback = false) {
      if(!previewAllowed()) {if(!fresh()) expire(); return;}
      let requested, raw=draft.value;
      if(!rollback) {
        try{requested=JSON.parse(raw);if(!shapePlan(requested))throw Error();}
        catch(_){note=msg("invalid_plan");render();return;}
      }
      const token=generation, pageToken=viewGeneration, base=current;
      clearReview(); busy=true; render();
      try {
        const data=await attachedRequest(rollback?"managed/rollback-preview":"managed/preview",rollback?undefined:{plan:requested},null,12000);
        if(token!==generation || pageToken!==viewGeneration || !active || raw!==draft.value) return;
        if(!fresh() || !plain(data) || data.revision!==base.revision || data.state_hash!==base.state_hash ||
          !hex(data.candidate_hash) || !shapePlan(data.plan) || !plain(data.diff) || !shapePlan(data.diff.before) ||
          !samePlan(data.diff.before,base.plan) || !samePlan(data.diff.after,data.plan) || typeof data.changes!=="boolean" ||
          data.changes !== !samePlan(data.diff.before,data.diff.after)) {
          received=null;note=msg("stale_state");return;
        }
        reviewed={operation:rollback?"rollback":"apply",data,raw};
        $("#q-managed-review-title").textContent=rollback?"Предыдущий план и сравнение":"Проверенный план и сравнение";
        $("#q-managed-review-id").textContent="Ревизия "+data.revision+" · кандидат "+data.candidate_hash;
        $("#q-managed-diff").textContent=JSON.stringify(data.diff,null,2);
        $("#q-managed-review").hidden=false;
        note=!data.changes?"План совпадает с текущим. Изменять нечего.":cap.handoff_verified&&cap.apply?
          "План проверен. Применение требует явного согласия.":msg("handoff_unverified");
      } catch(error) {
        if(token===generation){note=msg(error.code);if(["stale_state","candidate_mismatch","controller_unavailable"].includes(error.code))received=null;}
      } finally{busy=false;render();}
    }
    async function apply() {
      if(!applyAllowed()) return;
      const selected=reviewed, token=generation, data=selected.data;
      if(!confirm((selected.operation==="rollback"?"Восстановить предыдущий план?":"Применить изменения?")+
        "\nРевизия "+data.revision+" · кандидат "+data.candidate_hash+"\nТолько выделенный контроллер.")) return;
      if(!applyAllowed() || reviewed!==selected) return;
      clearReview(); received=null; clearTimeout(expiryTimer); busy=true; uncertain=true;
      note="Операция отправляется. Не повторяйте её автоматически.";render();
      try {
        const result=await attachedRequest("managed/"+selected.operation,{plan:data.plan,revision:data.revision,
          state_hash:data.state_hash,candidate_hash:data.candidate_hash,approve:true},null,90000);
        if(token!==generation) return;
        if(!currentOk(result) || !samePlan(result.plan,data.plan) || result.revision!==data.revision+1 ||
          result.state_hash===data.state_hash) throw new Error();
        showCurrent(result);uncertain=false;
        note="Контроллер подтвердил ревизию "+result.revision+". Для следующей операции обновите состояние.";
      }catch(error){if(token===generation)note=(error.code?msg(error.code):msg("outcome_unknown"))+" Требуется ручное обновление.";}
      finally{busy=false;render();}
    }
    function setHint(value) {
      const next = plain(value) && typeof value.configured==="boolean" ? value : null;
      if(hint?.configured===next?.configured && hint?.reason_code===next?.reason_code) return;
      hint=next;generation++;cap=null;current=null;received=null;clearTimeout(expiryTimer);clearReview();
      note=available()?"Контроллер настроен. Проверяем доступ.":msg(next?.reason_code||"controller_not_configured");
      render();
      if(active && available() && !busy && !uncertain) refresh();
    }
    function view(open) {
      if(active!==open) viewGeneration++;
      active=open;
      if(!open) {clearReview();render();return;}
      if(available() && !current && !busy && !uncertain) refresh();
      else render();
    }
    $("#q-managed-refresh").onclick=()=>refresh(true);
    $("#q-managed-preview").onclick=()=>preview(false);
    $("#q-managed-rollback-preview").onclick=()=>preview(true);
    $("#q-managed-apply").onclick=apply;
    $("#q-managed-cancel").onclick=()=>{clearReview();note=msg(cap?.reason_code||"controller_unavailable");render();};
    draft.oninput=()=>{clearReview();render();};
    render();
    return {setHint,view};
  }

  function attachedPanel(config) {
    const icons = {
      grid:"M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
      people:"M15 21v-2a5 5 0 0 0-5-5H7a5 5 0 0 0-5 5v2M12.5 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M16 3a4 4 0 0 1 0 8m1 3a6 6 0 0 1 5 6",
      devices:"M11 17H3V4h17v4M8 17l-1 3m-2 0h6M15 10h7v11h-7z",
      server:"M3 3h18v7H3zM3 14h18v7H3zM7 6.5h1M7 17.5h1",
      exit:"M9 4H3v16h6M9 12h12m-5-5 5 5-5 5",
      plus:"M12 4v16M4 12h16", close:"M5 5l14 14M19 5 5 19",
      refresh:"M21 4v6h-6M3 20v-6h6M21 10A9 9 0 0 0 4 7m-1 7a9 9 0 0 0 17 3",
      moon:"M21 14A9 9 0 0 1 10 3a9 9 0 1 0 11 11Z",
      sun:"M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2",
      qr:"M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h3v3h4m-7 4h3m4 0h.1M21 14h.1",
      edit:"m4 16 13-13 4 4-13 13-5 1zM14 6l4 4"
    };
    const icon = key => `<svg aria-hidden="true" viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${icons[key]}"/></svg>`;
    $$("[data-icon]").forEach(node => node.insertAdjacentHTML("afterbegin", icon(node.dataset.icon)));
    function theme(light) {
      document.body.classList.toggle("light-theme", light);
      const button = $("#q-theme");
      button.innerHTML = icon(light ? "moon" : "sun");
      button.title = light ? "Тёмная тема" : "Светлая тема";
      button.setAttribute("aria-label", button.title);
      button.setAttribute("aria-pressed",String(light));
    }
    let light = false;
    try { light = localStorage.getItem("wdtt-theme") === "light"; } catch (_) {}
    theme(light);
    $("#q-theme").onclick = () => {
      theme(light = !light);
      try { localStorage.setItem("wdtt-theme", light ? "light" : "dark"); } catch (_) {}
    };
    $("#q-logout").onclick = async () => {
      try {
        const response = await fetch(`${BASE}logout`, {method:"POST", headers:{"X-CSRF-Token":CSRF}});
        if (!response.ok) throw new Error();
        location.reload();
      } catch (_) { toast("Не удалось выйти", true); }
    };

    let users = [], capabilities = config.capabilities || config, loaded = false, passwordLimit = null;
    // Management rights/data expire independently of local read-only telemetry.
    // Stamp is assigned only after a complete attached overview + list.
    const MANAGEMENT_TTL_MS = 120000;
    const MANAGEMENT_STALE = "Данные управления устарели. Закройте окно и нажмите «Обновить». Проверьте список перед изменениями.";
    let managementStamp = null, managementExpiry = null;
    const selected = new Set();
    const opaqueId = id => typeof id === "string" && /^[0-9a-f]{64}$/.test(id);
    const modal = $("#q-modal"), content = $("#q-content"), message = $("#q-message");
    const attachedViewNames = {overview:"Обзор сети", users:"Пользователи и устройства", network:"Сеть и маршруты", diagnostics:"Диагностика", system:"Система"};
    const attachedAliases = {users:"users",devices:"users",profiles:"users",network:"network",xray:"network",routing:"network",
      diagnostics:"diagnostics",logs:"diagnostics",metrics:"diagnostics",system:"system",settings:"system",backup:"system",overview:"overview"};
    const activeView = () => {
      const key = location.hash.slice(1).split("/")[0];
      return Object.hasOwn(attachedAliases,key) ? attachedAliases[key] : "overview";
    };
    const directory = () => activeView() === "users";
    const overviewPage = () => activeView() === "overview";
    const managedUI = managedControllerUI();
    const can = action => capabilities.users?.[action] === true;
    const count = n => Number.isSafeInteger(n) && n >= 0;
    const label = user => user.label || "Без имени";
    const volume = bytes => formatBytes(bytes).replace(/([KMGT])B$/, "$1iB");
    const traffic = (user,field) => capabilities.metrics?.traffic_counters === true && count(user[field]) ? user[field] : null;
    const total = user => traffic(user,"down_bytes") !== null && traffic(user,"up_bytes") !== null &&
      count(user.up_bytes + user.down_bytes) ? user.up_bytes + user.down_bytes : null;
    const devicesCount = user => Array.isArray(user.device_ids) ? user.device_ids.length : null;
    const activeCount = user => count(user.active_devices) ? user.active_devices : null;
    const status = user => {
      if (user.is_deactivated === true) return "Отключён";
      if (!count(user.expires_at)) return "Неизвестно";
      if (user.expires_at && user.expires_at * 1000 <= Date.now()) return "Истёк";
      return user.is_deactivated === false ? "Включён" : "Неизвестно";
    };

    // Optional telemetry is a separate, read-only observation. Never infer
    // qWDTT tunnel health from a connector probe or a selected route.
    let telemetryEnabled = config.telemetry?.enabled === true;
    let telemetryLoading = false, telemetryPaused = false, telemetryGeneration = 0;
    let telemetryView = null, telemetryClock = null, telemetryExpiry = null;
    const tClock = () => ({mono:performance.now(), wall:Date.now()});
    const tEpoch = n => Number.isSafeInteger(n) && n > 0 && n <= 253402300799;
    function estimatedServerTime() {
      if (!telemetryClock || !tEpoch(telemetryView?.evaluated_at)) return null;
      // Anchor to the HTTP request start, not receipt; network time only
      // expires sooner. Wall elapsed also covers suspended/hidden browsers.
      const elapsed = Math.max(0,performance.now()-telemetryClock.mono,Date.now()-telemetryClock.wall);
      return telemetryView.evaluated_at + 1 + elapsed/1000;
    }
    function tValid(record, now) {
      return now != null && tEpoch(record?.valid_until) && now < record.valid_until;
    }
    function tRecordState(record, fresh, now) {
      if (!record) return "unknown";
      if (record.state === "stale") return "stale";
      if (!fresh || !tValid(record,now)) return tEpoch(record.observed_at) ? "stale" : "unknown";
      return Object.hasOwn(tObservation,record.state) ? record.state : "unknown";
    }
    function scheduleTelemetryExpiry(now, data) {
      if (telemetryExpiry != null) clearTimeout(telemetryExpiry);
      telemetryExpiry = null;
      if (now == null || data?.snapshot_state !== "fresh") return;
      const records = [data,data.host,...(Array.isArray(data.egresses)?data.egresses:[]),
        ...(Array.isArray(data.routes)?data.routes:[])];
      const deadlines = records.map(item=>item?.valid_until).filter(value=>tEpoch(value)&&value>now);
      if (deadlines.length) telemetryExpiry = setTimeout(drawTelemetry,
        Math.max(10,Math.ceil((Math.min(...deadlines)-now)*1000)+10));
    }
    const tState = {fresh:"Снимок получен", stale:"Снимок устарел", unavailable:"Нет локального снимка",
      invalid:"Снимок отклонён", disabled:"Не включено"};
    const tObservation = {known:"Есть наблюдение", partial:"Часть данных", unknown:"Нет данных", stale:"Устарело"};
    const tReason = {normal:"Обычный выбор", health_failover:"По результату проверки", manual:"Выбран вручную",
      no_healthy_egress:"Селектор не нашёл здоровый выход", timeout:"Истекло время проверки",
      transport_error:"Ошибка транспорта", tls_error:"Ошибка TLS", auth_error:"Ошибка авторизации",
      probe_failed:"Проверка не прошла", not_checked:"Не проверялось"};
    const tNumber = new Intl.NumberFormat("ru-RU",{maximumFractionDigits:1});
    const tTimestamp = n => Number.isSafeInteger(n) && n > 0 && n <= 253402300799 ?
      new Date(n*1000).toLocaleString("ru-RU") : "нет времени наблюдения";
    function tNode(tag, text, cls) {
      const node = document.createElement(tag);
      if (text != null) node.textContent = text;
      if (cls) node.className = cls;
      return node;
    }
    function tItem(title, value, note, progress = null, bad = false) {
      const item = tNode("article",null,"q-t-item");
      item.append(tNode("strong",title),tNode("b",value,bad ? "q-t-bad" : ""));
      if (progress != null) {
        const bar = tNode("progress");
        bar.max = 100; bar.value = progress;
        bar.setAttribute("aria-label",title);
        item.append(bar);
      }
      item.append(tNode("small",note));
      return item;
    }
    function tResource(title, metric, known) {
      if (!known || !metric || !count(metric.total_bytes) || !count(metric.used_bytes) ||
          metric.total_bytes <= 0 || metric.used_bytes > metric.total_bytes) {
        return tItem(title,"Нет данных","Показатель не подтверждён");
      }
      const percent = 100 * metric.used_bytes / metric.total_bytes;
      return tItem(title,tNumber.format(percent)+"%",volume(metric.used_bytes)+" / "+volume(metric.total_bytes),percent);
    }
    function renderTelemetry(data, clock = tClock()) {
      telemetryView = data?.schema_version === 1 && data.mode === "read_only" && data.system_actions === false &&
        Object.hasOwn(tState,data.snapshot_state) ? data : null;
      telemetryClock = clock;
      if (telemetryView?.snapshot_state === "disabled") telemetryEnabled = false;
      drawTelemetry();
    }
    function drawTelemetry() {
      const view = telemetryView, now = estimatedServerTime();
      const section = $("#q-telemetry"), placeholder = $("#q-network-placeholder");
      section.hidden = !telemetryEnabled;
      $("#q-diagnostics-notice").hidden = telemetryEnabled;
      if (placeholder) {
        placeholder.hidden = telemetryEnabled;
        placeholder.parentElement.classList.toggle("q-grid--telemetry",telemetryEnabled);
      }
      if (!telemetryEnabled) {
        scheduleTelemetryExpiry(null,null);
        return;
      }
      const fresh = view?.snapshot_state === "fresh" && tValid(view,now);
      const currentState = view?.snapshot_state === "fresh" && !fresh ?
        (now != null && tEpoch(view.valid_until) ? "stale" : "invalid") : view?.snapshot_state;
      $("#q-telemetry-state").textContent = tState[currentState] || "Нет данных";
      $("#q-telemetry-time").textContent = view?.generated_at ?
        "Снимок: "+tTimestamp(view.generated_at) : "Нет подтверждённого времени снимка";
      const cap = view?.capabilities || config.telemetry?.capabilities || {};
      const host = view?.host;
      const hostSection = $("#q-telemetry-host");
      hostSection.hidden = cap.host_metrics?.supported !== true;
      if (!hostSection.hidden) {
        const hostState = tRecordState(host,fresh,now);
        const hostKnown = hostState === "known" || hostState === "partial";
        $("#q-telemetry-scope").textContent = host?.scope === "host" ? "Ресурсы хоста" :
          host?.scope === "agent_environment" ? "Ресурсы среды агента" : "Ресурсы — область неизвестна";
        $("#q-telemetry-host-time").textContent = (tObservation[hostState] || "Нет данных") + " · " +
          tTimestamp(host?.observed_at);
        const cpu = host?.cpu_percent;
        const cpuKnown = hostKnown && typeof cpu === "number" && Number.isFinite(cpu) && cpu >= 0 && cpu <= 100;
        $("#q-telemetry-resources").replaceChildren(
          tItem("CPU",cpuKnown ? tNumber.format(cpu)+"%" : "Нет данных",
                cpuKnown ? "Загрузка за интервал измерения" : "Показатель не подтверждён",cpuKnown ? cpu : null),
          tResource("RAM",host?.memory,hostKnown),
          tResource(host?.disk_label ? "Диск — "+host.disk_label : "Диск",host?.disk,hostKnown));
      }
      const egresses = Array.isArray(view?.egresses) ? view.egresses : [];
      const egressSection = $("#q-telemetry-egress");
      egressSection.hidden = cap.egress_health?.supported !== true && cap.connector_health?.supported !== true;
      const egressCounts = {up:0,down:0,unknown:0,stale:0};
      const egressItems = egresses.map(item => {
        const scope = item.probe_scope === "egress" ? "Проверка выхода" :
          item.probe_scope === "connector" ? "Только соединитель" : "Область неизвестна";
        const itemState = tRecordState(item,fresh,now);
        const known = itemState === "known" && ["up","down"].includes(item.health);
        const up = known && item.health === "up";
        egressCounts[known ? (up ? "up" : "down") : itemState === "stale" ? "stale" : "unknown"]++;
        const latency = up && typeof item.latency_ms === "number" && Number.isFinite(item.latency_ms) &&
          item.latency_ms >= 0 && item.latency_ms <= 60000 ? " · "+tNumber.format(item.latency_ms)+" мс" : "";
        const health = known ? (up ? "Проверка успешна" : "Проверка не прошла") :
          (itemState === "stale" ? "Устарело" : "Нет данных");
        return tItem(item.name || "Выход",health+latency,
          scope+" · "+tTimestamp(item.observed_at)+(known && !up && tReason[item.reason_code] ? " · "+tReason[item.reason_code] : ""),
          null,known && !up);
      });
      const egressSummary = $("#q-telemetry-egress-summary");
      if (egressSummary) egressSummary.textContent = egresses.length ? [
        "Всего "+egresses.length, "Успешно "+egressCounts.up, "Ошибки "+egressCounts.down,
        "Нет данных "+egressCounts.unknown, ...(egressCounts.stale ? ["Устарело "+egressCounts.stale] : [])
      ].join(" · ") : "Нет подтверждённых наблюдений";
      $("#q-telemetry-egress-list").replaceChildren(...(egressItems.length ? egressItems :
        [tNode("small","Нет подтверждённых наблюдений выходов")]));
      const names = new Map(egresses.map(item=>[item.id,item.name || "Выход"]));
      const routes = Array.isArray(view?.routes) ? view.routes : [];
      $("#q-telemetry-routes").hidden = cap.route_selection?.supported !== true;
      const routeCounts = {primary:0,fallback:0,no_egress:0,unknown:0,stale:0};
      const routeItems = routes.map(item => {
        const selected = names.get(item.selected_egress_id);
        const itemState = tRecordState(item,fresh,now);
        const known = itemState === "known";
        const routeKind = known && item.fallback_state === "no_egress" ? "no_egress" :
          known && selected && ["primary","fallback"].includes(item.fallback_state) ? item.fallback_state :
          itemState === "stale" ? "stale" : "unknown";
        routeCounts[routeKind]++;
        const selection = known && item.fallback_state === "no_egress" ? "Нет выбранного выхода" :
          known && selected && item.fallback_state === "primary" ? "Основной — "+selected :
          known && selected && item.fallback_state === "fallback" ? "Резерв — "+selected :
          itemState === "stale" ? "Устарело" : "Нет данных";
        const order = Array.isArray(item.egress_order) ? item.egress_order.map(id=>names.get(id)||"Выход").join(" → ") : "";
        const reason = known ? tReason[item.reason_code] : "";
        return tItem(item.name || "Маршрут",selection,
          [order,reason,tTimestamp(item.observed_at)].filter(Boolean).join(" · "));
      });
      const routeSummary = $("#q-telemetry-route-summary");
      if (routeSummary) routeSummary.textContent = routes.length ? [
        "Всего "+routes.length, "Основной "+routeCounts.primary, "Резерв "+routeCounts.fallback,
        "Нет выхода "+routeCounts.no_egress, "Нет данных "+routeCounts.unknown,
        ...(routeCounts.stale ? ["Устарело "+routeCounts.stale] : [])
      ].join(" · ") : "Нет наблюдения селектора";
      $("#q-telemetry-route-list").replaceChildren(...(routeItems.length ? routeItems :
        [tNode("small","Нет наблюдения селектора")]));
      scheduleTelemetryExpiry(now,view);
    }
    async function refreshTelemetry() {
      if (!telemetryEnabled || telemetryLoading || telemetryPaused || $("#q-refresh").disabled) return;
      telemetryLoading = true;
      const request = ++telemetryGeneration, started = tClock();
      try {
        const view = await attachedRequest("telemetry");
        if (request === telemetryGeneration) renderTelemetry(view,started);
      } catch (_) {
        if (request === telemetryGeneration) { telemetryPaused = true; renderTelemetry(null); }
      } finally { telemetryLoading = false; }
    }

    function chart() {
      const items = users.filter(user => total(user) !== null).sort((a,b) => total(b)-total(a));
      const max = items.length ? Math.max(1, total(items[0])) : 1;
      $("#q-volume").textContent = items.length && items.length === users.length ?
        volume(items.reduce((sum,user) => sum + total(user), 0)) : "";
      $(".q-legend").hidden = !items.length;
      $("#q-chart").innerHTML = items.slice(0,5).map(user => {
        const down = 100 * user.down_bytes / max, up = 100 * user.up_bytes / max;
        const detail = `Получено ${volume(user.down_bytes)}, отправлено ${volume(user.up_bytes)}`;
        return `<div class="q-line" title="${detail}"><span>${escapeHtml(label(user))}</span>
          <svg role="img" aria-label="${detail}" viewBox="0 0 100 8" preserveAspectRatio="none">
            <rect width="${down}" height="8" fill="var(--aqua)"/><rect x="${down}" width="${up}" height="8" fill="var(--violet)"/>
          </svg><b>${volume(total(user))}</b></div>`;
      }).join("") || "Счётчики недоступны";
      $("#q-chart-note").textContent = items.length ?
        `Накопленные данные · показано ${Math.min(5,items.length)} из ${users.length}` : "";
    }

    const collator = new Intl.Collator("ru", {numeric:true, sensitivity:"base"});
    function sortValue(user, key) {
      switch (key) {
        case "name": return label(user);
        case "rx": return traffic(user,"down_bytes");
        case "tx": return traffic(user,"up_bytes");
        case "total": return total(user);
        case "devices": return devicesCount(user);
        case "active": return activeCount(user);
        case "expiry": return count(user.expires_at) ? (user.expires_at || Infinity) : null;
        case "status": return ({"Включён":0,"Отключён":1,"Истёк":2})[status(user)] ?? null;
        default: return null;
      }
    }
    function visibleUsers() {
      if (!directory()) return users.slice(0,4);
      const query = $("#q-search").value.trim().toLowerCase(), filter = $("#q-filter").value;
      const key = $("#q-sort").value, direction = $("#q-order").value === "desc" ? -1 : 1;
      return users.filter(user => label(user).toLowerCase().includes(query) && (!filter || status(user) === filter))
        .sort((a,b) => {
          const left = sortValue(a,key), right = sortValue(b,key);
          // Missing telemetry stays last in both sort orders. Never convert unknown to zero.
          if ((left === null) !== (right === null)) return left === null ? 1 : -1;
          const primary = left === null ? 0 : key === "name" ? collator.compare(left,right) : left === right ? 0 : left < right ? -1 : 1;
          return direction * primary || collator.compare(label(a),label(b)) || a.id.localeCompare(b.id);
        });
    }
    function remainingCapacity() {
      return loaded && count(passwordLimit) ? Math.max(0,Math.min(10,passwordLimit)-users.length) : 0;
    }
    function bulkControls(matches = visibleUsers()) {
      if (!directory()) selected.clear();
      const shown = new Set(matches.map(user=>user.id));
      for (const id of selected) if (!shown.has(id)) selected.delete(id);
      const enabled = directory() && managementFresh() && !saving;
      $("#q-bulk").hidden = !directory();
      $("#q-selected").textContent = `Выбрано ${selected.size}`;
      const all = $("#q-select-all");
      all.checked = matches.length > 0 && selected.size === matches.length;
      all.indeterminate = selected.size > 0 && selected.size < matches.length;
      all.disabled = !enabled || !matches.length;
      const action = $("#q-bulk-action");
      for (const option of action.options) if (option.value) option.disabled = !can(option.value);
      if (action.selectedOptions[0]?.disabled) action.value = "";
      action.disabled = !enabled || !selected.size;
      $("#q-bulk-apply").disabled = !enabled || !selected.size || !can(action.value);
      $("#q-bulk-create").hidden = !can("create") || !loaded;
      $("#q-bulk-create").disabled = !enabled || remainingCapacity() < 1;
    }
    function list() {
      const matches = visibleUsers();
      bulkControls(matches);
      const focus = document.activeElement;
      const previousId = focus?.qid;
      $("#q-list").innerHTML = matches.map(user => {
        const name = escapeHtml(label(user)), access = status(user);
        const expires = count(user.expires_at) ? (user.expires_at ? new Date(user.expires_at*1000).toLocaleDateString("ru-RU") : "Бессрочно") : "—";
        const devices = devicesCount(user) ?? "—";
        const box = directory() ? `<input class="q-select" type="checkbox" data-select aria-label="Выбрать ${name}" ${selected.has(user.id) ? "checked" : ""} ${paused || saving ? "disabled" : ""}>` : "";
        const rx = traffic(user,"down_bytes"), tx = traffic(user,"up_bytes");
        return `<div class="q-row">
          <strong>${box}<i aria-hidden="true">${escapeHtml(Array.from(label(user))[0].toUpperCase())}</i>${name}</strong>
          <span class="q-tag ${access === "Включён" ? "q-ok" : ""}">${access}</span>
          <span class="q-device-data">Устройства <b>${devices} / ${count(user.max_devices) ? user.max_devices : "—"}</b><small>Активно: ${activeCount(user) ?? "—"}</small></span>
          <span>${user.expires_at > 0 ? "До " : ""}${expires}</span>
          <span class="q-traffic-data">${total(user) == null ? "—" : volume(total(user))}<small>↓ ${rx === null ? "—" : volume(rx)} · ↑ ${tx === null ? "—" : volume(tx)}</small></span>
          <div class="q-tools">
            ${can("export_profile") ? `<button data-export aria-label="QR-код и ссылка для ${name}">${icon("qr")} Профиль</button>` : ""}
            <button data-details title="Параметры" aria-label="Параметры для ${name}">${icon("edit")}</button>
          </div></div>`;
      }).join("") || (loaded ? "Пользователи не найдены" : "Нет данных");
      $$(".q-row").forEach((row,index) => {
        const user = matches[index];
        const checkbox = row.querySelector("[data-select]");
        if (checkbox) checkbox.onchange = () => {
          if (paused || saving) { checkbox.checked = selected.has(user.id); return; }
          if (checkbox.checked) selected.add(user.id); else selected.delete(user.id);
          bulkControls(matches);
        };
        row.querySelectorAll("button").forEach(button => {
          button.qid = user.id;
          button.onclick = () => button.hasAttribute("data-export") ? exportProfile(user) : edit(user);
          if (previousId === user.id && button.hasAttribute("data-export") === focus.hasAttribute("data-export")) button.focus({preventScroll:true});
        });
      });
    }

    function invalidateRoutePreview(reason = "") {
      const result = $("#q-route-result");
      if (!result) return;
      result.textContent = "";
      const details = $("#q-route-result-details"), review = $("#q-route-review");
      details.hidden = true; details.open = false;
      review.hidden = true; review.textContent = "";
      if (reason) {
        const validation = $("#q-route-validation");
        validation.textContent = reason;
        validation.classList.remove("q-route-invalid");
        const editor = result.closest(".q-route-editor"), notice = $("#q-route-stale");
        editor.classList.add("q-route-locked");
        // Expiry discovered during an input event can leave a rejected keystroke
        // in the DOM. Display the saved draft, not that transient value.
        editor.querySelector("#q-route-port").value=routeDraft.listen_port;
        editor.querySelector("#q-route-default").value=routeDraft.default;
        editor.querySelectorAll("[data-plan-rule] [data-plan-field]").forEach(control=>{
          const rule=routeDraft.rules[Number(control.closest("[data-plan-rule]").dataset.planRule)];
          if (!rule) return;
          const field=control.dataset.planField;
          control.value=field==="egress"?rule.egress:(rule[field]||[]).join("\n");
        });
        // Rights remain unchanged; prevent misleading edits the existing guards reject.
        editor.querySelectorAll("input,select,button").forEach(control=>control.disabled=true);
        editor.querySelectorAll("textarea").forEach(control=>control.readOnly=true);
        notice.textContent = reason; notice.hidden = false;
      }
    }
    const ROUTE_RECHECK = "Данные управления устарели или недоступны. Черновик сохранён, редактирование временно заблокировано. Закройте окно, обновите API и проверьте его повторно.";
    function syncPageControls() {
      const canPreview = managementFresh() && capabilities.routing?.preview === true;
      if (!canPreview) invalidateRoutePreview(ROUTE_RECHECK);
      $("#q-routing-plan-card").hidden = !canPreview;
      $("#q-network-availability").textContent = canPreview ? "Доступно: проверить черновик отдельной маршрутизации." :
        paused ? "API недоступен или данные устарели. Обновите состояние." :
        loaded ? "Черновик маршрутов не предоставляется этим API." : "Проверяем доступность черновика маршрутов…";
      $("#q-create").hidden = !(overviewPage() || directory()) || !managementAllows("create") || remainingCapacity() < 1;
    }
    function route() {
      close();
      const page = activeView();
      $("#q-dashboard").hidden = !(page === "overview" || page === "diagnostics");
      $(".q-metrics").hidden = page !== "overview";
      $("#q-overview-links").hidden = page !== "overview";
      $("#q-diagnostics-context").hidden = page !== "diagnostics";
      $("#q-network-page").hidden = page !== "network";
      $("#q-system-page").hidden = page !== "system";
      $("#q-directory").hidden = !(page === "overview" || page === "users");
      $("#q-preview").hidden = !overviewPage();
      $("#q-access-intro").hidden = !directory();
      $("#q-filters").hidden = !directory();
      $(page === "network" ? "#q-routing-plan-slot" : "#q-routing-plan-home").append($("#q-routing-plan-card"));
      if (page === "diagnostics") $("#q-routing-plan-home").hidden = true; else $("#q-routing-plan-home").hidden = false;
      $("#q-title").textContent = attachedViewNames[page];
      $$(".q-main-nav a").forEach(link => {
        if (link.hash === "#"+page) link.setAttribute("aria-current","page");
        else link.removeAttribute("aria-current");
      });
      syncPageControls();
      managedUI.view(page === "network");
      list();
    }

    let paused = false, saving = false;
    function managementAge() {
      if (!managementStamp) return Infinity;
      const mono = performance.now() - managementStamp.mono;
      const wall = Date.now() - managementStamp.wall;
      if (!Number.isFinite(mono) || mono < 0 || !Number.isFinite(wall)) return Infinity;
      // Wall-forward or suspended monotonic clock can only shorten the safe lifetime.
      return Math.max(mono,wall,0);
    }
    function managementFresh() {
      return !paused && loaded && managementStamp?.mode === "attached" &&
        managementStamp.rights === capabilities && managementAge() < MANAGEMENT_TTL_MS;
    }
    const capabilityFor = action => action === "unbind-device" ? "unbind_device" : action;
    function managementAllows(action) { return managementFresh() && (!action || can(capabilityFor(action))); }
    function expireManagementIfStale() {
      if (managementStamp && !paused && !managementFresh()) {
        pause(MANAGEMENT_STALE,"Данные устарели");
        if (modal.open) {
          message.textContent = MANAGEMENT_STALE;
          content.querySelectorAll("button").forEach(button=>button.disabled=true);
        }
      }
    }
    function scheduleManagementExpiry() {
      clearTimeout(managementExpiry);
      if (!managementStamp) return;
      const remaining = MANAGEMENT_TTL_MS-managementAge();
      if (!(remaining>0)) { expireManagementIfStale(); return; }
      managementExpiry = setTimeout(()=>{ if (managementFresh()) scheduleManagementExpiry(); else expireManagementIfStale(); },Math.ceil(remaining));
    }
    function requireManagement(action) {
      expireManagementIfStale();
      return managementAllows(action);
    }
    function pause(reason, status = "Нет данных") {
      paused = true;
      managementStamp = null;
      clearTimeout(managementExpiry);
      invalidateRoutePreview(ROUTE_RECHECK);
      $("#q-error").textContent = reason;
      $("#q-error").hidden = false;
      $("#q-api").textContent = status;
      $("#q-api").classList.remove("q-ok");
      $("#q-sync").textContent = "Автообновление приостановлено";
      $("#q-count").textContent = $("#q-devices").textContent = "—";
      $("#q-active").textContent = $("#q-limit").textContent = "";
      $("#q-create").hidden = true;
      $("#q-routing-plan-card").hidden = true;
      $("#q-network-availability").textContent = "API недоступен или данные устарели. Обновите состояние.";
      users = [];
      selected.clear();
      passwordLimit = null;
      loaded = false;
      chart();
      list();
    }

    function connectionError(code) {
      if (code === "native_auth_failed") return "API отклонил авторизацию. Проверьте настройки доступа и нажмите «Обновить».";
      if (["native_tls_pin_mismatch","native_tls_failed"].includes(code)) {
        return "Не удалось проверить сертификат API. Проверьте настройки TLS и нажмите «Обновить».";
      }
      return "Данные недоступны. Проверьте соединение и сеанс, затем нажмите «Обновить».";
    }

    async function refresh(manual = false) {
      if (modal.open || saving || $("#q-refresh").disabled || (paused && !manual)) return;
      $("#q-refresh").disabled = true;
      if (manual) telemetryPaused = false;
      ++telemetryGeneration; // supersede any older independent snapshot read
      let receivedOverview = false;
      const telemetryStarted = tClock();
      // Same earliest request clock, never reset at receipt or after opening a form.
      const managementStarted = telemetryStarted;
      try {
        const overview = await attachedRequest("overview");
        const rights = overview.deployment?.capabilities;
        if (overview.deployment?.mode !== "attached" || !rights || typeof rights !== "object" || Array.isArray(rights) ||
            !rights.users || typeof rights.users !== "object" || Array.isArray(rights.users)) throw new Error("Unconfirmed capabilities");
        // Valid attached mode may have a failed native API and independent local telemetry.
        // Do not display or keep polling observations from a malformed deployment envelope.
        renderTelemetry(overview.telemetry,telemetryStarted);
        managedUI.setHint(rights.managed_controller);
        receivedOverview = true;
        if (overview.admin_api_reachable !== true) {
          pause(connectionError(overview.admin_api_error_code),
            overview.admin_api_reachable === false ? "API недоступен" : "Нет данных");
          return;
        }
        const result = rights.users.list === true ? await attachedRequest("users") : null;
        if (result && (result.mode !== "attached" || !Array.isArray(result.users) ||
            result.users.some(user => !user || !opaqueId(user.id) || (user.label != null && typeof user.label !== "string")) ||
            new Set(result.users.map(user=>user.id)).size !== result.users.length)) throw new Error();
        paused = false;
        capabilities = rights;
        users = result?.users || [];
        loaded = !!result;
        managementStamp = loaded ? {...managementStarted,mode:"attached",rights} : null;
        if (loaded && !managementFresh()) { expireManagementIfStale(); return; }
        scheduleManagementExpiry();
        $("#q-api").textContent = "API доступен";
        $("#q-api").classList.add("q-ok");
        $("#q-count").textContent = count(overview.users) ? overview.users : result?.users.length ?? "—";
        const limit = result?.password_limit ?? overview.generated_password_limit;
        passwordLimit = count(limit) ? limit : null;
        $("#q-limit").textContent = count(limit) ? `Лимит паролей · ${limit}` : "Лимит неизвестен";
        $("#q-devices").textContent = count(overview.devices) ? overview.devices : "—";
        $("#q-active").textContent = count(overview.active_devices) ? `Активных устройств · ${overview.active_devices}` : "Активность неизвестна";
        $("#q-sync").textContent = `Обновлено в ${new Date().toLocaleTimeString("ru-RU")} · каждые 30 с`;
        syncPageControls();
        $("#q-error").hidden = true;
        chart();
        list();
      } catch (error) {
        if (!receivedOverview) { telemetryPaused = true; renderTelemetry(null); managedUI.setHint(null); }
        pause(connectionError(error.code));
      } finally { $("#q-refresh").disabled = false; }
    }

    let generation = 0;
    function open(title, html) {
      generation++;
      $("#q-modal-title").textContent = title;
      message.textContent = "";
      content.innerHTML = html;
      if (!modal.open) modal.showModal();
      return generation;
    }

    function close() {
      generation++;
      content.replaceChildren();
      message.textContent = "";
      modal.close();
    }

    const isolatedPlanButton = $("#q-route-plan");
    const previewAllowed = () => !saving && !$("#q-refresh").disabled && requireManagement() && capabilities.routing?.preview === true;
    const planFields = {domains:"Домены",cidrs:"IP / CIDR",geosite:"GeoSite",geoip:"GeoIP"};
    const planName = name => typeof name === "string" && name===name.trim() && /^[A-Za-z0-9_-]{1,32}$/.test(name);
    const planPort = port => Number.isInteger(port) && port >= 1024 && port <= 65535;
    const planBytes = text => new TextEncoder().encode(text).length;
    // Match the attached WSGI request limit; the standalone planner differs.
    const ROUTE_REQUEST_MAX_BYTES = 16 * 1024;
    // Pretty expert JSON can legitimately exceed compact request bytes.
    const ROUTE_IMPORT_MAX_BYTES = 256 * 1024;
    const planTargets = plan => ["direct","block",...plan.egress.map(item=>item.name)];
    const planTargetLabel = tag => tag === "direct" ? "Напрямую (сервер)" : tag === "block" ? "Блокировать" : tag;
    const targetOptions = (plan,tag) => planTargets(plan).map(value=>`<option value="${escapeHtml(value)}" ${value===tag?"selected":""}>${escapeHtml(planTargetLabel(value))}</option>`).join("");
    const newPlan = () => ({version:1,mode:"standalone",listen_port:17890,default:"direct",egress:[],rules:[]});
    let routeDraft = newPlan();
    const planAssert = (ok,reason) => { if (!ok) throw new Error(reason); };
    function planObject(value,allowed,required=allowed) {
      planAssert(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).every(key=>allowed.includes(key)) && required.every(key=>Object.hasOwn(value,key)),"Неизвестные или отсутствующие поля JSON.");
    }
    function planList(value,limit,field) { planAssert(Array.isArray(value) && value.length<=limit,`${field}: максимум ${limit} элементов.`); return value; }
    function ipv4Number(text) {
      const parts=text.split(".");
      if(parts.length!==4 || !parts.every(part=>/^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part)<=255)) return null;
      return parts.reduce((value,part)=>(value<<8n)+BigInt(part),0n);
    }
    function planNetwork(value) {
      planAssert(typeof value==="string" && value===value.trim() && /^[0-9A-Fa-f:.]+\/[0-9.]+$/.test(value),"Укажите IP или CIDR без диапазонов и зон.");
      const [address,mask]=value.split("/");
      const v4=ipv4Number(address), bits=v4===null?128:32;
      let number=v4;
      if(v4===null) {
        planAssert(address.includes(":"),"Неверный IP-адрес.");
        let canonical;
        try { canonical=new URL(`http://[${address}]/`).hostname.slice(1,-1); }
        catch (_) { throw new Error("Неверный IPv6-адрес."); }
        const [left,right]=canonical.split("::"), a=left?left.split(":"):[], b=right?right.split(":"):[];
        const groups=right===undefined?a:[...a,...Array(8-a.length-b.length).fill("0"),...b];
        number=groups.reduce((n,part)=>(n<<16n)+BigInt("0x"+part),0n);
      }
      let prefix=/^[0-9]+$/.test(mask)?Number(mask):NaN;
      if(bits===32 && !Number.isInteger(prefix)) {
        let dotted=ipv4Number(mask);
        planAssert(dotted!==null,"Неверная маска IPv4.");
        if(dotted!==0n && (dotted&0x80000000n)===0n) dotted=0xffffffffn^dotted;
        const binary=dotted.toString(2).padStart(32,"0");
        planAssert(/^1*0*$/.test(binary),"Непрерывная маска IPv4 обязательна.");
        prefix=binary.indexOf("0")===-1?32:binary.indexOf("0");
      }
      planAssert(Number.isInteger(prefix) && prefix>0 && prefix<=bits,"Недопустимый префикс. Трафик без совпадений задаётся отдельно.");
      const hostBits=BigInt(bits-prefix);
      planAssert(((number>>hostBits)<<hostBits)===number,"CIDR должен начинаться с адреса сети; для одного IP используйте /32 или /128.");
      return `${bits}:${number}/${prefix}`;
    }
    function validateRoutePlan(plan) {
      planObject(plan,["version","mode","listen_port","default","egress","rules"]);
      planAssert(plan.version===1 && plan.mode==="standalone","Только schema 1 отдельного плана (standalone).");
      planAssert(planPort(plan.listen_port),"Порт плана: целое число 1024–65535.");
      const names=new Set(["direct","block","inbound"]), ports=new Set([plan.listen_port]);
      for(const entry of planList(plan.egress,16,"Выходы")) {
        planObject(entry,["name","kind","port"]);
        planAssert(planName(entry.name) && !names.has(entry.name),"Тег выхода: 1–32 латинских символа, цифры, _ или -, без повторов и зарезервированных имён.");
        planAssert(["socks","http","warp"].includes(entry.kind),"Недопустимый вид локального прокси.");
        planAssert(planPort(entry.port) && !ports.has(entry.port),"Порты должны быть целыми, от 1024 до 65535, без повторов.");
        names.add(entry.name); ports.add(entry.port);
      }
      names.delete("inbound");
      planAssert(names.has(plan.default),"Выберите существующий выход для трафика без совпадений.");
      const seen=new Set();
      for(const [index,rule] of planList(plan.rules,64,"Правила").entries()) {
        try {
          planObject(rule,["egress",...Object.keys(planFields)],["egress"]);
          planAssert(names.has(rule.egress),"Выход отсутствует в черновике.");
          let matches=0;
          for(const [field,title] of Object.entries(planFields)) {
            for(const value of planList(Object.hasOwn(rule,field)?rule[field]:[],128,title)) {
              let key=value;
              if(field==="domains") {
                planAssert(typeof value==="string" && value===value.trim() && value.length<=253,"Укажите обычный домен (IDN — punycode).");
                key=value.toLowerCase().replace(/\.+$/,"");
                planAssert(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(key) && ipv4Number(key)===null,"Ожидается домен без URL, маски, regexp или IP.");
              } else if(field==="cidrs") key=planNetwork(value);
              else planAssert(planName(value),"Geo-категория: тег без префикса, 1–32 ASCII символа (буквы, цифры, _ или -).");
              const selector=field+":"+key;
              planAssert(!seen.has(selector),"Повторяющийся селектор; проверьте приоритет.");
              seen.add(selector); matches++;
            }
          }
          planAssert(matches>0,"Укажите хотя бы один домен, IP/CIDR или Geo-тег.");
        } catch(error) { throw new Error(`Правило ${index+1}: ${error.message}`); }
      }
      const compact = JSON.stringify(plan);
      planAssert(planBytes(compact)<=ROUTE_REQUEST_MAX_BYTES,"Запрос превышает лимит Attached API 16 КиБ. Уменьшите черновик.");
      return compact;
    }
    function importRoutePlan(text) {
      planAssert(planBytes(text)<=ROUTE_IMPORT_MAX_BYTES,"Исходный JSON превышает 256 КиБ.");
      const plan=JSON.parse(text); // Validate syntax first; detect duplicate object keys before reserializing.
      const tokens=text.match(/"(?:\\.|[^"\\])*"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|[{}\[\]:,]/gs)||[], stack=[];
      tokens.forEach((token,index)=>{
        if(token==="{") stack.push(new Set()); else if(token==="[") stack.push(null);
        else if(token==="}" || token==="]") stack.pop();
        else if (/^[-0-9]/.test(token)) {
          planAssert(/^-?(?:0|[1-9][0-9]*)$/.test(token) && Number.isSafeInteger(Number(token)),"Числа схемы должны быть целыми JSON-числами без дробной части и экспоненты.");
        } else if(token[0]==='"' && tokens[index+1]===":" && stack.at(-1)) {
          const key=JSON.parse(token), keys=stack.at(-1);
          planAssert(!keys.has(key),"Повторяющийся ключ JSON."); keys.add(key);
        }
      });
      validateRoutePlan(plan); return plan;
    }
    const regionalTag = region => {
      const matches=routeDraft.egress.filter(entry=>entry.name.toLowerCase()===region);
      return matches.length===1?matches[0].name:null;
    };
    const planPresets = [
      {name:"Россия · GeoIP ru",region:"ru",rule:()=>({egress:regionalTag("ru")||"direct",geoip:["ru"]})},
      {name:"FI · GeoSite ru-blocked",region:"fi",rule:()=>regionalTag("fi") && ({egress:regionalTag("fi"),geosite:["ru-blocked"]})},
      {name:"US · Gemini",region:"us",rule:()=>regionalTag("us") && ({egress:regionalTag("us"),domains:["gemini.google.com","generativelanguage.googleapis.com"]})}
    ];
    isolatedPlanButton.onclick = () => {
      if (!previewAllowed()) return;
      const current = open("Конструктор маршрутов", `<div class="q-route-editor">
        <section class="q-route-banner"><span class="q-tag">Черновик · только проверка</span><strong>Правила отдельного процесса, не действующая сеть</strong><p>Общий Xray, 3x-ui, WARP, DNS и GeoFiles не меняются. Для применения нужен выделенный контроллер. Черновик хранится в памяти страницы до её перезагрузки.</p><p id="q-route-stale" class="q-route-feedback" role="status" aria-live="polite" hidden></p></section>
        <section class="q-route-section"><div class="q-between"><h3>1. Выходы плана</h3><span class="q-tag">Только 127.0.0.1</span></div>
          <div class="q-route-fields"><label>Если правило не совпало<select id="q-route-default"></select></label><label>Порт отдельного TCP-входа<input id="q-route-port" type="number" min="1024" max="65535" step="1"></label></div>
          <div class="q-route-outgoing" id="q-route-egress"></div><p id="q-route-output-status" class="q-route-feedback" role="status" aria-live="polite" hidden></p><p id="q-route-regions"></p>
          <details class="q-route-sub"><summary>Добавить заранее подготовленный локальный выход</summary><p>Только описание прокси для проверки плана, без настройки или проверки доступности. Назовите FI, US или RU для регионального шаблона; страна по имени не определяется.</p>
            <div class="q-route-fields q-route-new-egress"><label>Тег<input id="q-route-egress-name" maxlength="32" placeholder="fi" aria-describedby="q-route-egress-status"></label><label>Тип<select id="q-route-egress-kind"><option value="socks">SOCKS5</option><option value="http">HTTP</option><option value="warp">WARP (готовый SOCKS)</option></select></label><label>Локальный порт<input id="q-route-egress-port" type="number" min="1024" max="65535" step="1" placeholder="1024–65535" aria-describedby="q-route-egress-status"></label><p id="q-route-egress-status" class="q-route-feedback" role="status" aria-live="polite" hidden></p><button id="q-route-add-egress" type="button">Добавить выход в план</button></div>
          </details></section>
        <section class="q-route-section"><div class="q-between"><h3>2. Правила по приоритету</h3><span id="q-route-rule-count" class="q-tag"></span></div><p>Сверху вниз: первое совпадение побеждает. Исключения выше общих правил. Домены, IP и Geo-категории в одной строке работают как «ИЛИ». Для IP-правил домены не резолвятся (AsIs).</p>
          <div class="q-route-presets" id="q-route-presets"></div><p class="q-route-note">Шаблоны — примеры. Наличие Geo-категорий и выходов не проверено; Gemini-список не исчерпывающий. FI/US доступны после явного задания соответствующего тега.</p>
          <div id="q-route-rules" class="q-route-rules"></div><button id="q-route-add-rule" type="button" class="q-primary">+ Добавить вручную</button></section>
        <section class="q-route-section"><div class="q-between"><h3>3. Проверка черновика</h3><span class="q-tag">Без применения</span></div><p id="q-route-size" class="q-route-note"></p><p id="q-route-validation" role="status" aria-live="polite"></p><button id="q-route-check" class="q-primary" type="button">Проверить черновик</button><div id="q-route-review" class="q-route-review" role="status" hidden></div>
          <details class="q-route-sub"><summary>Экспертный JSON · просмотр и импорт</summary><label>Текущий план (копируйте для экспорта)<textarea id="q-route-draft" rows="8" spellcheck="false" readonly></textarea></label><label>Вставьте JSON версии 1<textarea id="q-route-import" rows="5" maxlength="262144" spellcheck="false" placeholder="Без паролей и адресов удалённых серверов"></textarea></label><button id="q-route-import-button" type="button">Заменить черновик из JSON</button><small id="q-route-import-status" role="status"></small></details>
          <details id="q-route-result-details" class="q-route-sub" hidden><summary>Проверенный манифест и конфигурация Xray</summary><pre id="q-route-result"></pre></details>
        </section></div>`);
      let inflight=false;
      const button=$("#q-route-check"), validation=$("#q-route-validation"), rules=$("#q-route-rules");
      const alive=()=>current===generation && modal.open;
      function localFeedback(id, text = "") {
        const node=$(id); node.textContent=text; node.hidden=!text;
        if(text) node.scrollIntoView({block:"nearest"});
      }
      const updatePreview=()=>{
        localFeedback("#q-route-output-status");
        $("#q-route-draft").value=JSON.stringify(routeDraft,null,2);
        $("#q-route-size").textContent=`Размер запроса: ${planBytes(JSON.stringify(routeDraft)).toLocaleString("ru-RU")} / ${ROUTE_REQUEST_MAX_BYTES.toLocaleString("ru-RU")} байт (UTF-8).`;
        invalidateRoutePreview();
        let ok=true; try { validateRoutePlan(routeDraft); validation.textContent="Черновик готов к проверке."; }
        catch(error) { ok=false; validation.textContent=error.message; }
        validation.classList.toggle("q-route-invalid",!ok); button.disabled=!ok || inflight || !previewAllowed();
      };
      const fieldList=(rule,key)=>Array.isArray(rule[key])?rule[key]:[];
      const describe=rule=>Object.entries(planFields).flatMap(([key,title])=>fieldList(rule,key).length?[`${title}: ${fieldList(rule,key).join(", ")}`]:[]).join(" · ") || "Укажите условия";
      function render(openRule=null) {
        $("#q-route-port").value=routeDraft.listen_port;
        $("#q-route-default").innerHTML=targetOptions(routeDraft,routeDraft.default);
        $("#q-route-egress").innerHTML=`<div class="q-route-output"><strong>Напрямую</strong><small>План: direct</small></div><div class="q-route-output"><strong>Блокировать</strong><small>План: block</small></div>`+routeDraft.egress.map((entry,i)=>`<div class="q-route-output"><strong>${escapeHtml(entry.name)}</strong><small>${escapeHtml(entry.kind.toUpperCase())} · 127.0.0.1:${entry.port} · не проверен</small><button type="button" data-plan-delete-egress="${i}" aria-describedby="q-route-output-status" aria-label="Удалить выход ${escapeHtml(entry.name)}" title="Удалить выход">Удалить</button></div>`).join("");
        $("#q-route-regions").textContent=`RU: ${regionalTag("ru") ? "тег в плане" : "прямой выход (страна не подтверждена)"} · FI: ${regionalTag("fi")?"тег в плане, не проверен":"нет однозначного выхода"} · US: ${regionalTag("us")?"тег в плане, не проверен":"нет однозначного выхода"}`;
        $("#q-route-presets").innerHTML=planPresets.map((preset,i)=>`<button type="button" data-plan-preset="${i}" ${!preset.rule()||routeDraft.rules.length>=64?"disabled":""}>${escapeHtml(preset.name)}${!preset.rule()?" · нет выхода":""}</button>`).join("");
        $("#q-route-rule-count").textContent=`${routeDraft.rules.length} / 64`;
        $("#q-route-add-rule").disabled=routeDraft.rules.length>=64;
        $("#q-route-add-egress").disabled=routeDraft.egress.length>=16;
        rules.innerHTML=routeDraft.rules.map((rule,i)=>`<article class="q-route-rule" data-plan-rule="${i}"><div class="q-route-rule-head"><span class="q-route-order" aria-label="Приоритет ${i+1}">${i+1}</span><div><strong data-plan-target>${escapeHtml(planTargetLabel(rule.egress))}</strong><small data-plan-summary>${escapeHtml(describe(rule))}</small></div><div class="q-route-order-actions"><button type="button" data-plan-move="-1" aria-label="Правило ${i+1} выше" ${i===0?"disabled":""}>↑</button><button type="button" data-plan-move="1" aria-label="Правило ${i+1} ниже" ${i===routeDraft.rules.length-1?"disabled":""}>↓</button><button type="button" data-plan-delete-rule aria-label="Удалить правило ${i+1}">Удалить</button></div></div><details ${i===openRule?"open":""}><summary>Условия и направление</summary><div class="q-route-fields"><label>Направить через<select data-plan-field="egress">${targetOptions(routeDraft,rule.egress)}</select></label><span class="q-route-note">Любое совпадение в строке</span>${Object.entries(planFields).map(([field,title])=>`<label>${title}<textarea data-plan-field="${field}" rows="2" spellcheck="false" placeholder="${({domains:"example.org",cidrs:"203.0.113.7 / 203.0.113.0/24",geosite:"ru-blocked",geoip:"ru"})[field]}">${escapeHtml(fieldList(rule,field).join("\n"))}</textarea></label>`).join("")}</div></details></article>`).join("") || `<p>Пока нет правил. Все совпадения отсутствуют, действует выбранный выход по умолчанию.</p>`;
        updatePreview();
      }
      function addRule(rule) { if(routeDraft.rules.length>=64) return; routeDraft.rules.push(rule); render(routeDraft.rules.length-1); }
      function canEdit() { return alive() && previewAllowed(); }
      $("#q-route-default").onchange=event=>{ if(!canEdit()) return; routeDraft.default=event.target.value; updatePreview(); };
      $("#q-route-port").oninput=event=>{ if(!canEdit()) return; routeDraft.listen_port=event.target.valueAsNumber || 0; updatePreview(); };
      $("#q-route-add-rule").onclick=()=>{ if(canEdit()) addRule({egress:routeDraft.default,domains:[],cidrs:[],geosite:[],geoip:[]}); };
      $("#q-route-presets").onclick=event=>{ const item=event.target.closest("[data-plan-preset]"); if(!item||!canEdit())return; const rule=planPresets[Number(item.dataset.planPreset)]?.rule(); if(rule) addRule(rule); };
      $(".q-route-new-egress").addEventListener("input",()=>localFeedback("#q-route-egress-status"));
      $("#q-route-add-egress").onclick=()=>{
        if(!canEdit())return;
        const name=$("#q-route-egress-name").value.trim(), kind=$("#q-route-egress-kind").value, port=$("#q-route-egress-port").valueAsNumber;
        try {
          // Validate the new connector independently, so incomplete rules can still be edited.
          validateRoutePlan({...routeDraft,rules:[],egress:[...routeDraft.egress,{name,kind,port}]});
          routeDraft.egress.push({name,kind,port}); $("#q-route-egress-name").value=""; $("#q-route-egress-port").value=""; localFeedback("#q-route-egress-status"); render();
        } catch(error) { localFeedback("#q-route-egress-status",error.message); }
      };
      $("#q-route-egress").onclick=event=>{
        const item=event.target.closest("[data-plan-delete-egress]"); if(!item||!canEdit())return;
        const i=Number(item.dataset.planDeleteEgress), entry=routeDraft.egress[i]; if(!entry)return;
        if(routeDraft.default===entry.name || routeDraft.rules.some(rule=>rule.egress===entry.name)) { localFeedback("#q-route-output-status","Сначала измените правила и выход по умолчанию, использующие этот тег."); return; }
        routeDraft.egress.splice(i,1); render();
        ($(`[data-plan-delete-egress="${Math.min(i,routeDraft.egress.length-1)}"]`) || $("#q-route-default")).focus();
      };
      rules.oninput=event=>{
        const article=event.target.closest("[data-plan-rule]"), field=event.target.dataset.planField;
        if(!article||!field||!canEdit())return;
        const rule=routeDraft.rules[Number(article.dataset.planRule)]; if(!rule)return;
        if(field==="egress") rule.egress=event.target.value;
        else if(Object.hasOwn(planFields,field)) {
          let values=event.target.value.split(/[\n,]+/).map(value=>value.trim()).filter(Boolean);
          if(field==="cidrs") values=values.map(value=>value.includes("/")?value:value+(value.includes(":")?"/128":"/32"));
          if(values.length || Object.hasOwn(rule,field)) rule[field]=values;
        }
        article.querySelector("[data-plan-target]").textContent=planTargetLabel(rule.egress);
        article.querySelector("[data-plan-summary]").textContent=describe(rule); updatePreview();
      };
      rules.onclick=event=>{
        const article=event.target.closest("[data-plan-rule]"); if(!article||!canEdit())return;
        const i=Number(article.dataset.planRule), item=event.target.closest("[data-plan-move],[data-plan-delete-rule]"); if(!item)return;
        if(item.hasAttribute("data-plan-delete-rule")) {
          routeDraft.rules.splice(i,1); render();
          (rules.querySelector(`[data-plan-rule="${Math.min(i,routeDraft.rules.length-1)}"] [data-plan-delete-rule]`) || $("#q-route-add-rule")).focus();
          return;
        }
        const next=i+Number(item.dataset.planMove); if(next<0||next>=routeDraft.rules.length)return;
        [routeDraft.rules[i],routeDraft.rules[next]]=[routeDraft.rules[next],routeDraft.rules[i]]; render(next);
        const moved=rules.querySelector(`[data-plan-rule="${next}"]`);
        (moved.querySelector(`[data-plan-move="${item.dataset.planMove}"]:not(:disabled)`) || moved.querySelector("summary"))?.focus();
      };
      $("#q-route-import-button").onclick=()=>{
        if(!canEdit())return;
        const status=$("#q-route-import-status");
        try { routeDraft=importRoutePlan($("#q-route-import").value); $("#q-route-import").value=""; render(); status.textContent="Черновик заменён. Проверьте порядок и выходы."; }
        catch(error) { status.textContent=error instanceof SyntaxError?"Некорректный JSON.":error.message; }
      };
      button.onclick=async()=>{
        if(!canEdit()||inflight)return;
        let draft;
        try { draft=validateRoutePlan(routeDraft); } catch(error) { validation.textContent=error.message; validation.classList.add("q-route-invalid"); return; }
        inflight=true; button.disabled=true;
        invalidateRoutePreview(); localFeedback("#q-route-output-status"); validation.classList.remove("q-route-invalid");
        validation.textContent="Проверяем черновик…";
        try {
          const result=await attachedRequest("sidecar/preview",JSON.parse(draft));
          if(!alive() || JSON.stringify(routeDraft)!==draft || !previewAllowed())return;
          planAssert(result?.mutates_host===false && result.apply_available===false,"API не подтвердил безопасную проверку.");
          $("#q-route-result").textContent=JSON.stringify(result,null,2); $("#q-route-result-details").hidden=false;
          const review=$("#q-route-review"); review.textContent="Черновик проверен. Маршруты сервера не изменены."+(typeof result.hash==="string" && /^[0-9a-f]{64}$/.test(result.hash)?" SHA-256: "+result.hash:""); review.hidden=false;
          validation.textContent="Проверка успешна; применение недоступно."; validation.classList.remove("q-route-invalid");
        } catch(error) { if(alive() && JSON.stringify(routeDraft)===draft && previewAllowed()) validation.textContent=error.message; }
        finally { inflight=false; if(alive() && previewAllowed()) { try {validateRoutePlan(routeDraft); button.disabled=false;} catch (_) {button.disabled=true;} } }
      };
      render();
    };
    async function exportProfile(user) {
      if (saving || $("#q-refresh").disabled || !requireManagement("export_profile")) return;
      const current = open(label(user), "<p>Получаем профиль…</p>");
      try {
        const result = await attachedRequest("users/profile", {id:user.id});
        if (current !== generation || !modal.open) return;
        const url = result.qwdtt_url;
        if (result.id !== user.id || typeof url !== "string" || !url.startsWith("qwdtt://config?")) throw new Error();
        const params = new URL(url).searchParams;
        if (!params.get("pass") || !params.get("peer") || params.has("dk")) throw new Error();
        for (const field of ["raw", "direct"]) {
          const port = result[field + "Port"];
          if (port == null ? params.has(field) : (!Number.isInteger(port) || port < 1 || port > 65535 ||
              params.getAll(field).length !== 1 || params.get(field) !== String(port))) throw new Error();
        }
        content.innerHTML = `<p>Профиль даёт доступ к сети. Передавайте его только владельцу. Привязка устройства происходит при первом подключении с этим профилем, вручную API не привязывает.</p>
          <canvas role="img" aria-label="QR-код профиля"></canvas>
          <button class="q-primary">Скопировать ссылку</button>
          <details><summary>Показать ссылку</summary></details>`;
        const details = content.querySelector("details");
        details.ontoggle = () => {
          details.querySelector("textarea")?.remove();
          if (!details.open) return;
          const field = document.createElement("textarea");
          field.readOnly = true;
          field.spellcheck = false;
          field.setAttribute("aria-label","Ссылка профиля");
          field.value = url;
          details.append(field);
        };
        content.querySelector("button").onclick = async () => {
          try {
            await navigator.clipboard.writeText(url);
            if (generation === current) message.textContent = "Ссылка скопирована";
          } catch (_) {
            if (generation === current) message.textContent = "Откройте ссылку и скопируйте вручную.";
          }
        };
        try { drawProfileCode(content.querySelector("canvas"), url); }
        catch (_) {
          content.querySelector("canvas").remove();
          message.textContent = "QR-код недоступен. Используйте ссылку.";
        }
      } catch (error) {
        if (["native_auth_failed","native_tls_pin_mismatch","native_tls_failed"].includes(error.code)) {
          pause(connectionError(error.code));
        }
        if (generation === current) content.textContent = "Не удалось получить профиль.";
      }
    }

    // A successful HTTP envelope alone is not evidence that the intended mutation committed.
    function verifyReceipt(action, payload, receipt, knownIds, requestClock) {
      if (!receipt || !opaqueId(receipt.id)) throw new Error("Unconfirmed mutation receipt");
      if (action === "create" || action === "update") {
        if ("days" in payload) {
          // Native returns expiry, not requested days. Accept the request interval
          // plus bounded clock skew; larger discrepancies require reconciliation.
          const seconds = payload.days * 86400, skew = 300;
          const elapsed = requestClock?.endMono - requestClock?.startMono;
          const serverDate = requestClock?.serverDate;
          // Date is second-resolution and emitted after processing. The only
          // request allowance is bounded monotonic duration, never wallet/device
          // wall-clock jumps. Native clock can differ by at most 5 minutes.
          if (!Number.isFinite(elapsed) || elapsed < 0 || elapsed > 30000 || !Number.isFinite(serverDate)) throw new Error("Unconfirmed server clock");
          const serverSeconds = Math.floor(serverDate/1000);
          const earliest = serverSeconds + seconds - skew - Math.ceil(elapsed/1000) - 1;
          const latest = serverSeconds + seconds + skew + 1;
          if (!Number.isSafeInteger(payload.days) || !count(receipt.expires_at) ||
              !Number.isFinite(earliest) || !Number.isFinite(latest) || receipt.expires_at < earliest ||
              receipt.expires_at > latest || receipt.expires_at <= 0) throw new Error("Unconfirmed expiry receipt");
        }
        if ("vk_hash" in payload && receipt.vk_hash_present !== Boolean(payload.vk_hash)) throw new Error("Unconfirmed VK metadata");
      }
      if (action === "create") {
        if (knownIds.has(receipt.id) || (payload.label && receipt.label !== payload.label) ||
            ("max_devices" in payload && receipt.max_devices !== payload.max_devices) || receipt.is_deactivated !== false) {
          throw new Error("Unconfirmed create receipt");
        }
        knownIds.add(receipt.id);
        return;
      }
      if (!opaqueId(payload.id) || receipt.id !== payload.id) throw new Error("Unconfirmed target receipt");
      if (action === "delete") {
        if (receipt.deleted !== true) throw new Error("Unconfirmed delete receipt");
        knownIds.delete(receipt.id);
      } else if (action === "activate" || action === "deactivate") {
        if (receipt.is_deactivated !== (action === "deactivate")) throw new Error("Unconfirmed access state");
      } else if (action === "unbind-device") {
        if (!opaqueId(payload.device_id) || !Array.isArray(receipt.device_ids) ||
            !receipt.device_ids.every(opaqueId) || new Set(receipt.device_ids).size !== receipt.device_ids.length ||
            receipt.device_ids.includes(payload.device_id)) throw new Error("Unconfirmed device unbind");
      } else if (action === "update") {
        if (("label" in payload && receipt.label !== payload.label) ||
            ("max_devices" in payload && receipt.max_devices !== payload.max_devices)) throw new Error("Unconfirmed update receipt");
      } else throw new Error("Unsupported mutation");
    }
    async function submit(action, payload) {
      if (saving || $("#q-refresh").disabled || !requireManagement(action) || (action === "create" && remainingCapacity() < 1)) return;
      saving = true;
      const current = generation;
      const buttons = [...content.querySelectorAll("button")];
      buttons.forEach(button => button.disabled = true);
      message.textContent = "Сохраняем…";
      try {
        const requestClock = {startMono:performance.now()};
        const knownIds = new Set(users.map(user=>user.id));
        const receipt = await attachedRequest("users/" + action, payload,requestClock);
        verifyReceipt(action,payload,receipt,knownIds,requestClock);
        if (generation === current) {
          close();
          toast("Изменения сохранены");
        }
        saving = false;
        await refresh();
      } catch (error) {
        saving = false;
        if (error.status === 400 && error.code === "invalid_input" && managementAllows(action)) {
          // Only validation rejected locally is known not to reach the native server.
          if (generation !== current) return;
          message.textContent = "Проверьте значения полей.";
          buttons.forEach(button => button.disabled = false);
          return;
        }
        // A timeout can follow a committed write. Require reconciliation before any further mutation.
        const reason = ["native_auth_failed","native_tls_pin_mismatch","native_tls_failed"].includes(error.code)
          ? connectionError(error.code) : "Результат операции неизвестен. Нажмите «Обновить» и проверьте список перед повтором.";
        pause(reason);
        if (generation === current) message.textContent = "Закройте окно. " + reason;
      }
    }

    function edit(user) {
      if (saving || $("#q-refresh").disabled || !requireManagement()) return;
      if (!user && remainingCapacity() < 1) return;
      const editable = user ? can("update") : can("create");
      open(user ? label(user) : "Новый пользователь", editable ? `
        <form autocomplete="off">
          <label>Имя<input name="label" maxlength="64" required></label>
          <label>Хеш VK<input name="vk_hash" maxlength="4096" autocomplete="off" type="password" spellcheck="false" placeholder="${user ? "Оставить прежний" : "Необязательно"}"></label>
          <label>Срок в днях<input name="days" type="number" min="1" max="365" placeholder="${user ? "Не менять" : "По умолчанию"}"></label>
          <label>Лимит устройств<input name="max_devices" type="number" min="1" max="65535" placeholder="По умолчанию"></label>
          <button class="q-primary">${user ? "Сохранить" : "Создать"}</button>
        </form>` : "");
      const form = content.querySelector("form");
      if (form) {
        form.elements.label.value = user?.label || "";
        form.elements.max_devices.value = user?.max_devices ?? "";
        form.onsubmit = event => {
          event.preventDefault();
          const payload = user ? {id:user.id} : {};
          for (const [key,raw] of new FormData(form)) {
            const value = raw.trim();
            if (!value || (user && key === "max_devices" && Number(value) === user.max_devices)) continue;
            payload[key] = ["days","max_devices"].includes(key) ? Number(value) : value;
          }
          if (!payload.label) { message.textContent = "Укажите имя"; return; }
          submit(user ? "update" : "create", payload);
        };
      }
      if (!user) return;
      function action(title, key, extra = {}) {
        if (!can(key)) return;
        const button = document.createElement("button");
        button.textContent = title;
        if (key === "delete") button.className = "danger";
        button.onclick = () => {
          if (confirm(`${title} — ${label(user)}?`)) submit(key.replace("_","-"), {id:user.id, ...extra});
        };
        content.append(button);
      }
      const info = document.createElement("p");
      const ports = [["Raw",user.raw_port],["Direct",user.direct_port]]
        .filter(([,port]) => Number.isInteger(port) && port > 0 && port <= 65535)
        .map(([name,port]) => `${name} ${port}`);
      info.textContent = ports.length ? `Внешние порты · ${ports.join(" · ")}. Связность не проверена.` : "Внешние порты Raw и Direct не указаны.";
      content.append(info);
      const onlineInfo = document.createElement("p");
      onlineInfo.textContent = "Последний онлайн: API не предоставляет эту историю. Активных устройств сейчас: " + (activeCount(user) ?? "нет данных") + ".";
      content.append(onlineInfo);
      if (Array.isArray(user.device_ids)) {
        user.device_ids.forEach(id => {
          if (typeof id === "string" && /^[0-9a-f]{64}$/.test(id)) {
            action(`Отвязать устройство …${id.slice(-6)}`, "unbind_device", {device_id:id});
          }
        });
      }
      if (user.is_deactivated === true) action("Включить доступ", "activate");
      if (user.is_deactivated === false) action("Отключить доступ", "deactivate");
      action("Удалить пользователя", "delete");
    }

    const bulkTitles = {activate:"Включить доступ",deactivate:"Отключить доступ",unbind_device:"Отвязать устройства",delete:"Удалить пользователей"};
    async function runBatch(plan) {
      if (saving || $("#q-refresh").disabled || !requireManagement() || !plan.length || plan.length > 100 ||
          new Set(plan.map(op=>JSON.stringify([op.action,op.payload]))).size !== plan.length) return;
      const knownIds = new Set(users.map(user=>user.id));
      if (knownIds.size !== users.length) return;
      saving = true;
      const current = generation, progress = $("#q-bulk-result");
      const buttons = [...content.querySelectorAll("button")];
      buttons.forEach(button => button.disabled = true);
      $("#q-close").disabled = true;
      list();
      let done = 0;
      const update = text => { progress.textContent = text; if (generation === current && modal.open) message.textContent = text; };
      try {
        for (const operation of plan) {
          if (!managementAllows(operation.action)) throw new Error("management_stale");
          update(`Выполняется ${done+1} из ${plan.length}…`);
          const requestClock = {startMono:performance.now()};
          const receipt = await attachedRequest("users/" + operation.action, operation.payload,requestClock);
          verifyReceipt(operation.action,operation.payload,receipt,knownIds,requestClock);
          done++;
        }
        selected.clear();
        update(`Готово: подтверждено ${done} из ${plan.length} операций.`);
        if (generation === current && modal.open) close();
        toast(`Готово: ${done} операций`);
        saving = false;
        await refresh();
      } catch (error) {
        const reason = `Массовая операция остановлена: подтверждено ${done} из ${plan.length}. ${error.message === "management_stale" ? "Данные управления устарели. " : ""}Не повторяйте автоматически. Нажмите «Обновить» и проверьте список и остановившуюся операцию.`;
        update(reason);
        saving = false;
        pause(reason);
      } finally {
        saving = false; $("#q-close").disabled = false; bulkControls();
      }
    }
    function makeBulkPlan(action,rows) {
      if (!can(action) || !rows.length || rows.length > 100 || !rows.every(user=>opaqueId(user.id)) ||
          new Set(rows.map(user=>user.id)).size !== rows.length) return null;
      const plan = [];
      for (const user of rows) {
        if (action === "unbind_device") {
          if (!Array.isArray(user.device_ids) || !user.device_ids.every(opaqueId) ||
              new Set(user.device_ids).size !== user.device_ids.length) return null;
          for (const id of user.device_ids) {
            plan.push({action:"unbind-device",payload:{id:user.id,device_id:id}});
            if (plan.length > 100) return null;
          }
        } else if (action === "activate" || action === "deactivate") {
          if (typeof user.is_deactivated !== "boolean") return null;
          if ((action === "activate" && user.is_deactivated) || (action === "deactivate" && !user.is_deactivated)) {
            plan.push({action,payload:{id:user.id}});
          }
        } else if (action === "delete") plan.push({action,payload:{id:user.id}});
        else return null;
      }
      return plan.length <= 100 ? plan : null;
    }
    function applyBulk() {
      if (saving || $("#q-refresh").disabled || !requireManagement()) return;
      const action = $("#q-bulk-action").value, rows = visibleUsers().filter(user=>selected.has(user.id));
      const plan = makeBulkPlan(action,rows);
      if (!plan) { $("#q-bulk-result").textContent = "Недостаточно данных или превышен лимит 100 операций. Обновите список или уменьшите выбор."; return; }
      if (!plan.length) { $("#q-bulk-result").textContent = "Для выбранных пользователей действие уже выполнено или нет устройств."; return; }
      const names = rows.map(label).join(", ");
      if (!confirm(`${bulkTitles[action]}? Пользователей выбрано: ${rows.length}. Операций будет: ${plan.length}.
${names}
Операции выполняются последовательно и остановятся при ошибке.`)) return;
      runBatch(plan);
    }
    function bulkCreate() {
      if (saving || $("#q-refresh").disabled || !requireManagement("create")) return;
      const available = remainingCapacity();
      if (!available) return;
      open("Создать несколько пользователей", `<p>Доступно по лимиту API: ${available}. Создание идёт последовательно.</p>
        <form autocomplete="off">
          <label>Префикс имён<input name="prefix" maxlength="60" required placeholder="Например, Гость"></label>
          <label>Количество<input name="quantity" type="number" min="1" max="${available}" value="1" required></label>
          <label>Срок в днях<input name="days" type="number" min="1" max="365" value="30" required></label>
          <label>Лимит устройств<input name="max_devices" type="number" min="1" max="65535" value="1" required></label>
          <button class="q-primary">Создать</button>
        </form>`);
      const form = content.querySelector("form");
      form.onsubmit = event => {
        event.preventDefault();
        if (saving || !requireManagement("create")) return;
        const prefix = form.elements.prefix.value.trim(), quantity = Number(form.elements.quantity.value);
        const days = Number(form.elements.days.value), max_devices = Number(form.elements.max_devices.value);
        if (!prefix || prefix.length > 60 || !Number.isInteger(quantity) || quantity < 1 || quantity > remainingCapacity() ||
            !Number.isInteger(days) || days < 1 || days > 365 ||
            !Number.isInteger(max_devices) || max_devices < 1 || max_devices > 65535) {
          message.textContent = "Проверьте значения и доступный лимит."; return;
        }
        const names = Array.from({length:quantity},(_,i)=>prefix + " #" + (i+1));
        const existing = new Set(users.map(user=>label(user).toLocaleLowerCase()));
        if (names.some(name=>name.length>64 || existing.has(name.toLocaleLowerCase()))) {
          message.textContent = "Имя уже существует или слишком длинное. Укажите другой префикс."; return;
        }
        if (!confirm(`Создать ${quantity} пользователей на ${days} дней, лимит устройств ${max_devices}?
${names.join(", ")}`)) return;
        runBatch(names.map(label=>({action:"create",payload:{label,days,max_devices}})));
      };
    }
    $("#q-create").onclick = () => edit();
    $("#q-search").oninput = $("#q-filter").onchange = list;
    $("#q-sort").onchange = $("#q-order").onchange = list;
    $("#q-select-all").onchange = event => {
      if (paused || saving || !loaded) return;
      const rows = visibleUsers();
      for (const user of rows) if (event.target.checked) selected.add(user.id); else selected.delete(user.id);
      list();
    };
    $("#q-bulk-action").onchange = () => bulkControls();
    $("#q-bulk-apply").onclick = applyBulk;
    $("#q-bulk-create").onclick = bulkCreate;
    $("#q-refresh").onclick = () => refresh(true);
    $("#q-close").onclick = close;
    modal.oncancel = event => { if (saving) event.preventDefault(); else close(); };
    window.addEventListener("pagehide", close);
    window.addEventListener("hashchange", route);
    document.addEventListener("visibilitychange", () => {
      if (document.hidden && modal.open && !content.querySelector("form")) close();
      if (!document.hidden) {
        drawTelemetry(); // expire immediately on resume, before any HTTP request
        expireManagementIfStale();
        if (paused || modal.open || saving) refreshTelemetry(); else refresh();
      }
    });
    route();
    renderTelemetry(null);
    refresh();
    setInterval(() => { if (!document.hidden) { expireManagementIfStale(); if (paused || modal.open || saving) refreshTelemetry(); else refresh(); } }, 30000);
  }

  async function start() {
    let config;
    try {
      // Only trust an explicit server-rendered mode or the pre-attached panel's exact 404.
      const mode = document.querySelector('meta[name="panel-mode"]')?.content;
      config = mode === "legacy" ? null : await attachedRequest("capabilities");
      if (mode === "attached" && config === null) throw new Error();
      if (config?.mode === "legacy" && mode !== "attached") config = null;
      if (config !== null && config.mode !== "attached" && config.deployment?.mode !== "attached") {
        throw new Error("Неизвестный режим панели");
      }
    } catch (error) {
      $("#mode-pending p").textContent = error.message === "Untrusted attached origin" ? "Для подключённой панели требуется HTTPS. Только локальный тестовый адрес может использовать HTTP." : "Не удалось определить режим панели. Проверьте подключение и сеанс.";
      $("#mode-pending a").hidden = false;
      return;
    }
    const view = $(config ? "#attached-view" : "#legacy-view");
    document.body.className = config ? "attached" : "";
    document.body.replaceChildren($("#toast"), view.content);
    if (config) {
      attachedPanel(config.deployment || config);
      return;
    }
    restoreSidebarState();
    restoreTheme();
    restoreActiveTab();
    bindEvents();
    restoreUserAutoRefresh();
    Promise.all([loadOverview(), loadUsers(), loadVkHashes(), loadPanelVersion()]).catch((error) => toast(error.message, true));
    setInterval(() => loadOverview().catch(() => {}), 10000);
  }

  start();

  function drawProfileCode(canvas, url) {
    const bytes = new TextEncoder().encode(url);
    if (bytes.length > 2953) throw new RangeError();
    /* QRCode for JavaScript, Copyright (c) 2009 Kazuhiko Arase.
     * From qrcode-terminal 0.12.0, vendor/QRCode. Combined here without
     * CommonJS wrappers because the panel only serves app.js and app.css.
     * The word "QR Code" is a registered trademark of DENSO WAVE INCORPORATED.
     *
     * Permission is hereby granted, free of charge, to any person obtaining a copy
     * of this software and associated documentation files (the "Software"), to deal
     * in the Software without restriction, including without limitation the rights
     * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
     * copies of the Software, and to permit persons to whom the Software is
     * furnished to do so, subject to the following conditions:
     *
     * The above copyright notice and this permission notice shall be included in all
     * copies or substantial portions of the Software.
     *
     * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
     * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
     * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
     * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
     * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
     * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
     * SOFTWARE.
     */
    var QRMode = {
        MODE_NUMBER :       1 << 0,
        MODE_ALPHA_NUM :    1 << 1,
        MODE_8BIT_BYTE :    1 << 2,
        MODE_KANJI :        1 << 3
    };

    var QRMaskPattern = {
      PATTERN000 : 0,
      PATTERN001 : 1,
      PATTERN010 : 2,
      PATTERN011 : 3,
      PATTERN100 : 4,
      PATTERN101 : 5,
      PATTERN110 : 6,
      PATTERN111 : 7
    };

    var QRErrorCorrectLevel = {
      L : 1,
      M : 0,
      Q : 3,
      H : 2
    };

    var QRMath = {
      glog : function(n) {
        if (n < 1) {
          throw new Error("glog(" + n + ")");
        }
        return QRMath.LOG_TABLE[n];
      },
      gexp : function(n) {
        while (n < 0) {
          n += 255;
        }
        while (n >= 256) {
          n -= 255;
        }
        return QRMath.EXP_TABLE[n];
      },
      EXP_TABLE : new Array(256),
      LOG_TABLE : new Array(256)
    };
    for (var i = 0; i < 8; i++) {
      QRMath.EXP_TABLE[i] = 1 << i;
    }
    for (var i = 8; i < 256; i++) {
      QRMath.EXP_TABLE[i] = QRMath.EXP_TABLE[i - 4]
        ^ QRMath.EXP_TABLE[i - 5]
        ^ QRMath.EXP_TABLE[i - 6]
        ^ QRMath.EXP_TABLE[i - 8];
    }
    for (var i = 0; i < 255; i++) {
      QRMath.LOG_TABLE[QRMath.EXP_TABLE[i] ] = i;
    }

    function QR8bitByte(data) {
      this.mode = QRMode.MODE_8BIT_BYTE;
      this.data = data;
    }
    QR8bitByte.prototype = {
      getLength : function() {
        return this.data.length;
      },
      write : function(buffer) {
        for (var i = 0; i < this.data.length; i++) {
          buffer.put(this.data.charCodeAt(i), 8);
        }
      }
    };

    function QRBitBuffer() {
      this.buffer = [];
      this.length = 0;
    }
    QRBitBuffer.prototype = {
      get : function(index) {
        var bufIndex = Math.floor(index / 8);
        return ( (this.buffer[bufIndex] >>> (7 - index % 8) ) & 1) == 1;
      },
      put : function(num, length) {
        for (var i = 0; i < length; i++) {
          this.putBit( ( (num >>> (length - i - 1) ) & 1) == 1);
        }
      },
      getLengthInBits : function() {
        return this.length;
      },
      putBit : function(bit) {
        var bufIndex = Math.floor(this.length / 8);
        if (this.buffer.length <= bufIndex) {
          this.buffer.push(0);
        }
        if (bit) {
          this.buffer[bufIndex] |= (0x80 >>> (this.length % 8) );
        }
        this.length++;
      }
    };

    function QRPolynomial(num, shift) {
      if (num.length === undefined) {
        throw new Error(num.length + "/" + shift);
      }
      var offset = 0;
      while (offset < num.length && num[offset] === 0) {
        offset++;
      }
      this.num = new Array(num.length - offset + shift);
      for (var i = 0; i < num.length - offset; i++) {
        this.num[i] = num[i + offset];
      }
    }
    QRPolynomial.prototype = {
      get : function(index) {
        return this.num[index];
      },
      getLength : function() {
        return this.num.length;
      },
      multiply : function(e) {
        var num = new Array(this.getLength() + e.getLength() - 1);
        for (var i = 0; i < this.getLength(); i++) {
          for (var j = 0; j < e.getLength(); j++) {
            num[i + j] ^= QRMath.gexp(QRMath.glog(this.get(i) ) + QRMath.glog(e.get(j) ) );
          }
        }
        return new QRPolynomial(num, 0);
      },
      mod : function(e) {
        if (this.getLength() - e.getLength() < 0) {
          return this;
        }
        var ratio = QRMath.glog(this.get(0) ) - QRMath.glog(e.get(0) );
        var num = new Array(this.getLength() );
        for (var i = 0; i < this.getLength(); i++) {
          num[i] = this.get(i);
        }
        for (var x = 0; x < e.getLength(); x++) {
          num[x] ^= QRMath.gexp(QRMath.glog(e.get(x) ) + ratio);
        }
        return new QRPolynomial(num, 0).mod(e);
      }
    };

    function QRRSBlock(totalCount, dataCount) {
      this.totalCount = totalCount;
      this.dataCount  = dataCount;
    }
    QRRSBlock.RS_BLOCK_TABLE = [
      [1, 26, 19],
      [1, 26, 16],
      [1, 26, 13],
      [1, 26, 9],
      [1, 44, 34],
      [1, 44, 28],
      [1, 44, 22],
      [1, 44, 16],
      [1, 70, 55],
      [1, 70, 44],
      [2, 35, 17],
      [2, 35, 13],
      [1, 100, 80],
      [2, 50, 32],
      [2, 50, 24],
      [4, 25, 9],
      [1, 134, 108],
      [2, 67, 43],
      [2, 33, 15, 2, 34, 16],
      [2, 33, 11, 2, 34, 12],
      [2, 86, 68],
      [4, 43, 27],
      [4, 43, 19],
      [4, 43, 15],
      [2, 98, 78],
      [4, 49, 31],
      [2, 32, 14, 4, 33, 15],
      [4, 39, 13, 1, 40, 14],
      [2, 121, 97],
      [2, 60, 38, 2, 61, 39],
      [4, 40, 18, 2, 41, 19],
      [4, 40, 14, 2, 41, 15],
      [2, 146, 116],
      [3, 58, 36, 2, 59, 37],
      [4, 36, 16, 4, 37, 17],
      [4, 36, 12, 4, 37, 13],
      [2, 86, 68, 2, 87, 69],
      [4, 69, 43, 1, 70, 44],
      [6, 43, 19, 2, 44, 20],
      [6, 43, 15, 2, 44, 16],
      [4, 101, 81],
      [1, 80, 50, 4, 81, 51],
      [4, 50, 22, 4, 51, 23],
      [3, 36, 12, 8, 37, 13],
      [2, 116, 92, 2, 117, 93],
      [6, 58, 36, 2, 59, 37],
      [4, 46, 20, 6, 47, 21],
      [7, 42, 14, 4, 43, 15],
      [4, 133, 107],
      [8, 59, 37, 1, 60, 38],
      [8, 44, 20, 4, 45, 21],
      [12, 33, 11, 4, 34, 12],
      [3, 145, 115, 1, 146, 116],
      [4, 64, 40, 5, 65, 41],
      [11, 36, 16, 5, 37, 17],
      [11, 36, 12, 5, 37, 13],
      [5, 109, 87, 1, 110, 88],
      [5, 65, 41, 5, 66, 42],
      [5, 54, 24, 7, 55, 25],
      [11, 36, 12],
      [5, 122, 98, 1, 123, 99],
      [7, 73, 45, 3, 74, 46],
      [15, 43, 19, 2, 44, 20],
      [3, 45, 15, 13, 46, 16],
      [1, 135, 107, 5, 136, 108],
      [10, 74, 46, 1, 75, 47],
      [1, 50, 22, 15, 51, 23],
      [2, 42, 14, 17, 43, 15],
      [5, 150, 120, 1, 151, 121],
      [9, 69, 43, 4, 70, 44],
      [17, 50, 22, 1, 51, 23],
      [2, 42, 14, 19, 43, 15],
      [3, 141, 113, 4, 142, 114],
      [3, 70, 44, 11, 71, 45],
      [17, 47, 21, 4, 48, 22],
      [9, 39, 13, 16, 40, 14],
      [3, 135, 107, 5, 136, 108],
      [3, 67, 41, 13, 68, 42],
      [15, 54, 24, 5, 55, 25],
      [15, 43, 15, 10, 44, 16],
      [4, 144, 116, 4, 145, 117],
      [17, 68, 42],
      [17, 50, 22, 6, 51, 23],
      [19, 46, 16, 6, 47, 17],
      [2, 139, 111, 7, 140, 112],
      [17, 74, 46],
      [7, 54, 24, 16, 55, 25],
      [34, 37, 13],
      [4, 151, 121, 5, 152, 122],
      [4, 75, 47, 14, 76, 48],
      [11, 54, 24, 14, 55, 25],
      [16, 45, 15, 14, 46, 16],
      [6, 147, 117, 4, 148, 118],
      [6, 73, 45, 14, 74, 46],
      [11, 54, 24, 16, 55, 25],
      [30, 46, 16, 2, 47, 17],
      [8, 132, 106, 4, 133, 107],
      [8, 75, 47, 13, 76, 48],
      [7, 54, 24, 22, 55, 25],
      [22, 45, 15, 13, 46, 16],
      [10, 142, 114, 2, 143, 115],
      [19, 74, 46, 4, 75, 47],
      [28, 50, 22, 6, 51, 23],
      [33, 46, 16, 4, 47, 17],
      [8, 152, 122, 4, 153, 123],
      [22, 73, 45, 3, 74, 46],
      [8, 53, 23, 26, 54, 24],
      [12, 45, 15, 28, 46, 16],
      [3, 147, 117, 10, 148, 118],
      [3, 73, 45, 23, 74, 46],
      [4, 54, 24, 31, 55, 25],
      [11, 45, 15, 31, 46, 16],
      [7, 146, 116, 7, 147, 117],
      [21, 73, 45, 7, 74, 46],
      [1, 53, 23, 37, 54, 24],
      [19, 45, 15, 26, 46, 16],
      [5, 145, 115, 10, 146, 116],
      [19, 75, 47, 10, 76, 48],
      [15, 54, 24, 25, 55, 25],
      [23, 45, 15, 25, 46, 16],
      [13, 145, 115, 3, 146, 116],
      [2, 74, 46, 29, 75, 47],
      [42, 54, 24, 1, 55, 25],
      [23, 45, 15, 28, 46, 16],
      [17, 145, 115],
      [10, 74, 46, 23, 75, 47],
      [10, 54, 24, 35, 55, 25],
      [19, 45, 15, 35, 46, 16],
      [17, 145, 115, 1, 146, 116],
      [14, 74, 46, 21, 75, 47],
      [29, 54, 24, 19, 55, 25],
      [11, 45, 15, 46, 46, 16],
      [13, 145, 115, 6, 146, 116],
      [14, 74, 46, 23, 75, 47],
      [44, 54, 24, 7, 55, 25],
      [59, 46, 16, 1, 47, 17],
      [12, 151, 121, 7, 152, 122],
      [12, 75, 47, 26, 76, 48],
      [39, 54, 24, 14, 55, 25],
      [22, 45, 15, 41, 46, 16],
      [6, 151, 121, 14, 152, 122],
      [6, 75, 47, 34, 76, 48],
      [46, 54, 24, 10, 55, 25],
      [2, 45, 15, 64, 46, 16],
      [17, 152, 122, 4, 153, 123],
      [29, 74, 46, 14, 75, 47],
      [49, 54, 24, 10, 55, 25],
      [24, 45, 15, 46, 46, 16],
      [4, 152, 122, 18, 153, 123],
      [13, 74, 46, 32, 75, 47],
      [48, 54, 24, 14, 55, 25],
      [42, 45, 15, 32, 46, 16],
      [20, 147, 117, 4, 148, 118],
      [40, 75, 47, 7, 76, 48],
      [43, 54, 24, 22, 55, 25],
      [10, 45, 15, 67, 46, 16],
      [19, 148, 118, 6, 149, 119],
      [18, 75, 47, 31, 76, 48],
      [34, 54, 24, 34, 55, 25],
      [20, 45, 15, 61, 46, 16]
    ];
    QRRSBlock.getRSBlocks = function(typeNumber, errorCorrectLevel) {
      var rsBlock = QRRSBlock.getRsBlockTable(typeNumber, errorCorrectLevel);
      if (rsBlock === undefined) {
        throw new Error("bad rs block @ typeNumber:" + typeNumber + "/errorCorrectLevel:" + errorCorrectLevel);
      }
      var length = rsBlock.length / 3;
      var list = [];
      for (var i = 0; i < length; i++) {
        var count = rsBlock[i * 3 + 0];
        var totalCount = rsBlock[i * 3 + 1];
        var dataCount  = rsBlock[i * 3 + 2];
        for (var j = 0; j < count; j++) {
          list.push(new QRRSBlock(totalCount, dataCount) );
        }
      }
      return list;
    };
    QRRSBlock.getRsBlockTable = function(typeNumber, errorCorrectLevel) {
      switch(errorCorrectLevel) {
      case QRErrorCorrectLevel.L :
        return QRRSBlock.RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 0];
      case QRErrorCorrectLevel.M :
        return QRRSBlock.RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 1];
      case QRErrorCorrectLevel.Q :
        return QRRSBlock.RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 2];
      case QRErrorCorrectLevel.H :
        return QRRSBlock.RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 3];
      default :
        return undefined;
      }
    };

    var QRUtil = {
        PATTERN_POSITION_TABLE : [
            [],
            [6, 18],
            [6, 22],
            [6, 26],
            [6, 30],
            [6, 34],
            [6, 22, 38],
            [6, 24, 42],
            [6, 26, 46],
            [6, 28, 50],
            [6, 30, 54],
            [6, 32, 58],
            [6, 34, 62],
            [6, 26, 46, 66],
            [6, 26, 48, 70],
            [6, 26, 50, 74],
            [6, 30, 54, 78],
            [6, 30, 56, 82],
            [6, 30, 58, 86],
            [6, 34, 62, 90],
            [6, 28, 50, 72, 94],
            [6, 26, 50, 74, 98],
            [6, 30, 54, 78, 102],
            [6, 28, 54, 80, 106],
            [6, 32, 58, 84, 110],
            [6, 30, 58, 86, 114],
            [6, 34, 62, 90, 118],
            [6, 26, 50, 74, 98, 122],
            [6, 30, 54, 78, 102, 126],
            [6, 26, 52, 78, 104, 130],
            [6, 30, 56, 82, 108, 134],
            [6, 34, 60, 86, 112, 138],
            [6, 30, 58, 86, 114, 142],
            [6, 34, 62, 90, 118, 146],
            [6, 30, 54, 78, 102, 126, 150],
            [6, 24, 50, 76, 102, 128, 154],
            [6, 28, 54, 80, 106, 132, 158],
            [6, 32, 58, 84, 110, 136, 162],
            [6, 26, 54, 82, 110, 138, 166],
            [6, 30, 58, 86, 114, 142, 170]
        ],
        G15 : (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | (1 << 0),
        G18 : (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0),
        G15_MASK : (1 << 14) | (1 << 12) | (1 << 10)    | (1 << 4) | (1 << 1),
        getBCHTypeInfo : function(data) {
            var d = data << 10;
            while (QRUtil.getBCHDigit(d) - QRUtil.getBCHDigit(QRUtil.G15) >= 0) {
                d ^= (QRUtil.G15 << (QRUtil.getBCHDigit(d) - QRUtil.getBCHDigit(QRUtil.G15) ) );
            }
            return ( (data << 10) | d) ^ QRUtil.G15_MASK;
        },
        getBCHTypeNumber : function(data) {
            var d = data << 12;
            while (QRUtil.getBCHDigit(d) - QRUtil.getBCHDigit(QRUtil.G18) >= 0) {
                d ^= (QRUtil.G18 << (QRUtil.getBCHDigit(d) - QRUtil.getBCHDigit(QRUtil.G18) ) );
            }
            return (data << 12) | d;
        },
        getBCHDigit : function(data) {
            var digit = 0;
            while (data !== 0) {
                digit++;
                data >>>= 1;
            }
            return digit;
        },
        getPatternPosition : function(typeNumber) {
            return QRUtil.PATTERN_POSITION_TABLE[typeNumber - 1];
        },
        getMask : function(maskPattern, i, j) {
            switch (maskPattern) {
            case QRMaskPattern.PATTERN000 : return (i + j) % 2 === 0;
            case QRMaskPattern.PATTERN001 : return i % 2 === 0;
            case QRMaskPattern.PATTERN010 : return j % 3 === 0;
            case QRMaskPattern.PATTERN011 : return (i + j) % 3 === 0;
            case QRMaskPattern.PATTERN100 : return (Math.floor(i / 2) + Math.floor(j / 3) ) % 2 === 0;
            case QRMaskPattern.PATTERN101 : return (i * j) % 2 + (i * j) % 3 === 0;
            case QRMaskPattern.PATTERN110 : return ( (i * j) % 2 + (i * j) % 3) % 2 === 0;
            case QRMaskPattern.PATTERN111 : return ( (i * j) % 3 + (i + j) % 2) % 2 === 0;
            default :
                throw new Error("bad maskPattern:" + maskPattern);
            }
        },
        getErrorCorrectPolynomial : function(errorCorrectLength) {
            var a = new QRPolynomial([1], 0);
            for (var i = 0; i < errorCorrectLength; i++) {
                a = a.multiply(new QRPolynomial([1, QRMath.gexp(i)], 0) );
            }
            return a;
        },
        getLengthInBits : function(mode, type) {
            if (1 <= type && type < 10) {
                switch(mode) {
                case QRMode.MODE_NUMBER     : return 10;
                case QRMode.MODE_ALPHA_NUM  : return 9;
                case QRMode.MODE_8BIT_BYTE  : return 8;
                case QRMode.MODE_KANJI      : return 8;
                default :
                    throw new Error("mode:" + mode);
                }
            } else if (type < 27) {
                switch(mode) {
                case QRMode.MODE_NUMBER     : return 12;
                case QRMode.MODE_ALPHA_NUM  : return 11;
                case QRMode.MODE_8BIT_BYTE  : return 16;
                case QRMode.MODE_KANJI      : return 10;
                default :
                    throw new Error("mode:" + mode);
                }
            } else if (type < 41) {
                switch(mode) {
                case QRMode.MODE_NUMBER     : return 14;
                case QRMode.MODE_ALPHA_NUM  : return 13;
                case QRMode.MODE_8BIT_BYTE  : return 16;
                case QRMode.MODE_KANJI      : return 12;
                default :
                    throw new Error("mode:" + mode);
                }
            } else {
                throw new Error("type:" + type);
            }
        },
        getLostPoint : function(qrCode) {
            var moduleCount = qrCode.getModuleCount();
            var lostPoint = 0;
            var row = 0;
            var col = 0;
            for (row = 0; row < moduleCount; row++) {
                for (col = 0; col < moduleCount; col++) {
                    var sameCount = 0;
                    var dark = qrCode.isDark(row, col);
                    for (var r = -1; r <= 1; r++) {
                        if (row + r < 0 || moduleCount <= row + r) {
                            continue;
                        }
                        for (var c = -1; c <= 1; c++) {
                            if (col + c < 0 || moduleCount <= col + c) {
                                continue;
                            }
                            if (r === 0 && c === 0) {
                                continue;
                            }
                            if (dark === qrCode.isDark(row + r, col + c) ) {
                                sameCount++;
                            }
                        }
                    }
                    if (sameCount > 5) {
                        lostPoint += (3 + sameCount - 5);
                    }
                }
            }
            for (row = 0; row < moduleCount - 1; row++) {
                for (col = 0; col < moduleCount - 1; col++) {
                    var count = 0;
                    if (qrCode.isDark(row,     col    ) ) count++;
                    if (qrCode.isDark(row + 1, col    ) ) count++;
                    if (qrCode.isDark(row,     col + 1) ) count++;
                    if (qrCode.isDark(row + 1, col + 1) ) count++;
                    if (count === 0 || count === 4) {
                        lostPoint += 3;
                    }
                }
            }
            for (row = 0; row < moduleCount; row++) {
                for (col = 0; col < moduleCount - 6; col++) {
                    if (qrCode.isDark(row, col) &&
                            !qrCode.isDark(row, col + 1) &&
                             qrCode.isDark(row, col + 2) &&
                             qrCode.isDark(row, col + 3) &&
                             qrCode.isDark(row, col + 4) &&
                            !qrCode.isDark(row, col + 5) &&
                             qrCode.isDark(row, col + 6) ) {
                        lostPoint += 40;
                    }
                }
            }
            for (col = 0; col < moduleCount; col++) {
                for (row = 0; row < moduleCount - 6; row++) {
                    if (qrCode.isDark(row, col) &&
                            !qrCode.isDark(row + 1, col) &&
                             qrCode.isDark(row + 2, col) &&
                             qrCode.isDark(row + 3, col) &&
                             qrCode.isDark(row + 4, col) &&
                            !qrCode.isDark(row + 5, col) &&
                             qrCode.isDark(row + 6, col) ) {
                        lostPoint += 40;
                    }
                }
            }
            var darkCount = 0;
            for (col = 0; col < moduleCount; col++) {
                for (row = 0; row < moduleCount; row++) {
                    if (qrCode.isDark(row, col) ) {
                        darkCount++;
                    }
                }
            }
            var ratio = Math.abs(100 * darkCount / moduleCount / moduleCount - 50) / 5;
            lostPoint += ratio * 10;
            return lostPoint;
        }
    };

    function QRCode(typeNumber, errorCorrectLevel) {
      this.typeNumber = typeNumber;
      this.errorCorrectLevel = errorCorrectLevel;
      this.modules = null;
      this.moduleCount = 0;
      this.dataCache = null;
      this.dataList = [];
    }
    QRCode.prototype = {
      addData : function(data) {
        var newData = new QR8bitByte(data);
        this.dataList.push(newData);
        this.dataCache = null;
      },
      isDark : function(row, col) {
        if (row < 0 || this.moduleCount <= row || col < 0 || this.moduleCount <= col) {
          throw new Error(row + "," + col);
        }
        return this.modules[row][col];
      },
      getModuleCount : function() {
        return this.moduleCount;
      },
      make : function() {
        if (this.typeNumber < 1 ){
          var typeNumber = 1;
          for (typeNumber = 1; typeNumber < 40; typeNumber++) {
            var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, this.errorCorrectLevel);
            var buffer = new QRBitBuffer();
            var totalDataCount = 0;
            for (var i = 0; i < rsBlocks.length; i++) {
              totalDataCount += rsBlocks[i].dataCount;
            }
            for (var x = 0; x < this.dataList.length; x++) {
              var data = this.dataList[x];
              buffer.put(data.mode, 4);
              buffer.put(data.getLength(), QRUtil.getLengthInBits(data.mode, typeNumber) );
              data.write(buffer);
            }
            if (buffer.getLengthInBits() <= totalDataCount * 8)
              break;
          }
          this.typeNumber = typeNumber;
        }
        this.makeImpl(false, this.getBestMaskPattern() );
      },
      makeImpl : function(test, maskPattern) {
        this.moduleCount = this.typeNumber * 4 + 17;
        this.modules = new Array(this.moduleCount);
        for (var row = 0; row < this.moduleCount; row++) {
          this.modules[row] = new Array(this.moduleCount);
          for (var col = 0; col < this.moduleCount; col++) {
            this.modules[row][col] = null;//(col + row) % 3;
          }
        }
        this.setupPositionProbePattern(0, 0);
        this.setupPositionProbePattern(this.moduleCount - 7, 0);
        this.setupPositionProbePattern(0, this.moduleCount - 7);
        this.setupPositionAdjustPattern();
        this.setupTimingPattern();
        this.setupTypeInfo(test, maskPattern);
        if (this.typeNumber >= 7) {
          this.setupTypeNumber(test);
        }
        if (this.dataCache === null) {
          this.dataCache = QRCode.createData(this.typeNumber, this.errorCorrectLevel, this.dataList);
        }
        this.mapData(this.dataCache, maskPattern);
      },
      setupPositionProbePattern : function(row, col)  {
        for (var r = -1; r <= 7; r++) {
          if (row + r <= -1 || this.moduleCount <= row + r) continue;
          for (var c = -1; c <= 7; c++) {
            if (col + c <= -1 || this.moduleCount <= col + c) continue;
            if ( (0 <= r && r <= 6 && (c === 0 || c === 6) ) ||
                         (0 <= c && c <= 6 && (r === 0 || r === 6) ) ||
                         (2 <= r && r <= 4 && 2 <= c && c <= 4) ) {
              this.modules[row + r][col + c] = true;
            } else {
              this.modules[row + r][col + c] = false;
            }
          }
        }
      },
      getBestMaskPattern : function() {
        var minLostPoint = 0;
        var pattern = 0;
        for (var i = 0; i < 8; i++) {
          this.makeImpl(true, i);
          var lostPoint = QRUtil.getLostPoint(this);
          if (i === 0 || minLostPoint >  lostPoint) {
            minLostPoint = lostPoint;
            pattern = i;
          }
        }
        return pattern;
      },
      setupTimingPattern : function() {
        for (var r = 8; r < this.moduleCount - 8; r++) {
          if (this.modules[r][6] !== null) {
            continue;
          }
          this.modules[r][6] = (r % 2 === 0);
        }
        for (var c = 8; c < this.moduleCount - 8; c++) {
          if (this.modules[6][c] !== null) {
            continue;
          }
          this.modules[6][c] = (c % 2 === 0);
        }
      },
      setupPositionAdjustPattern : function() {
        var pos = QRUtil.getPatternPosition(this.typeNumber);
        for (var i = 0; i < pos.length; i++) {
          for (var j = 0; j < pos.length; j++) {
            var row = pos[i];
            var col = pos[j];
            if (this.modules[row][col] !== null) {
              continue;
            }
            for (var r = -2; r <= 2; r++) {
              for (var c = -2; c <= 2; c++) {
                if (Math.abs(r) === 2 ||
                                Math.abs(c) === 2 ||
                                (r === 0 && c === 0) ) {
                  this.modules[row + r][col + c] = true;
                } else {
                  this.modules[row + r][col + c] = false;
                }
              }
            }
          }
        }
      },
      setupTypeNumber : function(test) {
        var bits = QRUtil.getBCHTypeNumber(this.typeNumber);
            var mod;
        for (var i = 0; i < 18; i++) {
          mod = (!test && ( (bits >> i) & 1) === 1);
          this.modules[Math.floor(i / 3)][i % 3 + this.moduleCount - 8 - 3] = mod;
        }
        for (var x = 0; x < 18; x++) {
          mod = (!test && ( (bits >> x) & 1) === 1);
          this.modules[x % 3 + this.moduleCount - 8 - 3][Math.floor(x / 3)] = mod;
        }
      },
      setupTypeInfo : function(test, maskPattern) {
        var data = (this.errorCorrectLevel << 3) | maskPattern;
        var bits = QRUtil.getBCHTypeInfo(data);
            var mod;
        for (var v = 0; v < 15; v++) {
          mod = (!test && ( (bits >> v) & 1) === 1);
          if (v < 6) {
            this.modules[v][8] = mod;
          } else if (v < 8) {
            this.modules[v + 1][8] = mod;
          } else {
            this.modules[this.moduleCount - 15 + v][8] = mod;
          }
        }
        for (var h = 0; h < 15; h++) {
          mod = (!test && ( (bits >> h) & 1) === 1);
          if (h < 8) {
            this.modules[8][this.moduleCount - h - 1] = mod;
          } else if (h < 9) {
            this.modules[8][15 - h - 1 + 1] = mod;
          } else {
            this.modules[8][15 - h - 1] = mod;
          }
        }
        this.modules[this.moduleCount - 8][8] = (!test);
      },
      mapData : function(data, maskPattern) {
        var inc = -1;
        var row = this.moduleCount - 1;
        var bitIndex = 7;
        var byteIndex = 0;
        for (var col = this.moduleCount - 1; col > 0; col -= 2) {
          if (col === 6) col--;
          while (true) {
            for (var c = 0; c < 2; c++) {
              if (this.modules[row][col - c] === null) {
                var dark = false;
                if (byteIndex < data.length) {
                  dark = ( ( (data[byteIndex] >>> bitIndex) & 1) === 1);
                }
                var mask = QRUtil.getMask(maskPattern, row, col - c);
                if (mask) {
                  dark = !dark;
                }
                this.modules[row][col - c] = dark;
                bitIndex--;
                if (bitIndex === -1) {
                  byteIndex++;
                  bitIndex = 7;
                }
              }
            }
            row += inc;
            if (row < 0 || this.moduleCount <= row) {
              row -= inc;
              inc = -inc;
              break;
            }
          }
        }
      }
    };
    QRCode.PAD0 = 0xEC;
    QRCode.PAD1 = 0x11;
    QRCode.createData = function(typeNumber, errorCorrectLevel, dataList) {
      var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, errorCorrectLevel);
      var buffer = new QRBitBuffer();
      for (var i = 0; i < dataList.length; i++) {
        var data = dataList[i];
        buffer.put(data.mode, 4);
        buffer.put(data.getLength(), QRUtil.getLengthInBits(data.mode, typeNumber) );
        data.write(buffer);
      }
      var totalDataCount = 0;
      for (var x = 0; x < rsBlocks.length; x++) {
        totalDataCount += rsBlocks[x].dataCount;
      }
      if (buffer.getLengthInBits() > totalDataCount * 8) {
        throw new Error("code length overflow. (" +
                buffer.getLengthInBits() +
                ">" +
                totalDataCount * 8 +
                ")");
      }
      if (buffer.getLengthInBits() + 4 <= totalDataCount * 8) {
        buffer.put(0, 4);
      }
      while (buffer.getLengthInBits() % 8 !== 0) {
        buffer.putBit(false);
      }
      while (true) {
        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(QRCode.PAD0, 8);
        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(QRCode.PAD1, 8);
      }
      return QRCode.createBytes(buffer, rsBlocks);
    };
    QRCode.createBytes = function(buffer, rsBlocks) {
      var offset = 0;
      var maxDcCount = 0;
      var maxEcCount = 0;
      var dcdata = new Array(rsBlocks.length);
      var ecdata = new Array(rsBlocks.length);
      for (var r = 0; r < rsBlocks.length; r++) {
        var dcCount = rsBlocks[r].dataCount;
        var ecCount = rsBlocks[r].totalCount - dcCount;
        maxDcCount = Math.max(maxDcCount, dcCount);
        maxEcCount = Math.max(maxEcCount, ecCount);
        dcdata[r] = new Array(dcCount);
        for (var i = 0; i < dcdata[r].length; i++) {
          dcdata[r][i] = 0xff & buffer.buffer[i + offset];
        }
        offset += dcCount;
        var rsPoly = QRUtil.getErrorCorrectPolynomial(ecCount);
        var rawPoly = new QRPolynomial(dcdata[r], rsPoly.getLength() - 1);
        var modPoly = rawPoly.mod(rsPoly);
        ecdata[r] = new Array(rsPoly.getLength() - 1);
        for (var x = 0; x < ecdata[r].length; x++) {
                var modIndex = x + modPoly.getLength() - ecdata[r].length;
          ecdata[r][x] = (modIndex >= 0)? modPoly.get(modIndex) : 0;
        }
      }
      var totalCodeCount = 0;
      for (var y = 0; y < rsBlocks.length; y++) {
        totalCodeCount += rsBlocks[y].totalCount;
      }
      var data = new Array(totalCodeCount);
      var index = 0;
      for (var z = 0; z < maxDcCount; z++) {
        for (var s = 0; s < rsBlocks.length; s++) {
          if (z < dcdata[s].length) {
            data[index++] = dcdata[s][z];
          }
        }
      }
      for (var xx = 0; xx < maxEcCount; xx++) {
        for (var t = 0; t < rsBlocks.length; t++) {
          if (xx < ecdata[t].length) {
            data[index++] = ecdata[t][xx];
          }
        }
      }
      return data;
    };

    const code = new QRCode(0, QRErrorCorrectLevel.L);
    code.addData(String.fromCharCode(...bytes));
    code.make();
    const size = code.getModuleCount();
    canvas.width = canvas.height = (size + 8) * 6;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "white";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "black";
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (code.isDark(y, x)) ctx.fillRect((x + 4) * 6, (y + 4) * 6, 6, 6);
      }
    }
  }
})();
