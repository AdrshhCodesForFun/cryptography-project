const formatDate = (seconds) => new Date(Number(seconds) * 1000).toLocaleString();

for (const node of document.querySelectorAll("[data-time]")) {
  if (Number(node.dataset.time) > 0) node.textContent = formatDate(node.dataset.time);
}
for (const button of document.querySelectorAll("[data-toggle]")) {
  button.addEventListener("click", () => {
    const field = document.getElementById(button.dataset.toggle);
    field.type = field.type === "password" ? "text" : "password";
    button.textContent = field.type === "password" ? "Show" : "Hide";
  });
}
const password = document.querySelector("[data-strength]");
if (password) {
  function updateStrength() {
    const chars = Array.from(password.value);
    const common = /^(password|qwerty|123456|letmein|admin)[\d\W]*$/i.test(password.value);
    const repeated = /^(.{1,8})\1+$/u.test(password.value);
    let level = 0;
    if (chars.length) {
      level = 1;
      if (chars.length >= 15 && new Set(chars).size >= 6 && !common && !repeated) {
        level = chars.length >= 22 ? 3 : 2;
      }
    }
    const meter = document.getElementById("strength-bar");
    meter.value = level;
    meter.dataset.level = String(level);
    const labels = ["Enter a password", "Weak", "Medium", "Strong"];
    document.getElementById("strength").textContent = `${labels[level]} · Use 15 to 256 characters.`;
  }
  password.addEventListener("input", updateStrength);
  updateStrength();
}
const countdown = document.querySelector("[data-countdown]");
if (countdown) {
  function tick() {
    const seconds = Math.max(0, Math.ceil(Number(countdown.dataset.countdown) - Date.now() / 1000));
    countdown.textContent = `Remaining: ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
    if (!seconds) location.replace(location.pathname);
  }
  tick();
  setInterval(tick, 1000);
}
for (const form of document.querySelectorAll("[data-confirm]")) {
  form.addEventListener("submit", (event) => {
    if (!window.confirm(form.dataset.confirm)) event.preventDefault();
  });
}

function node(tag, value, className) {
  const result = document.createElement(tag);
  if (value !== undefined) result.textContent = value;
  if (className) result.className = className;
  return result;
}

function eventStyle(event) {
  if (event.endsWith("SUCCESS") || event === "ACCOUNT_UNLOCKED") return "success";
  if (event.endsWith("FAILED") || event === "ACCOUNT_LOCKED") return "danger";
  if (event.includes("ATTEMPT") || event.includes("UNAUTHORIZED") || event.includes("RATE")) return "warning";
  return "";
}

for (const badge of document.querySelectorAll("[data-event]")) {
  const style = eventStyle(badge.dataset.event);
  if (style) badge.classList.add(style);
}

function replace(id, ...children) {
  document.getElementById(id).replaceChildren(...children);
}

function list(id, values) {
  if (!values.length) return replace(id, node("p", "No matching activity.", "muted"));
  const items = values.map((value) => node("li", value));
  const ul = node("ul", undefined, "chart-list");
  ul.append(...items);
  replace(id, ul);
}

function canvas() {
  const chart = node("canvas");
  chart.width = 560;
  chart.height = 145;
  chart.setAttribute("aria-hidden", "true");
  return chart;
}

function doughnut(id, segments) {
  const legend = node("p", segments.map(([label, count]) => `${label}: ${count}`).join(" · "));
  const total = segments.reduce((sum, [, count]) => sum + count, 0);
  if (!total) return replace(id, node("p", "No data in this view."), legend);
  const chart = canvas();
  const ctx = chart.getContext("2d");
  let start = -Math.PI / 2;
  for (const [, count, color] of segments) {
    const end = start + 2 * Math.PI * count / total;
    if (count) {
      ctx.beginPath();
      ctx.arc(280, 72, 50, start, end);
      ctx.lineWidth = 19;
      ctx.strokeStyle = color;
      ctx.stroke();
    }
    start = end;
  }
  replace(id, chart, legend);
}

function timeline(id, rows, includeSuccess) {
  const active = rows.filter((row) => row.failed || (includeSuccess && row.success));
  if (!active.length) return list(id, []);
  const chart = canvas();
  const ctx = chart.getContext("2d");
  const max = Math.max(...active.map((row) => Math.max(row.failed, includeSuccess ? row.success : 0)));
  const gap = chart.width / rows.length;
  ctx.beginPath();
  ctx.strokeStyle = "#616b63";
  ctx.moveTo(0, 122);
  ctx.lineTo(chart.width, 122);
  ctx.stroke();
  rows.forEach((row, index) => {
    const x = index * gap + gap / 4;
    for (const [offset, count, color] of [
      [0, includeSuccess ? row.success : 0, "#8bc5a7"],
      [gap / 4, row.failed, "#ef9b91"],
    ]) {
      const height = count / max * 103;
      ctx.fillStyle = color;
      ctx.fillRect(x + offset, 122 - height, gap / 5, height);
    }
  });
  list(id, active.map((row) => `${row.day} UTC · ${includeSuccess ? `${row.success} successful, ` : ""}${row.failed} failed`));
  document.getElementById(id).prepend(chart);
}

function recentTable(rows) {
  if (!rows.length) return replace("recent", node("p", "No security events in this window."));
  const table = node("table");
  const columns = ["Username", "Event", "Time", "Current status", "Description"];
  const heading = table.createTHead().insertRow();
  heading.append(...columns.map((label) => node("th", label)));
  const body = table.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    tr.append(node("td", row.username || "Unknown"), node("td", row.event_type.replaceAll("_", " "), eventStyle(row.event_type)),
      node("td", formatDate(row.timestamp)), node("td", row.is_locked === null ? "—" : row.is_locked ? "Locked" : "Active"),
      node("td", row.description));
  }
  replace("recent", table);
}

const activityWindow = document.getElementById("activity-window");
if (activityWindow) {
  let generation = 0;
  async function refresh() {
    const current = ++generation;
    const status = document.getElementById("dashboard-status");
    try {
      const response = await fetch(`/api/admin/dashboard?hours=${activityWindow.value}`);
      if ((response.status === 401 || response.status === 403) && current === generation) {
        for (const id of ["metrics", "outcomes", "account-status", "trend", "daily-failed", "targets", "lockouts", "recent"]) {
          replace(id);
        }
      }
      if (!response.ok) throw new Error("Unable to load dashboard");
      const data = await response.json();
      if (current !== generation) return;
      replace("metrics", ...Object.entries(data.metrics).map(([label, value]) => {
        const card = node("article");
        card.append(node("small", label), node("strong", value === null ? "—" : label === "Success rate" ? `${value}%` : value));
        return card;
      }));
      doughnut("outcomes", [["Successful", data.metrics.Successful, "#8bc5a7"], ["Failed", data.metrics.Failed, "#ef9b91"]]);
      doughnut("account-status", [["Active", data.metrics.Active, "#8bc5a7"], ["Locked", data.metrics.Locked, "#ef9b91"]]);
      timeline("trend", data.trends, true);
      timeline("daily-failed", data.trends, false);
      list("targets", data.targets.map((row) => `${row.username} · ${row.failures} failed attempts`));
      list("lockouts", data.lockouts.map((row) => `${row.username} · ${formatDate(row.timestamp)}`));
      recentTable(data.recent);
      status.textContent = "";
    } catch {
      if (current === generation) status.textContent = "Could not refresh security data. Check your session and try again.";
    }
  }
  activityWindow.addEventListener("change", refresh);
  refresh();
  setInterval(refresh, 20000);
}
