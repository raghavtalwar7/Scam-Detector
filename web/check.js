const verdicts = {
  likely_scam: { label: "Likely a scam", icon: "×" },
  suspicious: { label: "Suspicious", icon: "!" },
  likely_safe: { label: "Likely safe", icon: "✓" },
};
const labels = {
  impersonation: "Uses a trusted name",
  urgency: "Pressure to act quickly",
  reward: "Promise of a reward",
  trust_building: "Tries to earn your trust",
  payment_request: "Asks for money",
  sensitive_information_request: "Asks for private information",
  channel_switch: "Asks you to use a link or contact",
  lookalike_link: "Link looks like a known site",
  obscured_link: "Link hides where it goes",
  suspicious_link: "Suspicious link",
};
const rulesOnlyReasons = {
  not_configured: "The AI check isn’t set up.",
  unsupported_provider: "The AI check isn’t set up.",
  rate_limited: "The AI check has reached its request limit.",
  timeout: "The AI check took too long.",
  provider_error: "The AI check is unavailable.",
  invalid_response: "The AI check returned an unusable result.",
};

const byId = (id) => document.getElementById(id);
const form = byId("check-form");
const messageField = byId("message");
const senderField = byId("sender");
const result = byId("result");
const statusMessage = byId("status");
const checkButton = form.querySelector('button[type="submit"]');
const themeButton = byId("theme-toggle");
const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
const themeKey = "second-look-theme";
let themePreference;

try {
  const savedTheme = localStorage.getItem(themeKey);
  if (savedTheme === "light" || savedTheme === "dark") themePreference = savedTheme;
} catch {
  // The theme still works for this page when browser storage is unavailable.
}

function applyTheme() {
  const theme = themePreference ?? (systemTheme.matches ? "dark" : "light");
  document.documentElement.dataset.theme = theme;
  byId("theme-label").textContent = theme === "dark" ? "Light mode" : "Dark mode";
}

themeButton.addEventListener("click", () => {
  themePreference = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme();
  try {
    localStorage.setItem(themeKey, themePreference);
  } catch {
    // The current page already has the chosen theme.
  }
});
systemTheme.addEventListener("change", applyTheme);
applyTheme();
themeButton.hidden = false;

function highlight(message, tactics) {
  const ranges = [];
  for (const { quote } of tactics) {
    let start = message.indexOf(quote);
    while (start !== -1) {
      ranges.push([start, start + quote.length]);
      start = message.indexOf(quote, start + 1);
    }
  }
  ranges.sort(([a], [b]) => a - b);
  const merged = [];
  for (const [start, end] of ranges) {
    const previous = merged.at(-1);
    if (previous && start < previous[1]) {
      previous[1] = Math.max(previous[1], end);
    } else {
      merged.push([start, end]);
    }
  }

  const preview = byId("preview");
  preview.replaceChildren();
  let position = 0;
  for (const [start, end] of merged) {
    const mark = document.createElement("mark");
    mark.textContent = message.slice(start, end);
    preview.append(message.slice(position, start), mark);
    position = end;
  }
  preview.append(message.slice(position));
}

function renderClues(tactics, evidence) {
  const items = tactics.map(({ name, quote, why }) => {
    const item = document.createElement("li");
    const tag = document.createElement("span");
    tag.className = "clue-tag";
    tag.textContent = labels[name];
    const phrase = document.createElement("span");
    phrase.className = "clue-quote";
    phrase.textContent = "“" + quote + "”";
    const detail = document.createElement("p");
    detail.className = "clue-detail";
    detail.textContent = why;
    item.append(tag, " ", phrase, detail);
    return item;
  });
  const explanations = new Set(tactics.map(({ why }) => why));
  for (const { detail } of evidence) {
    if (explanations.has(detail)) continue;
    const item = document.createElement("li");
    item.textContent = detail;
    items.push(item);
  }
  byId("clues").replaceChildren(...items);
  byId("explanations").hidden = !items.length;
  return items.length > 0;
}

function renderList(id, lines) {
  const items = lines.map((line) => {
    const item = document.createElement("li");
    item.textContent = line;
    return item;
  });
  byId(id).replaceChildren(...items);
}

function showResult(message, data) {
  const heading = byId("verdict");
  const { label, icon } = verdicts[data.verdict];
  result.dataset.verdict = data.verdict;
  heading.textContent = label;
  byId("verdict-icon").textContent = icon;
  const reason = rulesOnlyReasons[data.llm_status] ?? "";
  byId("analysis-source").textContent = data.analysis_source === "llm"
    ? "Checked with rules and AI."
    : ("Checked with rules only. " + reason).trim();

  const tactics = data.tactics.filter(({ quote }) => quote && message.includes(quote));
  highlight(message, tactics);
  const hasClues = renderClues(tactics, data.evidence);
  byId("uncertain").hidden = hasClues || data.verdict !== "suspicious";
  renderList("next-steps", data.next_steps);
  renderList("aftermath", data.aftermath);
  byId("recovery").open = data.verdict !== "likely_safe";
  showStatus("");
  result.hidden = false;
  heading.focus();
}

function showStatus(text, isError = false) {
  statusMessage.classList.toggle("is-error", isError);
  statusMessage.textContent = text;
}

function showFieldError(field, text) {
  field.setAttribute("aria-invalid", "true");
  byId(field.id + "-error").textContent = text;
  field.focus();
}

const screenshotField = byId("screenshot");

for (const field of [messageField, senderField, screenshotField]) {
  field.addEventListener("input", () => {
    if (field.hasAttribute("aria-invalid")) {
      field.removeAttribute("aria-invalid");
      byId(field.id + "-error").textContent = "";
    }
  });
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (checkButton.hasAttribute("aria-disabled")) return;

  const message = messageField.value;
  const sender = senderField.value;
  const screenshot = screenshotField.files[0];
  result.hidden = true;
  byId("preview").replaceChildren();
  byId("clues").replaceChildren();
  showStatus("");
  if (screenshot && screenshot.size > 2 * 1024 * 1024) {
    showFieldError(screenshotField, "Choose an image up to 2 MB.");
    return;
  }
  if (!screenshot && !message.trim()) {
    showFieldError(messageField, "Paste a message to check.");
    return;
  }
  if (!screenshot && [...message].length > 8000) {
    showFieldError(messageField, "Shorten the message to 8,000 characters or fewer.");
    return;
  }
  if (!screenshot && [...sender].length > 256) {
    showFieldError(senderField, "Shorten the sender to 256 characters or fewer.");
    return;
  }

  checkButton.setAttribute("aria-disabled", "true");
  checkButton.textContent = "Checking…";
  const action = screenshot ? "Reading your screenshot." : "Checking your message.";
  showStatus(action + " If the free server is asleep, it may take about 30 seconds to wake up.");
  try {
    const response = screenshot
      ? await fetch("/check/screenshot", { method: "POST", body: screenshot })
      : await fetch("/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message, sender }),
        });
    const data = await response.json();
    if (!response.ok) {
      if (screenshot && typeof data.detail === "string") {
        showStatus(data.detail, true);
        return;
      }
      throw new Error("Check failed");
    }
    showResult(screenshot ? data.message : message, data);
  } catch {
    showStatus("We couldn’t check this message. Please try again.", true);
  } finally {
    checkButton.removeAttribute("aria-disabled");
    checkButton.textContent = "Check message";
  }
});
checkButton.disabled = false;
