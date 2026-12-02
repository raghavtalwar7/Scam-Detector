const verdicts = {
  likely_scam: { label: "Likely a scam", icon: "×" },
  suspicious: { label: "Suspicious", icon: "!" },
  likely_safe: { label: "Likely safe", icon: "✓" },
};
const labels = {
  impersonation: ["Uses a trusted name", "Impersonation"],
  urgency: ["Pressure to act quickly", "Pressure"],
  reward: ["Promise of a reward", "Reward"],
  trust_building: ["Tries to earn your trust", "Trust"],
  payment_request: ["Asks for money", "Payment"],
  sensitive_information_request: ["Asks for private information", "Private details"],
  channel_switch: ["Asks you to use a link or contact", "New contact"],
  lookalike_link: ["Link looks like a known site", "Lookalike link"],
  obscured_link: ["Link hides where it goes", "Hidden link"],
  suspicious_link: ["Suspicious link", "Suspicious link"],
};
const rulesOnlyReasons = {
  not_configured: "The AI check isn’t set up.",
  unsupported_provider: "The AI check isn’t set up.",
  rate_limited: "The AI check has reached its request limit.",
  timeout: "The AI check took too long.",
  provider_error: "The AI check is unavailable.",
  invalid_response: "The AI check returned an unusable result.",
};
const examples = {
  parcel: "India Post: We couldn’t deliver your parcel. Pay ₹49 within 24 hours at https://indiapost-redelivery.example/pay",
  upi: "PhonePe cashback: ₹2,500 paane ke liye collect request approve karo. UPI PIN daalo.",
  safe: "SBI: A/c XX4821 debited by ₹350.00 via UPI. If this wasn’t you, contact SBI through its official app.",
};

const byId = (id) => document.getElementById(id);
const form = byId("check-form");
const messageField = byId("message");
const senderField = byId("sender");
const result = byId("result");
const checkButton = form.querySelector('button[type="submit"]');
const checkLabel = byId("check-label");
const checkArrow = byId("check-arrow");
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
const themeButton = byId("theme-toggle");
const themeKey = "second-look-theme";
const tabs = [...byId("input-tabs").querySelectorAll('[role="tab"]')];
const screenshotField = byId("screenshot");
const dropZone = byId("drop-zone");
const chooseScreenshot = byId("choose-screenshot");
const removeScreenshot = byId("remove-screenshot");
const screenshotImage = byId("screenshot-image");
const checkingPanel = byId("checking-panel");
const copyStatus = byId("copy-status");
const copyFallback = byId("copy-fallback");
let themePreference;
let selectedTab = tabs[0];
let screenshot;
let previewURL;
let pendingExample;
let exampleFrame;
let checkingTimer;
let shareSummary = "";
let conversationLanguage;
let resultLabels = {};

function resultText(key, fallback = key) {
  return resultLabels[key] ?? fallback;
}

try {
  const savedTheme = localStorage.getItem(themeKey);
  if (savedTheme === "light" || savedTheme === "dark") themePreference = savedTheme;
} catch {
  // The theme works for this page when browser storage is unavailable.
}

function activeTheme() {
  return themePreference ?? (systemTheme.matches ? "dark" : "light");
}

function applyTheme() {
  const theme = activeTheme();
  document.documentElement.dataset.theme = theme;
  byId("theme-label").textContent = theme === "dark" ? "Light mode" : "Dark mode";
  byId("sun-icon").hidden = theme !== "dark";
  byId("moon-icon").hidden = theme !== "light";
}

themeButton.addEventListener("click", () => {
  themePreference = activeTheme() === "dark" ? "light" : "dark";
  if (!reduceMotion.matches && document.startViewTransition) {
    document.startViewTransition(applyTheme);
  } else {
    applyTheme();
  }
  try {
    localStorage.setItem(themeKey, themePreference);
  } catch {
    // The current page already has the chosen theme.
  }
});
systemTheme.addEventListener("change", applyTheme);
applyTheme();
themeButton.hidden = false;

function selectTab(tab) {
  selectedTab = tab;
  for (const candidate of tabs) {
    const active = candidate === tab;
    candidate.setAttribute("aria-selected", String(active));
    candidate.tabIndex = active ? 0 : -1;
    byId(candidate.getAttribute("aria-controls")).hidden = !active;
  }
  tab.focus();
}

const tabNavigation = {
  ArrowLeft: (index) => (index + tabs.length - 1) % tabs.length,
  ArrowRight: (index) => (index + 1) % tabs.length,
  Home: () => 0,
  End: () => tabs.length - 1,
};
for (const tab of tabs) {
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (event) => {
    const next = tabNavigation[event.key];
    if (!next) return;
    event.preventDefault();
    selectTab(tabs[next(tabs.indexOf(tab))]);
  });
}

function clearFieldError(field) {
  field.removeAttribute("aria-invalid");
  byId(field.id + "-error").textContent = "";
}

function showFieldError(field, text) {
  field.setAttribute("aria-invalid", "true");
  byId(field.id + "-error").textContent = text;
  field.focus();
}

function cancelExample() {
  cancelAnimationFrame(exampleFrame);
  pendingExample = undefined;
}

function finishExample() {
  if (!pendingExample) return;
  messageField.value = pendingExample.text;
  byId("example-status").textContent = pendingExample.label + " example added.";
  cancelExample();
}

for (const button of byId("examples").querySelectorAll("button")) {
  button.addEventListener("click", () => {
    cancelExample();
    clearFieldError(messageField);
    clearFieldError(senderField);
    senderField.value = "";
    byId("example-status").textContent = "";
    pendingExample = { text: examples[button.dataset.example], label: button.textContent.trim() };
    if (reduceMotion.matches) {
      finishExample();
      return;
    }

    const start = performance.now();
    const text = pendingExample.text;
    messageField.value = "";
    function type(now) {
      const elapsed = now - start;
      if (elapsed >= 360) {
        finishExample();
      } else {
        messageField.value = text.slice(0, Math.floor(text.length * elapsed / 360));
        exampleFrame = requestAnimationFrame(type);
      }
    }
    exampleFrame = requestAnimationFrame(type);
  });
}
messageField.addEventListener("input", () => {
  cancelExample();
  clearFieldError(messageField);
});
senderField.addEventListener("input", () => clearFieldError(senderField));

function updateScreenshot(file) {
  if (previewURL) URL.revokeObjectURL(previewURL);
  previewURL = file ? URL.createObjectURL(file) : undefined;
  screenshot = file;
  byId("screenshot-preview").hidden = !file;
  removeScreenshot.hidden = !file;
  byId("drop-help").hidden = Boolean(file);
  dropZone.classList.toggle("has-file", Boolean(file));
  byId("choose-label").textContent = file ? "Replace screenshot" : "Choose a screenshot";
  byId("screenshot-name").textContent = file?.name ?? "";
  if (file) {
    const url = previewURL;
    screenshotImage.src = url;
    screenshotImage.decode().catch(() => {
      if (previewURL === url) setScreenshotError("We couldn’t open this image. Choose a different screenshot.");
    });
  } else {
    screenshotImage.removeAttribute("src");
  }
}

function setScreenshotError(text) {
  updateScreenshot();
  chooseScreenshot.setAttribute("aria-invalid", "true");
  byId("screenshot-error").textContent = text;
  byId("screenshot-status").textContent = "";
}

function selectScreenshot(files) {
  if (files.length === 0) return;
  if (files.length !== 1) {
    setScreenshotError("Choose one screenshot at a time.");
    return;
  }

  const file = files[0];
  const supported = file.type
    ? ["image/png", "image/jpeg", "image/webp"].includes(file.type)
    : /\.(png|jpe?g|webp)$/i.test(file.name);
  if (!supported || file.size === 0) {
    setScreenshotError("Choose a PNG, JPEG, or WebP screenshot.");
    return;
  }
  if (file.size > 2 * 1024 * 1024) {
    setScreenshotError("Choose an image up to 2 MB.");
    return;
  }

  chooseScreenshot.removeAttribute("aria-invalid");
  byId("screenshot-error").textContent = "";
  updateScreenshot(file);
  byId("screenshot-status").textContent = file.name + " selected.";
}

chooseScreenshot.addEventListener("click", () => screenshotField.click());
screenshotField.addEventListener("change", () => {
  selectScreenshot(screenshotField.files);
  screenshotField.value = "";
});
removeScreenshot.addEventListener("click", () => {
  updateScreenshot();
  chooseScreenshot.focus();
  byId("screenshot-status").textContent = "Screenshot removed.";
});

for (const type of ["dragover", "drop"]) {
  window.addEventListener(type, (event) => {
    if (event.dataTransfer.types.includes("Files")) event.preventDefault();
  });
}
dropZone.addEventListener("dragover", (event) => {
  if (!event.dataTransfer.types.includes("Files")) return;
  event.preventDefault();
  event.dataTransfer.dropEffect = "copy";
  dropZone.classList.add("is-dragging");
});
dropZone.addEventListener("dragleave", (event) => {
  if (!dropZone.contains(event.relatedTarget)) dropZone.classList.remove("is-dragging");
});
dropZone.addEventListener("drop", (event) => {
  if (!event.dataTransfer.types.includes("Files")) return;
  event.preventDefault();
  dropZone.classList.remove("is-dragging");
  selectScreenshot(event.dataTransfer.files);
});

function highlight(message, tactics) {
  const ranges = [];
  for (const { name, quote } of tactics) {
    let start = message.indexOf(quote);
    while (start !== -1) {
      ranges.push({ start, end: start + quote.length, tag: resultText(name, labels[name][1]) });
      start = message.indexOf(quote, start + 1);
    }
  }
  ranges.sort((a, b) => a.start - b.start);
  const merged = [];
  for (const { start, end, tag } of ranges) {
    const previous = merged.at(-1);
    if (previous && start < previous.end) {
      previous.end = Math.max(previous.end, end);
      previous.tags.add(tag);
    } else {
      merged.push({ start, end, tags: new Set([tag]) });
    }
  }

  const preview = byId("preview");
  preview.replaceChildren();
  let position = 0;
  merged.forEach(({ start, end, tags }, index) => {
    const mark = document.createElement("mark");
    mark.textContent = message.slice(start, end);
    mark.style.setProperty("--highlight-delay", Math.min(index, 4) * 40 + "ms");
    const badge = document.createElement("span");
    badge.className = "inline-clue";
    badge.setAttribute("aria-hidden", "true");
    badge.textContent = [...tags].join(" · ");
    preview.append(message.slice(position, start), mark, badge);
    position = end;
  });
  preview.append(message.slice(position));
}

function renderClues(tactics, evidence) {
  const items = tactics.map(({ name, quote, why }) => {
    const item = document.createElement("li");
    const tag = document.createElement("span");
    tag.className = "clue-tag";
    tag.textContent = resultText(name, labels[name][0]);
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

let currentFeedback = null;
const feedbackButtons = [byId("vote-right"), byId("vote-wrong")];
const feedbackShare = byId("feedback-share");

function showReport(report) {
  const section = byId("report");
  section.hidden = !report;
  section.open = false;
  byId("report-text").value = report?.text ?? "";
  byId("report-status").textContent = "";
  byId("report-links").replaceChildren();
  if (!report) return;
  byId("report-heading").textContent = report.title;
  byId("report-places").textContent = report.places;
  byId("copy-report").textContent = resultText("Copy report");
  for (const { label, url, instruction } of report.links) {
    const item = document.createElement("li");
    const link = document.createElement("a");
    link.href = url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = label;
    item.append(instruction + " ", link, ".");
    byId("report-links").append(item);
  }
  for (const step of [report.bank, report.upi]) {
    const item = document.createElement("li");
    item.textContent = step;
    byId("report-links").append(item);
  }
}

byId("copy-report").addEventListener("click", async () => {
  const current = currentFeedback;
  const field = byId("report-text");
  try {
    await navigator.clipboard.writeText(field.value);
    if (current === currentFeedback) byId("report-status").textContent = resultText("Report copied.");
  } catch {
    if (current !== currentFeedback) return;
    field.focus();
    field.select();
    byId("report-status").textContent = resultText("Select and copy the report text.");
  }
});

function showFeedback(message, verdict, language) {
  currentFeedback = { message, verdict, language };
  byId("feedback-heading").textContent = resultText("Was this result right?");
  byId("feedback-prompt").textContent = resultText("Share this message anonymously to improve the checker?");
  byId("feedback-privacy").textContent = resultText(
    "We remove phone numbers and emails before saving the text. Other private details may remain. Share only if you’re comfortable."
  );
  feedbackButtons[0].textContent = resultText("👍 Right");
  feedbackButtons[1].textContent = resultText("👎 Wrong");
  feedbackShare.checked = false;
  setFeedbackBusy(false);
  byId("feedback-options").hidden = false;
  byId("feedback-status").textContent = "";
}

function setFeedbackBusy(busy) {
  feedbackShare.disabled = busy;
  for (const button of feedbackButtons) button.disabled = busy;
}

async function submitFeedback(vote) {
  const current = currentFeedback;
  if (!current || feedbackShare.disabled) return;
  const share = feedbackShare.checked;
  const { verdict, language, message } = current;
  setFeedbackBusy(true);
  byId("feedback-status").textContent = "";
  try {
    current.submission ??= Array.from(crypto.getRandomValues(new Uint32Array(4)), (word) =>
      word.toString(16).padStart(8, "0")
    ).join("");
    const response = await fetch("/feedback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ submission: current.submission, verdict, language, vote, share, ...(share ? { message } : {}) }),
    });
    if (!response.ok) throw new Error("Feedback failed");
    const { shared } = await response.json();
    if (current !== currentFeedback) return;
    byId("feedback-options").hidden = true;
    byId("feedback-status").textContent = resultText(
      shared ? "Thanks. Your message was shared without phone numbers or emails." : "Thanks for your feedback."
    );
    delete current.message;
  } catch {
    if (current !== currentFeedback) return;
    setFeedbackBusy(false);
    byId("feedback-status").textContent = resultText("Couldn't save your feedback. Try again.");
  }
}

feedbackButtons[0].addEventListener("click", () => submitFeedback("right"));
feedbackButtons[1].addEventListener("click", () => submitFeedback("wrong"));

function showResult(message, data, fromScreenshot) {
  const heading = byId("verdict");
  const { label: englishLabel, icon } = verdicts[data.verdict];
  conversationLanguage = data.language ?? "en";
  result.lang = conversationLanguage === "hinglish" ? "hi-Latn" : conversationLanguage;
  resultLabels = data.labels ?? {};
  const label = resultText(englishLabel);
  const score = Math.round(data.score * 100);
  result.dataset.verdict = data.verdict;
  heading.textContent = label;
  byId("verdict-icon").textContent = icon;
  byId("score-value").textContent = score + " / 100";
  byId("score-meter").setAttribute("aria-valuenow", score);
  byId("score-fill").style.setProperty("--score", score / 100);
  const reason = rulesOnlyReasons[data.llm_status] ?? "";
  byId("analysis-source").textContent = data.analysis_source === "llm"
    ? resultText("Checked with rules and AI.")
    : resultText("Only basic checks ran.", ("Checked with rules only. " + reason).trim());

  byId("preview-heading").textContent = resultText(fromScreenshot ? "Text from your screenshot" : "Your message");
  byId("score-label").textContent = resultText("Scam risk score");
  byId("clues-heading").textContent = resultText("What stood out", "What we noticed");
  byId("links-heading").textContent = resultText("Link checks");
  byId("advice-heading").textContent = resultText("What to do");
  byId("recovery-heading").textContent = resultText("I already clicked or paid");
  byId("copy-label").textContent = resultText("Copy summary", "Copy to share");
  byId("share-label").textContent = resultText("Select and copy this summary");
  byId("uncertain").textContent = resultText(
    "We couldn’t check enough to tell. Verify the message using a contact you trust."
  );
  const tactics = data.tactics.filter(({ name, quote }) => labels[name] && quote && message.includes(quote));
  highlight(message, tactics);
  const linkCheckTypes = new Set(["link_destination", "domain_age", "flagged_url", "safe_browsing_clear"]);
  const linkChecks = data.evidence.filter(({ check }) => linkCheckTypes.has(check));
  const otherEvidence = data.evidence.filter(({ check }) => !linkCheckTypes.has(check));
  const hasClues = renderClues(tactics, otherEvidence);
  renderList("link-details", linkChecks.map(({ detail }) => detail));
  byId("link-checks").hidden = !linkChecks.length;
  byId("uncertain").hidden = hasClues || linkChecks.some(({ check }) => check === "domain_age") || data.verdict !== "suspicious";
  renderList("next-steps", data.next_steps);
  renderList("aftermath", data.aftermath);
  byId("advice").open = true;
  byId("recovery").open = data.verdict !== "likely_safe";
  showReport(data.report);
  showFeedback(message, data.verdict, conversationLanguage);
  shareSummary = [
    resultText("Second Look result") + ": " + label,
    resultText("Scam risk score") + ": " + score + "/100",
    "",
    resultText("What to do"),
    ...data.next_steps.map((step, index) => (index + 1) + ". " + step),
  ].join("\n");
  copyStatus.textContent = "";
  copyFallback.hidden = true;
  byId("share-text").value = "";
  result.hidden = false;
  heading.focus();
}

byId("copy-result").addEventListener("click", async () => {
  const summary = shareSummary;
  try {
    await navigator.clipboard.writeText(summary);
    if (summary !== shareSummary) return;
    copyFallback.hidden = true;
    copyStatus.textContent = resultText("Summary copied without the original message.");
  } catch {
    if (summary !== shareSummary) return;
    copyFallback.hidden = false;
    const shareText = byId("share-text");
    shareText.value = summary;
    shareText.focus();
    shareText.select();
    copyStatus.textContent = resultText("Your browser couldn’t copy it. Use the selected summary below.");
  }
});

function startChecking(fromScreenshot) {
  checkButton.setAttribute("aria-disabled", "true");
  checkLabel.textContent = "Checking…";
  checkArrow.hidden = true;
  const heading = fromScreenshot ? "Reading your screenshot…" : "Checking your message…";
  const tips = [
    "A sleeping server can take a minute to wake up.",
    "We’re looking for warning signs in the message.",
    "It’s okay to wait before replying, clicking, or paying.",
  ];
  byId("checking-status").textContent = heading + " " + tips[0];
  byId("checking-heading").textContent = heading;
  checkingPanel.hidden = false;
  const tip = byId("checking-tip");
  function showTip(text) {
    const line = document.createElement("span");
    line.textContent = text;
    tip.replaceChildren(line);
  }
  showTip(tips[0]);
  if (!reduceMotion.matches) {
    let index = 0;
    checkingTimer = setInterval(() => {
      index = (index + 1) % tips.length;
      showTip(tips[index]);
    }, 5000);
  }
}

function stopChecking() {
  clearInterval(checkingTimer);
  checkingPanel.hidden = true;
  byId("checking-status").textContent = "";
  checkButton.removeAttribute("aria-disabled");
  checkLabel.textContent = "Check message";
  checkArrow.hidden = false;
}

reduceMotion.addEventListener("change", () => {
  if (!reduceMotion.matches) return;
  finishExample();
  clearInterval(checkingTimer);
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (checkButton.hasAttribute("aria-disabled")) return;

  finishExample();
  const fromScreenshot = selectedTab.id === "screenshot-tab";
  const message = messageField.value;
  const sender = senderField.value;
  const file = screenshot;
  const status = byId("status");
  result.hidden = true;
  currentFeedback = null;
  showReport(null);
  shareSummary = "";
  byId("preview").replaceChildren();
  byId("clues").replaceChildren();
  byId("link-details").replaceChildren();
  status.textContent = "";

  if (fromScreenshot && !file) {
    if (!byId("screenshot-error").textContent) setScreenshotError("Choose a screenshot to check.");
    chooseScreenshot.focus();
    return;
  }
  if (!fromScreenshot) {
    if (!message.trim()) {
      showFieldError(messageField, "Paste a message to check.");
      return;
    }
    if ([...message].length > 8000) {
      showFieldError(messageField, "Shorten the message to 8,000 characters or fewer.");
      return;
    }
    if ([...sender].length > 256) {
      senderField.closest("details").open = true;
      showFieldError(senderField, "Shorten the sender to 256 characters or fewer.");
      return;
    }
  }

  startChecking(fromScreenshot);
  try {
    const screenshotURL = conversationLanguage
      ? "/check/screenshot?" + new URLSearchParams({ conversation_language: conversationLanguage })
      : "/check/screenshot";
    const response = fromScreenshot
      ? await fetch(screenshotURL, { method: "POST", body: file })
      : await fetch("/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message, sender, conversation_language: conversationLanguage }),
        });
    const data = await response.json();
    if (!response.ok) {
      if (fromScreenshot && typeof data.detail === "string") {
        status.textContent = data.detail;
        return;
      }
      throw new Error("Check failed");
    }
    showResult(fromScreenshot ? data.message : message, data, fromScreenshot);
  } catch {
    status.textContent = "We couldn’t check this message. Please try again.";
  } finally {
    stopChecking();
  }
});

if ("IntersectionObserver" in window && !reduceMotion.matches) {
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      entry.target.classList.replace("reveal-pending", "reveal-active");
      observer.unobserve(entry.target);
    }
  });
  for (const section of document.querySelectorAll(".reveal-on-scroll")) {
    if (section.getBoundingClientRect().top > innerHeight) {
      section.classList.add("reveal-pending");
      observer.observe(section);
    }
  }
}
checkButton.disabled = false;
