const verdicts = {
  likely_scam: "Likely a scam",
  suspicious: "Suspicious",
  likely_safe: "Likely safe",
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
const result = byId("result");
const statusMessage = byId("status");

function highlight(message, tactics) {
  const ranges = [];
  for (const { quote } of tactics) {
    if (!quote) continue;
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

function renderList(id, lines) {
  const items = lines.map((line) => {
    const item = document.createElement("li");
    item.textContent = line;
    return item;
  });
  byId(id).replaceChildren(...items);
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const message = byId("message").value;
  const sender = byId("sender").value;
  const screenshot = byId("screenshot").files[0];
  result.hidden = true;
  byId("preview").replaceChildren();
  byId("clues").replaceChildren();
  if (screenshot && screenshot.size > 2 * 1024 * 1024) {
    statusMessage.textContent = "Choose an image up to 2 MB.";
    return;
  }
  if (!screenshot && (!message.trim() || [...message].length > 8000 || [...sender].length > 256)) {
    statusMessage.textContent = "Enter a message up to 8,000 characters and a sender up to 256 characters.";
    return;
  }

  const button = form.querySelector("button");
  button.disabled = true;
  statusMessage.textContent = screenshot ? "Reading your screenshot…" : "Checking your message…";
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
      statusMessage.textContent = typeof data.detail === "string"
        ? data.detail
        : "We couldn’t check this message. Please try again.";
      return;
    }
    const heading = byId("verdict");
    heading.textContent = verdicts[data.verdict];
    const reason = rulesOnlyReasons[data.llm_status] ?? "";
    byId("analysis-source").textContent = data.analysis_source === "llm"
      ? "Checked with rules and AI."
      : `Checked with rules only. ${reason}`.trim();
    highlight(screenshot ? data.message : message, data.tactics);
    const clues = data.tactics.map(({ name, quote, why }) => labels[name] + " — “" + quote + "” " + why);
    const explanations = new Set(data.tactics.map(({ why }) => why));
    for (const { detail } of data.evidence) {
      if (!explanations.has(detail)) clues.push(detail);
    }
    renderList("clues", clues);
    byId("explanations").hidden = !clues.length;
    byId("uncertain").hidden = clues.length > 0 || data.verdict !== "suspicious";
    renderList("next-steps", data.next_steps);
    renderList("aftermath", data.aftermath);
    byId("recovery").open = data.verdict === "likely_scam" || data.verdict === "suspicious";
    statusMessage.textContent = "";
    result.hidden = false;
    heading.focus();
  } catch {
    statusMessage.textContent = "We couldn’t check this message. Please try again.";
  } finally {
    button.disabled = false;
  }
});
