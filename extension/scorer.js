// Risk scoring for BrowseShield AI (PRD P5, P6, P8). See docs/features.md section 10.
// Combines the model probability (model.js) and the page rules (rules.js, brand.js)
// into one level, using plain rules, and writes one reason line per indicator.
// No network calls.

// Cut-offs from docs/results.md, Phase 4 threshold analysis (grouped 5-fold
// out-of-fold over train + validation, the steadier of the two estimates):
//   0.908: lowest cut-off with out-of-fold FPR <= 1% (rests on 47 false positives).
//   0.729: lowest cut-off with out-of-fold FPR <= 5% (rests on 237 false positives).
const MODEL_HIGH = 0.908;
const MODEL_MEDIUM = 0.729;

const LEVEL_TEXT = {
  low: "No significant threat detected",
  suspicious: "Suspicious",
  high: "High Risk",
};
const NOT_A_GUARANTEE =
  "This is an automatic estimate, not a guarantee. Check the address before entering any details.";

function fired(rules, name) {
  return Boolean(rules && rules[name] && rules[name].fired);
}

function brandLine(match) {
  if (match.kind === "lookalike") {
    return `The address looks like ${match.brand} ("${match.token}") but is not an official ${match.brand} site.`;
  }
  return `The address uses the name ${match.brand} but is not an official ${match.brand} site.`;
}

function listText(names) {
  return names.length <= 1 ? (names[0] || "") :
    `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

// probability: number from predictProbability(), or null if the model is not available.
// rules: the object from runPageRules() (a missing rule counts as not fired).
// Returns { level, text, reasons, strong, weak }.
function scoreRisk(probability, rules) {
  const password = fired(rules, "password_field");
  const strong = [];    // each line is one strong indicator
  const weak = [];      // each line is one weak indicator

  if (fired(rules, "brand_lookalike")) {
    for (const match of rules.brand_lookalike.matches) strong.push(brandLine(match));
  }
  if (fired(rules, "brand_content")) {
    const brands = rules.brand_content.brands || [];
    const line = `The page mentions ${listText(brands)}, but this is not an official ${listText(brands)} site`;
    (password ? strong : weak).push(password ? `${line}, and it asks for a password.` : `${line}.`);
  }
  if (fired(rules, "form_cross_domain")) {
    (password ? strong : weak).push(password
      ? "A form on this page sends data to another site, and the page asks for a password."
      : "A form on this page sends data to another site.");
  }
  if (fired(rules, "ip_host")) {
    (password ? strong : weak).push(password
      ? "The address is a bare IP number instead of a site name, and the page asks for a password."
      : "The address is a bare IP number instead of a site name.");
  }
  if (fired(rules, "hidden_iframe")) weak.push("The page contains a hidden frame.");
  if (fired(rules, "many_external_links")) weak.push("Most links on this page lead to other sites.");

  const hasModel = typeof probability === "number" && Number.isFinite(probability);
  const modelHigh = hasModel && probability >= MODEL_HIGH;
  const modelMedium = hasModel && probability >= MODEL_MEDIUM;
  let modelLine = null;
  if (!hasModel) {
    modelLine = "The address model is not available, so only the page rules were used.";
  } else if (modelHigh) {
    modelLine = `The address is very similar to known phishing addresses (model score ${probability.toFixed(2)}).`;
  } else if (modelMedium) {
    modelLine = `The address is somewhat similar to known phishing addresses (model score ${probability.toFixed(2)}).`;
  }

  // The levels. The model alone can give Suspicious at most, never High Risk.
  let level = "low";
  if ((strong.length >= 1 && modelMedium) || strong.length >= 2) {
    level = "high";
  } else if (strong.length >= 1 || modelHigh || (modelMedium && weak.length >= 1)) {
    level = "suspicious";
  }

  const reasons = [...strong];
  if (modelLine) reasons.push(modelLine);
  reasons.push(...weak);
  if (password) reasons.push("This page asks for a password.");
  return { level, text: LEVEL_TEXT[level], reasons, strong: strong.length, weak: weak.length };
}

// Lets Node's test runner load this file. Ignored in the browser.
if (typeof module !== "undefined" && module.exports) {
  module.exports = { MODEL_HIGH, MODEL_MEDIUM, LEVEL_TEXT, NOT_A_GUARANTEE, scoreRisk };
}
