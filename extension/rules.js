// Page rules for BrowseShield AI (PRD P4).
// Uses parseUrl, isIpHost and siteDomain from features.js, and checkBrandHost and
// findBrandMentions from brand.js. Both must load first.
// Every rule is defined in docs/features.md. No network calls.

const MANY_LINKS_MIN_COUNT = 10;   // first value, to be tuned in Phase 5
const MANY_LINKS_MIN_RATIO = 0.8;  // first value, to be tuned in Phase 5

// Resolves href against pageUrl. Returns the site of an http(s) target, or null.
function httpSiteOf(href, pageUrl) {
  let resolved;
  try {
    resolved = new URL(href, pageUrl);
  } catch (error) {
    return null;
  }
  if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return null;
  return siteDomain(parseUrl(resolved.href).host);
}

function checkPasswordField(doc) {
  const count = doc.querySelectorAll('input[type="password" i]').length;
  return { fired: count > 0, counts: { password_fields: count } };
}

function checkFormCrossDomain(doc, pageUrl) {
  const pageSite = siteDomain(parseUrl(pageUrl).host);
  const forms = doc.querySelectorAll("form");
  let crossDomain = 0;
  for (const form of forms) {
    const action = (form.getAttribute("action") || "").trim();
    if (action === "") continue; // posts to the same page
    const site = httpSiteOf(action, pageUrl);
    if (site !== null && site !== pageSite) crossDomain += 1;
  }
  return {
    fired: crossDomain > 0,
    counts: { forms: forms.length, cross_domain_forms: crossDomain },
  };
}

function checkHiddenIframe(doc) {
  const view = doc.defaultView;
  const iframes = doc.querySelectorAll("iframe");
  let hidden = 0;
  for (const frame of iframes) {
    const style = view.getComputedStyle(frame);
    // clientWidth/clientHeight measure the inside area, without the border.
    if (style.display === "none" || style.visibility === "hidden" ||
        frame.clientWidth <= 1 || frame.clientHeight <= 1) {
      hidden += 1;
    }
  }
  return { fired: hidden > 0, counts: { iframes: iframes.length, hidden_iframes: hidden } };
}

function checkIpHost(pageUrl) {
  const isIp = isIpHost(asciiLower(parseUrl(pageUrl).host));
  return { fired: isIp, counts: {} };
}

function checkManyExternalLinks(doc, pageUrl) {
  const pageSite = siteDomain(parseUrl(pageUrl).host);
  let links = 0;
  let external = 0;
  for (const a of doc.querySelectorAll("a[href]")) {
    const href = a.getAttribute("href").trim();
    if (href.startsWith("#")) continue; // same-page anchor, not a real link
    const site = httpSiteOf(href, pageUrl);
    if (site === null) continue;
    links += 1;
    if (site !== pageSite) external += 1;
  }
  const ratio = links === 0 ? 0 : external / links;
  return {
    fired: links >= MANY_LINKS_MIN_COUNT && ratio >= MANY_LINKS_MIN_RATIO,
    counts: { http_links: links, external_links: external },
  };
}

// The address uses a brand name or a look-alike of it, on a site that is not the brand's.
function checkBrandLookalike(pageUrl) {
  return checkBrandHost(pageUrl);
}

const BRAND_TEXT_MAX = 5000;   // characters read from each text source

// Text where a phishing page names the brand it copies: the title, the first <h1>,
// and the text, button labels and image alt text of the area around password fields.
function brandText(doc) {
  const parts = [doc.title, doc.querySelector("h1") ? doc.querySelector("h1").textContent : ""];
  const areas = new Set();
  for (const input of doc.querySelectorAll('input[type="password" i]')) {
    const parent = input.parentElement;
    areas.add(input.closest("form") || (parent && parent.parentElement) || parent);
  }
  for (const area of areas) {
    if (!area) continue;
    parts.push(area.textContent);
    for (const el of area.querySelectorAll("img[alt], [aria-label], input[type=submit][value], button")) {
      parts.push(el.getAttribute("alt") || el.getAttribute("aria-label") ||
        el.getAttribute("value") || el.textContent || "");
    }
  }
  return parts.map((t) => String(t || "").slice(0, BRAND_TEXT_MAX)).join("\n");
}

// The page names a brand whose official sites do not include this page's site.
function checkBrandContent(doc, pageUrl) {
  const pageSite = siteDomain(asciiLower(parseUrl(pageUrl).host));
  const brands = findBrandMentions(brandText(doc), pageSite);
  return { fired: brands.length > 0, counts: { brands_mentioned: brands.length }, brands };
}

// Runs every page rule on doc. Returns { rules: {...}, duration_ms }.
function runPageRules(doc, pageUrl) {
  const start = performance.now();
  const rules = {
    password_field: checkPasswordField(doc),
    form_cross_domain: checkFormCrossDomain(doc, pageUrl),
    hidden_iframe: checkHiddenIframe(doc),
    ip_host: checkIpHost(pageUrl),
    many_external_links: checkManyExternalLinks(doc, pageUrl),
    brand_lookalike: checkBrandLookalike(pageUrl),
    brand_content: checkBrandContent(doc, pageUrl),
  };
  return { rules, duration_ms: performance.now() - start };
}
