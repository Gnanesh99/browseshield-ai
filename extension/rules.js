// Page rules for BrowseShield AI (PRD P4, without the brand look-alike check).
// Uses parseUrl, isIpHost and siteDomain from features.js, which must load first.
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

// Runs every page rule on doc. Returns { rules: {...}, duration_ms }.
function runPageRules(doc, pageUrl) {
  const start = performance.now();
  const rules = {
    password_field: checkPasswordField(doc),
    form_cross_domain: checkFormCrossDomain(doc, pageUrl),
    hidden_iframe: checkHiddenIframe(doc),
    ip_host: checkIpHost(pageUrl),
    many_external_links: checkManyExternalLinks(doc, pageUrl),
  };
  return { rules, duration_ms: performance.now() - start };
}
