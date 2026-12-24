// Page rules for BrowseShield AI (PRD P4).
// Uses parseUrl, isIpHost and siteDomain from features.js, and checkBrandHost and
// findBrandMentions from brand.js. Both must load first.
// Every rule is defined in docs/features.md. No network calls.

const MANY_LINKS_MIN_COUNT = 10;   // first value, to be tuned in Phase 5
const MANY_LINKS_MIN_RATIO = 0.8;  // first value, to be tuned in Phase 5

// A page can replace a method of a form or of the document: in <form><input name="getAttribute">
// the form's own getAttribute is that input. So built-ins are always taken from the prototype.
const dom = {
  all: (doc, selector) => Document.prototype.querySelectorAll.call(doc, selector),
  allIn: (element, selector) => Element.prototype.querySelectorAll.call(element, selector),
  attribute: (element, name) => Element.prototype.getAttribute.call(element, name),
  closest: (element, selector) => Element.prototype.closest.call(element, selector),
  get: (type, node, property) => Object.getOwnPropertyDescriptor(type.prototype, property).get.call(node),
  parent: (node) => dom.get(Node, node, "parentElement"),
  text: (node) => dom.get(Node, node, "textContent"),
};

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
  const count = dom.all(doc, 'input[type="password" i]').length;
  return { fired: count > 0, counts: { password_fields: count } };
}

function checkFormCrossDomain(doc, pageUrl) {
  const pageSite = siteDomain(parseUrl(pageUrl).host);
  const forms = dom.all(doc, "form");
  let crossDomain = 0;
  for (const form of forms) {
    const action = (dom.attribute(form, "action") || "").trim();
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
  const view = dom.get(Document, doc, "defaultView");
  const iframes = dom.all(doc, "iframe");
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
  for (const a of dom.all(doc, "a[href]")) {
    const href = dom.attribute(a, "href").trim();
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
  const heading = dom.all(doc, "h1")[0];
  const parts = [dom.get(Document, doc, "title"), heading ? dom.text(heading) : ""];
  const areas = new Set();
  for (const input of dom.all(doc, 'input[type="password" i]')) {
    const parent = dom.parent(input);
    areas.add(dom.closest(input, "form") || (parent && dom.parent(parent)) || parent);
  }
  for (const area of areas) {
    if (!area) continue;
    parts.push(dom.text(area));
    for (const el of dom.allIn(area, "img[alt], [aria-label], input[type=submit][value], button")) {
      parts.push(dom.attribute(el, "alt") || dom.attribute(el, "aria-label") ||
        dom.attribute(el, "value") || dom.text(el) || "");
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

// One rule that fails must not stop the others. It then counts as not fired.
function runRule(rule, ...args) {
  try {
    return rule(...args);
  } catch (error) {
    console.error(`BrowseShield AI: ${rule.name} failed:`, error);
    return { fired: false, counts: { not_checked: 1 } };
  }
}

// Runs every page rule on doc. Returns { rules: {...}, duration_ms }.
function runPageRules(doc, pageUrl) {
  const start = performance.now();
  const rules = {
    password_field: runRule(checkPasswordField, doc),
    form_cross_domain: runRule(checkFormCrossDomain, doc, pageUrl),
    hidden_iframe: runRule(checkHiddenIframe, doc),
    ip_host: runRule(checkIpHost, pageUrl),
    many_external_links: runRule(checkManyExternalLinks, doc, pageUrl),
    brand_lookalike: runRule(checkBrandLookalike, pageUrl),
    brand_content: runRule(checkBrandContent, doc, pageUrl),
  };
  return { rules, duration_ms: performance.now() - start };
}
