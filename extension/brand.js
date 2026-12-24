// Brand look-alike check for BrowseShield AI (PRD P4). See docs/features.md section 9.
// Needs siteDomain() and TWO_LEVEL_PUBLIC_SUFFIXES from features.js. No network calls.
//
// Two checks:
//   checkBrandHost(url)          the address uses a brand name, or a look-alike of it,
//                                on a site that is not one of the brand's official sites.
//   findBrandMentions(text, site) brand names in page text whose official sites do not
//                                include the page's site (used by rules.js).

// In Node (tests, evaluation) load the helpers from features.js. In the browser,
// features.js is loaded first and its functions are globals.
const BS_FEATURES = (typeof module !== "undefined" && module.exports)
  ? require("./features.js")
  : { siteDomain, isIpHost, TWO_LEVEL_PUBLIC_SUFFIXES };

// name: shown in reason lines. keys: compared with address tokens (lowercase a-z0-9).
// mentions: words searched for in page text. official: site domains (as siteDomain()).
// others (optional): hosts of other companies with a similar name; the host or any of
// its subdomains is never matched to this brand.
const BRANDS = [
  { name: "PayPal", keys: ["paypal"], mentions: ["paypal"],
    official: ["paypal.com", "paypal.me", "paypalobjects.com", "paypal-community.com"],
    // Other companies whose names are one letter away (PayPay, Japan). Not look-alikes.
    others: ["paypay.ne.jp", "paypay-bank.co.jp", "paypay-card.co.jp", "paypay-sec.co.jp"] },
  { name: "Google", keys: ["google", "gmail"], mentions: ["google", "gmail"],
    official: ["google.com", "google.co.in", "google.co.uk", "google.com.au", "google.com.br",
      "google.co.jp", "google.de", "google.fr", "google.ca", "google.us", "google.ht", "google.nu",
      "gmail.com", "googleapis.com",
      "googleusercontent.com", "googlevideo.com", "googlesyndication.com",
      "googletagmanager.com", "googleadservices.com", "google-analytics.com",
      "gstatic.com", "youtube.com", "blogger.com", "blogspot.com", "withgoogle.com"] },
  { name: "Microsoft", keys: ["microsoft", "office365", "outlook", "hotmail"],
    mentions: ["microsoft", "office 365", "office365", "outlook", "hotmail", "onedrive"],
    official: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com",
      "outlook.com", "hotmail.com", "msn.com", "bing.com", "windows.net", "azure.com",
      "sharepoint.com", "onedrive.com", "skype.com", "xbox.com", "microsoft365.com",
      "msauth.net", "msftauth.net", "azurewebsites.net"] },
  { name: "Apple", keys: ["apple", "icloud", "appleid"], mentions: ["apple id", "icloud", "itunes"],
    official: ["apple.com", "icloud.com", "me.com", "mzstatic.com", "apple.co"] },
  { name: "Amazon", keys: ["amazon"], mentions: ["amazon"],
    official: ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.co.jp",
      "amazon.ca", "amazon.com.au", "amazon.com.br", "amazon.fr", "amazon.it", "amazon.es",
      "amazonaws.com", "amazoncognito.com", "amazonwebservices.com", "amazon.jobs", "amazonpay.in", "media-amazon.com", "ssl-images-amazon.com",
      "primevideo.com"] },
  { name: "Facebook", keys: ["facebook"], mentions: ["facebook"],
    official: ["facebook.com", "fb.com", "fbcdn.net", "messenger.com", "meta.com"] },
  { name: "Instagram", keys: ["instagram"], mentions: ["instagram"],
    official: ["instagram.com", "cdninstagram.com"] },
  { name: "WhatsApp", keys: ["whatsapp"], mentions: ["whatsapp"],
    official: ["whatsapp.com", "whatsapp.net", "wa.me"] },
  { name: "Netflix", keys: ["netflix"], mentions: ["netflix"],
    official: ["netflix.com", "nflxext.com", "nflximg.net", "nflxvideo.net"] },
  { name: "LinkedIn", keys: ["linkedin"], mentions: ["linkedin"],
    official: ["linkedin.com", "licdn.com", "lnkd.in"] },
  { name: "Yahoo", keys: ["yahoo"], mentions: ["yahoo"],
    official: ["yahoo.com", "yahoo.co.jp", "yimg.com", "aol.com"] },
  { name: "Dropbox", keys: ["dropbox"], mentions: ["dropbox"],
    official: ["dropbox.com", "dropboxusercontent.com", "db.tt"] },
  { name: "Adobe", keys: ["adobe"], mentions: ["adobe"],
    official: ["adobe.com", "adobe.io", "typekit.net", "behance.net"] },
  { name: "DocuSign", keys: ["docusign"], mentions: ["docusign"],
    official: ["docusign.com", "docusign.net"] },
  { name: "Chase", keys: ["chase"], mentions: ["chase bank", "chase online"],
    official: ["chase.com", "jpmorganchase.com", "jpmorgan.com"] },
  { name: "Wells Fargo", keys: ["wellsfargo"], mentions: ["wells fargo"],
    official: ["wellsfargo.com", "wf.com"] },
  { name: "Bank of America", keys: ["bankofamerica"], mentions: ["bank of america"],
    official: ["bankofamerica.com", "bofa.com", "mbna.com"] },
  { name: "HSBC", keys: ["hsbc"], mentions: ["hsbc"],
    official: ["hsbc.com", "hsbc.co.uk", "hsbc.co.in", "hsbc.com.hk"] },
  { name: "SBI", keys: ["onlinesbi"], mentions: ["state bank of india", "onlinesbi"],
    official: ["onlinesbi.sbi", "sbi.co.in", "onlinesbi.com"] },
  { name: "HDFC Bank", keys: ["hdfcbank"], mentions: ["hdfc bank"],
    official: ["hdfcbank.com", "hdfc.com", "hdfcbank.net"] },
  { name: "ICICI Bank", keys: ["icicibank"], mentions: ["icici bank"],
    official: ["icicibank.com", "icici.com", "icicidirect.com"] },
  { name: "Paytm", keys: ["paytm"], mentions: ["paytm"],
    official: ["paytm.com", "paytm.in", "paytmbank.com", "paytmmall.com"] },
  { name: "Flipkart", keys: ["flipkart"], mentions: ["flipkart"],
    official: ["flipkart.com", "flixcart.com"] },
  { name: "Coinbase", keys: ["coinbase"], mentions: ["coinbase"],
    official: ["coinbase.com", "cb.com"] },
  { name: "Binance", keys: ["binance"], mentions: ["binance"],
    official: ["binance.com", "binance.us", "bnbstatic.com"] },
  { name: "MetaMask", keys: ["metamask"], mentions: ["metamask"],
    official: ["metamask.io"] },
  { name: "Steam", keys: ["steampowered", "steamcommunity"], mentions: ["steam community", "steampowered"],
    official: ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamgames.com"] },
  { name: "Roblox", keys: ["roblox"], mentions: ["roblox"],
    official: ["roblox.com", "rbxcdn.com"] },
  { name: "DHL", keys: ["dhl"], mentions: ["dhl express", "dhl parcel"],
    official: ["dhl.com", "dhl.de", "dhl.co.uk", "dhl.co.in", "dpdhl.com"] },
  { name: "FedEx", keys: ["fedex"], mentions: ["fedex"],
    official: ["fedex.com"] },
];

// Look-alike characters. A character with several options is tried with each one.
const LOOKALIKE_CHARS = {
  "0": ["o"], "1": ["l", "i"], "3": ["e"], "4": ["a"], "5": ["s"], "7": ["t"], "8": ["b"],
  "!": ["i", "l"], "|": ["l", "i"],
};
// Multi-letter look-alikes, applied after the single characters.
const LOOKALIKE_PAIRS = [["rn", "m"], ["vv", "w"]];
const MAX_VARIANTS = 64;          // cap for tokens with many ambiguous characters
const MIN_TOKEN = 3;
// Keys that are one edit from a common word get no edit-distance match
// ("icloud" vs. "cloud", found on the training split).
const NO_FUZZY_KEYS = new Set(["icloud"]);
const FUZZY_MIN_KEY = 6;          // edit distance only for keys of 6+ letters
const FUZZY_LONG_KEY = 10;        // keys of 10+ letters allow distance 2
const CONTAINS_MIN_KEY = 6;       // "contains" only for keys of 6+ letters

function editDistance(a, b) {
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1,
        prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[b.length];
}

// All spellings of a token after undoing look-alike characters (the token itself first).
function lookalikeVariants(token) {
  let variants = [""];
  for (const ch of token) {
    const options = LOOKALIKE_CHARS[ch] || [ch];
    const next = [];
    for (const v of variants) {
      for (const o of options) {
        if (next.length < MAX_VARIANTS) next.push(v + o);
      }
    }
    variants = next;
  }
  const out = new Set([token]);
  for (let v of variants) {
    out.add(v);
    for (const [from, to] of LOOKALIKE_PAIRS) v = v.split(from).join(to);
    out.add(v);
  }
  return [...out];
}

// Host labels without the public suffix, split into tokens:
// each hyphen part, each label, and the label with hyphens removed.
function hostTokens(host) {
  const labels = host.split(".").filter((l) => l !== "");
  const lastTwo = labels.slice(-2).join(".");
  const suffixSize = labels.length > 2 && BS_FEATURES.TWO_LEVEL_PUBLIC_SUFFIXES.includes(lastTwo) ? 2 : 1;
  const tokens = new Set();
  for (const label of labels.slice(0, labels.length - suffixSize)) {
    for (const t of [...label.split("-"), label, label.split("-").join("")]) {
      if (t.length >= MIN_TOKEN) tokens.add(t);
    }
  }
  return [...tokens];
}

// How a token matches a key: "exact" (same text), "lookalike" (same after undoing
// look-alike characters, or within edit distance), "contains" (key inside token), or null.
function matchToken(token, key) {
  if (token === key) return "exact";
  const variants = lookalikeVariants(token);
  if (variants.includes(key)) return "lookalike";
  if (key.length >= FUZZY_MIN_KEY && !NO_FUZZY_KEYS.has(key)) {
    const limit = key.length >= FUZZY_LONG_KEY ? 2 : 1;
    if (variants.some((v) => Math.abs(v.length - key.length) <= limit &&
        editDistance(v, key) <= limit)) return "lookalike";
  }
  if (key.length >= CONTAINS_MIN_KEY && variants.some((v) => v.includes(key))) return "contains";
  return null;
}

// When a brand matches several tokens, report the most telling one.
const KIND_RANK = { contains: 1, exact: 2, lookalike: 3 };

function isOfficial(brand, site) {
  return brand.official.includes(site);
}

function isOtherCompany(brand, host) {
  return (brand.others || []).some((d) => host === d || host.endsWith(`.${d}`));
}

// url: page URL. Returns { fired, counts, matches: [{brand, token, kind}] }.
function checkBrandHost(url) {
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(url);
  const authority = m ? m[1] : "";
  const host = authority.slice(authority.lastIndexOf("@") + 1).replace(/:\d*$/, "").toLowerCase();
  const matches = [];
  if (host !== "" && !BS_FEATURES.isIpHost(host)) {
    const site = BS_FEATURES.siteDomain(host);
    const tokens = hostTokens(host);
    for (const brand of BRANDS) {
      if (isOfficial(brand, site) || isOtherCompany(brand, host)) continue;
      let best = null;
      for (const token of tokens) {
        for (const key of brand.keys) {
          const kind = matchToken(token, key);
          if (kind && (!best || KIND_RANK[kind] > KIND_RANK[best.kind])) {
            best = { brand: brand.name, token, kind };
          }
        }
      }
      if (best) matches.push(best);
    }
  }
  return {
    fired: matches.length > 0,
    counts: {
      brands_matched: matches.length,
      lookalike_tokens: matches.filter((x) => x.kind === "lookalike").length,
    },
    matches,
  };
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Brands named in text (whole words, any case) whose official sites do not include site.
function findBrandMentions(text, site) {
  const lower = String(text).toLowerCase();
  const found = [];
  for (const brand of BRANDS) {
    if (isOfficial(brand, site)) continue;
    if (brand.mentions.some((w) => new RegExp(`(^|[^a-z0-9])${escapeRegExp(w)}($|[^a-z0-9])`).test(lower))) {
      found.push(brand.name);
    }
  }
  return found;
}

// Lets Node's test runner load this file. Ignored in the browser.
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    BRANDS, LOOKALIKE_CHARS, editDistance, lookalikeVariants, hostTokens, matchToken,
    checkBrandHost, findBrandMentions,
  };
}
