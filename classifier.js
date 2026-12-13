/**
 * Spam & Link Classification Engine
 *
 * Classifies email messages, email links (URLs), or mailto links into three tiers:
 *   - "ham"        (score 0..34)  -> Not Spam (Green)
 *   - "borderline" (score 35..64) -> Suspicious / Promotional / Uncertain (Yellow)
 *   - "spam"       (score 65..100)-> Spam / Phishing (Red)
 *
 * Works both in browser globals (window.EmailClassifier) and CommonJS if tested via Node.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.EmailClassifier = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const THRESHOLDS = {
    BORDERLINE: 35,
    SPAM: 65,
  };

  const SUSPICIOUS_TLDS = new Set([
    "xyz", "top", "click", "loan", "gq", "tk", "ml", "cf", "ga",
    "work", "buzz", "icu", "vip", "win", "bid", "surf", "rest",
    "club", "fit", "cam", "monster", "quest", "sbs", "cfd",
    "pw", "su",
  ]);

  const URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "ow.ly",
    "shorturl.at", "cutt.ly", "tiny.cc", "goo.gl", "buff.ly",
    "rebrand.ly", "t.ly", "v.gd",
  ]);

  const TRUSTED_ROOT_DOMAINS = new Set([
    "google.com", "gmail.com", "github.com", "gitlab.com", "microsoft.com",
    "apple.com", "amazon.com", "wikipedia.org", "mozilla.org", "stackoverflow.com",
    "linkedin.com", "youtube.com", "nytimes.com", "bbc.com", "bbc.co.uk",
    "paypal.com", "stripe.com", "slack.com", "zoom.us", "notion.so",
    "dropbox.com", "cloudflare.com", "w3.org", "npmjs.com", "python.org",
  ]);

  const IMPERSONATED_BRANDS = [
    "paypal", "microsoft", "apple", "amazon", "google", "netflix",
    "chase", "wellsfargo", "bankofamerica", "citibank", "americanexpress",
    "amex", "hsbc", "barclays", "capitalone", "irs", "hmrc",
    "usps", "fedex", "dhl", "ups", "coinbase", "binance", "metamask",
    "outlook", "office365", "icloud", "yahoo", "docusign", "dropbox",
    "adobe", "linkedin", "steam", "discord", "roblox", "venmo",
    "zelle", "cashapp", "instagram", "facebook", "whatsapp",
  ];

  // Weighted log-odds vocabulary for Naive Bayes style token scoring.
  // Positive weights push toward spam/suspicious; negative weights push toward ham.
  const TOKEN_WEIGHTS = {
    // Strong spam / scam tokens
    "congratulations": 1.6,
    "winner": 1.7,
    "won": 1.1,
    "lottery": 2.4,
    "jackpot": 2.3,
    "inheritance": 2.3,
    "beneficiary": 2.1,
    "barrister": 2.0,
    "million": 1.4,
    "billion": 1.5,
    "urgent": 1.4,
    "immediately": 1.2,
    "suspended": 1.7,
    "unauthorized": 1.5,
    "verify": 1.1,
    "verification": 1.1,
    "compromised": 1.6,
    "expire": 1.2,
    "expires": 1.2,
    "expiring": 1.3,
    "claim": 1.4,
    "prize": 1.9,
    "reward": 0.9,
    "cash": 1.2,
    "guaranteed": 1.5,
    "crypto": 1.2,
    "bitcoin": 1.3,
    "ethereum": 1.2,
    "airdrop": 1.7,
    "giveaway": 1.6,
    "wire": 1.3,
    "transfer": 0.9,
    "viagra": 2.6,
    "cialis": 2.6,
    "pharmacy": 1.7,
    "pills": 1.5,
    "casino": 2.2,
    "miracle": 1.8,
    "enlargement": 2.4,
    "passwords": 1.2,
    "password": 0.9,
    "passcode": 1.6,
    "ssn": 2.2,
    "kyc": 1.3,
    "tax": 0.6,
    "refund": 1.0,
    "phishing": 2.0,
    "credential": 1.7,
    "credentials": 1.8,
    "locked": 1.5,
    "restricted": 1.3,
    "deactivated": 1.7,
    "termination": 1.6,
    "closure": 1.4,
    "reactivate": 1.7,
    "reinstate": 1.7,
    "authenticate": 1.4,
    "reauthenticate": 1.9,
    "otp": 1.5,
    "mfa": 1.1,
    "2fa": 1.1,
    "pin": 1.1,
    "cvv": 2.2,
    "iban": 1.6,
    "routing": 1.2,
    "irs": 1.4,
    "hmrc": 1.5,
    "customs": 1.3,
    "parcel": 1.1,
    "redelivery": 1.6,
    "overdue": 1.4,
    "unpaid": 1.5,
    "arrears": 1.6,
    "subpoena": 2.1,
    "warrant": 1.8,
    "lawsuit": 1.7,
    "penalty": 1.4,
    "breach": 1.4,
    "malware": 1.8,
    "ransomware": 2.0,
    "quarantined": 1.6,
    "quarantine": 1.4,
    "helpdesk": 1.0,
    "webmail": 1.3,
    "docusign": 1.1,
    "seedphrase": 2.3,
    "mnemonic": 2.0,
    "walletconnect": 1.9,
    "payout": 1.5,
    "remittance": 1.6,
    "kindly": 0.7,

    // Mild / promotional / borderline tokens
    "unsubscribe": 0.9,
    "opt-out": 0.9,
    "newsletter": 0.7,
    "promo": 1.0,
    "promotional": 1.0,
    "discount": 0.9,
    "coupon": 1.0,
    "deal": 0.7,
    "deals": 0.8,
    "sale": 0.7,
    "clearance": 0.9,
    "exclusive": 0.8,
    "limited": 0.7,
    "offer": 0.7,
    "webinar": 0.7,
    "sponsored": 1.0,
    "advertisement": 1.1,
    "bonus": 1.0,
    "free": 0.8,
    "trial": 0.5,
    "pipeline": 0.6,
    "outreach": 0.7,
    "roi": 0.8,

    // Strong ham / legitimate email tokens
    "meeting": -1.3,
    "agenda": -1.4,
    "minutes": -0.9,
    "tomorrow": -0.8,
    "yesterday": -0.8,
    "schedule": -0.7,
    "reschedule": -0.9,
    "calendar": -0.7,
    "sync": -1.0,
    "standup": -1.3,
    "pull": -0.6,
    "merge": -1.0,
    "branch": -0.9,
    "commit": -1.0,
    "deployment": -1.0,
    "sprint": -1.1,
    "project": -0.8,
    "spreadsheet": -1.2,
    "presentation": -1.0,
    "notes": -1.0,
    "thanks": -1.1,
    "thank": -0.8,
    "regards": -1.0,
    "sincerely": -0.8,
    "cheers": -0.9,
    "lunch": -1.2,
    "dinner": -1.2,
    "coffee": -1.1,
    "weekend": -0.7,
    "hotel": -0.8,
    "flight": -0.7,
    "appointment": -0.9,
    "doctor": -0.9,
    "homework": -1.3,
    "assignment": -1.1,
    "class": -0.7,
    "professor": -1.1,
    "mom": -1.2,
    "dad": -1.2,
    "family": -0.9,
    "review": -0.7,
    "attached": -0.5,
    "discussion": -1.0,
    "feedback": -0.9,
  };

  const BIGRAM_WEIGHTS = {
    "click here": 1.8,
    "act now": 2.0,
    "limited time": 1.4,
    "wire transfer": 2.4,
    "bank account": 1.5,
    "bank details": 2.0,
    "verify your": 1.6,
    "account suspended": 2.4,
    "unauthorized login": 2.2,
    "unauthorized access": 2.1,
    "final warning": 2.2,
    "legal action": 1.9,
    "claim your": 2.0,
    "you won": 2.0,
    "have won": 2.1,
    "work from": 1.0,
    "no experience": 1.8,
    "100% free": 2.0,
    "risk free": 1.7,
    "double your": 2.1,
    "guaranteed return": 2.3,
    "gift card": 1.8,
    "reset password": 0.9,
    "social security": 2.3,
    "account locked": 2.3,
    "account restricted": 2.2,
    "account deactivated": 2.3,
    "confirm identity": 2.1,
    "confirm your": 1.4,
    "verify identity": 2.1,
    "update payment": 1.9,
    "payment failed": 1.9,
    "payment declined": 1.9,
    "billing issue": 1.8,
    "delivery failed": 1.7,
    "package held": 1.9,
    "customs fee": 2.1,
    "redelivery fee": 2.1,
    "security alert": 1.7,
    "suspicious activity": 1.8,
    "unusual sign-in": 1.8,
    "password expired": 1.9,
    "avoid suspension": 2.2,
    "avoid closure": 2.2,
    "action required": 1.7,
    "immediate action": 1.9,
    "seed phrase": 2.5,
    "recovery phrase": 2.4,
    "private key": 2.2,
    "invoice overdue": 1.8,
    "unpaid balance": 1.8,
    "click below": 1.4,
    "sign in": 0.6,
    "log in": 0.5,
    "flash sale": 1.2,
    "special offer": 1.1,
    "opt out": 1.0,
    "best regards": -1.2,
    "kind regards": -1.2,
    "let me": -0.8,
    "sounds good": -1.4,
    "see you": -1.3,
    "talk soon": -1.3,
    "looking forward": -0.9,
    "code review": -1.5,
    "pull request": -1.6,
    "arrived safely": -1.6,
  };

  /**
   * Extract root domain (last two labels, or last three for .co.uk etc.).
   */
  function getRootDomain(hostname) {
    const clean = hostname.toLowerCase().replace(/\.$/, "");
    const parts = clean.split(".");
    if (parts.length <= 2) return clean;
    const secondLast = parts[parts.length - 2];
    if (parts.length >= 3 && ["co", "com", "org", "net", "gov", "edu"].includes(secondLast) && parts[parts.length - 1].length === 2) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  /**
   * Check whether a string looks like a standalone URL or bare domain link.
   */
  function isStandaloneUrl(raw) {
    const trimmed = raw.trim();
    if (!trimmed || /\s/.test(trimmed)) return false;
    if (/^(https?:\/\/|mailto:|ftp:\/\/)/i.test(trimmed)) return true;
    // Bare domain with optional path/query, e.g. bit.ly/abc or verify-paypal.xyz/login
    return /^[a-z0-9-]+(\.[a-z0-9-]+)+(:[0-9]{2,5})?(\/[^\s]*)?$/i.test(trimmed);
  }

  /**
   * Parse a mailto: URI into structured address, subject, and body text.
   */
  function parseMailto(raw) {
    const withoutScheme = raw.trim().slice(7);
    const qIndex = withoutScheme.indexOf("?");
    const recipient = qIndex === -1 ? withoutScheme : withoutScheme.slice(0, qIndex);
    const queryStr = qIndex === -1 ? "" : withoutScheme.slice(qIndex + 1);
    let subject = "";
    let body = "";
    if (queryStr) {
      const params = new URLSearchParams(queryStr);
      subject = params.get("subject") || "";
      body = params.get("body") || "";
    }
    return { recipient, subject, body };
  }

  /**
   * Extract all URLs from an email message body.
   */
  function extractUrls(text) {
    const matches = new Set();
    const explicitRegex = /\bhttps?:\/\/[^\s<>"')\]]+/gi;
    let m;
    while ((m = explicitRegex.exec(text)) !== null) {
      matches.add(m[0].replace(/[.,;:!?]+$/, ""));
    }
    // Also detect bare domain paths like bit.ly/xyz or login-bank.xyz/auth
    const bareRegex = /\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)(\/[^\s<>"')\]]*)/gi;
    while ((m = bareRegex.exec(text)) !== null) {
      const candidate = m[0].replace(/[.,;:!?]+$/, "");
      // Avoid double-matching inside already captured http(s) URLs
      const alreadyCovered = Array.from(matches).some((u) => u.includes(candidate));
      if (!alreadyCovered && /\.[a-z]{2,}/i.test(m[1])) {
        matches.add(candidate);
      }
    }
    return Array.from(matches);
  }

  /**
   * Analyze a single URL and return { scoreDelta, signals[], isTrusted }.
   */
  function analyzeUrl(rawUrl) {
    const signals = [];
    let score = 0;
    let isTrusted = false;

    let normalized = rawUrl.trim();
    if (!/^[a-z]+:\/\//i.test(normalized)) {
      normalized = "http://" + normalized;
    }

    let parsed;
    try {
      parsed = new URL(normalized);
    } catch (_) {
      return {
        url: rawUrl,
        score: 30,
        isTrusted: false,
        signals: [{ text: `Malformed or obfuscated link (${rawUrl})`, weight: 30, kind: "warn" }],
      };
    }

    const hadExplicitHttp = /^http:\/\//i.test(rawUrl.trim());
    const hostname = parsed.hostname.toLowerCase();
    const rootDomain = getRootDomain(hostname);
    const tld = hostname.split(".").pop() || "";
    const fullLower = (hostname + parsed.pathname + parsed.search).toLowerCase();

    // Check exact trusted root domain
    if (TRUSTED_ROOT_DOMAINS.has(rootDomain) && !parsed.username) {
      isTrusted = true;
      score -= 18;
      signals.push({ text: `Recognized trusted domain (${rootDomain})`, weight: -18, kind: "safe" });
    }

    // 1. Raw IP address host
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.startsWith("[")) {
      score += 45;
      signals.push({ text: `Link uses a raw IP address (${hostname}) instead of a domain name`, weight: 45, kind: "spam" });
    }

    // 2. Userinfo spoofing (e.g. https://paypal.com@evil.xyz)
    if (parsed.username || rawUrl.includes("@")) {
      score += 42;
      signals.push({ text: "Link contains '@' userinfo trick to disguise the real destination", weight: 42, kind: "spam" });
    }

    // 3. Punycode / IDN homograph
    if (hostname.includes("xn--")) {
      score += 32;
      signals.push({ text: "Domain uses Punycode (xn--), common in lookalike phishing links", weight: 32, kind: "spam" });
    }

    // 4. URL shortener
    if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(rootDomain)) {
      score += 38;
      signals.push({ text: `Uses URL shortener (${rootDomain}), hiding the final destination`, weight: 38, kind: "warn" });
    }

    // 5. Suspicious TLD
    if (SUSPICIOUS_TLDS.has(tld)) {
      score += 28;
      signals.push({ text: `High-risk top-level domain (.${tld})`, weight: 28, kind: "spam" });
    }

    // 6. Brand impersonation / typosquatting in non-trusted domains
    if (!isTrusted) {
      const normalizedLeet = hostname
        .replace(/0/g, "o")
        .replace(/1/g, "l")
        .replace(/3/g, "e")
        .replace(/5/g, "s");

      for (const brand of IMPERSONATED_BRANDS) {
        if (hostname.includes(brand) || normalizedLeet.includes(brand)) {
          score += 42;
          signals.push({ text: `Domain references "${brand}" outside its official domain`, weight: 42, kind: "spam" });
          break;
        }
      }
    }

    // 7. Insecure HTTP on links asking for actions/logins
    if (hadExplicitHttp && !isTrusted) {
      score += 12;
      signals.push({ text: "Uses unencrypted HTTP instead of HTTPS", weight: 12, kind: "warn" });
    }

    // 8. Suspicious path/query keywords (skip if trusted domain without weirdness)
    const suspiciousUrlTerms = [
      "login", "signin", "verify", "secure", "update", "suspend",
      "claim", "prize", "winner", "free", "gift", "bonus",
      "wallet", "airdrop", "confirm", "password", "billing", "invoice",
      "auth", "authenticate", "locked", "unlock", "reactivate", "recover",
      "recovery", "credential", "mfa", "otp", "webmail", "helpdesk",
      "parcel", "delivery", "customs", "refund", "kyc", "seed",
    ];
    const matchedUrlTerms = suspiciousUrlTerms.filter((t) =>
      new RegExp(`(^|[^a-z])${t}([^a-z]|$)`, "i").test(fullLower)
    );
    if (matchedUrlTerms.length > 0 && !isTrusted) {
      const pts = Math.min(34, matchedUrlTerms.length * 14);
      score += pts;
      signals.push({
        text: `Link path/domain contains sensitive lure terms (${matchedUrlTerms.slice(0, 3).join(", ")})`,
        weight: pts,
        kind: matchedUrlTerms.length >= 2 ? "spam" : "warn",
      });
    }

    // 9. Promotional tracking / newsletter URL parameters
    if (/(utm_source|utm_campaign|newsletter|promo|discount|unsubscribe|sale)/i.test(fullLower) && !isTrusted) {
      score += 24;
      signals.push({ text: "Link contains marketing or promotional tracking parameters", weight: 24, kind: "warn" });
    }

    // 10. Structural anomalies: many subdomains, hyphens, non-standard port, very long URL
    const labelCount = hostname.split(".").length;
    if (labelCount >= 4 && !isTrusted) {
      score += 14;
      signals.push({ text: `Excessive subdomains (${labelCount} levels) in link`, weight: 14, kind: "warn" });
    }
    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (hyphenCount >= 2 && !isTrusted) {
      score += 14;
      signals.push({ text: "Multiple hyphens in domain name (common in disposable domains)", weight: 14, kind: "warn" });
    }
    if (parsed.port && !["80", "443"].includes(parsed.port)) {
      score += 18;
      signals.push({ text: `Non-standard port (:${parsed.port}) in link`, weight: 18, kind: "warn" });
    }
    if (rawUrl.length > 120 && !isTrusted) {
      score += 10;
      signals.push({ text: "Unusually long URL with potential tracking or obfuscation", weight: 10, kind: "warn" });
    }

    // Check .edu / .gov bonus
    if (/\.(edu|gov)$/i.test(hostname)) {
      score -= 15;
      signals.push({ text: `Institutional domain (.${tld})`, weight: -15, kind: "safe" });
    }

    return { url: rawUrl, score, isTrusted, signals };
  }

  /**
   * Compute Naive Bayes style log-odds token & bigram score over message text.
   */
  function scoreVocabulary(text) {
    const lower = text.toLowerCase();
    const tokens = lower.match(/[a-z0-9%'-]+/g) || [];
    let logOdds = 0;
    const matchedSpamTokens = [];
    const matchedHamTokens = [];

    const seenUnigrams = new Set();
    for (const tok of tokens) {
      if (seenUnigrams.has(tok)) continue;
      seenUnigrams.add(tok);
      if (Object.prototype.hasOwnProperty.call(TOKEN_WEIGHTS, tok)) {
        const w = TOKEN_WEIGHTS[tok];
        logOdds += w;
        if (w > 0.8) matchedSpamTokens.push(tok);
        if (w < -0.7) matchedHamTokens.push(tok);
      }
    }

    for (let i = 0; i < tokens.length - 1; i++) {
      const bigram = `${tokens[i]} ${tokens[i + 1]}`;
      if (Object.prototype.hasOwnProperty.call(BIGRAM_WEIGHTS, bigram)) {
        const w = BIGRAM_WEIGHTS[bigram];
        logOdds += w;
        if (w > 0.8) matchedSpamTokens.push(bigram);
        if (w < -0.7) matchedHamTokens.push(bigram);
      }
    }

    return { logOdds, tokenCount: tokens.length, matchedSpamTokens, matchedHamTokens };
  }

  /**
   * Detect structural, formatting, promotional, and phishing heuristics in message text.
   */
  function extractMessageHeuristics(text) {
    const signals = [];
    let delta = 0;

    // 1. Urgency & coercion
    const urgencyMatches = text.match(/\b(urgent|immediately|within\s+\d+\s+hours|act\s+now|final\s+warning|action\s+required|immediate\s+action|avoid\s+(?:account\s+)?(?:suspension|closure|termination)|account\s+(?:has\s+been\s+|will\s+be\s+)?(?:suspended|locked|restricted|deactivated|closed)|unauthorized\s+(?:login|access)|unusual\s+sign[\s-]in|suspicious\s+activity|security\s+alert|password\s+(?:has\s+)?expired|legal\s+action|expires?\s+(?:today|soon|in\s+\d+))\b/gi);
    if (urgencyMatches && urgencyMatches.length > 0) {
      const pts = Math.min(38, urgencyMatches.length * 16);
      delta += pts;
      signals.push({
        text: `Uses high-urgency or threat language ("${urgencyMatches[0]}")`,
        weight: pts,
        kind: "spam",
      });
    }

    // 2. Prize / lottery / windfall / wire transfer bait
    const baitMatches = text.match(/\b(you(?:'ve|\s+have)?\s+won|lottery|jackpot|inheritance|beneficiary|wire\s+transfer|claim\s+your\s+(?:prize|reward|gift)|million\s+(?:dollars|usd)|double\s+your\s+(?:bitcoin|crypto|money)|guaranteed\s+\d+%\s+return)\b/gi);
    if (baitMatches && baitMatches.length > 0) {
      const pts = Math.min(44, 24 + (baitMatches.length - 1) * 12);
      delta += pts;
      signals.push({
        text: `Contains classic prize or financial windfall bait ("${baitMatches[0]}")`,
        weight: pts,
        kind: "spam",
      });
    }

    // 3. Credential / sensitive info / payment solicitation
    const credMatches = text.match(/\b(verify\s+your\s+(?:account|identity|password|details|email|wallet|login)|confirm\s+your\s+(?:bank|card|identity|account|login|payment)|update\s+your\s+(?:payment|billing|card|account)|enter\s+your\s+(?:password|pin|otp|seed\s+phrase)|reply\s+with\s+your\s+(?:bank|password|ssn)|social\s+security\s+number|seed\s+phrase|recovery\s+phrase|private\s+key|cvv|routing\s+number|gift\s+cards?)\b/gi);
    if (credMatches && credMatches.length > 0) {
      const pts = Math.min(42, 24 + (credMatches.length - 1) * 10);
      delta += pts;
      signals.push({
        text: `Requests sensitive credentials or financial verification ("${credMatches[0]}")`,
        weight: pts,
        kind: "spam",
      });
    }

    // 3b. Delivery, customs, invoice, or billing phishing lures
    const lureMatches = text.match(/\b((?:package|parcel)\s+(?:is\s+)?held|delivery\s+(?:failed|attempt)|(?:customs|redelivery)\s+fee|payment\s+(?:failed|declined)|billing\s+issue|invoice\s+overdue|unpaid\s+balance|tax\s+refund)\b/gi);
    if (lureMatches && lureMatches.length > 0) {
      const pts = Math.min(36, 20 + (lureMatches.length - 1) * 10);
      delta += pts;
      signals.push({
        text: `Uses common phishing lure ("${lureMatches[0]}")`,
        weight: pts,
        kind: "spam",
      });
    }

    // 4. Excessive ALL CAPS words
    const alphaWords = text.match(/\b[A-Za-z]{3,}\b/g) || [];
    const capsWords = alphaWords.filter((w) => w === w.toUpperCase() && !/^(USD|FAQ|API|URL|HTTP|CEO|CTO|Q[1-4]|USA|IRS|ID|FYI|ASAP|AM|PM)$/.test(w));
    if (capsWords.length >= 2 && capsWords.length / Math.max(1, alphaWords.length) > 0.18) {
      const pts = Math.min(20, 10 + capsWords.length * 2);
      delta += pts;
      signals.push({
        text: `Heavy use of ALL-CAPS words (${capsWords.slice(0, 3).join(", ")})`,
        weight: pts,
        kind: "spam",
      });
    }

    // 5. Excessive exclamation marks or currency/symbol hype
    const exclamations = (text.match(/!/g) || []).length;
    const dollarSigns = (text.match(/\$+/g) || []).length;
    if (exclamations >= 3 || dollarSigns >= 2) {
      const pts = Math.min(18, exclamations * 3 + dollarSigns * 4);
      delta += pts;
      signals.push({
        text: "Excessive exclamation marks or currency symbols",
        weight: pts,
        kind: "warn",
      });
    }

    // 6. Obfuscation / leetspeak spam words
    if (/\b(fr33|c1ick|v1agra|p@ypal|m1crosoft|w1nner|b0nus)\b/i.test(text) || /[\u200B-\u200D\uFEFF]/.test(text)) {
      delta += 32;
      signals.push({
        text: "Contains obfuscated characters or leetspeak to evade spam filters",
        weight: 32,
        kind: "spam",
      });
    }

    // 6b. Repeated characters, single-letter flooding, repeated words, or keyboard-mash gibberish
    const plainText = text.replace(/\bhttps?:\/\/[^\s<>"')\]]+/gi, " ").trim();
    const repeatedCharRuns = plainText.match(/([a-zA-Z])\1{3,}/g) || [];
    const longestRun = repeatedCharRuns.reduce((max, run) => Math.max(max, run.length), 0);
    const singleLetters = (plainText.match(/\b[a-zA-Z]\b/g) || []).filter((c) => !/^[aiAI]$/.test(c));
    const repeatedWords = plainText.match(/\b([a-zA-Z]{2,})\b(?:\s+\1\b){2,}/gi) || [];
    const gibberishWords = plainText.match(/\b[a-z]*[bcdfghjklmnpqrstvwxyz]{6,}[a-z]*\b/gi) || [];

    if (
      longestRun >= 5 ||
      repeatedCharRuns.length >= 2 ||
      (longestRun >= 4 && plainText.replace(/\s+/g, "").length <= 24) ||
      singleLetters.length >= 3 ||
      /\b([a-zA-Z])\b(?:\s+\1\b){2,}/i.test(plainText) ||
      repeatedWords.length >= 1 ||
      gibberishWords.length >= 1
    ) {
      delta += 52;
      signals.push({
        text: "Contains repeated-character flooding, word repetition, or gibberish text",
        weight: 52,
        kind: "spam",
      });
    }

    // 7. Promotional / Graymail / Bulk Marketing signals (push toward Borderline / Yellow)
    const promoMatches = text.match(/\b(unsubscribe|opt[\s-]out|flash\s+sale|\d+%\s+off|promo\s+code|coupon\s+code|newsletter|view\s+in\s+(?:your\s+)?browser|special\s+offer|shop\s+now|limited\s+spots|book\s+a\s+(?:quick\s+)?demo|reply\s+stop)\b/gi);
    let hasPromoOnly = false;
    if (promoMatches && promoMatches.length > 0) {
      const pts = Math.min(26, 14 + (promoMatches.length - 1) * 6);
      delta += pts;
      hasPromoOnly = !urgencyMatches && !baitMatches && !credMatches && !lureMatches;
      signals.push({
        text: `Promotional or bulk-marketing phrasing ("${promoMatches[0]}")`,
        weight: pts,
        kind: "warn",
      });
    }

    // 8. Conversational / legitimate closing & context signals
    const hamMatches = text.match(/\b(best\s+regards|kind\s+regards|talk\s+soon|see\s+you|let\s+me\s+know|sounds\s+good|thanks\s+for|pull\s+request|arrived\s+safely|appointment\s+with|meeting\s+tomorrow|reschedule)\b/gi);
    if (hamMatches && hamMatches.length > 0) {
      const pts = -Math.min(20, hamMatches.length * 8);
      delta += pts;
      signals.push({
        text: `Natural conversational or workplace phrasing ("${hamMatches[0]}")`,
        weight: pts,
        kind: "safe",
      });
    }

    return { delta, signals, hasPromoOnly, hasHardSpamSignals: Boolean(urgencyMatches || baitMatches || credMatches || lureMatches) };
  }

  /**
   * Main entry point. Accepts any email text, URL, or mailto link.
   * Returns:
   * {
   *   verdict: "ham" | "borderline" | "spam",
   *   label: string,
   *   subtitle: string,
   *   score: number (0..100),
   *   inputType: "link" | "message" | "message+links",
   *   urlsChecked: string[],
   *   reasons: Array<{ text: string, kind: "spam" | "warn" | "safe" }>
   * }
   */
  function classify(rawInput) {
    const input = (rawInput || "").trim();
    if (!input) {
      return null;
    }

    const signals = [];
    let score = 20; // Neutral baseline leaning safe unless suspicious signals appear
    let inputType = "message";
    let urlsChecked = [];

    // Case A: mailto: link
    if (/^mailto:/i.test(input) && !/\s/.test(input)) {
      inputType = "link";
      const { recipient, subject, body } = parseMailto(input);
      urlsChecked = [input];

      const domain = (recipient.split("@")[1] || "").toLowerCase();
      const tld = domain.split(".").pop() || "";
      if (SUSPICIOUS_TLDS.has(tld)) {
        score += 30;
        signals.push({ text: `Recipient domain uses high-risk TLD (.${tld})`, weight: 30, kind: "spam" });
      }
      if (/^(no-?reply|promo|marketing|deals|offers)@/i.test(recipient)) {
        score += 22;
        signals.push({ text: `Automated or promotional sender address (${recipient})`, weight: 22, kind: "warn" });
      }

      const combinedText = `${subject} ${body}`.trim();
      if (combinedText) {
        const vocab = scoreVocabulary(combinedText);
        score += Math.max(-18, Math.min(32, Math.round(vocab.logOdds * 6)));
        const heur = extractMessageHeuristics(combinedText);
        score += heur.delta;
        signals.push(...heur.signals);
      } else if (signals.length === 0) {
        signals.push({ text: `Standard mailto address (${recipient}) with no spam indicators`, weight: -5, kind: "safe" });
      }
    }
    // Case B: Standalone URL / email link
    else if (isStandaloneUrl(input)) {
      inputType = "link";
      urlsChecked = [input];
      const urlAnalysis = analyzeUrl(input);
      // Base for standalone unknown URL starts slightly cautious (26)
      score = 26 + urlAnalysis.score;
      signals.push(...urlAnalysis.signals);
      if (urlAnalysis.signals.length === 0) {
        signals.push({ text: "Link structure appears clean with no known phishing or promo markers", weight: 0, kind: "safe" });
      }
    }
    // Case C: Email message (possibly containing embedded URLs)
    else {
      const foundUrls = extractUrls(input);
      urlsChecked = foundUrls;
      inputType = foundUrls.length > 0 ? "message+links" : "message";

      // 1. Vocabulary / Naive Bayes log-odds score
      const vocab = scoreVocabulary(input);
      const vocabDelta = Math.max(-18, Math.min(34, Math.round(vocab.logOdds * 5.5)));
      score += vocabDelta;

      if (vocab.matchedSpamTokens.length > 0 && vocabDelta >= 8) {
        signals.push({
          text: `Spam/promotional vocabulary detected (${vocab.matchedSpamTokens.slice(0, 4).join(", ")})`,
          weight: vocabDelta,
          kind: vocabDelta >= 18 ? "spam" : "warn",
        });
      } else if (vocab.matchedHamTokens.length > 0 && vocabDelta <= -6) {
        signals.push({
          text: `Legitimate everyday/work vocabulary (${vocab.matchedHamTokens.slice(0, 4).join(", ")})`,
          weight: vocabDelta,
          kind: "safe",
        });
      }

      // 2. Structural & pattern heuristics
      const heur = extractMessageHeuristics(input);
      score += heur.delta;
      signals.push(...heur.signals);

      // 3. Score embedded links (take strongest link risk, plus slight bump for many links)
      let worstUrlScore = 0;
      if (foundUrls.length > 0) {
        worstUrlScore = -100;
        for (const u of foundUrls.slice(0, 5)) {
          const res = analyzeUrl(u);
          if (res.score > worstUrlScore) worstUrlScore = res.score;
          for (const sig of res.signals) {
            if (sig.kind !== "safe" || foundUrls.length === 1) {
              signals.push(sig);
            }
          }
        }
        // Only apply positive risk from links or mild safe credit
        score += Math.max(-8, Math.min(48, worstUrlScore));
        if (foundUrls.length >= 4) {
          score += 12;
          signals.push({ text: `Contains ${foundUrls.length} links (common in bulk/promotional emails)`, weight: 12, kind: "warn" });
        }
      }

      // If only promotional/graymail signals are present (no scam/phishing/high-risk links),
      // keep within the "Borderline / Not quite non-spam" (Yellow) band rather than flagging as outright spam.
      if (heur.hasPromoOnly && !heur.hasHardSpamSignals && worstUrlScore < 35) {
        score = Math.min(score, 58);
      }

      // 4. Very short ambiguous input without clear ham/spam cues
      if (vocab.tokenCount <= 3 && signals.length === 0) {
        score = 38;
        signals.push({ text: "Very short snippet — not enough context to confirm it is safe", weight: 18, kind: "warn" });
      }
    }

    // Clamp final score to 0..100
    score = Math.max(0, Math.min(100, Math.round(score)));

    // Determine verdict
    let verdict;
    let label;
    let subtitle;

    if (score >= THRESHOLDS.SPAM) {
      verdict = "spam";
      label = "Spam Email";
      subtitle = "High-risk spam or phishing signals detected. Do not trust links or attachments.";
    } else if (score >= THRESHOLDS.BORDERLINE) {
      verdict = "borderline";
      label = "Suspicious / Not Quite Non-Spam";
      subtitle = "Looks like promotional bulk mail, cold outreach, or an unverified link. Review with caution.";
    } else {
      verdict = "ham";
      label = "Not Spam (Safe)";
      subtitle = "Appears to be a normal, legitimate email or trusted link.";
    }

    // Deduplicate & sort reasons by impact magnitude
    const seenTexts = new Set();
    const uniqueSignals = [];
    for (const sig of signals) {
      if (!seenTexts.has(sig.text)) {
        seenTexts.add(sig.text);
        uniqueSignals.push(sig);
      }
    }
    uniqueSignals.sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight));

    if (uniqueSignals.length === 0) {
      uniqueSignals.push({
        text: "Clean text with no spam, phishing, or promotional triggers found",
        kind: "safe",
      });
    }

    return {
      verdict,
      label,
      subtitle,
      score,
      inputType,
      urlsChecked,
      reasons: uniqueSignals.slice(0, 5).map(({ text, kind }) => ({ text, kind })),
    };
  }

  return {
    classify,
    analyzeUrl,
    extractUrls,
    isStandaloneUrl,
    THRESHOLDS,
  };
});
