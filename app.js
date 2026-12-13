(function () {
  "use strict";

  const form = document.getElementById("checkerForm");
  const barCard = document.querySelector(".bar-card");
  const emailInput = document.getElementById("emailInput");
  const clearBtn = document.getElementById("clearBtn");
  const liveStatusText = document.getElementById("liveStatusText");
  const explanationCollapse = document.getElementById("explanationCollapse");
  const explanationCard = document.getElementById("explanationCard");
  const verdictBadge = document.getElementById("verdictBadge");
  const verdictTitle = document.getElementById("verdictTitle");
  const verdictSubtitle = document.getElementById("verdictSubtitle");
  const inputTypeBadge = document.getElementById("inputTypeBadge");
  const scoreValue = document.getElementById("scoreValue");
  const meterFill = document.getElementById("meterFill");
  const reasonsList = document.getElementById("reasonsList");
  const linksSection = document.getElementById("linksSection");
  const linksList = document.getElementById("linksList");
  const adviceNote = document.getElementById("adviceNote");
  const sampleChips = document.querySelectorAll(".sample-chip");
  const nyanOverlay = document.getElementById("nyanOverlay");

  const SAMPLES = {
    spam: "CONGRATULATIONS! You have been selected as our $2,500,000 international lottery winner! Click here immediately to claim your prize before it expires in 24 hours: http://claim-prize-now.xyz/verify",
    "phishing-link": "http://paypa1-security-verify.xyz/login?session=expired",
    borderline: "Hi there, don't miss our 40% OFF Flash Sale this weekend only! Use promo code SAVE40 at checkout. Shop now and save big. Unsubscribe anytime.",
    safe: "Hi Alex, thanks for sending over the Q3 budget spreadsheet. Let's review the numbers during tomorrow's 10am meeting. Best regards, Maya",
  };

  const BADGE_TEXT = {
    ham: "Safe",
    borderline: "Borderline",
    spam: "Spam",
  };

  const HEADLINE_TEXT = {
    ham: "Why this looks like a safe email",
    borderline: "Why this looks borderline (not quite non-spam)",
    spam: "Why this looks like spam or phishing",
  };

  const STATUS_TEXT = {
    ham: "Looks safe · Click Check for details",
    borderline: "Borderline · Click Check for details",
    spam: "Spam detected · Click Check for details",
  };

  const ADVICE_TEXT = {
    ham: "Takeaway: No spam, phishing, or aggressive marketing triggers were found in this email or link.",
    borderline: "Takeaway: Promotional mail or shortened links aren't always malicious, so double-check the sender before clicking.",
    spam: "Takeaway: Avoid clicking links, downloading attachments, or sharing credentials or payment details.",
  };

  const TYPE_LABELS = {
    link: "Email Link",
    message: "Email Message",
    "message+links": "Message + Links",
  };

  let debounceTimer = null;
  let emptyCheckCount = 0;
  let nyanTimer = null;

  function stopNyanEasterEgg(restoreNeutral) {
    if (nyanTimer) {
      clearTimeout(nyanTimer);
      nyanTimer = null;
    }
    if (nyanOverlay) {
      nyanOverlay.classList.remove("is-active");
    }
    if (restoreNeutral && !emailInput.value.trim()) {
      document.body.setAttribute("data-verdict", "neutral");
      liveStatusText.textContent = "Ready to scan";
    }
  }

  function triggerNyanEasterEgg() {
    if (nyanTimer) clearTimeout(nyanTimer);
    document.body.setAttribute("data-verdict", "nyan");
    liveStatusText.textContent = "Nyan mode!";

    if (nyanOverlay) {
      nyanOverlay.classList.remove("is-active");
      void nyanOverlay.offsetWidth;
      nyanOverlay.classList.add("is-active");
    }

    nyanTimer = setTimeout(() => {
      stopNyanEasterEgg(true);
    }, 10000);
  }

  function resetToNeutral() {
    stopNyanEasterEgg(false);
    emptyCheckCount = 0;
    document.body.setAttribute("data-verdict", "neutral");
    explanationCollapse.classList.remove("is-open");
    clearBtn.hidden = true;
    liveStatusText.textContent = "Ready to scan";
    meterFill.style.width = "0%";
  }

  function updateBackgroundAndStatus(result, isPopupOpen) {
    if (!result) {
      resetToNeutral();
      return;
    }
    document.body.setAttribute("data-verdict", result.verdict);
    clearBtn.hidden = false;
    liveStatusText.textContent = isPopupOpen
      ? `${BADGE_TEXT[result.verdict]} · ${result.score}% risk`
      : STATUS_TEXT[result.verdict];
  }

  function renderExplanationBox(result, animatePop) {
    if (!result) {
      resetToNeutral();
      return;
    }

    const wasAlreadyOpen = explanationCollapse.classList.contains("is-open");
    updateBackgroundAndStatus(result, true);
    explanationCollapse.classList.add("is-open");

    if (animatePop && wasAlreadyOpen) {
      explanationCard.classList.remove("is-popping");
      void explanationCard.offsetWidth;
      explanationCard.classList.add("is-popping");
    }

    verdictBadge.textContent = BADGE_TEXT[result.verdict] || "Checked";
    verdictTitle.textContent = HEADLINE_TEXT[result.verdict] || result.label;
    verdictSubtitle.textContent = result.subtitle;
    inputTypeBadge.textContent = TYPE_LABELS[result.inputType] || "Email";
    scoreValue.textContent = `${result.score}%`;
    adviceNote.textContent = ADVICE_TEXT[result.verdict] || "";

    requestAnimationFrame(() => {
      meterFill.style.width = `${Math.max(4, result.score)}%`;
    });

    reasonsList.innerHTML = "";
    for (const reason of result.reasons) {
      const li = document.createElement("li");
      li.className = "reason-item";

      const dot = document.createElement("span");
      dot.className = `reason-dot ${reason.kind}`;
      dot.setAttribute("aria-hidden", "true");

      const text = document.createElement("span");
      text.textContent = reason.text;

      li.appendChild(dot);
      li.appendChild(text);
      reasonsList.appendChild(li);
    }

    if (result.urlsChecked && result.urlsChecked.length > 0) {
      linksSection.hidden = false;
      linksList.innerHTML = "";
      for (const u of result.urlsChecked.slice(0, 4)) {
        const chip = document.createElement("span");
        chip.className = "link-chip";
        chip.textContent = u;
        chip.title = u;
        linksList.appendChild(chip);
      }
    } else {
      linksSection.hidden = true;
      linksList.innerHTML = "";
    }
  }

  function runPreviewClassification() {
    const value = emailInput.value.trim();
    if (!value) {
      resetToNeutral();
      return;
    }
    const result = window.EmailClassifier.classify(value);
    const isPopupOpen = explanationCollapse.classList.contains("is-open");
    if (isPopupOpen) {
      renderExplanationBox(result, false);
    } else {
      updateBackgroundAndStatus(result, false);
    }
  }

  function runCheckWithPopup() {
    const value = emailInput.value.trim();
    if (!value) {
      emptyCheckCount += 1;
      barCard.classList.remove("is-shaking");
      void barCard.offsetWidth;
      barCard.classList.add("is-shaking");
      emailInput.focus();

      if (emptyCheckCount >= 10) {
        emptyCheckCount = 0;
        triggerNyanEasterEgg();
      }
      return;
    }
    emptyCheckCount = 0;
    stopNyanEasterEgg(false);
    const result = window.EmailClassifier.classify(value);
    renderExplanationBox(result, true);
  }

  emailInput.addEventListener("input", () => {
    clearTimeout(debounceTimer);
    if (!emailInput.value.trim()) {
      resetToNeutral();
      return;
    }
    emptyCheckCount = 0;
    stopNyanEasterEgg(false);
    clearBtn.hidden = false;
    debounceTimer = setTimeout(runPreviewClassification, 180);
  });

  emailInput.addEventListener("paste", () => {
    setTimeout(runPreviewClassification, 0);
  });

  // Pressing Enter submits Check (opening the popup card); Shift+Enter inserts a newline
  emailInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      clearTimeout(debounceTimer);
      runCheckWithPopup();
    } else if (e.key === "Escape") {
      emailInput.value = "";
      resetToNeutral();
    }
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    clearTimeout(debounceTimer);
    runCheckWithPopup();
  });

  clearBtn.addEventListener("click", () => {
    clearTimeout(debounceTimer);
    emailInput.value = "";
    resetToNeutral();
    emailInput.focus();
  });

  sampleChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      const key = chip.getAttribute("data-sample");
      if (SAMPLES[key]) {
        emailInput.value = SAMPLES[key];
        clearTimeout(debounceTimer);
        runPreviewClassification();
      }
    });
  });

  // Subtle winter snowfall that gently lands on the top edge of the chat box
  function initSnowfall() {
    const canvas = document.getElementById("snowCanvas");
    if (!canvas || !barCard) return;
    const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduceMotion) return;

    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const FLAKE_COUNT = 46;
    let width = 0;
    let height = 0;
    let boxRect = barCard.getBoundingClientRect();
    let flakes = [];
    let rafId = null;

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      boxRect = barCard.getBoundingClientRect();
    }

    function createFlake(startRandomY) {
      return {
        x: Math.random() * width,
        y: startRandomY ? Math.random() * height : -10 - Math.random() * 60,
        r: 1.4 + Math.random() * 2.4,
        vy: 0.45 + Math.random() * 0.75,
        vx: (Math.random() - 0.5) * 0.35,
        swayAmp: 0.25 + Math.random() * 0.45,
        swayPhase: Math.random() * Math.PI * 2,
        alpha: 0.38 + Math.random() * 0.42,
        landed: false,
        fade: 1,
      };
    }

    function resetFlake(flake) {
      flake.x = Math.random() * width;
      flake.y = -8 - Math.random() * 40;
      flake.r = 1.4 + Math.random() * 2.4;
      flake.vy = 0.45 + Math.random() * 0.75;
      flake.alpha = 0.38 + Math.random() * 0.42;
      flake.landed = false;
      flake.fade = 1;
    }

    resize();
    for (let i = 0; i < FLAKE_COUNT; i++) {
      flakes.push(createFlake(true));
    }

    let tick = 0;
    function step() {
      ctx.clearRect(0, 0, width, height);
      tick += 0.016;

      // Refresh boxRect periodically in case layout shifts
      if (Math.round(tick * 60) % 20 === 0) {
        boxRect = barCard.getBoundingClientRect();
      }

      for (const f of flakes) {
        if (!f.landed) {
          f.y += f.vy;
          f.x += f.vx + Math.sin(tick * 1.4 + f.swayPhase) * f.swayAmp;

          if (f.x < -10) f.x = width + 10;
          if (f.x > width + 10) f.x = -10;

          // Gently settle when landing along the top rim of the glass chat box
          const withinBoxX = f.x >= boxRect.left + 20 && f.x <= boxRect.right - 20;
          if (withinBoxX && f.y >= boxRect.top && f.y <= boxRect.top + 6) {
            f.landed = true;
            f.y = boxRect.top + 1.5;
          } else if (f.y > height + 10) {
            resetFlake(f);
          }
        } else {
          f.fade -= 0.018;
          if (f.fade <= 0) {
            resetFlake(f);
          }
        }

        ctx.beginPath();
        ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(255, 255, 255, ${(f.alpha * f.fade).toFixed(3)})`;
        ctx.fill();
      }

      rafId = requestAnimationFrame(step);
    }

    window.addEventListener("resize", resize);
    document.addEventListener("visibilitychange", () => {
      if (document.hidden && rafId) {
        cancelAnimationFrame(rafId);
        rafId = null;
      } else if (!document.hidden && !rafId) {
        rafId = requestAnimationFrame(step);
      }
    });

    rafId = requestAnimationFrame(step);
  }

  initSnowfall();
})();
