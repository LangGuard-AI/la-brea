// The counter at the top of the home page. Each figure counts up from 0 to the value that the
// page shows, when the row comes into view. Without JavaScript, or with reduced motion, the page
// keeps the final values as they are.
(function () {
  "use strict";
  const row = document.querySelector(".stats");
  if (!row || !window.requestAnimationFrame) return;
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

  const DURATION = 1800; // milliseconds
  const fmt = new Intl.NumberFormat("en-US");
  const figures = [];

  row.querySelectorAll(".stat-n").forEach((el) => {
    const text = el.textContent.trim();
    const m = /^([\d,]+)(.*)$/.exec(text); // "1,479+": the number, then a suffix
    if (!m) return;
    // Screen readers read a hidden copy of the final value once, and not the digits that change.
    const copy = document.createElement("span");
    copy.className = "vh";
    copy.textContent = text;
    el.parentNode.insertBefore(copy, el);
    el.setAttribute("aria-hidden", "true");
    // Keep the width of the final value, so the row does not move while the digits change.
    const em = parseFloat(getComputedStyle(el).fontSize);
    el.style.minWidth = (el.getBoundingClientRect().width / em).toFixed(3) + "em";
    el.textContent = "0" + m[2];
    figures.push({ el: el, end: parseInt(m[1].replace(/,/g, ""), 10), suffix: m[2] });
  });
  if (!figures.length) return;

  function run() {
    let start = null;
    function frame(now) {
      if (start === null) start = now;
      const t = Math.min((now - start) / DURATION, 1);
      const k = 1 - Math.pow(1 - t, 3); // ease out
      figures.forEach((f) => {
        f.el.textContent = fmt.format(Math.round(f.end * k)) + f.suffix;
      });
      if (t < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  if (!("IntersectionObserver" in window)) {
    run();
    return;
  }
  const io = new IntersectionObserver((entries) => {
    if (entries.some((e) => e.isIntersecting)) {
      io.disconnect();
      run();
    }
  });
  io.observe(row);
})();
