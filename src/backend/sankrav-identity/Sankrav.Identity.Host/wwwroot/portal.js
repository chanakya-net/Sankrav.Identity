// Minimal accessible portal enhancements: error focus, step-up focus restoration, accessible retry countdown.
(function () {
    "use strict";
    var summary = document.getElementById("error-summary");
    if (summary) {
        summary.focus();
    } else {
        var targetId = document.body.getAttribute("data-focus-target");
        if (targetId) {
            var el = document.getElementById(targetId);
            if (el && typeof el.focus === "function") {
                el.focus();
            }
        }
    }

    var countdown = document.querySelector("[data-countdown-seconds]");
    if (countdown) {
        var remaining = parseInt(countdown.getAttribute("data-countdown-seconds") || "0", 10);
        var template = countdown.getAttribute("data-countdown-template") || "{0}";
        var resendBtn = document.getElementById("resend-button");
        var isHidden = function () {
            return countdown.hidden || (countdown.closest && countdown.closest("[hidden]"));
        };
        var tick = function () {
            if (isHidden()) {
                return;
            }
            if (remaining <= 0) {
                countdown.textContent = countdown.getAttribute("data-countdown-ready") || "";
                if (resendBtn) resendBtn.disabled = false;
                return;
            }
            countdown.textContent = template.replace("{0}", String(remaining));
            if (resendBtn) resendBtn.disabled = true;
            remaining -= 1;
            window.setTimeout(tick, 1000);
        };
        if (remaining > 0 && !isHidden()) {
            tick();
        }
    }
})();
