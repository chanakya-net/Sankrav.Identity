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

    // The server renders these controls only for guided setup on a private device.
    var status = document.getElementById("export-status");
    var key = document.querySelector("[data-mfa-key]");
    var codes = document.querySelector("[data-recovery-codes] .code-grid");
    function selectForManualCopy(source) {
        status.textContent = status.dataset.fallback;
        var selection = window.getSelection();
        if (selection) {
            var range = document.createRange();
            range.selectNodeContents(source);
            selection.removeAllRanges();
            selection.addRange(range);
        }
    }
    function recoveryText() {
        return Array.from(codes.querySelectorAll("li"), item => item.textContent.trim()).join("\n");
    }
    var copy = document.getElementById("copy-setup-key") || document.getElementById("copy-recovery-codes");
    if (copy && status && (key || codes)) {
        copy.addEventListener("click", async function () {
            try {
                await navigator.clipboard.writeText(key ? key.textContent.replace(/\s/g, "") : recoveryText());
                status.textContent = copy.dataset.copied;
            } catch {
                selectForManualCopy(key || codes);
            }
        });
    }
    var download = document.getElementById("download-recovery-codes");
    if (download && status && codes) {
        download.addEventListener("click", function () {
            var url;
            try {
                var link = document.createElement("a");
                if (!("download" in link)) {
                    selectForManualCopy(codes);
                    return;
                }
                url = URL.createObjectURL(new Blob([recoveryText() + "\n"], { type: "text/plain;charset=utf-8" }));
                link.href = url;
                link.download = "sankrav-recovery-codes.txt";
                link.click();
                status.textContent = download.dataset.downloaded;
            } catch {
                selectForManualCopy(codes);
            } finally {
                if (url) window.setTimeout(() => URL.revokeObjectURL(url), 1000);
            }
        });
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
