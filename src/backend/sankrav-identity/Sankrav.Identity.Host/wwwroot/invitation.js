// The private fragment is removed before other page scripts run. Only the same-origin antiforgery form receives it.
(() => {
    function open() {
        const ticket = location.hash.slice(1);
        if (!ticket) return;
        history.replaceState(null, "", location.pathname);
        document.documentElement.hidden = true;
        function submit() {
            const form = document.getElementById("invitation-open");
            form.elements.ticket.value = /^[\da-f-]{36}\.[\w-]{43}$/i.test(ticket) ? ticket : "invalid";
            form.requestSubmit();
        }
        if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", submit, { once: true });
        else submit();
    }
    window.addEventListener("hashchange", open);
    open();
})();
