// Keep the proof out of HTTP URLs and require a deliberate POST.
const fragment = location.hash.slice(1);
if (fragment) history.replaceState(null, "", location.pathname);
const match = /^(Enrollment|Reset)\.([0-9a-f]{32})\.([A-F0-9]{64})$/.exec(fragment);
if (match) {
    const [, purpose, id, secret] = match;
    const form = document.querySelector("#confirmation");
    form.hidden = false;
    form.elements.id.value = id;
    form.elements.purpose.value = purpose;
    form.elements.value.value = secret;
    form.elements.value.type = "hidden";
    document.querySelector("#code").hidden = true;
    document.querySelector("#expiry").hidden = true;
    const reset = purpose === "Reset";
    document.querySelector("#instruction").textContent = reset
        ? "Choose a new password."
        : "Only confirm if you created this account and chose its password yourself.";
    document.querySelector("#reset").hidden = !reset;
    form.elements.password.disabled = !reset;
    form.elements.password.required = reset;
}
