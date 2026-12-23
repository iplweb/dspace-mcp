// The security key button of the second login step (pages.py): asks the browser
// for the key's answer (WebAuthn), puts it into the form and sends the form.
(() => {
  const button = document.getElementById("key");
  const form = document.getElementById("second-step");
  const message = document.getElementById("key-error");
  const bytes = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const text = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const show = (problem) => {
    message.textContent = problem;
    message.hidden = false;
  };
  button.hidden = false;
  button.addEventListener("click", async () => {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      show(button.dataset.unsupported);
      return;
    }
    message.hidden = true;
    button.disabled = true;
    try {
      const options = JSON.parse(button.dataset.publicKey);
      const c = await navigator.credentials.get({
        publicKey: {
          ...options,
          challenge: bytes(options.challenge),
          allowCredentials: (options.allowCredentials || []).map((d) => ({ ...d, id: bytes(d.id) })),
        },
      });
      form.elements.assertion.value = JSON.stringify({
        type: c.type,
        id: c.id,
        response: {
          authenticatorData: text(c.response.authenticatorData),
          clientDataJSON: text(c.response.clientDataJSON),
          signature: text(c.response.signature),
          userHandle: c.response.userHandle && c.response.userHandle.byteLength ? text(c.response.userHandle) : null,
        },
        clientExtensionResults: c.getClientExtensionResults(),
      });
      form.submit(); // without the check of the (empty) code field
    } catch (error) {
      console.warn("security key:", error); // cancelled, timed out, or another account's key
      show(button.dataset.failed);
      button.disabled = false;
    }
  });
})();
