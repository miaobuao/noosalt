import type { LaunchedProcess } from "@noosalt/sdk";

const WEB_SANDBOX_CSP =
  "default-src 'none'; base-uri 'none'; form-action 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval' blob:; style-src 'unsafe-inline' blob:; img-src data: blob:; font-src data: blob:; media-src data: blob:; connect-src 'none';";

export function buildWebAttachBootstrapHtml(attachNonce: string): string {
  const safeNonceJson = JSON.stringify(attachNonce).replace(/</g, "\\u003c");
  return (
    "<!doctype html><html><head><meta charset=\"utf-8\">" +
    `<meta http-equiv="Content-Security-Policy" content="${WEB_SANDBOX_CSP}">` +
    "</head><body><script>(function(){" +
    `var nonce=${safeNonceJson};` +
    "var ch=new MessageChannel();" +
    "ch.port1.onmessage=function(ev){" +
    "var d=ev.data;" +
    "if(!d||d.type!==\"noosalt:web-doc\"||typeof d.html!==\"string\")return;" +
    "ch.port1.close();" +
    "document.open();document.write(d.html);document.close();" +
    "};" +
    "if(typeof ch.port1.start===\"function\")ch.port1.start();" +
    "window.top.postMessage({type:\"noosalt:web-attach\",attachNonce:nonce},\"*\",[ch.port2]);" +
    "})();</script></body></html>"
  );
}

const BaseHtmlElement: typeof HTMLElement =
  typeof HTMLElement !== "undefined"
    ? HTMLElement
    : (class {} as unknown as typeof HTMLElement);

export class NoosaltAppElement extends BaseHtmlElement {
  mountProcess(launchResult: LaunchedProcess): void {
    this.replaceChildren();
    const iframe = document.createElement("iframe");
    iframe.setAttribute("data-app-id", launchResult.appId);
    iframe.setAttribute("data-pid", String(launchResult.pid));
    iframe.setAttribute("data-session-id", String(launchResult.pid));

    if (typeof launchResult.launchUrl === "string" && launchResult.launchUrl.length > 0) {
      iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
      iframe.setAttribute("referrerpolicy", "no-referrer");
      iframe.src = launchResult.launchUrl;
    } else if (
      typeof launchResult.attachNonce === "string" &&
      launchResult.attachNonce.length > 0
    ) {
      iframe.setAttribute("sandbox", "allow-scripts");
      iframe.srcdoc = buildWebAttachBootstrapHtml(launchResult.attachNonce);
    } else {
      iframe.setAttribute("sandbox", "allow-scripts");
    }

    this.appendChild(iframe);
  }
}

export function registerChildHostElement(): void {
  if (typeof customElements !== "undefined" && !customElements.get("noosalt-app")) {
    customElements.define("noosalt-app", NoosaltAppElement);
  }
}
