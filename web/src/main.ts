import "./mono.css";
import { setupThemeToggle } from "./theme";
import { mountBlobText } from "./blobtext";
import { mountFooterPixels } from "./footerpixels";
import { setupCopyButtons, setupToken } from "./token";
import { detect } from "../../engine/src/index.ts";
import { mountRange } from "./range";
import { mountHeroDots } from "./herodots";

void setupToken();
setupCopyButtons();

// hero scan box: valid address → open the scanner with it
const form = document.querySelector<HTMLFormElement>("[data-qscan]");
const input = document.querySelector<HTMLInputElement>("[data-qscan-input]");
if (form && input) {
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const v = input.value.trim();
    if (!v) {
      location.href = "/scan/";
      return;
    }
    if (!detect(v)) {
      input.setCustomValidity("Not an EVM (0x…), Bitcoin or Solana address");
      input.reportValidity();
      return;
    }
    location.href = `/scan/?a=${encodeURIComponent(v)}`;
  });
  input.addEventListener("input", () => input.setCustomValidity(""));
}

setupThemeToggle();

const rangeSvg = document.querySelector<SVGSVGElement>("[data-range]");
if (rangeSvg) mountRange(rangeSvg);
void mountBlobText();

const ring = document.querySelector<HTMLImageElement>("img.hero-art");
if (ring) void mountHeroDots(ring);

const foot = document.querySelector<HTMLElement>(".mfoot");
if (foot) mountFooterPixels(foot);
