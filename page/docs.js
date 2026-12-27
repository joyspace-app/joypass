import { useTabs } from "/tabs.js";

const byId = (id) => document.getElementById(id);
const wide = matchMedia("(min-width: 900px)");

const SVG = "http://www.w3.org/2000/svg";
const COPY = "M5.5 5.5h8v8h-8zM10.5 5.5v-3h-8v8h3";
const DONE = "M3 8.5l3.5 3.5L13 4.5";
const FAILED = "M4 4l8 8M12 4l-8 8";

function copyButton(source) {
  const button = document.createElement("button");
  const icon = document.createElementNS(SVG, "svg");
  const line = document.createElementNS(SVG, "path");
  icon.setAttribute("viewBox", "0 0 16 16");
  icon.setAttribute("width", "18");
  icon.setAttribute("height", "18");
  icon.setAttribute("aria-hidden", "true");
  icon.append(line);
  button.append(icon);
  const say = (label, shape) => {
    button.ariaLabel = button.title = label;
    line.setAttribute("d", shape);
  };
  say("Copy", COPY);
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(source().textContent.trim());
      say("Copied", DONE);
    } catch {
      say("Could not copy", FAILED);
    }
    setTimeout(say, 1500, "Copy", COPY);
  });
  return button;
}

for (const box of document.querySelectorAll(".tabs")) {
  box.append(copyButton(useTabs(box).shown));
}

for (const pre of document.querySelectorAll("pre:not([role])")) {
  const box = document.createElement("div");
  box.className = "code";
  pre.replaceWith(box);
  box.append(pre, copyButton(() => pre));
}

const menu = byId("menu");
const fold = () => (menu.open = wide.matches);
wide.addEventListener("change", fold);
fold();
menu.addEventListener("click", (event) => event.target.closest("a") && fold());

const links = new Map([...menu.querySelectorAll("a")].map((link) => [link.hash.slice(1), link]));
const sections = [...document.querySelectorAll("section")];
const mark = () => {
  const isEnd = scrollY > 0 && innerHeight + scrollY >= document.documentElement.scrollHeight - 2;
  const passed = sections.filter((section) => section.getBoundingClientRect().top < 140);
  const current = isEnd ? sections.at(-1) : passed.at(-1) ?? sections[0];
  links.forEach((link, id) => link.toggleAttribute("aria-current", id === current.id));
};
addEventListener("scroll", mark, { passive: true });
mark();
