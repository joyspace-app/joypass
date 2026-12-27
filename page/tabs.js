export function useTabs(box, changed = () => {}) {
  const tabs = [...box.querySelectorAll("[role=tab]")];
  const panels = tabs.map((tab) => document.getElementById(tab.getAttribute("aria-controls")));
  const open = (index) => {
    tabs.forEach((tab, one) => {
      tab.setAttribute("aria-selected", one === index);
      tab.tabIndex = one === index ? 0 : -1;
      panels[one].hidden = one !== index;
    });
    changed();
  };
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => open(index));
    tab.addEventListener("keydown", ({ key }) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[key];
      if (step) {
        const next = (index + step + tabs.length) % tabs.length;
        open(next);
        tabs[next].focus();
      }
    });
  });
  return { open, shown: () => panels.find((panel) => !panel.hidden) };
}
