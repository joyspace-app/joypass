const link = location.hash.slice(1);
if (link && link !== "install") {
  document.documentElement.dataset.link = "";
}
