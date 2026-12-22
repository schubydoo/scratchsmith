// A click on a search result adds `?h=<words>` to the address, and the theme then marks those
// words. A match in a closed section stays hidden, so open the sections that hold one.
if (new URLSearchParams(location.search).get("h")) {
  const article = document.querySelector("article");
  const sections = article.querySelectorAll("details");
  const target = document.getElementById(location.hash.slice(1));
  // The theme can skip text that is not shown, so open every section before it looks.
  sections.forEach((section) => { section.open = true; });
  new MutationObserver((_, observer) => {
    if (!article.querySelector("mark")) return;
    observer.disconnect();
    sections.forEach((section) => {
      section.open = section.contains(target) || section.querySelector("mark") !== null;
    });
    target?.scrollIntoView();
  }).observe(article, { childList: true, subtree: true });
}
