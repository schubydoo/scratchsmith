// A click on a search result adds `?h=<words>` to the address, and the theme then marks those
// words. A match in a closed section stays hidden, so open the sections that hold one.
if (new URLSearchParams(location.search).get("h")) {
  const article = document.querySelector("article");
  const sections = article.querySelectorAll("details");
  const target = document.getElementById(location.hash.slice(1));
  const keepMatches = () => {
    observer.disconnect();
    clearTimeout(noMatch);
    sections.forEach((section) => {
      section.open = section.contains(target) || section.querySelector("mark") !== null;
    });
    target?.scrollIntoView();
  };
  const observer = new MutationObserver(() => {
    if (article.querySelector("mark")) keepMatches();
  });
  // Without a match the theme marks nothing, so close the sections again after a while.
  const noMatch = setTimeout(keepMatches, 3000);
  // The theme can skip text that is not shown, so open every section before it looks.
  sections.forEach((section) => { section.open = true; });
  observer.observe(article, { childList: true, subtree: true });
}
