// An old address can name a section that is on another page now. Its anchor is in the list of moved
// sections, beside the link to the new place, so go there at once.
const movedAnchor = document.getElementById(location.hash.slice(1))?.closest(".moved a[id]");
const newPlace = movedAnchor?.parentElement.querySelector("a[href]");
if (newPlace) location.replace(newPlace.href);

// A click on a search result adds `?h=<words>` to the address, and the theme then marks those
// words. A match in a closed section stays hidden, so open the sections that hold one.
if (new URLSearchParams(location.search).get("h")) {
  const article = document.querySelector("article");
  const sections = article.querySelectorAll("details");
  const target = document.getElementById(location.hash.slice(1));
  // The theme marks nothing until the search index loads. A reader who moved by then keeps the
  // page as it is: to close sections would pull the text away.
  let moved = false;
  ["wheel", "touchmove", "keydown", "pointerdown"].forEach((type) => {
    addEventListener(type, () => { moved = true; }, { once: true, passive: true });
  });
  const observer = new MutationObserver(() => {
    if (!article.querySelector("mark")) return;
    observer.disconnect();
    if (moved) return;
    sections.forEach((section) => {
      section.open = section.contains(target) || section.querySelector("mark") !== null;
    });
    target?.scrollIntoView();
  });
  // The theme can skip text that is not shown, so open every section before it looks. Without a
  // match they stay open.
  sections.forEach((section) => { section.open = true; });
  observer.observe(article, { childList: true, subtree: true });
}
