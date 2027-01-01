// Old links into the docs. The operator reference was at /docs/ and is now at /docs/reference/; its
// "Status page settings" section (no sub-headings when it moved) is now at the end of
// /docs/status-page/. A server redirect cannot see the part of a link after #, so when the docs
// overview opens with a # that names no element on it, this goes to the page that holds that part
// now. The layout loads it with defer: it runs once the page is parsed, before the first paint.
(function () {
  var id = location.hash.slice(1);
  if (!id) return;
  try { id = decodeURIComponent(id); } catch (e) { return; }
  if (document.getElementById(id)) return;
  var page = id === "status-page-settings" ? "status-page/" : "reference/";
  var base = location.pathname.replace(/index\.html$/, "").replace(/\/?$/, "/");
  location.replace(base + page + location.hash);
})();
