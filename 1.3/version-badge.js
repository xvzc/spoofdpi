// Version badge for mike-deployed docs: reads <site root>/versions.json and
// lists every version, linking to the same page in the target version.
(function () {
  var badge = document.querySelector(".vbadge");
  if (!badge) return;
  var button = badge.querySelector(".vbadge__button");
  var list = badge.querySelector(".vbadge__list");

  // base_url points at the version directory (e.g. /2.0/ or /latest/);
  // versions.json lives one level above it, as mike lays the site out.
  var versionRoot = new URL(badge.dataset.vbadgeBase + "/", location);
  var siteRoot = new URL("../", versionRoot);
  var currentDir = versionRoot.pathname.split("/").filter(Boolean).pop();
  var pagePath = location.pathname.slice(versionRoot.pathname.length);

  function setOpen(open) {
    list.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
  }

  // Go to the same page in the target version, or to its root when that
  // version has no such page.
  function navigate(event) {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    var link = event.currentTarget;
    fetch(link.href, { method: "HEAD" })
      .then(function (res) { return res.ok ? link.href : link.dataset.root; })
      .catch(function () { return link.dataset.root; })
      .then(function (url) { location.href = url; });
  }

  function addTag(item, text) {
    var tag = document.createElement("span");
    tag.className = "vbadge__tag";
    tag.textContent = text;
    item.appendChild(tag);
  }

  function render(versions) {
    var current = versions.find(function (v) {
      return v.version === currentDir || (v.aliases || []).indexOf(currentDir) !== -1;
    });
    if (!current) return;
    badge.querySelector(".vbadge__label").textContent = current.title;

    versions.forEach(function (v) {
      var root = new URL(encodeURIComponent(v.version) + "/", siteRoot).href;
      var link = document.createElement("a");
      link.className = "vbadge__link";
      link.href = root + pagePath;
      link.dataset.root = root;
      link.addEventListener("click", navigate);
      var title = document.createElement("span");
      title.textContent = v.title;
      link.appendChild(title);
      (v.aliases || []).forEach(function (alias) { addTag(link, alias); });
      if (v.version === "dev") addTag(link, "unreleased");
      if (v === current) link.setAttribute("aria-current", "true");
      var item = document.createElement("li");
      item.appendChild(link);
      list.appendChild(item);
    });
    badge.hidden = false;
  }

  button.addEventListener("click", function () { setOpen(list.hidden); });
  document.addEventListener("click", function (event) {
    if (!badge.contains(event.target)) setOpen(false);
  });
  badge.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !list.hidden) {
      setOpen(false);
      button.focus();
    }
  });

  fetch(new URL("versions.json", siteRoot))
    .then(function (res) { return res.ok ? res.json() : Promise.reject(res.status); })
    .then(render)
    .catch(function () { /* not a mike deployment: keep the badge hidden */ });
})();
