// SPDX-License-Identifier: MIT
// Reading controls adapted from the CritX development guidelines shell.

(() => {
  "use strict";

  const root = document.documentElement;
  const STORAGE_KEY = "critx-foundation-reading-v1";

  const readPrefs = () => {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      return raw ? JSON.parse(raw) : {};
    } catch {
      return {};
    }
  };

  const writePrefs = (prefs) => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
    } catch {
      // Ignore storage failures in restricted or file:// contexts.
    }
  };

  const effectiveTheme = (pref) => {
    if (pref === "dark" || pref === "light") return pref;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  };

  const prefs = readPrefs();
  const params = new URLSearchParams(window.location.search);
  const urlTheme = params.get("theme");
  if (urlTheme === "dark" || urlTheme === "light") {
    prefs.theme = urlTheme;
  }

  const toggleBtn = document.querySelector("[data-theme-toggle]");
  const toggleLabel = document.querySelector("[data-theme-label]");
  const optionsDetails = document.querySelector("[data-reading-options]");
  const optionsForm = optionsDetails ? optionsDetails.querySelector("form") : null;

  const applyPrefs = () => {
    if (prefs.theme === "dark" || prefs.theme === "light") {
      root.setAttribute("data-theme", prefs.theme);
    } else {
      root.removeAttribute("data-theme");
    }

    if (prefs.spacing === "relaxed") {
      root.setAttribute("data-reading-spacing", "relaxed");
    } else {
      root.removeAttribute("data-reading-spacing");
    }

    if (prefs.focus === true) {
      root.setAttribute("data-reading-focus", "true");
    } else {
      root.removeAttribute("data-reading-focus");
    }

    const active = effectiveTheme(prefs.theme);
    if (toggleLabel) {
      toggleLabel.textContent = active === "dark" ? "Dark" : "Light";
    }
    if (toggleBtn) {
      toggleBtn.setAttribute(
        "aria-label",
        active === "dark" ? "Switch to light appearance" : "Switch to dark appearance"
      );
    }

    if (optionsForm) {
      const themeSelect = optionsForm.elements.namedItem("theme");
      const spacingSelect = optionsForm.elements.namedItem("spacing");
      const focusInput = optionsForm.elements.namedItem("focus");
      if (themeSelect) themeSelect.value = prefs.theme || "system";
      if (spacingSelect) spacingSelect.value = prefs.spacing || "standard";
      if (focusInput) focusInput.checked = Boolean(prefs.focus);
    }
  };

  if (toggleBtn) {
    toggleBtn.hidden = false;
    toggleBtn.addEventListener("click", () => {
      const next = effectiveTheme(prefs.theme) === "dark" ? "light" : "dark";
      prefs.theme = next;
      writePrefs(prefs);
      applyPrefs();
    });
  }

  if (optionsDetails && optionsForm) {
    optionsDetails.hidden = false;
    optionsForm.addEventListener("change", () => {
      const themeVal = optionsForm.elements.namedItem("theme").value;
      const spacingVal = optionsForm.elements.namedItem("spacing").value;
      const focusVal = optionsForm.elements.namedItem("focus").checked;
      prefs.theme = themeVal === "system" ? undefined : themeVal;
      prefs.spacing = spacingVal === "standard" ? undefined : spacingVal;
      prefs.focus = focusVal ? true : undefined;
      writePrefs(prefs);
      applyPrefs();
    });
    optionsForm.addEventListener("reset", () => {
      window.setTimeout(() => {
        delete prefs.theme;
        delete prefs.spacing;
        delete prefs.focus;
        writePrefs(prefs);
        applyPrefs();
      }, 0);
    });
    document.addEventListener("click", (event) => {
      if (optionsDetails.open && !optionsDetails.contains(event.target)) {
        optionsDetails.open = false;
      }
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && optionsDetails.open) {
        optionsDetails.open = false;
      }
    });
  }

  if (window.matchMedia) {
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
      if (!prefs.theme) applyPrefs();
    });
  }

  applyPrefs();

  // Responsive disclosure state for sidebar navigation and TOC rail
  const navDetails = document.querySelector("[data-guide-navigation]");
  const tocDetails = document.querySelector("[data-page-contents]");
  const desktopNavMq = window.matchMedia("(min-width: 58.01rem)");
  const desktopTocMq = window.matchMedia("(min-width: 80rem)");

  const syncDisclosures = () => {
    if (navDetails) {
      navDetails.open = desktopNavMq.matches;
    }
    if (tocDetails) {
      tocDetails.open = desktopTocMq.matches;
    }
  };
  desktopNavMq.addEventListener("change", syncDisclosures);
  desktopTocMq.addEventListener("change", syncDisclosures);
  syncDisclosures();

  // Live chapter filter in header
  const searchForm = document.querySelector("[data-guide-search]");
  const files = navDetails ? navDetails.querySelector("[data-file-list]") : null;
  const hasCurrentFile = Boolean(files && files.querySelector('[aria-current="page"]'));
  if (hasCurrentFile) {
    files.open = true;
  }
  if (searchForm && navDetails) {
    const input = searchForm.querySelector("input[type='search']");
    const status = searchForm.querySelector("[role='status']");
    const navLists = Array.from(navDetails.querySelectorAll("ul[data-nav-list]"));
    searchForm.hidden = false;

    const filterChapters = () => {
      const query = (input.value || "").trim().toLowerCase();
      let visibleCount = 0;

      for (const ul of navLists) {
        const key = ul.getAttribute("data-nav-list");
        const heading = navDetails.querySelector(`[data-nav-group="${key}"]`);
        let groupVisible = 0;
        for (const li of ul.querySelectorAll("li")) {
          const text = (li.textContent || "").toLowerCase();
          const match = !query || text.includes(query);
          li.hidden = !match;
          if (match) {
            groupVisible += 1;
            visibleCount += 1;
          }
        }
        if (heading) {
          heading.hidden = groupVisible === 0;
        }
      }

      if (files) {
        files.open = Boolean(query) || hasCurrentFile;
        files.hidden = files.querySelector("summary").hidden;
      }
      if (query) {
        status.textContent = visibleCount
          ? `${visibleCount} ${visibleCount === 1 ? "match" : "matches"}`
          : "No matches. Clear the filter to see all files.";
        if (!desktopNavMq.matches) {
          navDetails.open = true;
        }
      } else {
        status.textContent = "";
      }
    };

    input.addEventListener("input", filterChapters);
    searchForm.addEventListener("submit", (event) => {
      event.preventDefault();
      const firstVisible = navDetails.querySelector("ul[data-nav-list] li:not([hidden]) a");
      if (firstVisible) {
        window.location.href = firstVisible.href;
      }
    });

    document.addEventListener("keydown", (event) => {
      const tag = event.target && event.target.tagName;
      if (
        event.key === "/" &&
        !event.ctrlKey &&
        !event.metaKey &&
        !event.altKey &&
        tag !== "INPUT" &&
        tag !== "TEXTAREA" &&
        tag !== "SELECT"
      ) {
        event.preventDefault();
        input.focus();
      } else if (event.key === "Escape" && document.activeElement === input) {
        input.value = "";
        filterChapters();
        input.blur();
      }
    });
  }

  // Ensure every bare article table sits inside a horizontal scroll wrapper
  for (const table of document.querySelectorAll(".guide-article table")) {
    if (table.closest(".table-scroll")) continue;
    const wrapper = document.createElement("div");
    wrapper.className = "table-scroll";
    wrapper.setAttribute("tabindex", "0");
    table.parentNode.insertBefore(wrapper, table);
    wrapper.appendChild(table);
  }

  // Wrap fenced code blocks with a non-scrolling toolbar for the copy button
  if (navigator.clipboard) {
    for (const pre of document.querySelectorAll(".guide-article pre")) {
      if (pre.closest(".rgd-book") || pre.closest(".code-block")) continue;
      const code = pre.querySelector("code");
      if (!code) continue;
      const wrapper = document.createElement("div");
      wrapper.className = "code-block";
      const bar = document.createElement("div");
      bar.className = "code-block-bar";
      const syntax = (code.getAttribute("data-syntax") || "").trim();
      if (syntax) {
        const lang = document.createElement("span");
        lang.className = "code-block-lang";
        lang.textContent = syntax;
        bar.appendChild(lang);
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "code-copy-btn";
      btn.textContent = "Copy";
      btn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(code.textContent || "");
          btn.textContent = "Copied";
          window.setTimeout(() => {
            btn.textContent = "Copy";
          }, 1600);
        } catch {
          btn.textContent = "Copy failed";
        }
      });
      bar.appendChild(btn);
      pre.parentNode.insertBefore(wrapper, pre);
      wrapper.appendChild(bar);
      wrapper.appendChild(pre);
    }
  }

  const download = document.querySelector(".record-tools [download]");
  if (download) {
    download.download = document.querySelector(".guide-article h1").textContent;
    if (location.protocol === "file:" && Uint8Array.fromHex) {
      const original = download.href;
      download.addEventListener("click", () => {
        const hex = document.querySelector(".guide-article > :last-child code");
        const bytes = Uint8Array.fromHex(hex.textContent.trim());
        const url = URL.createObjectURL(new Blob([bytes], {type: "application/octet-stream"}));
        download.href = url;
        setTimeout(() => { download.href = original; }, 0);
        setTimeout(() => URL.revokeObjectURL(url), 30000);
      });
    }
  }

  const records = new Map(Array.from(document.querySelectorAll("[data-record]"),
    (link) => [link.dataset.record, link]));
  document.addEventListener("regen:diagram-select", (event) => {
    const link = records.get(event.detail.node);
    if (!link) return;
    const name = event.target.querySelector(".rgd-focus-heading strong");
    const inspect = document.createElement("a");
    inspect.href = link.href;
    inspect.textContent = name.textContent;
    inspect.setAttribute("aria-label", `Inspect ${link.textContent}`);
    name.replaceChildren(inspect);
  });

  // ReGen routes a restored detail through the same event as an activation.
  // Keep its camera and roving focus, but make Back land on the selection.
  const fragment = () => document.getElementById(location.hash.slice(1));
  const restoreSelection = (detail) => {
    const node = detail.closest(".rgd-view").querySelector('a[data-node][tabindex="0"]');
    history.replaceState(history.state, "", `#${node.id}`);
    node.focus({preventScroll: true});
  };
  window.addEventListener("pageshow", (event) => {
    const detail = fragment();
    if (event.persisted && records.has(detail?.dataset.detailNode)) restoreSelection(detail);
  });
  document.addEventListener("regen:diagram-detail", (event) => {
    const link = records.get(event.detail.node);
    if (!link) return;
    event.preventDefault();
    const current = fragment();
    if (current?.dataset.detailNode === event.detail.node) restoreSelection(current);
    else link.click();
  });

  // On-page TOC scroll-spy highlighting
  if (tocDetails && "IntersectionObserver" in window) {
    const tocLinks = Array.from(tocDetails.querySelectorAll("a[href^='#']"));
    const pairs = tocLinks
      .map((link) => {
        const id = decodeURIComponent(link.getAttribute("href").slice(1));
        const target = document.getElementById(id);
        return target ? { link, target } : null;
      })
      .filter(Boolean);

    if (pairs.length > 0) {
      const setCurrent = (activeLink) => {
        for (const { link } of pairs) {
          if (link === activeLink) {
            link.setAttribute("aria-current", "location");
          } else {
            link.removeAttribute("aria-current");
          }
        }
      };

      const observer = new IntersectionObserver(
        (entries) => {
          const visible = entries
            .filter((e) => e.isIntersecting)
            .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
          if (visible.length > 0) {
            const found = pairs.find((p) => p.target === visible[0].target);
            if (found) setCurrent(found.link);
          }
        },
        { rootMargin: "-80px 0px -65% 0px", threshold: 0 }
      );

      for (const { target } of pairs) {
        observer.observe(target);
      }
    }
  }
})();
