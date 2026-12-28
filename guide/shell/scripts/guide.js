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

  const prefs = readPrefs();
  const params = new URLSearchParams(window.location.search);
  const urlTheme = params.get("theme");
  if (urlTheme === "dark" || urlTheme === "light") {
    prefs.theme = urlTheme;
  }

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

    if (optionsForm) {
      const themeSelect = optionsForm.elements.namedItem("theme");
      const spacingSelect = optionsForm.elements.namedItem("spacing");
      const focusInput = optionsForm.elements.namedItem("focus");
      if (themeSelect) themeSelect.value = prefs.theme || "system";
      if (spacingSelect) spacingSelect.value = prefs.spacing || "standard";
      if (focusInput) focusInput.checked = Boolean(prefs.focus);
    }
  };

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
  }

  for (const menu of document.querySelectorAll(".reading-options, .doc-assurance-menu")) {
    const dismissOutside = (event) => {
      if (menu.open && !menu.contains(event.target)) menu.open = false;
    };
    document.addEventListener("click", dismissOutside);
    document.addEventListener("focusin", dismissOutside);
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && menu.open) {
        menu.open = false;
        menu.querySelector("summary").focus();
      }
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

  const files = navDetails?.querySelector("[data-file-list]");
  if (files?.querySelector('[aria-current="page"]')) files.open = true;

  // Ensure every bare article table sits inside a horizontal scroll wrapper
  for (const table of document.querySelectorAll(".guide-article table")) {
    if (table.closest(".table-scroll")) continue;
    const wrapper = document.createElement("div");
    wrapper.className = "table-scroll";
    wrapper.setAttribute("tabindex", "0");
    table.parentNode.insertBefore(wrapper, table);
    wrapper.appendChild(table);
  }

  // Keep the highlighted source intact for search and original-file downloads.
  // Each logical line remembers its first character, including a bare newline.
  const codeLines = (code, language) => {
    const shell = ["sh", "shell", "bash", "zsh", "console"].includes(language);
    let escape = "";
    if (shell) escape = "\\";
    else if (["powershell", "pwsh", "ps1"].includes(language)) escape = "`";
    else if (["cmd", "bat"].includes(language)) escape = "^";
    const transcript = code.querySelector(".tk-prompt");
    const walker = document.createTreeWalker(code, NodeFilter.SHOW_TEXT);
    const lines = [];
    let line;
    for (let node; (node = walker.nextNode());) {
      const token = node.parentElement;
      for (let offset = 0; offset < node.length;) {
        if (!line) {
          line = { node, offset, text: "" };
          lines.push(line);
        }
        const end = node.data.indexOf("\n", offset);
        const text = node.data.slice(offset, end < 0 ? node.length : end);
        if (transcript && token.closest(".tk-prompt")) {
          line.prompt = true;
        } else if (transcript && token.closest(".tk-out")) {
          line.output = true;
        } else {
          // Only an operator token can start a heredoc. Quoted "<<" is data.
          if (shell && token.matches(".tk-op") && /^\d*<<(?!<)/.test(text)) {
            line.here = line.text.length;
          }
          line.text += text;
        }
        if (end < 0) break;
        offset = end + 1;
        line = null;
      }
    }

    if (!transcript && !escape) return lines;
    let heredoc;
    lines.forEach((row, index) => {
      if (heredoc) {
        const value = heredoc.tabs ? row.text.replace(/^\t+/, "") : row.text;
        if (value === heredoc.delimiter) {
          for (let i = heredoc.start; i < index; i++) lines[i].joins = true;
          heredoc = null;
        }
      } else if (row.here != null) {
        const match = /^\d*<<(-?)[ \t]*(?:'([^']+)'|"([^"]+)"|\\?([^\s;&|<>()]+))/.exec(row.text.slice(row.here));
        if (match) {
          heredoc = { start: index, tabs: match[1], delimiter: match[2] ?? match[3] ?? match[4] };
        }
      }
      if (row.prompt) row.text = row.text.trimStart();
      let end = row.text.length;
      while (end && row.text[end - 1] === escape) end--;
      row.joins = (row.text.length - end) % 2 === 1 && !lines[index + 1]?.output;
    });
    return lines;
  };

  const copyText = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Local guides can lack the async clipboard API.
      const area = document.createElement("textarea");
      area.value = text;
      area.readOnly = true;
      area.style.cssText = "position:fixed;inset:0 auto auto 0;opacity:0";
      const focused = document.activeElement;
      document.body.append(area);
      area.select();
      try {
        return document.execCommand("copy");
      } catch {
        return false;
      } finally {
        area.remove();
        focused?.focus({ preventScroll: true });
      }
    }
  };

  const listings = new Map();
  let active;
  for (const code of document.querySelectorAll(".guide-article pre > code")) {
    if (code.closest(".rgd-book, [data-rgd], [data-rge-exploration], [data-regen-showcase], .structured-explorer")) {
      continue;
    }
    const pre = code.parentElement;
    pre.id ||= `code-${listings.size + 1}`;
    const tools = document.createElement("span");
    tools.className = "code-tools";
    const status = document.createElement("span");
    status.className = "sr-only";
    status.dataset.codeState = "";
    status.setAttribute("role", "status");
    const syntax = document.createElement("span");
    syntax.textContent = code.dataset.syntax || code.className.match(/(?:^|\s)language-([\w+#.-]+)/)?.[1] || "";
    const copy = document.createElement("button");
    copy.type = "button";
    copy.textContent = "Copy";
    tools.append(status, syntax, copy);
    pre.append(tools);
    pre.dataset.codeTools = "";

    const lines = codeLines(code, syntax.textContent.toLowerCase());
    if (lines.length > 1) copy.setAttribute("aria-keyshortcuts", "ArrowUp ArrowDown Escape");
    let marked;
    let timer;
    let revision = 0;

    // Measure the start of the next logical line to include all soft wraps.
    const range = document.createRange();
    const lineTop = (index) => {
      if (index === 0) return code.getBoundingClientRect().top;
      if (index === lines.length) return code.getBoundingClientRect().bottom;
      const { node, offset } = lines[index];
      range.setStart(node, offset);
      range.setEnd(node, offset + 1);
      const rect = range.getBoundingClientRect();
      return rect.top - (parseFloat(getComputedStyle(pre).lineHeight) - rect.height) / 2;
    };

    const paint = (reveal = false) => {
      if (!marked) {
        pre.style.removeProperty("--mark-top");
        pre.style.removeProperty("--mark-size");
        return;
      }
      const top = lineTop(marked.first);
      const bottom = lineTop(marked.last + 1);
      const origin = pre.getBoundingClientRect().top + pre.clientTop;
      pre.style.setProperty("--mark-top", `${top - origin}px`);
      pre.style.setProperty("--mark-size", `${bottom - top}px`);
      if (reveal) {
        const header = parseFloat(getComputedStyle(root).scrollPaddingTop) || 0;
        if (top < header || bottom > window.innerHeight) {
          const space = window.innerHeight - header - (bottom - top);
          window.scrollBy(0, top - header - Math.max(0, space / 2));
        }
      }
    };

    const settle = () => {
      if (marked) {
        const { first, last } = marked;
        pre.dataset.codeMark = "linked";
        copy.textContent = first === last ? "Copy line" : "Copy command";
        status.textContent = first === last ? `Line ${first + 1}` : `Lines ${first + 1} to ${last + 1}`;
      } else {
        delete pre.dataset.codeMark;
        copy.textContent = "Copy";
        status.textContent = "";
      }
    };

    const mark = (index, reveal) => {
      clearTimeout(timer);
      revision++;
      if (index == null) {
        marked = null;
        active = null;
      } else {
        let first = index;
        let last = index;
        while (first && lines[first - 1].joins) first--;
        while (last + 1 < lines.length && lines[last].joins) last++;
        marked = { index, first, last };
        active = listing;
      }
      settle();
      paint(reveal);
    };

    const clear = () => {
      if (location.hash === `#${pre.id}-L${marked.index + 1}`) {
        history.replaceState(history.state, "", location.pathname + location.search);
      }
      mark(null);
    };

    const select = (index, reveal = false) => {
      if (!lines[index] || lines[index].output) return;
      if (active && active !== listing) active.clear();
      // Replacing a search fragment does not fire ReGen's hashchange handler.
      if (location.hash.startsWith("#find=")) CSS.highlights?.delete("guide-match");
      mark(index, reveal);
      history.replaceState(history.state, "", `#${pre.id}-L${index + 1}`);
    };

    const listing = { pre, copy, clear, mark, lines, paint };
    listings.set(pre.id, listing);

    copy.addEventListener("click", async () => {
      clearTimeout(timer);
      const request = ++revision;
      const rows = marked ? lines.slice(marked.first, marked.last + 1) : lines;
      const text = rows.filter((row) => !row.output).map((row) => row.text).join("\n");
      const copied = await copyText(text);
      if (request !== revision) return;
      if (copied) pre.dataset.codeMark = "copied";
      copy.textContent = copied ? "Copied" : "Copy failed";
      status.textContent = copied ? "Copied" : "Copy failed. Select the text to copy it.";
      timer = setTimeout(settle, 2200);
    });

    pre.addEventListener("click", (event) => {
      if (tools.contains(event.target) || !window.getSelection()?.isCollapsed || lines.length < 2) return;
      const y = event.clientY;
      if (y < lineTop(0) || y >= lineTop(lines.length)) return;
      // Binary search keeps a click near the end of a long record inexpensive.
      let first = 0;
      let end = lines.length;
      while (first + 1 < end) {
        const mid = Math.floor((first + end) / 2);
        if (lineTop(mid) <= y) first = mid;
        else end = mid;
      }
      if (lines[first].output) return;
      copy.focus({ preventScroll: true });
      if (marked?.index === first) clear();
      else select(first);
    });

    pre.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && marked) clear();
      if (lines.length < 2 || !["ArrowUp", "ArrowDown"].includes(event.key)) return;
      event.preventDefault();
      const direction = event.key === "ArrowDown" ? 1 : -1;
      let index = direction > 0 ? (marked?.last ?? -1) + 1 : (marked?.first ?? lines.length) - 1;
      while (lines[index]?.output) index += direction;
      select(index, true);
    });
  }

  if (listings.size) {
    document.addEventListener("click", (event) => {
      if (active && !active.pre.contains(event.target)) active.clear();
    }, true);
    const followLine = () => {
      const match = /^#(.+)-L([1-9]\d*)$/.exec(location.hash);
      const listing = match && listings.get(match[1]);
      if (active) active.mark(null);
      if (!listing) return;
      const index = Number(match[2]) - 1;
      if (!listing.lines[index] || listing.lines[index].output) return;
      for (let parent = listing.pre.parentElement; parent; parent = parent.parentElement) {
        if (parent.tagName === "DETAILS") parent.open = true;
      }
      listing.mark(index, true);
      listing.copy.focus({ preventScroll: true });
    };
    window.addEventListener("hashchange", followLine);
    followLine();
    const refresh = () => active?.paint();
    if ("ResizeObserver" in window) {
      const observer = new ResizeObserver(refresh);
      for (const { pre } of listings.values()) observer.observe(pre);
    } else {
      window.addEventListener("resize", refresh);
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
