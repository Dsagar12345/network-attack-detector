// Looks every few seconds whether there is something new, and then shows it.
let known = null;

function showLatest() {
  for (const wide of document.querySelectorAll(".latest")) wide.scrollLeft = wide.scrollWidth;      // on a phone, the last minutes don't fit
}

async function look() {
  try {
    const version = await (await fetch("/api/version")).text();
    const busy = document.activeElement?.matches("textarea, button") || document.getSelection().toString();
    if (known !== null && version !== known && !busy) {
      const page = new DOMParser().parseFromString(await (await fetch(location.href)).text(), "text/html");
      for (const part of ["header", "main"]) document.querySelector(part).replaceWith(page.querySelector(part));
      document.title = page.title;
      showLatest();
    }
    if (!busy || known === null) known = version;
  } catch {
    // the page is being restarted, so try again later
  }
}

showLatest();
look();
setInterval(look, 4000);
