// The same component as ../../vulnerable-app/frontend, with every finding fixed.
import DOMPurify from "dompurify";

const PAGES = { home: "/", settings: "/settings" };

export function Profile({ bio }) {
  const params = new URLSearchParams(window.location.search);
  const back = PAGES[params.get("next")] ?? PAGES.home;

  return (
    <main>
      {/* React escapes text, so markup in the name is shown and not run. */}
      <div>Welcome {params.get("name")}</div>
      <section dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} />
      <a href={back}>Back</a>
    </main>
  );
}
