// DELIBERATELY VULNERABLE. Never deploy it.
import { useEffect, useRef } from "react";
import DOMPurify from "dompurify";

export function Profile({ bio }) {
  const banner = useRef(null);
  const params = new URLSearchParams(window.location.search);
  const name = params.get("name");

  useEffect(() => {
    banner.current.innerHTML = "Welcome " + name;
  }, [name]);

  function goBack() {
    window.location.href = params.get("next");
  }

  return (
    <main>
      <div ref={banner} />
      <section dangerouslySetInnerHTML={{ __html: name }} />
      <section dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} />
      <button onClick={goBack}>Back</button>
    </main>
  );
}
